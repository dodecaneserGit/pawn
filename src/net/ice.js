/**
 * ICE / STUN / TURN configuration builder and log redaction utilities.
 * Security guarantees:
 * - Strict forceRelay: throws if no valid TURN server is configured; omits all STUN servers.
 * - Full TURN URI expansion (UDP, TCP, TURNS over TLS 443) for mobile CGNAT / corporate firewalls.
 * - redactLog() strips IPv4, IPv6, and TURN credentials from diagnostic output.
 * - Zero console.log calls.
 */

export const DEFAULT_STUN_SERVERS = Object.freeze([
  'stun:stun.cloudflare.com:3478',
  'stun:stun.l.google.com:19302',
  'stun:stun1.l.google.com:19302',
  'stun:stun2.l.google.com:19302',
]);

const HOST_REGEX = /^(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*)$/;
const PORT_REGEX = /^\d{1,5}$/;

function isValidPort(portStr) {
  if (!PORT_REGEX.test(portStr)) return false;
  const n = Number(portStr);
  return Number.isInteger(n) && n >= 1 && n <= 65535;
}

/**
 * Parse a single TURN entry into one or more normalized TURN/TURNS URIs.
 * Returns [] if the entry is invalid.
 * @param {string} raw
 * @returns {string[]}
 */
function parseSingleTurnEntry(raw) {
  if (typeof raw !== 'string') return [];
  const trimmed = raw.trim();
  if (!trimmed) return [];

  // Reject whitespace, credentials embedded in URI, paths, or disallowed schemes
  if (/[\s@/]/.test(trimmed)) return [];

  let scheme = '';
  let rest = trimmed;

  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$/);
  if (schemeMatch) {
    const candidateScheme = schemeMatch[1].toLowerCase();
    // Distinguish "turn:host:3478" from bare "host:3478"
    if (candidateScheme === 'turn' || candidateScheme === 'turns') {
      scheme = candidateScheme;
      rest = schemeMatch[2];
    } else if (/^\d{1,5}(?:\?.*)?$/.test(schemeMatch[2])) {
      // Bare host:port without scheme (e.g. "turn.example.com:3478")
      scheme = '';
      rest = trimmed;
    } else {
      // Disallowed scheme (http:, https:, stun:, javascript:, etc.)
      return [];
    }
  }

  let hostPort = rest;
  let query = '';
  const qIdx = rest.indexOf('?');
  if (qIdx !== -1) {
    hostPort = rest.slice(0, qIdx);
    query = rest.slice(qIdx + 1);
  }

  if (!hostPort) return [];

  let host = '';
  let port = '';

  if (hostPort.startsWith('[')) {
    const closeIdx = hostPort.indexOf(']');
    if (closeIdx === -1) return [];
    host = hostPort.slice(0, closeIdx + 1);
    const after = hostPort.slice(closeIdx + 1);
    if (after) {
      if (!after.startsWith(':')) return [];
      port = after.slice(1);
    }
  } else {
    const colonIdx = hostPort.lastIndexOf(':');
    if (colonIdx !== -1) {
      host = hostPort.slice(0, colonIdx);
      port = hostPort.slice(colonIdx + 1);
    } else {
      host = hostPort;
    }
  }

  if (!HOST_REGEX.test(host)) return [];
  if (port && !isValidPort(port)) return [];

  // Parse optional transport query param
  let explicitTransport = '';
  if (query) {
    const params = new URLSearchParams(query);
    const t = (params.get('transport') || '').toLowerCase();
    if (t && t !== 'udp' && t !== 'tcp') return [];
    explicitTransport = t;
  }

  const out = [];

  if (explicitTransport) {
    const effectiveScheme = scheme || 'turn';
    const effectivePort = port || (effectiveScheme === 'turns' ? '443' : '3478');
    out.push(`${effectiveScheme}:${host}:${effectivePort}?transport=${explicitTransport}`);
    return out;
  }

  if (scheme === 'turns') {
    const tlsPort = port || '443';
    out.push(`turns:${host}:${tlsPort}?transport=tcp`);
    if (tlsPort !== '443') {
      out.push(`turns:${host}:443?transport=tcp`);
    }
    return out;
  }

  // Bare host[:port] or turn:host[:port] -> expand to UDP + TCP + TURNS:443/TCP
  const basePort = port || '3478';
  out.push(`turn:${host}:${basePort}?transport=udp`);
  out.push(`turn:${host}:${basePort}?transport=tcp`);
  out.push(`turns:${host}:443?transport=tcp`);
  return out;
}

/**
 * Build a deduplicated list of TURN/TURNS URIs from user input (string, comma-separated, or array).
 * @param {string | string[] | null | undefined} turnUrl
 * @returns {string[]}
 */
export function buildTurnUrls(turnUrl) {
  if (!turnUrl) return [];
  const entries = Array.isArray(turnUrl)
    ? turnUrl
    : typeof turnUrl === 'string'
      ? turnUrl.split(',')
      : [];

  const seen = new Set();
  const result = [];
  for (const entry of entries) {
    for (const uri of parseSingleTurnEntry(entry)) {
      if (!seen.has(uri)) {
        seen.add(uri);
        result.push(uri);
      }
    }
  }
  return result;
}

/**
 * Build an RTCConfiguration object with strict forceRelay enforcement.
 *
 * @param {object} [config]
 * @param {string | string[]} [config.turnUrl]
 * @param {string} [config.turnUser]
 * @param {string} [config.turnPass]
 * @param {boolean} [config.forceRelay=false]
 * @param {string[]} [config.stunServers]
 * @returns {RTCConfiguration}
 */
export function buildIceConfig(config = {}) {
  const {
    turnUrl = '',
    turnUser = '',
    turnPass = '',
    forceRelay = false,
    stunServers = DEFAULT_STUN_SERVERS,
  } = config || {};

  const turnUrls = buildTurnUrls(turnUrl);

  if (forceRelay && turnUrls.length === 0) {
    throw new Error(
      'Force Relay está activo pero no hay ningún servidor TURN válido configurado. Configura un servidor TURN o desactiva Force Relay.',
    );
  }

  const iceServers = [];

  if (!forceRelay && Array.isArray(stunServers) && stunServers.length > 0) {
    iceServers.push({ urls: [...stunServers] });
  }

  if (turnUrls.length > 0) {
    const turnServer = { urls: turnUrls };
    if (typeof turnUser === 'string' && turnUser.length > 0) {
      turnServer.username = turnUser;
    }
    if (typeof turnPass === 'string' && turnPass.length > 0) {
      turnServer.credential = turnPass;
    }
    iceServers.push(turnServer);
  }

  return {
    iceServers,
    iceTransportPolicy: forceRelay ? 'relay' : 'all',
    iceCandidatePoolSize: 2,
  };
}

// Match IPv4 (0.0.0.0 - 255.255.255.255)
const IPV4_REGEX = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;

// Match bracketed or unbracketed IPv6 addresses (at least 2 colons, hex groups)
const IPV6_BRACKETED_REGEX = /\[(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\]/g;
const IPV6_BARE_REGEX = /(?<![a-zA-Z0-9:])(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?)(?![a-zA-Z0-9:])/g;

// Match credentials in URIs (e.g. turn:user:pass@host or https://user:pass@host)
const URI_CREDS_REGEX = /((?:turns?|stuns?|wss?|https?):(?:\/\/)?)([^@\s/]+)@/gi;

// Match JSON or key=value credential fields
const JSON_CREDS_REGEX = /("(?:credential|password|turnPass|turnUser|username|secret|psk|pskB64)"\s*:\s*")([^"]*)(")/gi;
const KV_CREDS_REGEX = /\b(credential|password|turnPass|turnUser|username|pass|pwd|secret|psk)\s*([=:])\s*([^\s,;}"']+)/gi;

/**
 * Strip IPv4/IPv6 addresses and TURN credentials from diagnostic log messages.
 * @param {unknown} input
 * @returns {string}
 */
export function redactLog(input) {
  const str =
    typeof input === 'string'
      ? input
      : input instanceof Error
        ? input.message
        : String(input ?? '');

  return str
    .replace(URI_CREDS_REGEX, '$1[REDACTED]@')
    .replace(JSON_CREDS_REGEX, '$1[REDACTED]$3')
    .replace(KV_CREDS_REGEX, '$1$2[REDACTED]')
    .replace(IPV6_BRACKETED_REGEX, '[IPv6]')
    .replace(IPV6_BARE_REGEX, '[IPv6]')
    .replace(IPV4_REGEX, '[IPv4]');
}
