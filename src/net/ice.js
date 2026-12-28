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
const IPV4_EXACT_REGEX = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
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

  // Normalize turn:// and turns:// prefixes (commonly pasted by users) before rejecting '/'
  const normalized = trimmed.replace(/^(turns?):\/\//i, '$1:');

  // Reject whitespace, credentials embedded in URI, paths, or disallowed schemes
  if (/[\s@/]/.test(normalized)) return [];

  let scheme = '';
  let rest = normalized;

  const schemeMatch = normalized.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$/);
  if (schemeMatch) {
    const candidateScheme = schemeMatch[1].toLowerCase();
    // Distinguish "turn:host:3478" from bare "host:3478"
    if (candidateScheme === 'turn' || candidateScheme === 'turns') {
      scheme = candidateScheme;
      rest = schemeMatch[2];
    } else if (/^\d{1,5}(?:\?.*)?$/.test(schemeMatch[2])) {
      // Bare host:port without scheme (e.g. "turn.example.com:3478")
      scheme = '';
      rest = normalized;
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

  const isIpHost = host.startsWith('[') || IPV4_EXACT_REGEX.test(host);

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
    if (tlsPort !== '443' && !isIpHost) {
      out.push(`turns:${host}:443?transport=tcp`);
    }
    return out;
  }

  // Bare host[:port] or turn:host[:port] -> expand to UDP + TCP (+ TURNS:443/TCP for DNS hosts)
  const basePort = port || '3478';
  out.push(`turn:${host}:${basePort}?transport=udp`);
  out.push(`turn:${host}:${basePort}?transport=tcp`);
  if (!isIpHost) {
    out.push(`turns:${host}:443?transport=tcp`);
  }
  return out;
}

/**
 * Build a deduplicated list of TURN/TURNS URIs from user input (string, delimited, or array).
 * @param {string | string[] | null | undefined} turnUrl
 * @returns {string[]}
 */
export function buildTurnUrls(turnUrl) {
  if (!turnUrl) return [];
  const entries = Array.isArray(turnUrl)
    ? turnUrl
    : typeof turnUrl === 'string'
      ? turnUrl.split(/[\n,;]+/)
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
 * Build an RTCConfiguration object with strict forceRelay and credential enforcement.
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

  const hasTurnInput = Array.isArray(turnUrl)
    ? turnUrl.some((x) => typeof x === 'string' && x.trim().length > 0)
    : typeof turnUrl === 'string' && turnUrl.trim().length > 0;
  const hasEmbeddedCreds = Array.isArray(turnUrl)
    ? turnUrl.some((x) => typeof x === 'string' && x.includes('@'))
    : typeof turnUrl === 'string' && turnUrl.includes('@');

  const turnUrls = buildTurnUrls(turnUrl);

  if (forceRelay && turnUrls.length === 0) {
    const extra = hasEmbeddedCreds
      ? ' No incluyas usuario:contraseña dentro de la URL TURN; escríbelos en los campos Usuario y Credencial.'
      : '';
    throw new Error(
      `Force Relay está activo pero no hay ningún servidor TURN válido configurado. Configura un servidor TURN o desactiva Force Relay.${extra}`,
    );
  }

  if (hasTurnInput && turnUrls.length === 0) {
    if (hasEmbeddedCreds) {
      throw new Error(
        'No incluyas usuario:contraseña dentro de la URL TURN; escríbelos en los campos Usuario y Credencial.',
      );
    }
    throw new Error(
      'La URL del servidor TURN no es válida. Usa formato turn:servidor:3478 o turns:servidor:443.',
    );
  }

  if (turnUrls.length > 0) {
    const hasUser = typeof turnUser === 'string' && turnUser.trim().length > 0;
    const hasPass = typeof turnPass === 'string' && turnPass.length > 0;
    if (!hasUser || !hasPass) {
      throw new Error(
        'El servidor TURN requiere Usuario y Contraseña/Credencial (obligatorio en WebRTC).',
      );
    }
  }

  const iceServers = [];

  if (!forceRelay && Array.isArray(stunServers) && stunServers.length > 0) {
    iceServers.push({ urls: [...stunServers] });
  }

  if (turnUrls.length > 0) {
    iceServers.push({
      urls: turnUrls,
      username: turnUser,
      credential: turnPass,
    });
  }

  return {
    iceServers,
    iceTransportPolicy: forceRelay ? 'relay' : 'all',
    iceCandidatePoolSize: 2,
  };
}

/**
 * Generate ephemeral TURN REST credentials compatible with coturn `use-auth-secret` (HMAC-SHA1).
 *
 * @param {string} secret - Shared static-auth-secret configured in coturn
 * @param {object} [options]
 * @param {string} [options.label='pawn']
 * @param {number} [options.ttlSeconds=3600]
 * @returns {Promise<{ username: string, credential: string, expiresAt: number }>}
 */
export async function generateTurnRestCredentials(
  secret,
  { label = 'pawn', ttlSeconds = 3600 } = {},
) {
  if (typeof secret !== 'string' || !secret.trim()) {
    throw new Error(
      'El modo Auth Secret requiere el secreto compartido (static-auth-secret) de coturn.',
    );
  }
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    throw new Error('Web Crypto no está disponible para firmar credenciales TURN.');
  }

  const trimmedSecret = secret.trim();
  const safeTtl = Number.isFinite(ttlSeconds) && ttlSeconds > 0 ? Math.floor(ttlSeconds) : 3600;
  const expiry = Math.floor(Date.now() / 1000) + safeTtl;
  const safeLabel = typeof label === 'string' && label.trim() ? label.trim() : 'pawn';
  const username = `${expiry}:${safeLabel}`;

  const encoder = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    encoder.encode(trimmedSecret),
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  );
  const sigBuf = await globalThis.crypto.subtle.sign('HMAC', key, encoder.encode(username));
  const sigBytes = new Uint8Array(sigBuf);
  let binary = '';
  for (let i = 0; i < sigBytes.length; i++) {
    binary += String.fromCharCode(sigBytes[i]);
  }
  const credential = btoa(binary);

  return {
    username,
    credential,
    expiresAt: expiry * 1000,
  };
}

/**
 * Resolve an RTCConfiguration asynchronously, deriving HMAC-SHA1 credentials
 * when `turnAuthMode === 'secret'` is selected.
 *
 * @param {object} [config]
 * @returns {Promise<RTCConfiguration>}
 */
export async function resolveIceConfig(config = {}) {
  const cfg = config || {};
  const turnUrls = buildTurnUrls(cfg.turnUrl);

  if (cfg.turnAuthMode === 'secret' && turnUrls.length > 0) {
    if (typeof cfg.turnSecret !== 'string' || !cfg.turnSecret.trim()) {
      throw new Error(
        'El modo Auth Secret requiere el secreto compartido (static-auth-secret) de coturn.',
      );
    }
    const { username, credential } = await generateTurnRestCredentials(cfg.turnSecret.trim());
    return buildIceConfig({ ...cfg, turnUser: username, turnPass: credential });
  }

  if (cfg.turnAuthMode === 'secret' && cfg.forceRelay && turnUrls.length === 0) {
    return buildIceConfig(cfg);
  }

  return buildIceConfig(cfg);
}

/**
 * Actively test a TURN server configuration by gathering relay candidates via WebRTC.
 *
 * @param {object} config
 * @param {string | string[]} [config.turnUrl]
 * @param {'static' | 'secret'} [config.turnAuthMode]
 * @param {string} [config.turnUser]
 * @param {string} [config.turnPass]
 * @param {string} [config.turnSecret]
 * @param {object} [options]
 * @param {number} [options.timeoutMs=6000]
 * @param {typeof RTCPeerConnection} [options.PeerConnectionImpl]
 * @returns {Promise<{ ok: boolean, relayCount?: number, latencyMs?: number, protocols?: string[], errorCode?: string | number, message?: string }>}
 */
export async function testTurnServer(
  config = {},
  { timeoutMs = 6000, PeerConnectionImpl = globalThis.RTCPeerConnection } = {},
) {
  let iceConfig;
  try {
    iceConfig = await resolveIceConfig({ ...config, forceRelay: true });
  } catch (err) {
    return {
      ok: false,
      errorCode: 'CONFIG',
      message: err?.message || 'Configuración TURN inválida.',
    };
  }

  if (!PeerConnectionImpl) {
    return {
      ok: false,
      errorCode: 'UNSUPPORTED',
      message: 'WebRTC no está disponible en este navegador.',
    };
  }

  let pc;
  try {
    pc = new PeerConnectionImpl(iceConfig);
  } catch (err) {
    return {
      ok: false,
      errorCode: 'PC_ERROR',
      message: redactLog(err?.message || 'No se pudo inicializar WebRTC con esa configuración TURN.'),
    };
  }

  const startedAt = Date.now();
  let relayCount = 0;
  const protocols = new Set();
  let lastErrorCode = 0;
  let lastErrorText = '';

  return new Promise((resolve) => {
    let settled = false;
    let timer = null;

    const cleanup = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      try {
        pc.onicecandidate = null;
        pc.onicecandidateerror = null;
        pc.onicegatheringstatechange = null;
        pc.close();
      } catch {
        // ignore
      }
    };

    const finish = (result) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(result);
    };

    const finishFailure = () => {
      if (lastErrorCode === 401) {
        finish({
          ok: false,
          errorCode: 401,
          message: 'Credenciales TURN rechazadas (401 Unauthorized). Revisa usuario y contraseña.',
        });
      } else if (lastErrorCode) {
        finish({
          ok: false,
          errorCode: lastErrorCode,
          message: redactLog(`Error del servidor TURN (${lastErrorCode}): ${lastErrorText || 'sin detalle'}`),
        });
      } else {
        finish({
          ok: false,
          errorCode: 'TIMEOUT',
          message:
            'No se recibió ningún candidato relay del servidor TURN. Revisa la URL, puerto (3478/443), firewall o credenciales.',
        });
      }
    };

    pc.onicecandidateerror = (event) => {
      const code = Number(event?.errorCode || 0);
      if (!code) return;
      // Prefer 401 auth error over generic 701 timeout/unreachable errors
      if (code === 401 || lastErrorCode !== 401) {
        lastErrorCode = code;
        lastErrorText = typeof event?.errorText === 'string' ? event.errorText : '';
      }
    };

    pc.onicecandidate = (event) => {
      const cand = event?.candidate;
      if (!cand) {
        if (relayCount > 0) {
          finish({
            ok: true,
            relayCount,
            latencyMs: Date.now() - startedAt,
            protocols: [...protocols],
          });
        } else {
          finishFailure();
        }
        return;
      }

      const candStr = typeof cand.candidate === 'string' ? cand.candidate : '';
      const isRelay = cand.type === 'relay' || /\btyp\s+relay\b/i.test(candStr);
      if (isRelay) {
        relayCount += 1;
        const proto = typeof cand.protocol === 'string' ? cand.protocol.toLowerCase() : '';
        if (proto) {
          protocols.add(proto);
        } else {
          const m = candStr.match(/^candidate:\S+\s+\d+\s+(udp|tcp)\b/i);
          if (m) protocols.add(m[1].toLowerCase());
        }
        finish({
          ok: true,
          relayCount,
          latencyMs: Date.now() - startedAt,
          protocols: [...protocols],
        });
      }
    };

    pc.onicegatheringstatechange = () => {
      if (pc.iceGatheringState === 'complete' && relayCount === 0) {
        finishFailure();
      }
    };

    timer = setTimeout(() => {
      if (relayCount > 0) {
        finish({
          ok: true,
          relayCount,
          latencyMs: Date.now() - startedAt,
          protocols: [...protocols],
        });
      } else {
        finishFailure();
      }
    }, timeoutMs);

    try {
      if (typeof pc.createDataChannel === 'function') {
        pc.createDataChannel('turn-test');
      }
      Promise.resolve(pc.createOffer())
        .then((offer) => pc.setLocalDescription(offer))
        .catch((err) => {
          finish({
            ok: false,
            errorCode: 'OFFER_ERROR',
            message: redactLog(err?.message || 'Error al generar oferta de prueba TURN.'),
          });
        });
    } catch (err) {
      finish({
        ok: false,
        errorCode: 'OFFER_ERROR',
        message: redactLog(err?.message || 'Error al iniciar la prueba TURN.'),
      });
    }
  });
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
