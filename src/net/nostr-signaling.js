/**
 * Zero-backend ephemeral signaling over public Nostr relays (NIP-01 kind: 25050).
 *
 * Security guarantees:
 * - Ephemeral per-session secp256k1 keypair signed via @noble/curves/secp256k1.js (schnorr).
 * - All signaling payloads (SDP offers/answers, Trickle ICE, optional TURN config, ICE restart)
 *   are encrypted with AES-256-GCM + AAD binding { v, roomId, type, role }.
 * - Blinded #t topic tag derived via deriveTopicTag(roomId) so relays cannot correlate room IDs.
 * - Verifies NIP-01 event ID and Schnorr signature before decrypting; ignores own role (anti-reflection).
 * - Deduplicates events across relays by event ID.
 * - Immediately disconnects all WebSockets on close(); supports reconnect() for out-of-band ICE restart.
 * - Zero console.log calls; all logs redacted.
 */

import { schnorr } from '@noble/curves/secp256k1.js';
import {
  sha256,
  zeroize,
  deriveTopicTag,
  deriveSignalingKey,
  encryptSignal,
  decryptSignal,
} from '../crypto/index.js';
import { redactLog } from './ice.js';

export const DEFAULT_NOSTR_RELAYS = Object.freeze([
  'wss://nos.lol',
  'wss://relay.primal.net',
  'wss://relay.snort.social',
  'wss://nostr.bitcoiner.social',
  'wss://offchain.pub',
]);

export const NOSTR_EPHEMERAL_KIND = 25050;

const MAX_SEEN_EVENT_IDS = 2000;
const RELAY_CONNECT_TIMEOUT_MS = 8000;
const HEX_64_REGEX = /^[0-9a-f]{64}$/;
const HEX_128_REGEX = /^[0-9a-f]{128}$/;

export function bytesToHex(u8) {
  let hex = '';
  for (let i = 0; i < u8.length; i++) {
    hex += u8[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error('Cadena hexadecimal inválida.');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Compute NIP-01 event ID: sha256(JSON.stringify([0, pubkey, created_at, kind, tags, content])).
 * @param {{ pubkey: string, created_at: number, kind: number, tags: string[][], content: string }} ev
 * @returns {Promise<{ idHex: string, idBytes: Uint8Array }>}
 */
export async function computeNostrEventId(ev) {
  const serialized = JSON.stringify([
    0,
    ev.pubkey,
    ev.created_at,
    ev.kind,
    ev.tags,
    ev.content,
  ]);
  const idBytes = await sha256(new TextEncoder().encode(serialized));
  return { idHex: bytesToHex(idBytes), idBytes };
}

/**
 * Create and Schnorr-sign a NIP-01 Nostr event.
 * @param {object} params
 * @param {Uint8Array} params.secretKey - 32-byte secp256k1 private key
 * @param {string} [params.pubkeyHex] - 64-char hex x-only pubkey (derived if omitted)
 * @param {number} [params.kind=25050]
 * @param {string[][]} [params.tags=[]]
 * @param {string} [params.content='']
 * @param {number} [params.created_at]
 * @returns {Promise<{ id: string, pubkey: string, created_at: number, kind: number, tags: string[][], content: string, sig: string }>}
 */
export async function createSignedNostrEvent({
  secretKey,
  pubkeyHex,
  kind = NOSTR_EPHEMERAL_KIND,
  tags = [],
  content = '',
  created_at = Math.floor(Date.now() / 1000),
}) {
  const pubkey = pubkeyHex || bytesToHex(schnorr.getPublicKey(secretKey));
  const unsigned = { pubkey, created_at, kind, tags, content };
  const { idHex, idBytes } = await computeNostrEventId(unsigned);
  const sigBytes = schnorr.sign(idBytes, secretKey);
  return {
    id: idHex,
    pubkey,
    created_at,
    kind,
    tags,
    content,
    sig: bytesToHex(sigBytes),
  };
}

/**
 * Verify a NIP-01 Nostr event's ID hash and BIP-340 Schnorr signature.
 * @param {object} event
 * @returns {Promise<boolean>}
 */
export async function verifyNostrEvent(event) {
  if (!event || typeof event !== 'object') return false;
  if (
    typeof event.id !== 'string' ||
    !HEX_64_REGEX.test(event.id) ||
    typeof event.pubkey !== 'string' ||
    !HEX_64_REGEX.test(event.pubkey) ||
    typeof event.sig !== 'string' ||
    !HEX_128_REGEX.test(event.sig) ||
    typeof event.created_at !== 'number' ||
    typeof event.kind !== 'number' ||
    !Array.isArray(event.tags) ||
    typeof event.content !== 'string'
  ) {
    return false;
  }

  try {
    const { idHex, idBytes } = await computeNostrEventId(event);
    if (idHex !== event.id) return false;
    const sigBytes = hexToBytes(event.sig);
    const pubkeyBytes = hexToBytes(event.pubkey);
    return schnorr.verify(sigBytes, idBytes, pubkeyBytes);
  } catch {
    return false;
  }
}

function isAllowedRelayUrl(url) {
  if (typeof url !== 'string') return false;
  return /^wss:\/\/[^\s/$.?#].[^\s]*$/i.test(url.trim());
}

export class NostrSignaling {
  /**
   * @param {object} options
   * @param {string} options.roomId
   * @param {Uint8Array} options.pskBytes
   * @param {'initiator' | 'responder'} options.role
   * @param {string[]} [options.relays]
   * @param {typeof WebSocket} [options.WebSocketImpl]
   * @param {(msg: { type: string, role: string, payload: object, eventId: string }) => void} [options.onSignal]
   * @param {(status: { connectedCount: number, totalCount: number }) => void} [options.onRelayStatus]
   * @param {(level: 'info' | 'warn' | 'error', message: string) => void} [options.onLog]
   */
  constructor(options) {
    const {
      roomId,
      pskBytes,
      role,
      relays = DEFAULT_NOSTR_RELAYS,
      WebSocketImpl = globalThis.WebSocket,
      onSignal = () => {},
      onRelayStatus = () => {},
      onLog = () => {},
    } = options || {};

    if (!roomId || typeof roomId !== 'string') {
      throw new Error('roomId es requerido para NostrSignaling.');
    }
    if (!(pskBytes instanceof Uint8Array) || pskBytes.length === 0) {
      throw new Error('pskBytes es requerido para NostrSignaling.');
    }
    if (role !== 'initiator' && role !== 'responder') {
      throw new Error('role debe ser "initiator" o "responder".');
    }

    const validRelays = (Array.isArray(relays) ? relays : DEFAULT_NOSTR_RELAYS)
      .map((u) => (typeof u === 'string' ? u.trim() : ''))
      .filter(isAllowedRelayUrl);

    if (validRelays.length === 0) {
      throw new Error('Se requiere al menos un relay Nostr válido (wss://).');
    }

    this.roomId = roomId;
    this.role = role;
    this.relays = validRelays;
    this._WebSocketImpl = WebSocketImpl;
    this._onSignal = onSignal;
    this._onRelayStatus = onRelayStatus;
    this._onLog = (level, msg) => onLog(level, redactLog(msg));

    this._pskCopy = new Uint8Array(pskBytes);
    this._sigKey = null;
    this._topicTag = null;
    this._secretKey = null;
    this._pubkeyHex = null;

    this._sockets = new Map(); // url -> { ws, subId, open }
    this._seenIds = new Set();
    this._outboxQueue = [];
    this._connected = false;
    this._destroyed = false;

    this._rotateEphemeralKey();
  }

  _rotateEphemeralKey() {
    if (this._secretKey) {
      zeroize(this._secretKey);
    }
    const { secretKey, publicKey } = schnorr.keygen();
    this._secretKey = secretKey;
    this._pubkeyHex = bytesToHex(publicKey);
  }

  async _ensureCryptoReady() {
    if (!this._topicTag) {
      this._topicTag = await deriveTopicTag(this.roomId);
    }
    if (!this._sigKey) {
      this._sigKey = await deriveSignalingKey(this._pskCopy);
    }
  }

  /**
   * Connect to configured Nostr relays in parallel and subscribe to blinded topic tag.
   * Resolves as soon as at least one relay opens.
   * @returns {Promise<void>}
   */
  async connect() {
    if (this._destroyed) {
      throw new Error('NostrSignaling ya fue destruido.');
    }
    if (!this._WebSocketImpl) {
      throw new Error('WebSocket no está disponible en este entorno.');
    }

    await this._ensureCryptoReady();
    if (this._sockets.size > 0) {
      this.close();
    }

    const since = Math.floor(Date.now() / 1000) - 30;

    return new Promise((resolve, reject) => {
      let settled = false;
      let failedCount = 0;
      let graceTimer = null;
      const total = this.relays.length;
      const targetRelays = Math.min(2, total);

      const settleResolve = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (graceTimer !== null) {
          clearTimeout(graceTimer);
          graceTimer = null;
        }
        resolve();
      };

      const settleReject = (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (graceTimer !== null) {
          clearTimeout(graceTimer);
          graceTimer = null;
        }
        reject(err);
      };

      const getOpenCount = () => {
        let count = 0;
        for (const entry of this._sockets.values()) {
          if (entry.open) count++;
        }
        return count;
      };

      const timer = setTimeout(() => {
        if (getOpenCount() >= 1) {
          settleResolve();
        } else {
          settleReject(new Error('No se pudo conectar a ningún relay Nostr (timeout).'));
        }
      }, RELAY_CONNECT_TIMEOUT_MS);

      const notifyStatus = () => {
        const openCount = getOpenCount();
        this._onRelayStatus({ connectedCount: openCount, totalCount: total });
        return openCount;
      };

      const checkAllSettled = () => {
        const openCount = getOpenCount();
        if (openCount >= targetRelays || (openCount >= 1 && openCount + failedCount >= total)) {
          settleResolve();
        } else if (!settled && failedCount >= total) {
          settleReject(new Error('Todos los relays Nostr fallaron al conectar.'));
        }
      };

      const checkAllFailed = () => {
        failedCount++;
        checkAllSettled();
      };

      for (let i = 0; i < total; i++) {
        const url = this.relays[i];
        const subId = `pawn-${this._pubkeyHex.slice(0, 8)}-${i}`;

        let ws;
        try {
          ws = new this._WebSocketImpl(url);
        } catch {
          checkAllFailed();
          continue;
        }

        const entry = { ws, subId, open: false, failed: false };
        this._sockets.set(url, entry);

        ws.onopen = () => {
          if (this._destroyed || this._sockets.get(url) !== entry) {
            try { ws.close(); } catch { /* ignore */ }
            return;
          }
          entry.open = true;
          this._connected = true;
          this._onLog('info', `Relay conectado: ${url}`);

          const req = JSON.stringify([
            'REQ',
            subId,
            {
              kinds: [NOSTR_EPHEMERAL_KIND],
              '#t': [this._topicTag],
              since,
            },
          ]);
          try {
            ws.send(req);
          } catch {
            // ignore
          }

          // Flush queued outbound events to this relay
          for (const frame of this._outboxQueue) {
            try {
              ws.send(frame);
            } catch {
              // ignore
            }
          }

          const openCount = notifyStatus();
          if (openCount >= targetRelays || openCount + failedCount >= total) {
            settleResolve();
          } else if (!settled && graceTimer === null && total > 1) {
            graceTimer = setTimeout(() => {
              if (getOpenCount() >= 1) {
                settleResolve();
              }
            }, 450);
          }
        };

        ws.onmessage = (event) => {
          if (this._destroyed) return;
          this._handleRawMessage(event.data).catch(() => {});
        };

        ws.onerror = () => {
          if (!entry.open && !entry.failed) {
            entry.failed = true;
            checkAllFailed();
          }
        };

        ws.onclose = () => {
          const wasOpen = entry.open;
          entry.open = false;
          if (!wasOpen && !entry.failed) {
            entry.failed = true;
            checkAllFailed();
          }
          notifyStatus();
        };
      }
    });
  }

  /**
   * Encrypt, sign, and publish a signaling payload to all connected relays.
   * @param {string} type - e.g. 'ready', 'offer', 'answer', 'ice', 'ice-batch', 'bye'
   * @param {object} payload
   * @returns {Promise<object>} The signed NIP-01 event
   */
  async send(type, payload = {}) {
    if (this._destroyed) {
      throw new Error('NostrSignaling ya fue destruido.');
    }
    await this._ensureCryptoReady();

    const aadObj = {
      v: 1,
      roomId: this.roomId,
      type,
      role: this.role,
    };

    const env = await encryptSignal(this._sigKey, payload, aadObj);
    const content = JSON.stringify({
      v: 1,
      type,
      role: this.role,
      env,
    });

    const event = await createSignedNostrEvent({
      secretKey: this._secretKey,
      pubkeyHex: this._pubkeyHex,
      kind: NOSTR_EPHEMERAL_KIND,
      tags: [['t', this._topicTag]],
      content,
    });

    const frame = JSON.stringify(['EVENT', event]);

    // Track our own event ID so echoes from relays are ignored immediately
    this._recordSeenId(event.id);

    let sentCount = 0;
    for (const entry of this._sockets.values()) {
      if (entry.open && entry.ws.readyState === 1) {
        try {
          entry.ws.send(frame);
          sentCount++;
        } catch {
          // ignore single relay failure
        }
      }
    }

    // For chat/handshake `dc` frames, only queue when no relay was open so reconnecting relays
    // don't replay old messages. Control/signaling frames stay queued for slower relays.
    if (type !== 'dc' || sentCount === 0) {
      this._outboxQueue.push(frame);
      if (this._outboxQueue.length > 32) {
        this._outboxQueue.shift();
      }
    }

    return event;
  }

  getOpenRelayCount() {
    let count = 0;
    for (const entry of this._sockets.values()) {
      if (entry.open && entry.ws.readyState === 1) count++;
    }
    return count;
  }

  hasOpenRelay() {
    return this.getOpenRelayCount() > 0;
  }

  setRelayStatusListener(fn) {
    this._onRelayStatus = typeof fn === 'function' ? fn : () => {};
  }

  async _handleRawMessage(raw) {
    if (typeof raw !== 'string') return;
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }

    if (!Array.isArray(msg)) return;

    const kind = msg[0];
    if (kind === 'OK') {
      if (msg[2] === false) {
        const reason = typeof msg[3] === 'string' ? msg[3] : '';
        this._onLog('warn', `Relay rechazó evento: ${reason || 'sin motivo'}`);
      }
      return;
    }
    if (kind === 'CLOSED') {
      const reason = typeof msg[2] === 'string' ? msg[2] : '';
      this._onLog('warn', `Suscripción cerrada por relay: ${reason || 'sin motivo'}`);
      return;
    }
    if (kind === 'NOTICE') {
      const notice = typeof msg[1] === 'string' ? msg[1] : '';
      if (notice) {
        this._onLog('info', `Aviso de relay: ${notice}`);
      }
      return;
    }

    if (kind !== 'EVENT' || !msg[2]) return;
    const event = msg[2];

    if (!event || typeof event.id !== 'string') return;
    if (this._seenIds.has(event.id)) return;
    if (event.pubkey === this._pubkeyHex) {
      this._recordSeenId(event.id);
      return;
    }
    if (event.kind !== NOSTR_EPHEMERAL_KIND) return;

    // Record ID early to avoid duplicate verification across relays
    this._recordSeenId(event.id);

    const valid = await verifyNostrEvent(event);
    if (!valid) {
      this._onLog('warn', 'Evento Nostr rechazado: firma Schnorr o ID inválido');
      return;
    }

    let envelope;
    try {
      envelope = JSON.parse(event.content);
    } catch {
      return;
    }

    if (
      !envelope ||
      envelope.v !== 1 ||
      typeof envelope.type !== 'string' ||
      (envelope.role !== 'initiator' && envelope.role !== 'responder') ||
      !envelope.env
    ) {
      return;
    }

    // Reject reflected messages carrying our own role
    if (envelope.role === this.role) return;

    const aadObj = {
      v: 1,
      roomId: this.roomId,
      type: envelope.type,
      role: envelope.role,
    };

    let decrypted;
    try {
      decrypted = await decryptSignal(this._sigKey, envelope.env, aadObj);
    } catch {
      this._onLog('warn', 'Evento Nostr descartado: fallo de autenticación AEAD');
      return;
    }

    this._onSignal({
      type: envelope.type,
      role: envelope.role,
      payload: decrypted,
      eventId: event.id,
    });
  }

  _recordSeenId(id) {
    if (this._seenIds.size >= MAX_SEEN_EVENT_IDS) {
      const oldest = this._seenIds.values().next().value;
      if (oldest !== undefined) this._seenIds.delete(oldest);
    }
    this._seenIds.add(id);
  }

  /**
   * Immediately disconnect all relay WebSockets (called once DataChannel opens).
   * Preserves room/key state so reconnect() can briefly re-open for ICE restart.
   */
  close() {
    this._connected = false;
    this._outboxQueue.length = 0;

    for (const entry of this._sockets.values()) {
      try {
        if (entry.open && entry.ws.readyState === 1) {
          entry.ws.send(JSON.stringify(['CLOSE', entry.subId]));
        }
      } catch {
        // ignore
      }
      try {
        entry.ws.onopen = null;
        entry.ws.onmessage = null;
        entry.ws.onerror = null;
        entry.ws.onclose = null;
        entry.ws.close();
      } catch {
        // ignore
      }
    }
    this._sockets.clear();
    this._onRelayStatus({ connectedCount: 0, totalCount: this.relays.length });
  }

  /**
   * Briefly re-open signaling relays with a fresh ephemeral keypair for out-of-band ICE restart.
   * @returns {Promise<void>}
   */
  async reconnect() {
    if (this._destroyed) {
      throw new Error('NostrSignaling ya fue destruido.');
    }
    this.close();
    this._rotateEphemeralKey();
    await this.connect();
  }

  /**
   * Permanently close and zeroize all key material.
   */
  destroy() {
    if (this._destroyed) return;
    this._destroyed = true;
    this.close();
    if (this._secretKey) {
      zeroize(this._secretKey);
      this._secretKey = null;
    }
    if (this._pskCopy) {
      zeroize(this._pskCopy);
      this._pskCopy = null;
    }
    this._sigKey = null;
    this._topicTag = null;
    this._seenIds.clear();
  }
}
