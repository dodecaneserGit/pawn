/**
 * Ephemeral Nostr Relay E2EE Fallback Transport (Tier 3).
 *
 * Activated automatically when WebRTC Direct P2P / TURN fails (e.g., Firefox + VPN,
 * strict symmetric NAT, 4G/5G carrier CGNAT, or corporate firewalls blocking UDP).
 *
 * Security guarantees:
 * - Zero persistent storage on relays (NIP-01 ephemeral kind: 25050).
 * - Double-layered encryption:
 *   Layer 1: Full Signal Double Ratchet (AES-256-GCM + AAD + Commit-then-Reveal + SAS)
 *   Layer 2: AES-256-GCM PSK signaling envelope over TLS (WSS:443)
 * - Same transport interface as WebRTCTransport (decoupled from DoubleRatchet).
 * - 64 KB message cap + token-bucket rate limiter + typing throttle.
 * - Zero console.log calls; all logs pass through redactLog().
 */

import { redactLog } from './ice.js';
import { MAX_DC_MESSAGE_BYTES } from './webrtc.js';

export const FALLBACK_DTLS_TAG = 'RELAY-E2EE-v1';
export const FALLBACK_PING_INTERVAL_MS = 20000;
export const FALLBACK_RECONNECT_COOLDOWN_MS = 5000;
export const FALLBACK_TYPING_MIN_INTERVAL_MS = 2500;

const RATE_LIMIT_CAPACITY = 40;
const RATE_LIMIT_REFILL_PER_SEC = 30;

class TokenBucket {
  constructor(capacity = RATE_LIMIT_CAPACITY, refillPerSec = RATE_LIMIT_REFILL_PER_SEC) {
    this.capacity = capacity;
    this.refillPerSec = refillPerSec;
    this.tokens = capacity;
    this.lastRefill = Date.now();
  }

  consume(cost = 1) {
    const now = Date.now();
    const elapsedSec = (now - this.lastRefill) / 1000;
    if (elapsedSec > 0) {
      this.tokens = Math.min(this.capacity, this.tokens + elapsedSec * this.refillPerSec);
      this.lastRefill = now;
    }
    if (this.tokens >= cost) {
      this.tokens -= cost;
      return true;
    }
    return false;
  }
}

export class NostrFallbackTransport {
  /**
   * @param {object} options
   * @param {import('./nostr-signaling.js').NostrSignaling} options.signaling
   * @param {boolean} options.isInitiator
   * @param {(msg: object) => void} [options.onMessage]
   * @param {(info: { reconnected: boolean }) => void} [options.onOpen]
   * @param {(state: string) => void} [options.onStateChange]
   * @param {(stats: { route: string, localType: string, remoteType: string, rttMs: number | null }) => void} [options.onRoute]
   * @param {(level: 'info' | 'warn' | 'error', message: string) => void} [options.onLog]
   */
  constructor(options) {
    const {
      signaling,
      isInitiator,
      onMessage = () => {},
      onOpen = () => {},
      onStateChange = () => {},
      onRoute = () => {},
      onLog = () => {},
    } = options || {};

    if (!signaling) {
      throw new Error('signaling es requerido para NostrFallbackTransport.');
    }

    this._signaling = signaling;
    this.isInitiator = Boolean(isInitiator);
    this._onMessage = onMessage;
    this._onOpen = onOpen;
    this._onStateChange = onStateChange;
    this._onRoute = onRoute;
    this._onLog = (level, msg) => onLog(level, redactLog(msg));

    this.closed = false;
    this.opened = false;
    this.hasOpenedOnce = false;
    this._wasDisconnected = false;
    this._reconnecting = false;
    this._lastReconnectAt = 0;
    this._lastPeerActivity = 0;
    this._lastRttMs = null;
    this._lastTypingSentAt = 0;
    this._pingTimer = null;
    this._reconnectTimer = null;
    this._rateLimiter = new TokenBucket();
    this._encoder = new TextEncoder();
  }

  /**
   * Activate the fallback transport and start keepalive pings.
   * Safe to call multiple times (no-op if already started or closed).
   */
  start() {
    if (this.closed || this.opened) return;
    this.opened = true;
    this.hasOpenedOnce = true;
    this._lastPeerActivity = Date.now();
    this._startKeepalive();

    this._onLog('info', 'Transporte Relay Efímero E2EE (WSS 443) iniciado');
    this._onOpen({ reconnected: false });
    this._onRoute({
      route: 'nostr-relay',
      localType: 'wss',
      remoteType: 'wss',
      rttMs: this._lastRttMs,
    });

    // Measure live round-trip latency
    this._sendPing();
  }

  _startKeepalive() {
    this._stopKeepalive();
    this._pingTimer = setInterval(() => {
      if (this.closed) {
        this._stopKeepalive();
        return;
      }
      if (!this._signaling.hasOpenRelay()) {
        this._scheduleReconnect();
        return;
      }
      this._sendPing();
    }, FALLBACK_PING_INTERVAL_MS);
  }

  _stopKeepalive() {
    if (this._pingTimer !== null) {
      clearInterval(this._pingTimer);
      this._pingTimer = null;
    }
  }

  _sendPing() {
    if (this.closed || !this.opened) return;
    try {
      this.send({ t: 'PING', ts: Date.now() });
    } catch {
      // ignore send failures while reconnecting
    }
  }

  _scheduleReconnect() {
    if (this.closed || this._reconnecting || this._reconnectTimer !== null) return;
    const elapsed = Date.now() - this._lastReconnectAt;
    const delay = elapsed >= FALLBACK_RECONNECT_COOLDOWN_MS ? 0 : FALLBACK_RECONNECT_COOLDOWN_MS - elapsed;
    this._reconnectTimer = setTimeout(() => {
      this._reconnectTimer = null;
      if (this.closed) return;
      this.restartIce().catch(() => {});
    }, delay);
  }

  /**
   * Send a JSON frame over the encrypted Nostr ephemeral signaling channel.
   * @param {object} obj
   * @returns {boolean}
   */
  send(obj) {
    if (this.closed) {
      throw new Error('El transporte Relay Efímero está cerrado.');
    }
    if (!obj || typeof obj !== 'object') {
      throw new Error('Mensaje inválido para Relay Efímero.');
    }

    // Throttle typing indicators to stay polite on public relays
    if (obj.t === 'TYP') {
      const now = Date.now();
      if (obj.a && now - this._lastTypingSentAt < FALLBACK_TYPING_MIN_INTERVAL_MS) {
        return true;
      }
      this._lastTypingSentAt = now;
    }

    const serialized = JSON.stringify(obj);
    if (this._encoder.encode(serialized).byteLength > MAX_DC_MESSAGE_BYTES) {
      throw new Error(`El mensaje excede el límite máximo de ${MAX_DC_MESSAGE_BYTES} bytes.`);
    }

    this._signaling.send('dc', { m: obj }).catch((err) => {
      if (!this.closed) {
        this._onLog('warn', `Error enviando frame por Relay Efímero: ${err?.message || err}`);
      }
    });
    return true;
  }

  /**
   * Handle an incoming decrypted `dc` payload from NostrSignaling.
   * @param {object} payload
   */
  handleIncomingFrame(payload) {
    if (this.closed || !payload || typeof payload !== 'object') return;
    const msg = payload.m;
    if (!msg || typeof msg !== 'object') return;

    let serialized;
    try {
      serialized = JSON.stringify(msg);
    } catch {
      return;
    }

    if (this._encoder.encode(serialized).byteLength > MAX_DC_MESSAGE_BYTES) {
      this._onLog('warn', `Frame descartado: excede el límite de ${MAX_DC_MESSAGE_BYTES} bytes`);
      return;
    }

    if (!this._rateLimiter.consume(1)) {
      this._onLog('warn', 'Límite de tasa alcanzado en Relay Efímero; frame descartado');
      return;
    }

    this._lastPeerActivity = Date.now();

    if (msg.t === 'PING') {
      try {
        this.send({ t: 'PONG', ts: typeof msg.ts === 'number' ? msg.ts : Date.now() });
      } catch {
        // ignore
      }
      return;
    }

    if (msg.t === 'PONG') {
      const rttMs = typeof msg.ts === 'number' ? Math.max(0, Date.now() - msg.ts) : null;
      this._lastRttMs = rttMs;
      this._onRoute({
        route: 'nostr-relay',
        localType: 'wss',
        remoteType: 'wss',
        rttMs,
      });
      return;
    }

    this._onMessage(msg);
  }

  /**
   * Monitor relay availability and automatically reconnect when all sockets drop.
   * @param {{ connectedCount: number, totalCount: number }} status
   */
  handleRelayStatus({ connectedCount }) {
    if (this.closed || !this.opened) return;
    if (connectedCount === 0) {
      this._wasDisconnected = true;
      this._onStateChange('reconnecting');
      this._scheduleReconnect();
    } else if (this._wasDisconnected) {
      this._wasDisconnected = false;
      this._onStateChange('connected');
      this._sendPing();
    }
  }

  /**
   * Reconnect Nostr relays without resetting DoubleRatchet or HandshakeSession.
   */
  async restartIce() {
    if (this.closed || this._reconnecting) return;
    this._reconnecting = true;
    this._lastReconnectAt = Date.now();
    this._onStateChange('reconnecting');
    this._onLog('info', 'Reconectando Relay Efímero E2EE (cifrado preservado)...');

    try {
      await this._signaling.reconnect();
      if (!this.closed) {
        this._wasDisconnected = false;
        this._onStateChange('connected');
        this._sendPing();
      }
    } catch (err) {
      if (!this.closed) {
        this._onLog('warn', `No se pudo reconectar Relay Efímero: ${err?.message || err}`);
        this._onStateChange('disconnected');
      }
      throw err;
    } finally {
      this._reconnecting = false;
    }
  }

  getLocalDtlsFingerprint() {
    return FALLBACK_DTLS_TAG;
  }

  getRemoteDtlsFingerprint() {
    return FALLBACK_DTLS_TAG;
  }

  async getTransportStats() {
    return {
      route: 'nostr-relay',
      localType: 'wss',
      remoteType: 'wss',
      rttMs: this._lastRttMs,
    };
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    this._stopKeepalive();
    if (this._reconnectTimer !== null) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
  }
}
