/**
 * WebRTC Perfect Negotiation transport with Trickle ICE / clean Vanilla ICE,
 * PONG liveness heartbeat, active visibilitychange recovery, DTLS fingerprint extraction,
 * transport route stats, message size cap, and rate limiting.
 *
 * Security & Reliability guarantees:
 * - Perfect Negotiation (polite/impolite) so either peer can initiate ICE restart without glare.
 * - Decoupled transport reconnect: ICE restarts never reset DoubleRatchet or HandshakeSession.
 * - Heartbeat with real PONG liveness timeout (10s ping, 25s dead-peer timeout).
 * - Active visibilitychange recovery on mobile wake.
 * - Clean vanilla ICE gathering in offline mode (no early-relay cutoff, full listener cleanup).
 * - Strict 64 KB message cap + token-bucket rate limiter on dc.onmessage.
 * - Zero console.log calls; all logs pass through redactLog().
 */

import { redactLog } from './ice.js';

export const MAX_DC_MESSAGE_BYTES = 65536;
export const HEARTBEAT_INTERVAL_MS = 10000;
export const HEARTBEAT_TIMEOUT_MS = 25000;
export const OFFLINE_ICE_GATHER_TIMEOUT_MS = 8000;

const RATE_LIMIT_CAPACITY = 40;
const RATE_LIMIT_REFILL_PER_SEC = 30;

/**
 * Extract the SHA-256 DTLS fingerprint from an SDP string.
 * Returns uppercase colon-separated hex (e.g. "AA:BB:...") or null if absent.
 * @param {string | null | undefined} sdp
 * @returns {string | null}
 */
export function extractDtlsFingerprint(sdp) {
  if (typeof sdp !== 'string') return null;
  const match = sdp.match(/a=fingerprint:sha-256\s+([0-9a-fA-F:]+)/i);
  return match ? match[1].toUpperCase() : null;
}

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

export class WebRTCTransport {
  /**
   * @param {object} options
   * @param {RTCConfiguration} options.iceConfig
   * @param {boolean} options.isInitiator
   * @param {boolean} [options.trickle=true]
   * @param {typeof RTCPeerConnection} [options.PeerConnectionImpl]
   * @param {(signal: { type: string, sdp?: string, candidate?: RTCIceCandidateInit }) => void} [options.onSignal]
   * @param {(msg: object) => void} [options.onMessage]
   * @param {(info: { reconnected: boolean }) => void} [options.onOpen]
   * @param {(state: string) => void} [options.onStateChange]
   * @param {(stats: { route: string, localType: string, remoteType: string, rttMs: number | null }) => void} [options.onRoute]
   * @param {() => void} [options.onNeedOutOfBandRestart]
   * @param {(err: { errorCode: number, errorText: string, url: string, isTurn: boolean }) => void} [options.onIceError]
   * @param {(level: 'info' | 'warn' | 'error', message: string) => void} [options.onLog]
   */
  constructor(options) {
    const {
      iceConfig,
      isInitiator,
      trickle = true,
      PeerConnectionImpl = globalThis.RTCPeerConnection,
      onSignal = () => {},
      onMessage = () => {},
      onOpen = () => {},
      onStateChange = () => {},
      onRoute = () => {},
      onNeedOutOfBandRestart = () => {},
      onIceError = () => {},
      onLog = () => {},
    } = options || {};

    if (!PeerConnectionImpl) {
      throw new Error('RTCPeerConnection no está disponible en este entorno.');
    }

    this.iceConfig = iceConfig;
    this.isInitiator = Boolean(isInitiator);
    // Perfect Negotiation: initiator is impolite, responder is polite
    this.polite = !this.isInitiator;
    this.trickle = Boolean(trickle);

    this._onSignal = onSignal;
    this._onMessage = onMessage;
    this._onOpen = onOpen;
    this._onStateChange = onStateChange;
    this._onRoute = onRoute;
    this._onNeedOutOfBandRestart = onNeedOutOfBandRestart;
    this._onIceError = onIceError;
    this._onLog = (level, msg) => onLog(level, redactLog(msg));

    this.pc = new PeerConnectionImpl(iceConfig);
    this.dc = null;
    this.closed = false;
    this.hasOpenedOnce = false;

    // Perfect Negotiation state
    this._makingOffer = false;
    this._ignoreOffer = false;
    this._isSettingRemoteAnswerPending = false;
    this._pendingCandidates = [];

    // Trickle ICE batching & hold state
    this._localIceBuffer = [];
    this._localIceTimer = null;
    this._releaseSafetyTimer = null;
    this._holdingIce = false;

    // Heartbeat, disconnect debounce & liveness state
    this._heartbeatTimer = null;
    this._disconnectTimer = null;
    this._lastPeerActivity = 0;
    this._restartingIce = false;
    this._rateLimiter = new TokenBucket();

    this._bindPeerConnectionEvents();
    this._bindVisibilityListener();

    if (this.isInitiator) {
      const dc = this.pc.createDataChannel('pawn', { ordered: true });
      this._attachDataChannel(dc);
    }
  }

  _bindPeerConnectionEvents() {
    this.pc.ondatachannel = (event) => {
      if (this.closed) return;
      this._attachDataChannel(event.channel);
    };

    this.pc.onicecandidate = (event) => {
      if (this.closed || !this.trickle) return;
      if (event.candidate) {
        const init =
          typeof event.candidate.toJSON === 'function'
            ? event.candidate.toJSON()
            : event.candidate;
        this._localIceBuffer.push(init);
        if (!this._holdingIce) {
          this._scheduleIceFlush(180);
        }
      } else if (!this._holdingIce) {
        this._flushLocalIce();
      }
    };

    this.pc.onicecandidateerror = (event) => {
      if (this.closed) return;
      const errorCode = Number(event?.errorCode || 0);
      const rawText = typeof event?.errorText === 'string' ? event.errorText : '';
      const rawUrl = typeof event?.url === 'string' ? event.url : '';
      const isTurn = /^turns?:/i.test(rawUrl);
      const safeText = redactLog(rawText);
      const safeUrl = redactLog(rawUrl);

      const level = errorCode === 401 ? 'error' : !isTurn && errorCode === 701 ? 'info' : 'warn';
      this._onLog(
        level,
        `ICE error ${errorCode || '?'}${safeUrl ? ` (${safeUrl})` : ''}${safeText ? `: ${safeText}` : ''}`,
      );
      this._onIceError({ errorCode, errorText: safeText, url: safeUrl, isTurn });
    };

    this.pc.onnegotiationneeded = async () => {
      if (this.closed || !this.trickle) return;
      // Initial offer is created explicitly via createOffer() (with optional TURN config).
      // Only auto-negotiate on post-open renegotiations / ICE restarts.
      if (!this.hasOpenedOnce || this._makingOffer) return;
      try {
        this._makingOffer = true;
        await this.pc.setLocalDescription();
        if (this.pc.localDescription) {
          this._emitSignal({
            type: this.pc.localDescription.type,
            sdp: this.pc.localDescription.sdp,
          });
        }
      } catch (err) {
        this._onLog('warn', `Error en negociación WebRTC: ${err?.message || err}`);
      } finally {
        this._makingOffer = false;
      }
    };

    this.pc.oniceconnectionstatechange = () => {
      if (this.closed) return;
      const state = this.pc.iceConnectionState;
      this._onLog('info', `ICE state: ${state}`);
      if (state === 'failed') {
        this._clearDisconnectTimer();
        if (this.hasOpenedOnce && this.trickle) {
          this.restartIce().catch(() => {});
        } else if (!this.hasOpenedOnce) {
          this._onStateChange('initial-failed');
        }
      } else if (state === 'connected' || state === 'completed') {
        this._clearDisconnectTimer();
        this._restartingIce = false;
        this._refreshRouteStats();
      }
    };

    this.pc.onconnectionstatechange = () => {
      if (this.closed) return;
      const state = this.pc.connectionState;
      this._onLog('info', `PeerConnection state: ${state}`);
      this._onStateChange(state);

      if (state === 'connected') {
        this._clearDisconnectTimer();
        this._restartingIce = false;
        this._lastPeerActivity = Date.now();
        this._refreshRouteStats();
      } else if (state === 'failed') {
        this._clearDisconnectTimer();
        if (this.hasOpenedOnce && this.trickle) {
          this.restartIce().catch(() => {});
        } else if (!this.hasOpenedOnce) {
          this._onStateChange('initial-failed');
        }
      } else if (state === 'disconnected') {
        if (this.hasOpenedOnce && this.trickle) {
          this._scheduleDisconnectRestart();
        }
      }
    };
  }

  _clearDisconnectTimer() {
    if (this._disconnectTimer !== null) {
      clearTimeout(this._disconnectTimer);
      this._disconnectTimer = null;
    }
  }

  _scheduleDisconnectRestart() {
    if (this._disconnectTimer !== null || this.closed) return;
    this._disconnectTimer = setTimeout(() => {
      this._disconnectTimer = null;
      if (this.closed) return;
      const pcState = this.pc?.connectionState;
      const iceState = this.pc?.iceConnectionState;
      if (
        pcState === 'disconnected' ||
        pcState === 'failed' ||
        iceState === 'disconnected' ||
        iceState === 'failed'
      ) {
        this.restartIce().catch(() => {});
      }
    }, 3000);
  }

  _scheduleIceFlush(delayMs = 180) {
    if (this._localIceTimer !== null || this.closed) return;
    this._localIceTimer = setTimeout(() => {
      this._localIceTimer = null;
      this._flushLocalIce();
    }, delayMs);
  }

  _summarizeCandidates(candidates) {
    let host = 0;
    let srflx = 0;
    let prflx = 0;
    let relay = 0;
    for (const cand of candidates || []) {
      if (!cand) continue;
      const t = typeof cand.type === 'string' ? cand.type.toLowerCase() : '';
      let kind = t;
      if (!kind && typeof cand.candidate === 'string') {
        const m = cand.candidate.match(/\btyp\s+(host|srflx|prflx|relay)\b/i);
        if (m) kind = m[1].toLowerCase();
      }
      if (kind === 'host') host++;
      else if (kind === 'srflx') srflx++;
      else if (kind === 'prflx') prflx++;
      else if (kind === 'relay') relay++;
    }
    const parts = [`${host} host`, `${srflx} srflx`, `${relay} relay`];
    if (prflx > 0) parts.push(`${prflx} prflx`);
    return parts.join(', ');
  }

  _flushLocalIce() {
    if (this._localIceTimer !== null) {
      clearTimeout(this._localIceTimer);
      this._localIceTimer = null;
    }
    if (this.closed || this._localIceBuffer.length === 0) return;
    const batch = this._localIceBuffer.splice(0, this._localIceBuffer.length);
    this._onLog('info', `ICE locales enviados: ${this._summarizeCandidates(batch)}`);
    this._emitSignal({ type: 'ice-batch', candidates: batch });
  }

  /**
   * Release any buffered local ICE candidates collected while offer/answer was being sent.
   */
  releaseLocalIce() {
    if (this._releaseSafetyTimer !== null) {
      clearTimeout(this._releaseSafetyTimer);
      this._releaseSafetyTimer = null;
    }
    this._holdingIce = false;
    this._flushLocalIce();
  }

  _bindVisibilityListener() {
    if (typeof document === 'undefined' || typeof document.addEventListener !== 'function') {
      this._onVisibilityChange = null;
      return;
    }

    this._onVisibilityChange = () => {
      if (this.closed || document.hidden) return;
      if (!this.hasOpenedOnce) return;

      const pcState = this.pc.connectionState;
      const iceState = this.pc.iceConnectionState;
      const dcOpen = this.dc && this.dc.readyState === 'open';
      const stale = this._lastPeerActivity > 0 && Date.now() - this._lastPeerActivity > HEARTBEAT_TIMEOUT_MS;

      if (
        pcState === 'failed' ||
        pcState === 'disconnected' ||
        iceState === 'failed' ||
        iceState === 'disconnected' ||
        !dcOpen ||
        stale
      ) {
        if (this.trickle) {
          this._onLog('warn', 'App reactivada con transporte degradado; iniciando ICE restart');
          this.restartIce().catch(() => {});
        }
      } else {
        // Actively verify liveness on wake
        this._sendControl({ t: 'PING', ts: Date.now() });
      }
    };

    document.addEventListener('visibilitychange', this._onVisibilityChange);
  }

  _attachDataChannel(dc) {
    if (this.dc && this.dc !== dc) {
      try {
        this.dc.onopen = null;
        this.dc.onmessage = null;
        this.dc.onclose = null;
        this.dc.onerror = null;
      } catch {
        // ignore
      }
    }

    this.dc = dc;
    let opened = false;
    const handleOpen = () => {
      if (this.closed || this.dc !== dc || opened) return;
      opened = true;
      const reconnected = this.hasOpenedOnce;
      this.hasOpenedOnce = true;
      this._restartingIce = false;
      this._clearDisconnectTimer();
      this._lastPeerActivity = Date.now();
      this._startHeartbeat();
      this._onLog('info', reconnected ? 'DataChannel reconectado' : 'DataChannel abierto');
      this._onOpen({ reconnected });
      this._refreshRouteStats();
    };

    this.dc.onopen = handleOpen;
    if (this.dc.readyState === 'open') {
      queueMicrotask(handleOpen);
    }

    this.dc.onclose = () => {
      if (this.closed) return;
      this._stopHeartbeat();
      this._onLog('warn', 'DataChannel cerrado');
      this._onStateChange('disconnected');
    };

    this.dc.onerror = () => {
      if (this.closed) return;
      this._onLog('warn', 'Error en DataChannel');
    };

    this.dc.onmessage = (event) => {
      if (this.closed) return;
      const data = event.data;

      // Enforce strict 64 KB message size cap
      const byteLen =
        typeof data === 'string'
          ? new TextEncoder().encode(data).byteLength
          : data instanceof ArrayBuffer
            ? data.byteLength
            : ArrayBuffer.isView(data)
              ? data.byteLength
              : MAX_DC_MESSAGE_BYTES + 1;

      if (byteLen > MAX_DC_MESSAGE_BYTES) {
        this._onLog('warn', `Mensaje descartado: excede el límite de ${MAX_DC_MESSAGE_BYTES} bytes`);
        return;
      }

      // Token-bucket rate limit against flooding
      if (!this._rateLimiter.consume(1)) {
        this._onLog('warn', 'Límite de tasa alcanzado en DataChannel; mensaje descartado');
        return;
      }

      if (typeof data !== 'string') {
        return;
      }

      let msg;
      try {
        msg = JSON.parse(data);
      } catch {
        this._onLog('warn', 'Mensaje JSON inválido en DataChannel');
        return;
      }

      if (!msg || typeof msg !== 'object') return;

      // Any valid packet proves peer liveness
      this._lastPeerActivity = Date.now();

      if (msg.t === 'PING') {
        this._sendControl({ t: 'PONG', ts: typeof msg.ts === 'number' ? msg.ts : Date.now() });
        return;
      }

      if (msg.t === 'PONG') {
        return;
      }

      // In-band renegotiation / ICE restart over live DataChannel
      if (msg.t === 'SIG' && msg.sig && typeof msg.sig === 'object') {
        this.handleSignal(msg.sig).catch((err) => {
          this._onLog('warn', `Error procesando señal in-band: ${err?.message || err}`);
        });
        return;
      }

      this._onMessage(msg);
    };
  }

  _emitSignal(sig) {
    // Prefer in-band DataChannel signaling for renegotiation if DC is open & already established
    if (this.hasOpenedOnce && this.dc && this.dc.readyState === 'open') {
      const sent = this._sendControl({ t: 'SIG', sig });
      if (sent) return;
    }
    this._onSignal(sig);
  }

  _sendControl(obj) {
    if (this.closed || !this.dc || this.dc.readyState !== 'open') return false;
    try {
      this.dc.send(JSON.stringify(obj));
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Send an application JSON message over the DataChannel.
   * @param {object} obj
   * @returns {boolean}
   */
  send(obj) {
    if (this.closed || !this.dc || this.dc.readyState !== 'open') {
      throw new Error('DataChannel no está abierto.');
    }
    const serialized = JSON.stringify(obj);
    if (new TextEncoder().encode(serialized).byteLength > MAX_DC_MESSAGE_BYTES) {
      throw new Error(`El mensaje excede el límite máximo de ${MAX_DC_MESSAGE_BYTES} bytes.`);
    }
    this.dc.send(serialized);
    return true;
  }

  /**
   * Create an initial SDP offer (Trickle mode) or full-ICE offer (Offline mode).
   * @returns {Promise<string>} SDP string
   */
  async createOffer() {
    this._makingOffer = true;
    if (this.trickle) {
      this._holdingIce = true;
    }
    try {
      const offer = await this.pc.createOffer();
      await this.pc.setLocalDescription(offer);
      if (!this.trickle) {
        await this.gatherAllCandidates();
      } else {
        // Safety fallback in case a standalone caller doesn't invoke releaseLocalIce()
        if (this._releaseSafetyTimer !== null) {
          clearTimeout(this._releaseSafetyTimer);
        }
        this._releaseSafetyTimer = setTimeout(() => {
          this._releaseSafetyTimer = null;
          if (!this.closed && this._holdingIce) {
            this.releaseLocalIce();
          }
        }, 150);
      }
      return this.pc.localDescription.sdp;
    } catch (err) {
      this._holdingIce = false;
      throw err;
    } finally {
      this._makingOffer = false;
    }
  }

  /**
   * Accept a remote SDP offer and create an answer (used in Offline mode or direct setup).
   * @param {string} remoteSdp
   * @returns {Promise<string>} Local answer SDP string
   */
  async acceptOffer(remoteSdp) {
    await this.pc.setRemoteDescription({ type: 'offer', sdp: remoteSdp });
    await this._flushPendingCandidates();
    const answer = await this.pc.createAnswer();
    await this.pc.setLocalDescription(answer);
    if (!this.trickle) {
      await this.gatherAllCandidates();
    }
    return this.pc.localDescription.sdp;
  }

  /**
   * Complete an offline handshake by setting the remote SDP answer.
   * @param {string} remoteSdp
   */
  async acceptAnswer(remoteSdp) {
    await this.pc.setRemoteDescription({ type: 'answer', sdp: remoteSdp });
    await this._flushPendingCandidates();
  }

  /**
   * Perfect Negotiation signal handler for offers, answers, and trickle ICE candidates (single or batched).
   * @param {{ type: string, sdp?: string, candidate?: RTCIceCandidateInit, candidates?: RTCIceCandidateInit[] }} sig
   */
  async handleSignal(sig) {
    if (this.closed || !sig || typeof sig !== 'object') return;

    if ((sig.type === 'ice' && sig.candidate) || (sig.type === 'ice-batch' && Array.isArray(sig.candidates))) {
      const list = (sig.type === 'ice-batch' ? sig.candidates : [sig.candidate]).filter(Boolean);
      if (list.length > 0) {
        this._onLog('info', `ICE remotos recibidos: ${this._summarizeCandidates(list)}`);
      }
      for (const candidate of list) {
        if (!this.pc.remoteDescription) {
          if (this._pendingCandidates.length < 100) {
            this._pendingCandidates.push(candidate);
          }
          continue;
        }
        try {
          await this.pc.addIceCandidate(candidate);
        } catch (err) {
          if (!this._ignoreOffer) {
            this._onLog('warn', `Error añadiendo candidato ICE: ${err?.message || err}`);
          }
        }
      }
      return;
    }

    if (sig.type === 'offer' || sig.type === 'answer') {
      if (sig.type === 'answer' && this.pc.signalingState !== 'have-local-offer') {
        this._onLog('info', 'Respuesta SDP duplicada o fuera de estado ignorada');
        return;
      }

      const readyForOffer =
        !this._makingOffer &&
        (this.pc.signalingState === 'stable' || this._isSettingRemoteAnswerPending);
      const offerCollision = sig.type === 'offer' && !readyForOffer;

      this._ignoreOffer = !this.polite && offerCollision;
      if (this._ignoreOffer) {
        this._onLog('info', 'Colisión de oferta ignorada (peer impolite)');
        return;
      }

      if (sig.type === 'offer' && offerCollision && this.polite && this.pc.signalingState === 'have-local-offer') {
        try {
          await this.pc.setLocalDescription({ type: 'rollback' });
        } catch {
          // Ignore if browser prefers implicit rollback on setRemoteDescription
        }
      }

      this._isSettingRemoteAnswerPending = sig.type === 'answer';
      try {
        await this.pc.setRemoteDescription({ type: sig.type, sdp: sig.sdp });
      } finally {
        this._isSettingRemoteAnswerPending = false;
      }

      await this._flushPendingCandidates();

      if (sig.type === 'offer') {
        const holdForAnswer = this.trickle;
        if (holdForAnswer) {
          this._holdingIce = true;
        }
        try {
          const answer = await this.pc.createAnswer();
          await this.pc.setLocalDescription(answer);
          if (this.pc.localDescription) {
            this._emitSignal({
              type: 'answer',
              sdp: this.pc.localDescription.sdp,
            });
          }
        } finally {
          if (holdForAnswer) {
            this.releaseLocalIce();
          }
        }
      }
    }
  }

  async _flushPendingCandidates() {
    if (!this.pc.remoteDescription || this._pendingCandidates.length === 0) return;
    const queued = this._pendingCandidates.splice(0, this._pendingCandidates.length);
    for (const candidate of queued) {
      try {
        await this.pc.addIceCandidate(candidate);
      } catch {
        // Ignore stale candidates
      }
    }
  }

  /**
   * Clean vanilla ICE gathering for Offline mode.
   * Fixes the early-relay-cutoff bug and cleans up all event listeners & timers.
   * @param {number} [timeoutMs]
   * @returns {Promise<void>}
   */
  gatherAllCandidates(timeoutMs = OFFLINE_ICE_GATHER_TIMEOUT_MS) {
    if (this.pc.iceGatheringState === 'complete') {
      return Promise.resolve();
    }

    return new Promise((resolve) => {
      let settled = false;
      let timer = null;

      const cleanup = () => {
        if (timer !== null) {
          clearTimeout(timer);
          timer = null;
        }
        this.pc.removeEventListener('icegatheringstatechange', onStateChange);
        this.pc.removeEventListener('icecandidate', onCandidate);
      };

      const finish = () => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve();
      };

      const onStateChange = () => {
        if (this.pc.iceGatheringState === 'complete') {
          finish();
        }
      };

      const onCandidate = (event) => {
        // Null candidate signals end-of-candidates
        if (!event.candidate) {
          finish();
        }
      };

      this.pc.addEventListener('icegatheringstatechange', onStateChange);
      this.pc.addEventListener('icecandidate', onCandidate);
      timer = setTimeout(finish, timeoutMs);
    });
  }

  /**
   * Trigger a decoupled ICE restart (preserves DoubleRatchet and HandshakeSession).
   * Uses DataChannel if open; otherwise invokes onNeedOutOfBandRestart so Nostr signaling
   * can briefly reconnect to deliver the restart offer/answer.
   */
  async restartIce() {
    if (!this.trickle) {
      throw new Error('La reconexión automática no está disponible en modo offline.');
    }
    if (this.closed || this._restartingIce) return;
    this._restartingIce = true;
    this._onStateChange('reconnecting');
    this._onLog('info', 'Iniciando ICE restart sin reiniciar cifrado');

    const dcOpen = this.dc && this.dc.readyState === 'open';
    if (!dcOpen) {
      await Promise.resolve(this._onNeedOutOfBandRestart());
    }

    try {
      this._makingOffer = true;
      this._holdingIce = true;
      if (typeof this.pc.restartIce === 'function') {
        this.pc.restartIce();
      }
      const offer = await this.pc.createOffer({ iceRestart: true });
      await this.pc.setLocalDescription(offer);
      if (this.pc.localDescription) {
        this._emitSignal({
          type: 'offer',
          sdp: this.pc.localDescription.sdp,
        });
      }
      this.releaseLocalIce();
    } catch (err) {
      this._holdingIce = false;
      this._restartingIce = false;
      this._onLog('error', `ICE restart falló: ${err?.message || err}`);
      throw err;
    } finally {
      this._makingOffer = false;
    }
  }

  _startHeartbeat() {
    this._stopHeartbeat();
    this._heartbeatTimer = setInterval(() => {
      if (this.closed) {
        this._stopHeartbeat();
        return;
      }

      const elapsed = Date.now() - this._lastPeerActivity;
      if (this._lastPeerActivity > 0 && elapsed > HEARTBEAT_TIMEOUT_MS) {
        this._onLog('warn', `Timeout de liveness (${Math.round(elapsed / 1000)}s sin PONG)`);
        this.restartIce().catch(() => {});
        return;
      }

      this._sendControl({ t: 'PING', ts: Date.now() });
    }, HEARTBEAT_INTERVAL_MS);
  }

  _stopHeartbeat() {
    if (this._heartbeatTimer !== null) {
      clearInterval(this._heartbeatTimer);
      this._heartbeatTimer = null;
    }
  }

  /**
   * Extract local DTLS SHA-256 fingerprint from localDescription SDP.
   * @returns {string | null}
   */
  getLocalDtlsFingerprint() {
    return extractDtlsFingerprint(this.pc?.localDescription?.sdp);
  }

  /**
   * Extract remote DTLS SHA-256 fingerprint from remoteDescription SDP.
   * @returns {string | null}
   */
  getRemoteDtlsFingerprint() {
    return extractDtlsFingerprint(this.pc?.remoteDescription?.sdp);
  }

  /**
   * Query pc.getStats() to inspect active route (p2p vs relay) and RTT.
   * @returns {Promise<{ route: 'p2p' | 'relay' | 'unknown', localType: string, remoteType: string, rttMs: number | null }>}
   */
  async getTransportStats() {
    const fallback = { route: 'unknown', localType: 'unknown', remoteType: 'unknown', rttMs: null };
    if (this.closed || !this.pc || typeof this.pc.getStats !== 'function') {
      return fallback;
    }

    try {
      const stats = await this.pc.getStats();
      let selectedPairId = null;
      let nominatedPair = null;
      const candidates = new Map();

      stats.forEach((report) => {
        if (report.type === 'transport' && report.selectedCandidatePairId) {
          selectedPairId = report.selectedCandidatePairId;
        } else if (report.type === 'local-candidate' || report.type === 'remote-candidate') {
          candidates.set(report.id, report);
        } else if (
          report.type === 'candidate-pair' &&
          report.state === 'succeeded' &&
          (report.nominated || report.selected)
        ) {
          nominatedPair = report;
        }
      });

      const activePair = (selectedPairId && stats.get(selectedPairId)) || nominatedPair;
      if (!activePair) return fallback;

      const localCand = candidates.get(activePair.localCandidateId);
      const remoteCand = candidates.get(activePair.remoteCandidateId);
      const localType = localCand?.candidateType || 'unknown';
      const remoteType = remoteCand?.candidateType || 'unknown';

      let route = 'unknown';
      if (localType === 'relay' || remoteType === 'relay') {
        route = 'relay';
      } else if (localType !== 'unknown' || remoteType !== 'unknown') {
        route = 'p2p';
      }

      const rttMs =
        typeof activePair.currentRoundTripTime === 'number'
          ? Math.round(activePair.currentRoundTripTime * 1000)
          : null;

      return { route, localType, remoteType, rttMs };
    } catch {
      return fallback;
    }
  }

  async _refreshRouteStats() {
    const stats = await this.getTransportStats();
    if (!this.closed) {
      this._onRoute(stats);
    }
  }

  /**
   * Close DataChannel and PeerConnection cleanly and remove all listeners.
   */
  close() {
    if (this.closed) return;
    this.closed = true;
    this._stopHeartbeat();
    this._clearDisconnectTimer();

    if (this._localIceTimer !== null) {
      clearTimeout(this._localIceTimer);
      this._localIceTimer = null;
    }
    if (this._releaseSafetyTimer !== null) {
      clearTimeout(this._releaseSafetyTimer);
      this._releaseSafetyTimer = null;
    }
    this._localIceBuffer.length = 0;

    if (this._onVisibilityChange && typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', this._onVisibilityChange);
      this._onVisibilityChange = null;
    }

    if (this.dc) {
      try {
        this.dc.onopen = null;
        this.dc.onmessage = null;
        this.dc.onclose = null;
        this.dc.onerror = null;
        this.dc.close();
      } catch {
        // ignore
      }
      this.dc = null;
    }

    if (this.pc) {
      try {
        this.pc.ondatachannel = null;
        this.pc.onicecandidate = null;
        this.pc.onicecandidateerror = null;
        this.pc.onnegotiationneeded = null;
        this.pc.oniceconnectionstatechange = null;
        this.pc.onconnectionstatechange = null;
        this.pc.close();
      } catch {
        // ignore
      }
    }

    this._pendingCandidates.length = 0;
  }
}
