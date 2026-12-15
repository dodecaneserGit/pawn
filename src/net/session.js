/**
 * High-level PAWN session orchestrator combining:
 * - Zero-backend Nostr ephemeral signaling (1-click room creation/join + out-of-band ICE restart)
 * - 100% zero-network Offline 2-step token signaling (`PAWN1:...`)
 * - WebRTC Perfect Negotiation transport (decoupled from Double Ratchet)
 * - Commit-then-Reveal HandshakeSession + Full Signal DoubleRatchet
 * - Strict incoming message validation (msg.id regex, msg.eph bounds)
 * - Clean pagehide / burn() teardown with key zeroization
 */

import {
  toB64Url,
  fromB64Url,
  randomBytes,
  zeroize,
  generateRoomSecret,
  HandshakeSession,
} from '../crypto/index.js';
import { buildIceConfig, buildTurnUrls, redactLog } from './ice.js';
import { DEFAULT_NOSTR_RELAYS, NostrSignaling } from './nostr-signaling.js';
import { encodeOfflineToken, decodeOfflineToken } from './offline-signaling.js';
import { WebRTCTransport } from './webrtc.js';

export const MSG_ID_REGEX = /^[a-zA-Z0-9_-]{1,64}$/;
const ROOM_ID_REGEX = /^[a-zA-Z0-9_-]{4,64}$/;
const PSK_B64_REGEX = /^[a-zA-Z0-9_-]{16,128}$/;

export function validateMessageId(id) {
  return typeof id === 'string' && MSG_ID_REGEX.test(id);
}

export function validateEphSeconds(eph) {
  return eph === 0 || (Number.isInteger(eph) && eph >= 5 && eph <= 86400);
}

/**
 * Parse a PAWN invite hash or URL (`#r=<roomId>&k=<pskB64>`).
 * Returns `{ roomId, pskB64 }` or `null` if invalid.
 * @param {string | null | undefined} input
 * @returns {{ roomId: string, pskB64: string } | null}
 */
export function parseInviteHash(input) {
  if (typeof input !== 'string') return null;
  const trimmed = input.trim();
  if (!trimmed) return null;

  const hashIdx = trimmed.indexOf('#');
  const rawQuery = hashIdx !== -1 ? trimmed.slice(hashIdx + 1) : trimmed;
  if (!rawQuery) return null;

  let params;
  try {
    params = new URLSearchParams(rawQuery);
  } catch {
    return null;
  }

  const roomId = params.get('r');
  const pskB64 = params.get('k');

  if (!roomId || !pskB64) return null;
  if (!ROOM_ID_REGEX.test(roomId) || !PSK_B64_REGEX.test(pskB64)) return null;

  // Ensure pskB64 decodes cleanly to >= 16 bytes
  try {
    const decoded = fromB64Url(pskB64);
    if (decoded.byteLength < 16) return null;
    zeroize(decoded);
  } catch {
    return null;
  }

  return { roomId, pskB64 };
}

export class PawnSession {
  /**
   * @param {object} [options]
   * @param {typeof WebSocket} [options.WebSocketImpl]
   * @param {typeof RTCPeerConnection} [options.PeerConnectionImpl]
   */
  constructor(options = {}) {
    this._WebSocketImpl = options.WebSocketImpl || globalThis.WebSocket;
    this._PeerConnectionImpl = options.PeerConnectionImpl || globalThis.RTCPeerConnection;

    this._listeners = new Map();
    this._stage = 'idle';
    this._mode = null; // 'nostr' | 'offline'
    this._isInitiator = false;
    this._burned = false;

    // Network config (in-memory only, never persisted)
    this._netConfig = {
      turnUrl: '',
      turnUser: '',
      turnPass: '',
      forceRelay: false,
      shareTurnWithPeer: false,
      relays: [...DEFAULT_NOSTR_RELAYS],
    };

    // Active session components
    this._roomId = null;
    this._roomCode = null;
    this._pskBytes = null;
    this._signaling = null;
    this._transport = null;
    this._handshake = null;
    this._handshakeCompleted = false;
    this._ratchet = null;
    this._sas = null;
    this._readyRetryTimer = null;
    this._offerSent = false;
    this._pendingHandshakeMsgs = [];

    // Automatic teardown on pagehide
    this._onPageHide = () => {
      this.burn();
    };
    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      window.addEventListener('pagehide', this._onPageHide);
    }
  }

  on(event, fn) {
    if (!this._listeners.has(event)) {
      this._listeners.set(event, new Set());
    }
    this._listeners.get(event).add(fn);
    return () => this.off(event, fn);
  }

  off(event, fn) {
    const set = this._listeners.get(event);
    if (set) set.delete(fn);
  }

  once(event, fn) {
    const wrapper = (payload) => {
      this.off(event, wrapper);
      fn(payload);
    };
    return this.on(event, wrapper);
  }

  _emit(event, payload) {
    const set = this._listeners.get(event);
    if (!set) return;
    for (const fn of [...set]) {
      try {
        fn(payload);
      } catch {
        // Isolate listener exceptions
      }
    }
  }

  _setStage(stage, detail = '') {
    this._stage = stage;
    this._emit('stage', { stage, detail });
  }

  _log(level, message) {
    this._emit('log', {
      ts: Date.now(),
      level,
      message: redactLog(message),
    });
  }

  _emitError(code, message) {
    const safeMsg = redactLog(message);
    this._log('error', `[${code}] ${safeMsg}`);
    this._emit('error', { code, message: safeMsg });
  }

  /**
   * Update in-memory ICE / TURN / Nostr relay configuration.
   * Validates forceRelay strictness immediately if enabled.
   * @param {object} config
   */
  setNetworkConfig(config = {}) {
    const next = {
      turnUrl: typeof config.turnUrl === 'string' ? config.turnUrl.trim() : this._netConfig.turnUrl,
      turnUser: typeof config.turnUser === 'string' ? config.turnUser : this._netConfig.turnUser,
      turnPass: typeof config.turnPass === 'string' ? config.turnPass : this._netConfig.turnPass,
      forceRelay:
        typeof config.forceRelay === 'boolean' ? config.forceRelay : this._netConfig.forceRelay,
      shareTurnWithPeer:
        typeof config.shareTurnWithPeer === 'boolean'
          ? config.shareTurnWithPeer
          : this._netConfig.shareTurnWithPeer,
      relays:
        Array.isArray(config.relays) && config.relays.length > 0
          ? [...config.relays]
          : this._netConfig.relays,
    };

    // Fail fast if forceRelay is enabled without a valid TURN server
    if (next.forceRelay) {
      buildIceConfig(next);
    }

    this._netConfig = next;
    this._log('info', 'Configuración de red actualizada');
  }

  _getSharedTurnPayload() {
    if (!this._netConfig.shareTurnWithPeer) return undefined;
    const urls = buildTurnUrls(this._netConfig.turnUrl);
    if (urls.length === 0) return undefined;
    return {
      turnUrl: this._netConfig.turnUrl,
      turnUser: this._netConfig.turnUser,
      turnPass: this._netConfig.turnPass,
    };
  }

  _applyPropagatedTurn(turn) {
    if (!turn || typeof turn !== 'object' || typeof turn.turnUrl !== 'string') return;
    // Never overwrite if the local user already configured their own TURN
    if (buildTurnUrls(this._netConfig.turnUrl).length > 0) return;
    if (buildTurnUrls(turn.turnUrl).length === 0) return;

    this._netConfig = {
      ...this._netConfig,
      turnUrl: turn.turnUrl,
      turnUser: typeof turn.turnUser === 'string' ? turn.turnUser : '',
      turnPass: typeof turn.turnPass === 'string' ? turn.turnPass : '',
    };
    this._log('info', 'Configuración TURN recibida por canal cifrado');
  }

  _resetActiveConnection() {
    this._stopReadyRetry();
    if (this._signaling) {
      this._signaling.destroy();
      this._signaling = null;
    }
    if (this._transport) {
      this._transport.close();
      this._transport = null;
    }
    if (this._handshake) {
      this._handshake.destroy();
      this._handshake = null;
    }
    if (this._ratchet) {
      this._ratchet.destroy();
      this._ratchet = null;
    }
    if (this._pskBytes) {
      zeroize(this._pskBytes);
      this._pskBytes = null;
    }
    this._handshakeCompleted = false;
    this._sas = null;
    this._offerSent = false;
    this._pendingHandshakeMsgs = [];
    this._burned = false;
  }

  _stopReadyRetry() {
    if (this._readyRetryTimer !== null) {
      clearInterval(this._readyRetryTimer);
      this._readyRetryTimer = null;
    }
  }

  _createTransport({ isInitiator, trickle }) {
    const iceConfig = buildIceConfig(this._netConfig);
    return new WebRTCTransport({
      iceConfig,
      isInitiator,
      trickle,
      PeerConnectionImpl: this._PeerConnectionImpl,
      onSignal: (sig) => {
        if (this._mode === 'nostr' && this._signaling) {
          this._signaling.send(sig.type, sig).catch((err) => {
            this._log('warn', `Error enviando señal Nostr: ${err?.message || err}`);
          });
        }
      },
      onOpen: ({ reconnected }) => {
        this._handleTransportOpen({ reconnected }).catch((err) => {
          this._emitError('HANDSHAKE_ERROR', err?.message || 'Error en handshake');
        });
      },
      onMessage: (msg) => {
        this._handleDataChannelMessage(msg).catch((err) => {
          this._emitError('MESSAGE_ERROR', err?.message || 'Error procesando mensaje');
        });
      },
      onStateChange: (state) => {
        if (this._burned) return;
        if (state === 'reconnecting') {
          this._setStage('reconnecting', 'Reconectando transporte...');
        } else if (state === 'disconnected' || state === 'failed') {
          this._setStage('disconnected', 'Conexión interrumpida');
        } else if (state === 'connected' && this._handshakeCompleted) {
          this._setStage('connected', 'Conectado');
        }
      },
      onRoute: (stats) => {
        this._emit('route', stats);
      },
      onNeedOutOfBandRestart: async () => {
        if (this._mode === 'nostr' && this._signaling && !this._burned) {
          this._log('info', 'Reabriendo señalización Nostr para ICE restart fuera de banda');
          await this._signaling.reconnect();
        }
      },
      onLog: (level, message) => {
        this._log(level, message);
      },
    });
  }

  async _handleTransportOpen({ reconnected }) {
    // Immediately disconnect all Nostr relay WebSockets once DataChannel is open
    if (this._signaling) {
      this._signaling.close();
      this._log('info', 'Relays Nostr desconectados tras abrir DataChannel');
    }
    this._stopReadyRetry();

    // Decoupled transport reconnect: NEVER reset DoubleRatchet or HandshakeSession!
    if (reconnected || this._handshakeCompleted) {
      this._setStage('connected', 'Reconectado (cifrado preservado)');
      return;
    }

    this._setStage('handshaking', 'Verificando claves E2EE...');

    const localDtlsFp = this._transport?.getLocalDtlsFingerprint() || '';
    const remoteDtlsFp = this._transport?.getRemoteDtlsFingerprint() || '';

    this._handshake = new HandshakeSession({
      isInitiator: this._isInitiator,
      pskBytes: this._pskBytes || new Uint8Array(0),
      localDtlsFp,
      remoteDtlsFp,
    });

    if (this._isInitiator) {
      const commitMsg = await this._handshake.start();
      this._transport.send(commitMsg);
    }

    // Flush any handshake message that arrived before onOpen completed
    if (this._pendingHandshakeMsgs.length > 0) {
      const queued = this._pendingHandshakeMsgs.splice(0, this._pendingHandshakeMsgs.length);
      for (const msg of queued) {
        await this._processHandshakeMessage(msg);
      }
    }
  }

  async _processHandshakeMessage(msg) {
    if (this._handshakeCompleted) {
      this._log('warn', `Mensaje de handshake ${msg.t} rechazado tras completar sesión`);
      return;
    }
    if (!this._handshake) {
      this._pendingHandshakeMsgs.push(msg);
      return;
    }

    const res = await this._handshake.handleMessage(msg);
    if (res.reply && this._transport) {
      this._transport.send(res.reply);
    }

    if (res.completed) {
      this._handshakeCompleted = true;
      this._ratchet = res.ratchet;
      this._sas = res.sas;

      const localDtlsFp = this._transport?.getLocalDtlsFingerprint() || '';
      const remoteDtlsFp = this._transport?.getRemoteDtlsFingerprint() || '';

      this._emit('security', {
        verified: false,
        emojis: res.sas.emojis,
        fingerprint: res.sas.fingerprint,
        localDtlsFp,
        remoteDtlsFp,
      });

      this._setStage('connected', 'Canal cifrado establecido');

      if (this._transport) {
        const stats = await this._transport.getTransportStats();
        this._emit('route', stats);
      }
    }
  }

  async _handleDataChannelMessage(msg) {
    if (!msg || typeof msg !== 'object' || typeof msg.t !== 'string') return;

    if (msg.t === 'COMMIT' || msg.t === 'KEY' || msg.t === 'REVEAL') {
      await this._processHandshakeMessage(msg);
      return;
    }

    if (msg.t === 'MSG') {
      if (!this._ratchet || !this._handshakeCompleted) {
        this._log('warn', 'Mensaje descartado: el cifrado E2EE aún no está listo');
        return;
      }
      if (!msg.p || typeof msg.p !== 'object') {
        this._log('warn', 'Paquete MSG malformado');
        return;
      }

      const plain = await this._ratchet.decrypt(msg.p);
      if (!plain || typeof plain !== 'object') {
        this._log('warn', 'Payload descifrado inválido');
        return;
      }

      if (!validateMessageId(plain.id)) {
        this._log('warn', 'Mensaje rechazado: msg.id inválido');
        return;
      }
      if (!validateEphSeconds(plain.eph)) {
        this._log('warn', 'Mensaje rechazado: msg.eph fuera de rango');
        return;
      }
      if (typeof plain.text !== 'string') {
        this._log('warn', 'Mensaje rechazado: texto inválido');
        return;
      }

      this._emit('message', {
        id: plain.id,
        text: plain.text,
        eph: plain.eph,
        timestamp: Date.now(),
        direction: 'in',
      });
      return;
    }

    if (msg.t === 'ACK') {
      if (!validateMessageId(msg.id)) {
        this._log('warn', 'ACK rechazado: id inválido');
        return;
      }
      this._emit('ack', { id: msg.id });
      return;
    }

    if (msg.t === 'TYP') {
      this._emit('typing', { active: Boolean(msg.a) });
    }
  }

  /**
   * 1-Click Mode (Host): create a private room over ephemeral Nostr relays.
   * @returns {Promise<{ roomId: string, roomCode: string, pskB64: string, inviteHash: string, inviteUrl: string }>}
   */
  async createRoom() {
    this._resetActiveConnection();
    // Validate ICE config early (throws if forceRelay is true without TURN)
    buildIceConfig(this._netConfig);

    this._mode = 'nostr';
    this._isInitiator = true;
    this._setStage('creating', 'Generando sala privada...');

    const secret = await generateRoomSecret();
    this._roomId = secret.roomId;
    this._roomCode = secret.roomCode;
    this._pskBytes = secret.pskBytes;

    this._signaling = new NostrSignaling({
      roomId: this._roomId,
      pskBytes: this._pskBytes,
      role: 'initiator',
      relays: this._netConfig.relays,
      WebSocketImpl: this._WebSocketImpl,
      onSignal: ({ type, payload }) => {
        this._handleNostrSignal(type, payload).catch((err) => {
          this._emitError('SIGNALING_ERROR', err?.message || 'Error en señalización');
        });
      },
      onLog: (level, message) => this._log(level, message),
    });

    await this._signaling.connect();
    this._setStage('waiting', 'Esperando a que se una tu contacto...');

    const inviteHash = `#r=${this._roomId}&k=${secret.pskB64}`;
    const loc = typeof window !== 'undefined' ? window.location : null;
    const isHttpOrigin =
      Boolean(loc) &&
      (loc.protocol === 'http:' || loc.protocol === 'https:') &&
      Boolean(loc.origin) &&
      loc.origin !== 'null';
    const inviteUrl = isHttpOrigin ? `${loc.origin}${loc.pathname}${inviteHash}` : inviteHash;

    return {
      roomId: this._roomId,
      roomCode: this._roomCode,
      pskB64: secret.pskB64,
      inviteHash,
      inviteUrl,
    };
  }

  /**
   * 1-Click Mode (Guest): join an existing room using roomId + pskB64 from invite link/QR.
   * @param {{ roomId: string, pskB64: string }} params
   */
  async joinRoom({ roomId, pskB64 }) {
    if (!roomId || !ROOM_ID_REGEX.test(roomId) || !pskB64 || !PSK_B64_REGEX.test(pskB64)) {
      throw new Error('Código o enlace de sala inválido.');
    }

    this._resetActiveConnection();
    // Validate ICE config early (if forceRelay is true, require valid local TURN unless host shares one?
    // Strict security: if user explicitly enabled forceRelay without local TURN, fail fast!)
    if (this._netConfig.forceRelay) {
      buildIceConfig(this._netConfig);
    }

    this._mode = 'nostr';
    this._isInitiator = false;
    this._roomId = roomId;
    this._pskBytes = fromB64Url(pskB64);

    this._setStage('signaling', 'Conectando a relays de señalización...');

    this._signaling = new NostrSignaling({
      roomId: this._roomId,
      pskBytes: this._pskBytes,
      role: 'responder',
      relays: this._netConfig.relays,
      WebSocketImpl: this._WebSocketImpl,
      onSignal: ({ type, payload }) => {
        this._handleNostrSignal(type, payload).catch((err) => {
          this._emitError('SIGNALING_ERROR', err?.message || 'Error en señalización');
        });
      },
      onLog: (level, message) => this._log(level, message),
    });

    await this._signaling.connect();
    this._setStage('connecting', 'Solicitando conexión al anfitrión...');

    // Announce presence and retry briefly until offer arrives
    await this._signaling.send('ready', { v: 1 });
    let attempts = 0;
    this._readyRetryTimer = setInterval(() => {
      attempts++;
      if (this._burned || this._transport || attempts >= 10) {
        this._stopReadyRetry();
        return;
      }
      this._signaling?.send('ready', { v: 1 }).catch(() => {});
    }, 2500);
  }

  async _handleNostrSignal(type, payload) {
    if (this._burned) return;

    if (type === 'ready' && this._isInitiator) {
      if (this._offerSent) return;
      this._offerSent = true;
      this._setStage('connecting', 'Contacto detectado, negociando WebRTC...');

      this._transport = this._createTransport({ isInitiator: true, trickle: true });
      const sdp = await this._transport.createOffer();
      const offerPayload = { type: 'offer', sdp };

      const sharedTurn = this._getSharedTurnPayload();
      if (sharedTurn) {
        offerPayload.turn = sharedTurn;
      }

      await this._signaling.send('offer', offerPayload);
      return;
    }

    if (type === 'offer') {
      this._stopReadyRetry();

      // Propagate encrypted TURN config from host if guest hasn't configured one
      if (!this._isInitiator && payload?.turn) {
        this._applyPropagatedTurn(payload.turn);
      }

      if (!this._transport) {
        this._setStage('connecting', 'Aceptando oferta WebRTC...');
        this._transport = this._createTransport({ isInitiator: false, trickle: true });
      }

      await this._transport.handleSignal({ type: 'offer', sdp: payload.sdp });
      return;
    }

    if (type === 'answer' && this._transport) {
      await this._transport.handleSignal({ type: 'answer', sdp: payload.sdp });
      return;
    }

    if (type === 'ice' && this._transport && payload?.candidate) {
      await this._transport.handleSignal({ type: 'ice', candidate: payload.candidate });
    }
  }

  /**
   * Offline 2-Step Mode (Host step 1): create a zero-network `PAWN1:...` offer token.
   * @returns {Promise<{ token: string }>}
   */
  async createOfflineOffer() {
    this._resetActiveConnection();
    this._mode = 'offline';
    this._isInitiator = true;
    this._setStage('creating', 'Recopilando candidatos ICE...');

    this._transport = this._createTransport({ isInitiator: true, trickle: false });
    const sdp = await this._transport.createOffer();
    const token = await encodeOfflineToken({
      type: 'offer',
      sdp,
      turn: this._getSharedTurnPayload(),
    });

    this._setStage('waiting', 'Comparte la oferta y pega la respuesta');
    return { token };
  }

  /**
   * Offline 2-Step Mode (Guest): accept an offer token and return an answer token.
   * @param {string} offerToken
   * @returns {Promise<{ token: string }>}
   */
  async acceptOfflineOffer(offerToken) {
    const decoded = await decodeOfflineToken(offerToken, { expectedType: 'offer' });

    this._resetActiveConnection();
    this._mode = 'offline';
    this._isInitiator = false;

    if (decoded.turn) {
      this._applyPropagatedTurn(decoded.turn);
    }

    this._setStage('connecting', 'Generando respuesta ICE...');
    this._transport = this._createTransport({ isInitiator: false, trickle: false });
    const answerSdp = await this._transport.acceptOffer(decoded.sdp);
    const token = await encodeOfflineToken({
      type: 'answer',
      sdp: answerSdp,
    });

    this._setStage('waiting', 'Envía la respuesta al anfitrión');
    return { token };
  }

  /**
   * Offline 2-Step Mode (Host step 2): apply the guest's answer token to complete connection.
   * @param {string} answerToken
   */
  async completeOfflineAnswer(answerToken) {
    if (!this._transport || this._mode !== 'offline' || !this._isInitiator) {
      throw new Error('Primero debes crear una oferta offline antes de aplicar una respuesta.');
    }
    const decoded = await decodeOfflineToken(answerToken, { expectedType: 'answer' });
    this._setStage('connecting', 'Completando conexión P2P...');
    await this._transport.acceptAnswer(decoded.sdp);
  }

  /**
   * Encrypt and send a chat message over the Double Ratchet.
   * @param {string} text
   * @param {{ ephSeconds?: number }} [options]
   * @returns {Promise<{ id: string, text: string, eph: number, timestamp: number }>}
   */
  async sendMessage(text, { ephSeconds = 0 } = {}) {
    if (this._burned) {
      throw new Error('La sesión ha sido destruida.');
    }
    if (!this._ratchet || !this._handshakeCompleted || !this._transport) {
      throw new Error('La sesión cifrada aún no está conectada.');
    }
    if (typeof text !== 'string' || text.length === 0) {
      throw new Error('El mensaje no puede estar vacío.');
    }
    if (!validateEphSeconds(ephSeconds)) {
      throw new Error('Temporizador efímero inválido (debe ser 0 o entero entre 5 y 86400).');
    }

    const id = toB64Url(randomBytes(12));
    const packet = await this._ratchet.encrypt({
      text,
      id,
      eph: ephSeconds,
    });

    this._transport.send({ t: 'MSG', p: packet });
    return {
      id,
      text,
      eph: ephSeconds,
      timestamp: Date.now(),
    };
  }

  /**
   * Send typing indicator over DataChannel.
   * @param {boolean} active
   * @returns {boolean}
   */
  sendTyping(active) {
    if (this._burned || !this._handshakeCompleted || !this._transport) return false;
    try {
      return this._transport.send({ t: 'TYP', a: Boolean(active) });
    } catch {
      return false;
    }
  }

  /**
   * Send delivery/read acknowledgment for a message ID.
   * @param {string} id
   * @returns {boolean}
   */
  sendAck(id) {
    if (this._burned || !this._handshakeCompleted || !this._transport) return false;
    if (!validateMessageId(id)) return false;
    try {
      return this._transport.send({ t: 'ACK', id });
    } catch {
      return false;
    }
  }

  /**
   * Trigger a decoupled ICE restart without resetting DoubleRatchet or HandshakeSession.
   */
  async reconnect() {
    if (this._burned || !this._transport) {
      throw new Error('No hay ninguna conexión activa para reconectar.');
    }
    await this._transport.restartIce();
  }

  /**
   * Immediately tear down transport, signaling, and zeroize all cryptographic material and credentials.
   */
  burn() {
    if (this._burned) return;
    this._resetActiveConnection();
    this._burned = true;

    // Clear sensitive TURN credentials from memory
    this._netConfig.turnUrl = '';
    this._netConfig.turnUser = '';
    this._netConfig.turnPass = '';
    this._roomId = null;
    this._roomCode = null;

    if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      window.removeEventListener('pagehide', this._onPageHide);
    }

    this._setStage('burned', 'Sesión destruida y claves borradas de memoria');
  }
}
