/**
 * Commit-then-Reveal ECDH P-256 Handshake with DTLS-fingerprint-bound SAS
 * and Double Ratchet initialization.
 *
 * Defeats active MITM birthday attacks on SAS by forcing Initiator to commit to
 * SHA-256(pubInit || nonceInit) before seeing Responder's public key, and binds
 * pubInit, pubResp, dtlsInit, dtlsResp, sharedSecret, and pskBytes into SAS.
 */

import {
  toB64Url,
  fromB64Url,
  randomBytes,
  zeroize,
  sha256,
  timingSafeEqual,
  concatBytes,
  utf8Encode,
  hkdfDeriveBytes,
  bytesToHex,
} from './utils.js';
import {
  DoubleRatchet,
  generateDHKeyPair,
  exportPublicKeyRaw,
  importPublicKeyRaw,
  computeDH,
} from './ratchet.js';

/**
 * 64 visually distinct, universally supported emojis with unambiguous Spanish labels.
 * 6 emojis from 64 = 36 bits of SAS entropy, paired with a 64-bit hex fingerprint.
 */
export const SAS_DICTIONARY = Object.freeze([
  { emoji: '🦊', label: 'Zorro' },
  { emoji: '🐳', label: 'Ballena' },
  { emoji: '🦅', label: 'Águila' },
  { emoji: '🐢', label: 'Tortuga' },
  { emoji: '🐙', label: 'Pulpo' },
  { emoji: '🐝', label: 'Abeja' },
  { emoji: '🦋', label: 'Mariposa' },
  { emoji: '🦉', label: 'Búho' },
  { emoji: '🦈', label: 'Tiburón' },
  { emoji: '🐘', label: 'Elefante' },
  { emoji: '🦒', label: 'Jirafa' },
  { emoji: '🐧', label: 'Pingüino' },
  { emoji: '🐸', label: 'Rana' },
  { emoji: '🦄', label: 'Unicornio' },
  { emoji: '🦀', label: 'Cangrejo' },
  { emoji: '🐉', label: 'Dragón' },
  { emoji: '🌵', label: 'Cactus' },
  { emoji: '🌴', label: 'Palmera' },
  { emoji: '🍄', label: 'Seta' },
  { emoji: '🌻', label: 'Girasol' },
  { emoji: '🍀', label: 'Trébol' },
  { emoji: '🔥', label: 'Fuego' },
  { emoji: '🌊', label: 'Ola' },
  { emoji: '⚡', label: 'Rayo' },
  { emoji: '❄️', label: 'Nieve' },
  { emoji: '🌙', label: 'Luna' },
  { emoji: '🌈', label: 'Arcoíris' },
  { emoji: '🌋', label: 'Volcán' },
  { emoji: '🍎', label: 'Manzana' },
  { emoji: '🍋', label: 'Limón' },
  { emoji: '🍉', label: 'Sandía' },
  { emoji: '🍇', label: 'Uvas' },
  { emoji: '🥑', label: 'Aguacate' },
  { emoji: '🌽', label: 'Maíz' },
  { emoji: '🍕', label: 'Pizza' },
  { emoji: '🥨', label: 'Bretzel' },
  { emoji: '🍩', label: 'Dona' },
  { emoji: '☕', label: 'Café' },
  { emoji: '⚓', label: 'Ancla' },
  { emoji: '🚀', label: 'Cohete' },
  { emoji: '🚲', label: 'Bicicleta' },
  { emoji: '⛵', label: 'Velero' },
  { emoji: '🚂', label: 'Tren' },
  { emoji: '🧭', label: 'Brújula' },
  { emoji: '⏳', label: 'Reloj' },
  { emoji: '💡', label: 'Bombilla' },
  { emoji: '🔑', label: 'Llave' },
  { emoji: '🔒', label: 'Candado' },
  { emoji: '🛡️', label: 'Escudo' },
  { emoji: '💎', label: 'Diamante' },
  { emoji: '🧲', label: 'Imán' },
  { emoji: '🔭', label: 'Telescopio' },
  { emoji: '🎸', label: 'Guitarra' },
  { emoji: '🎺', label: 'Trompeta' },
  { emoji: '🥁', label: 'Tambor' },
  { emoji: '🎨', label: 'Paleta' },
  { emoji: '📚', label: 'Libros' },
  { emoji: '🎲', label: 'Dado' },
  { emoji: '🧩', label: 'Puzle' },
  { emoji: '🎯', label: 'Diana' },
  { emoji: '🏆', label: 'Trofeo' },
  { emoji: '👑', label: 'Corona' },
  { emoji: '🔔', label: 'Campana' },
  { emoji: '🎈', label: 'Globo' },
]);

const SAS_DOMAIN = utf8Encode('PAWN-SAS-v1');

/**
 * Normalize a DTLS fingerprint string for canonical transcript binding.
 * @param {string | undefined | null} fp
 * @returns {string}
 */
function normalizeDtlsFp(fp) {
  if (typeof fp !== 'string') return '';
  return fp.trim().toUpperCase();
}

/**
 * Derive 6-emoji SAS (36 bits) + 64-bit hex fingerprint bound to:
 * ("PAWN-SAS-v1" || pubInit || pubResp || dtlsInit || dtlsResp || sharedSecret || pskBytes)
 *
 * @param {{ pubInitRaw: Uint8Array, pubRespRaw: Uint8Array, dtlsInit: string, dtlsResp: string, sharedSecret: Uint8Array, pskBytes: Uint8Array }} params
 * @returns {Promise<{ emojis: Array<{ emoji: string, label: string }>, fingerprint: string }>}
 */
async function deriveSAS({ pubInitRaw, pubRespRaw, dtlsInit, dtlsResp, sharedSecret, pskBytes }) {
  const dtlsInitBytes = utf8Encode(dtlsInit);
  const dtlsRespBytes = utf8Encode(dtlsResp);
  const sep = new Uint8Array([0x7c]); // '|'

  const ikm = concatBytes(sharedSecret, pskBytes);
  const transcript = concatBytes(
    SAS_DOMAIN,
    pubInitRaw,
    pubRespRaw,
    dtlsInitBytes,
    sep,
    dtlsRespBytes
  );

  try {
    const derived = await hkdfDeriveBytes(ikm, SAS_DOMAIN, transcript, 16);
    try {
      const emojis = [];
      for (let i = 0; i < 6; i++) {
        emojis.push(SAS_DICTIONARY[derived[i] & 0x3f]);
      }
      const fpHex = bytesToHex(derived.subarray(6, 14)).toUpperCase();
      const fingerprint = `${fpHex.slice(0, 4)} ${fpHex.slice(4, 8)} ${fpHex.slice(8, 12)} ${fpHex.slice(12, 16)}`;
      return { emojis, fingerprint };
    } finally {
      zeroize(derived);
    }
  } finally {
    zeroize(ikm);
  }
}

export class HandshakeSession {
  /**
   * @param {{ isInitiator: boolean, pskBytes?: Uint8Array, localDtlsFp?: string, remoteDtlsFp?: string }} options
   */
  constructor({ isInitiator, pskBytes, localDtlsFp = '', remoteDtlsFp = '' }) {
    if (typeof isInitiator !== 'boolean') {
      throw new TypeError('HandshakeSession requires boolean isInitiator');
    }
    this.isInitiator = isInitiator;
    this._pskBytes =
      pskBytes instanceof Uint8Array ? new Uint8Array(pskBytes) : new Uint8Array(0);
    this._localDtlsFp = normalizeDtlsFp(localDtlsFp);
    this._remoteDtlsFp = normalizeDtlsFp(remoteDtlsFp);

    this.state = isInitiator ? 'INIT' : 'AWAITING_COMMIT';

    /** @type {CryptoKeyPair | null} */
    this._keyPair = null;
    /** @type {Uint8Array | null} */
    this._pubInitRaw = null;
    /** @type {Uint8Array | null} */
    this._pubRespRaw = null;
    /** @type {Uint8Array | null} */
    this._nonceInit = null;
    /** @type {Uint8Array | null} */
    this._peerCommit = null;
  }

  /**
   * Initiator step 1: generate non-extractable ECDH P-256 keypair + 256-bit nonce,
   * and return { t: 'COMMIT', c: b64url(SHA-256(pubInit || nonceInit)) }.
   * @returns {Promise<{ t: 'COMMIT', c: string }>}
   */
  async start() {
    if (!this.isInitiator) {
      throw new Error('Only the initiator can call start()');
    }
    if (this.state !== 'INIT') {
      throw new Error(`Cannot start handshake in state ${this.state}`);
    }

    this._keyPair = await generateDHKeyPair();
    this._pubInitRaw = await exportPublicKeyRaw(this._keyPair.publicKey);
    this._nonceInit = randomBytes(32);

    const commitInput = concatBytes(this._pubInitRaw, this._nonceInit);
    try {
      const commitHash = await sha256(commitInput);
      this.state = 'AWAITING_KEY';
      return { t: 'COMMIT', c: toB64Url(commitHash) };
    } finally {
      zeroize(commitInput);
    }
  }

  /**
   * Process an incoming handshake message (COMMIT, KEY, or REVEAL).
   * Rejects any out-of-order, malformed, tampered, or duplicate post-completion messages.
   *
   * @param {{ t: string, c?: string, k?: string, n?: string }} msg
   * @returns {Promise<{ reply?: object, completed: boolean, sas?: { emojis: Array<{ emoji: string, label: string }>, fingerprint: string }, ratchet?: DoubleRatchet }>}
   */
  async handleMessage(msg) {
    if (this.state === 'COMPLETED') {
      throw new Error('Handshake already completed; rejecting re-injected handshake message');
    }
    if (this.state === 'DESTROYED') {
      throw new Error('Handshake session has been destroyed');
    }
    if (!msg || typeof msg !== 'object' || typeof msg.t !== 'string') {
      throw new Error('Invalid handshake message');
    }

    // Responder step 1: receive COMMIT -> send KEY
    if (!this.isInitiator && this.state === 'AWAITING_COMMIT') {
      if (msg.t !== 'COMMIT' || typeof msg.c !== 'string') {
        throw new Error(`Expected COMMIT message, received ${msg.t}`);
      }
      const commitBytes = fromB64Url(msg.c);
      if (commitBytes.byteLength !== 32) {
        throw new Error('Invalid COMMIT digest length');
      }

      this._peerCommit = commitBytes;
      this._keyPair = await generateDHKeyPair();
      this._pubRespRaw = await exportPublicKeyRaw(this._keyPair.publicKey);
      this.state = 'AWAITING_REVEAL';

      return {
        reply: { t: 'KEY', k: toB64Url(this._pubRespRaw) },
        completed: false,
      };
    }

    // Initiator step 2: receive KEY -> derive shared secret, SAS, DoubleRatchet -> send REVEAL
    if (this.isInitiator && this.state === 'AWAITING_KEY') {
      if (msg.t !== 'KEY' || typeof msg.k !== 'string') {
        throw new Error(`Expected KEY message, received ${msg.t}`);
      }

      const pubRespRaw = fromB64Url(msg.k);
      const pubRespKey = await importPublicKeyRaw(pubRespRaw);
      this._pubRespRaw = pubRespRaw;

      const sharedSecret = await computeDH(this._keyPair.privateKey, pubRespKey);
      try {
        const sas = await deriveSAS({
          pubInitRaw: this._pubInitRaw,
          pubRespRaw: this._pubRespRaw,
          dtlsInit: this._localDtlsFp,
          dtlsResp: this._remoteDtlsFp,
          sharedSecret,
          pskBytes: this._pskBytes,
        });

        const ratchet = await DoubleRatchet.createInitiator({
          sharedSecret,
          pskBytes: this._pskBytes,
          pubInitRaw: this._pubInitRaw,
          pubRespRaw: this._pubRespRaw,
          remotePublicKey: pubRespKey,
        });

        const reply = {
          t: 'REVEAL',
          k: toB64Url(this._pubInitRaw),
          n: toB64Url(this._nonceInit),
        };

        this._clearEphemeralState();
        this.state = 'COMPLETED';

        return {
          reply,
          completed: true,
          sas,
          ratchet,
        };
      } finally {
        zeroize(sharedSecret);
      }
    }

    // Responder step 2: receive REVEAL -> verify COMMIT with timingSafeEqual -> derive SAS & DoubleRatchet
    if (!this.isInitiator && this.state === 'AWAITING_REVEAL') {
      if (msg.t !== 'REVEAL' || typeof msg.k !== 'string' || typeof msg.n !== 'string') {
        throw new Error(`Expected REVEAL message, received ${msg.t}`);
      }

      const pubInitRaw = fromB64Url(msg.k);
      const nonceInit = fromB64Url(msg.n);
      if (nonceInit.byteLength !== 32) {
        zeroize(nonceInit);
        throw new Error('Invalid REVEAL nonce length');
      }

      const commitInput = concatBytes(pubInitRaw, nonceInit);
      let expectedCommit;
      try {
        expectedCommit = await sha256(commitInput);
      } finally {
        zeroize(commitInput);
        zeroize(nonceInit);
      }

      const commitMatches = timingSafeEqual(expectedCommit, this._peerCommit);
      zeroize(expectedCommit);
      if (!commitMatches) {
        throw new Error('Commitment verification failed: possible MITM attack');
      }

      const pubInitKey = await importPublicKeyRaw(pubInitRaw);
      this._pubInitRaw = pubInitRaw;

      const sharedSecret = await computeDH(this._keyPair.privateKey, pubInitKey);
      try {
        const sas = await deriveSAS({
          pubInitRaw: this._pubInitRaw,
          pubRespRaw: this._pubRespRaw,
          dtlsInit: this._remoteDtlsFp,
          dtlsResp: this._localDtlsFp,
          sharedSecret,
          pskBytes: this._pskBytes,
        });

        const ratchet = await DoubleRatchet.createResponder({
          sharedSecret,
          pskBytes: this._pskBytes,
          pubInitRaw: this._pubInitRaw,
          pubRespRaw: this._pubRespRaw,
          localKeyPair: this._keyPair,
        });

        this._clearEphemeralState();
        this.state = 'COMPLETED';

        return {
          completed: true,
          sas,
          ratchet,
        };
      } finally {
        zeroize(sharedSecret);
      }
    }

    throw new Error(`Unexpected handshake message ${msg.t} in state ${this.state}`);
  }

  /**
   * Zeroize internal handshake buffers once completed.
   */
  _clearEphemeralState() {
    zeroize(this._nonceInit);
    zeroize(this._peerCommit);
    zeroize(this._pubInitRaw);
    zeroize(this._pubRespRaw);
    zeroize(this._pskBytes);
    this._nonceInit = null;
    this._peerCommit = null;
    this._pubInitRaw = null;
    this._pubRespRaw = null;
    this._pskBytes = null;
    this._keyPair = null;
  }

  /**
   * Destroy the handshake session and zeroize all internal byte buffers.
   */
  destroy() {
    this._clearEphemeralState();
    this.state = 'DESTROYED';
  }
}
