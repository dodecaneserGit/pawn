/**
 * Full Signal Double Ratchet implementation over WebCrypto (ECDH P-256 + HKDF-SHA256 + HMAC-SHA256 + AES-256-GCM).
 *
 * Security guarantees:
 * - All DH ratchet keypairs generated with extractable: false.
 * - Proper HKDF-SHA256 initial RK derivation mixing sharedSecret + pskBytes + handshake public keys (no raw ECDH as RK, no duplicate DH).
 * - AES-256-GCM with canonical header + protocol version as AAD.
 * - Atomic decryption: candidate DH/chain steps are computed in local temporaries and committed ONLY AFTER AES-GCM authentication succeeds.
 * - Out-of-order support via MKSKIPPED with MAX_SKIP = 1000 and bounded FIFO eviction (max 1000 entries, zeroizing evicted keys).
 * - Full memory zeroization of RK, CKs, CKr, intermediate keys, and skipped message keys on rotation and destroy().
 */

import {
  toB64Url,
  fromB64Url,
  randomBytes,
  zeroize,
  concatBytes,
  utf8Encode,
  utf8Decode,
  canonicalJson,
  hkdfDeriveBytes,
} from './utils.js';

export const PROTOCOL_VERSION = 'PAWN-DR-v1';
export const MAX_SKIP = 1000;
export const MAX_SKIPPED_KEYS = 1000;

const INFO_INIT = utf8Encode('PAWN-DR-INIT-INFO-v1');
const SALT_INIT = utf8Encode('PAWN-DR-INIT-v1');
const INFO_RK = utf8Encode('PAWN-DR-RK-v1');
const HMAC_MSG_CONST = new Uint8Array([0x01]);
const HMAC_CHAIN_CONST = new Uint8Array([0x02]);

/**
 * Generate a non-extractable ECDH P-256 keypair.
 * @returns {Promise<CryptoKeyPair>}
 */
export async function generateDHKeyPair() {
  return globalThis.crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits']
  );
}

/**
 * Export an ECDH P-256 public key in raw uncompressed form (65 bytes).
 * @param {CryptoKey} publicKey
 * @returns {Promise<Uint8Array>}
 */
export async function exportPublicKeyRaw(publicKey) {
  return new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', publicKey));
}

/**
 * Import a raw uncompressed ECDH P-256 public key (65 bytes, 0x04 prefix).
 * @param {Uint8Array} rawBytes
 * @returns {Promise<CryptoKey>}
 */
export async function importPublicKeyRaw(rawBytes) {
  if (!(rawBytes instanceof Uint8Array) || rawBytes.byteLength !== 65 || rawBytes[0] !== 0x04) {
    throw new Error('Invalid P-256 raw public key');
  }
  return globalThis.crypto.subtle.importKey(
    'raw',
    rawBytes,
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    []
  );
}

/**
 * Compute 256-bit ECDH shared secret.
 * @param {CryptoKey} privateKey
 * @param {CryptoKey} publicKey
 * @returns {Promise<Uint8Array>}
 */
export async function computeDH(privateKey, publicKey) {
  const bits = await globalThis.crypto.subtle.deriveBits(
    { name: 'ECDH', public: publicKey },
    privateKey,
    256
  );
  return new Uint8Array(bits);
}

/**
 * Root key KDF: HKDF-SHA256(salt=rk, ikm=dhOut, info="PAWN-DR-RK-v1") -> 64 bytes (nextRK || nextCK).
 * @param {Uint8Array} rk
 * @param {Uint8Array} dhOut
 * @returns {Promise<{ nextRK: Uint8Array, nextCK: Uint8Array }>}
 */
async function kdfRK(rk, dhOut) {
  const out = await hkdfDeriveBytes(dhOut, rk, INFO_RK, 64);
  const nextRK = out.slice(0, 32);
  const nextCK = out.slice(32, 64);
  zeroize(out);
  return { nextRK, nextCK };
}

/**
 * Symmetric chain key KDF: HMAC-SHA256(ck, 0x01) -> mk, HMAC-SHA256(ck, 0x02) -> nextCK.
 * @param {Uint8Array} ck
 * @returns {Promise<{ mk: Uint8Array, nextCK: Uint8Array }>}
 */
async function kdfCK(ck) {
  const hmacKey = await globalThis.crypto.subtle.importKey(
    'raw',
    ck,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const [mkBuf, nextCkBuf] = await Promise.all([
    globalThis.crypto.subtle.sign('HMAC', hmacKey, HMAC_MSG_CONST),
    globalThis.crypto.subtle.sign('HMAC', hmacKey, HMAC_CHAIN_CONST),
  ]);
  return {
    mk: new Uint8Array(mkBuf),
    nextCK: new Uint8Array(nextCkBuf),
  };
}

/**
 * Build canonical AAD bytes binding protocol version and ratchet header.
 * @param {{ dh: string, n: number, pn: number }} header
 * @returns {Uint8Array}
 */
function buildHeaderAAD(header) {
  return utf8Encode(
    canonicalJson({
      v: PROTOCOL_VERSION,
      dh: header.dh,
      n: header.n,
      pn: header.pn,
    })
  );
}

/**
 * Encrypt plaintext bytes with AES-256-GCM and AAD.
 * @param {Uint8Array} mkBytes
 * @param {Uint8Array} plaintextBytes
 * @param {Uint8Array} aadBytes
 * @returns {Promise<{ iv: string, ct: string }>}
 */
async function aesGcmEncrypt(mkBytes, plaintextBytes, aadBytes) {
  const iv = randomBytes(12);
  const aesKey = await globalThis.crypto.subtle.importKey(
    'raw',
    mkBytes,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const ctBuf = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aadBytes },
    aesKey,
    plaintextBytes
  );
  return {
    iv: toB64Url(iv),
    ct: toB64Url(new Uint8Array(ctBuf)),
  };
}

/**
 * Decrypt ciphertext with AES-256-GCM and AAD.
 * @param {Uint8Array} mkBytes
 * @param {string} ivB64
 * @param {string} ctB64
 * @param {Uint8Array} aadBytes
 * @returns {Promise<Uint8Array>}
 */
async function aesGcmDecrypt(mkBytes, ivB64, ctB64, aadBytes) {
  const iv = fromB64Url(ivB64);
  if (iv.byteLength !== 12) {
    throw new Error('Invalid AES-GCM IV length');
  }
  const ct = fromB64Url(ctB64);
  const aesKey = await globalThis.crypto.subtle.importKey(
    'raw',
    mkBytes,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const ptBuf = await globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aadBytes },
    aesKey,
    ct
  );
  return new Uint8Array(ptBuf);
}

/**
 * Derive initial 64-byte root + responder-initial-chain material via HKDF-SHA256.
 * Mixes ECDH sharedSecret + pskBytes + both handshake public keys under domain salt "PAWN-DR-INIT-v1".
 * @param {Uint8Array} sharedSecret
 * @param {Uint8Array} pskBytes
 * @param {Uint8Array} pubInitRaw
 * @param {Uint8Array} pubRespRaw
 * @returns {Promise<{ initialRK: Uint8Array, initialRespCK: Uint8Array }>}
 */
async function deriveInitialSecrets(sharedSecret, pskBytes, pubInitRaw, pubRespRaw) {
  const psk = pskBytes instanceof Uint8Array ? pskBytes : new Uint8Array(0);
  const ikm = concatBytes(sharedSecret, psk);
  const info = concatBytes(INFO_INIT, pubInitRaw, pubRespRaw);
  try {
    const out = await hkdfDeriveBytes(ikm, SALT_INIT, info, 64);
    const initialRK = out.slice(0, 32);
    const initialRespCK = out.slice(32, 64);
    zeroize(out);
    return { initialRK, initialRespCK };
  } finally {
    zeroize(ikm);
  }
}

export class DoubleRatchet {
  /**
   * Internal constructor — use DoubleRatchet.createInitiator() or DoubleRatchet.createResponder().
   */
  constructor({ RK, CKs, CKr, DHs, DHsPubB64, DHr, DHrB64 }) {
    this.RK = RK;
    this.CKs = CKs;
    this.CKr = CKr;
    this.DHs = DHs;
    this.DHsPubB64 = DHsPubB64;
    this.DHr = DHr;
    this.DHrB64 = DHrB64;
    this.Ns = 0;
    this.Nr = 0;
    this.PN = 0;
    /** @type {Map<string, Uint8Array>} */
    this.mkSkipped = new Map();
    this.destroyed = false;
  }

  /**
   * Initialize DoubleRatchet for the Handshake Initiator (Alice).
   * Generates a brand-new DH ratchet keypair (distinct from handshake keypair) so there is no duplicate DH.
   * Also initializes CKr = initialRespCK so Responder can safely send first or simultaneously without glare.
   *
   * @param {{ sharedSecret: Uint8Array, pskBytes?: Uint8Array, pubInitRaw: Uint8Array, pubRespRaw: Uint8Array, remotePublicKey: CryptoKey }} params
   * @returns {Promise<DoubleRatchet>}
   */
  static async createInitiator({ sharedSecret, pskBytes, pubInitRaw, pubRespRaw, remotePublicKey }) {
    const { initialRK, initialRespCK } = await deriveInitialSecrets(
      sharedSecret,
      pskBytes,
      pubInitRaw,
      pubRespRaw
    );
    const DHs = await generateDHKeyPair();
    const DHsPubRaw = await exportPublicKeyRaw(DHs.publicKey);
    const DHsPubB64 = toB64Url(DHsPubRaw);
    const DHrB64 = toB64Url(pubRespRaw);

    const dhOut = await computeDH(DHs.privateKey, remotePublicKey);
    const { nextRK, nextCK } = await kdfRK(initialRK, dhOut);
    zeroize(initialRK);
    zeroize(dhOut);

    return new DoubleRatchet({
      RK: nextRK,
      CKs: nextCK,
      CKr: initialRespCK,
      DHs,
      DHsPubB64,
      DHr: remotePublicKey,
      DHrB64,
    });
  }

  /**
   * Initialize DoubleRatchet for the Handshake Responder (Bob).
   * Uses Responder's handshake keypair as initial DHs; initializes CKs = initialRespCK so Responder
   * can also speak first before receiving Initiator's first ratcheted message.
   *
   * @param {{ sharedSecret: Uint8Array, pskBytes?: Uint8Array, pubInitRaw: Uint8Array, pubRespRaw: Uint8Array, localKeyPair: CryptoKeyPair }} params
   * @returns {Promise<DoubleRatchet>}
   */
  static async createResponder({ sharedSecret, pskBytes, pubInitRaw, pubRespRaw, localKeyPair }) {
    const { initialRK, initialRespCK } = await deriveInitialSecrets(
      sharedSecret,
      pskBytes,
      pubInitRaw,
      pubRespRaw
    );
    const DHsPubB64 = toB64Url(pubRespRaw);

    return new DoubleRatchet({
      RK: initialRK,
      CKs: initialRespCK,
      CKr: null,
      DHs: localKeyPair,
      DHsPubB64,
      DHr: null,
      DHrB64: null,
    });
  }

  /**
   * Encrypt a structured plaintext object (e.g. { text, id, eph }) into an authenticated ratchet packet.
   * @param {object} plaintextObj
   * @returns {Promise<{ h: { dh: string, n: number, pn: number }, iv: string, ct: string }>}
   */
  async encrypt(plaintextObj) {
    if (this.destroyed) {
      throw new Error('DoubleRatchet has been destroyed');
    }
    if (!this.CKs) {
      throw new Error('Sending chain is not initialized');
    }

    const { mk, nextCK } = await kdfCK(this.CKs);
    const header = {
      dh: this.DHsPubB64,
      n: this.Ns,
      pn: this.PN,
    };
    const aad = buildHeaderAAD(header);
    const ptBytes = utf8Encode(JSON.stringify(plaintextObj));

    try {
      const { iv, ct } = await aesGcmEncrypt(mk, ptBytes, aad);
      zeroize(this.CKs);
      this.CKs = nextCK;
      this.Ns += 1;
      return { h: header, iv, ct };
    } catch (err) {
      zeroize(nextCK);
      throw err;
    } finally {
      zeroize(mk);
      zeroize(ptBytes);
    }
  }

  /**
   * Store skipped message keys into MKSKIPPED with bounded FIFO eviction and zeroization.
   * @param {Array<{ keyStr: string, mk: Uint8Array }>} entries
   */
  _commitSkippedKeys(entries) {
    for (const { keyStr, mk } of entries) {
      if (this.mkSkipped.has(keyStr)) {
        zeroize(mk);
        continue;
      }
      while (this.mkSkipped.size >= MAX_SKIPPED_KEYS) {
        const oldestKey = this.mkSkipped.keys().next().value;
        const oldestVal = this.mkSkipped.get(oldestKey);
        zeroize(oldestVal);
        this.mkSkipped.delete(oldestKey);
      }
      this.mkSkipped.set(keyStr, mk);
    }
  }

  /**
   * Decrypt and authenticate an incoming ratchet packet.
   * Guarantees zero state mutation if AES-GCM authentication or validation fails.
   *
   * @param {{ h: { dh: string, n: number, pn: number }, iv: string, ct: string }} packet
   * @returns {Promise<object>}
   */
  async decrypt(packet) {
    if (this.destroyed) {
      throw new Error('DoubleRatchet has been destroyed');
    }
    if (
      !packet ||
      typeof packet !== 'object' ||
      !packet.h ||
      typeof packet.h.dh !== 'string' ||
      !Number.isInteger(packet.h.n) ||
      packet.h.n < 0 ||
      !Number.isInteger(packet.h.pn) ||
      packet.h.pn < 0 ||
      typeof packet.iv !== 'string' ||
      typeof packet.ct !== 'string'
    ) {
      throw new Error('Malformed ratchet packet');
    }

    const { h, iv, ct } = packet;
    const aad = buildHeaderAAD(h);
    const skipKeyStr = `${h.dh}:${h.n}`;

    // 1. Try MKSKIPPED first (never delete on failed decrypt!)
    if (this.mkSkipped.has(skipKeyStr)) {
      const mk = this.mkSkipped.get(skipKeyStr);
      const ptBytes = await aesGcmDecrypt(mk, iv, ct, aad);
      // Authentication succeeded — consume and zeroize the skipped key
      this.mkSkipped.delete(skipKeyStr);
      zeroize(mk);
      try {
        return JSON.parse(utf8Decode(ptBytes));
      } finally {
        zeroize(ptBytes);
      }
    }

    // 2. Compute candidate state in local temporaries — DO NOT mutate `this` until AES-GCM succeeds
    /** @type {Array<{ keyStr: string, mk: Uint8Array }>} */
    const candidateSkipped = [];
    /** @type {Uint8Array[]} */
    const tempBuffers = [];

    const cleanupTemporaries = () => {
      for (const entry of candidateSkipped) {
        zeroize(entry.mk);
      }
      for (const buf of tempBuffers) {
        zeroize(buf);
      }
    };

    try {
      const needsDHRatchet = h.dh !== this.DHrB64;

      if (needsDHRatchet) {
        // Skip remaining keys on the previous receiving chain up to h.pn
        let totalSkipped = 0;
        if (this.CKr !== null) {
          if (h.pn < this.Nr) {
            throw new Error('Header pn is behind current receiving counter');
          }
          const prevSkipCount = h.pn - this.Nr;
          if (prevSkipCount > MAX_SKIP) {
            throw new Error(`MAX_SKIP exceeded (${prevSkipCount} > ${MAX_SKIP})`);
          }
          let prevCk = this.CKr;
          for (let i = this.Nr; i < h.pn; i++) {
            const step = await kdfCK(prevCk);
            if (prevCk !== this.CKr) {
              zeroize(prevCk);
            }
            candidateSkipped.push({ keyStr: `${this.DHrB64}:${i}`, mk: step.mk });
            prevCk = step.nextCK;
            totalSkipped += 1;
          }
          if (prevCk !== this.CKr) {
            zeroize(prevCk);
          }
        }

        if (h.n > MAX_SKIP || totalSkipped + h.n > MAX_SKIP) {
          throw new Error(`MAX_SKIP exceeded (${totalSkipped + h.n} > ${MAX_SKIP})`);
        }

        // Import peer's new DH public key and derive candidate receiving chain
        const newDHr = await importPublicKeyRaw(fromB64Url(h.dh));
        const dhRecv = await computeDH(this.DHs.privateKey, newDHr);
        tempBuffers.push(dhRecv);
        const { nextRK: rk1, nextCK: ckr1 } = await kdfRK(this.RK, dhRecv);
        tempBuffers.push(rk1, ckr1);

        // Advance candidate receiving chain to message h.n
        let curCk = ckr1;
        for (let i = 0; i < h.n; i++) {
          const step = await kdfCK(curCk);
          if (curCk !== ckr1) {
            zeroize(curCk);
          }
          candidateSkipped.push({ keyStr: `${h.dh}:${i}`, mk: step.mk });
          curCk = step.nextCK;
        }
        const targetStep = await kdfCK(curCk);
        if (curCk !== ckr1) {
          zeroize(curCk);
        }
        const targetMk = targetStep.mk;
        const finalCKr = targetStep.nextCK;
        tempBuffers.push(targetMk, finalCKr);

        // AUTHENTICATE & DECRYPT BEFORE ANY STATE MUTATION
        const ptBytes = await aesGcmDecrypt(targetMk, iv, ct, aad);

        // Authentication succeeded! Now perform the sending DH ratchet step and commit atomically
        const newDHs = await generateDHKeyPair();
        const newDHsPubRaw = await exportPublicKeyRaw(newDHs.publicKey);
        const newDHsPubB64 = toB64Url(newDHsPubRaw);
        const dhSend = await computeDH(newDHs.privateKey, newDHr);
        const { nextRK: rk2, nextCK: cks2 } = await kdfRK(rk1, dhSend);
        zeroize(dhSend);

        // Zeroize old state buffers and temporaries not kept
        zeroize(this.RK);
        zeroize(this.CKs);
        zeroize(this.CKr);
        zeroize(dhRecv);
        zeroize(rk1);
        zeroize(ckr1);
        zeroize(targetMk);

        // Commit new state to `this`
        this.PN = this.Ns;
        this.Ns = 0;
        this.Nr = h.n + 1;
        this.DHr = newDHr;
        this.DHrB64 = h.dh;
        this.DHs = newDHs;
        this.DHsPubB64 = newDHsPubB64;
        this.RK = rk2;
        this.CKr = finalCKr;
        this.CKs = cks2;
        this._commitSkippedKeys(candidateSkipped);

        try {
          return JSON.parse(utf8Decode(ptBytes));
        } finally {
          zeroize(ptBytes);
        }
      } else {
        // Same receiving chain
        if (this.CKr === null) {
          throw new Error('No receiving chain initialized');
        }
        if (h.n < this.Nr) {
          throw new Error('Message counter is behind current receiving counter (replay or consumed key)');
        }
        const skipCount = h.n - this.Nr;
        if (skipCount > MAX_SKIP) {
          throw new Error(`MAX_SKIP exceeded (${skipCount} > ${MAX_SKIP})`);
        }

        let curCk = this.CKr;
        for (let i = this.Nr; i < h.n; i++) {
          const step = await kdfCK(curCk);
          if (curCk !== this.CKr) {
            zeroize(curCk);
          }
          candidateSkipped.push({ keyStr: `${h.dh}:${i}`, mk: step.mk });
          curCk = step.nextCK;
        }
        const targetStep = await kdfCK(curCk);
        if (curCk !== this.CKr) {
          zeroize(curCk);
        }
        const targetMk = targetStep.mk;
        const finalCKr = targetStep.nextCK;
        tempBuffers.push(targetMk, finalCKr);

        // AUTHENTICATE & DECRYPT BEFORE ANY STATE MUTATION
        const ptBytes = await aesGcmDecrypt(targetMk, iv, ct, aad);

        // Authentication succeeded! Commit atomically
        zeroize(targetMk);
        zeroize(this.CKr);
        this.CKr = finalCKr;
        this.Nr = h.n + 1;
        this._commitSkippedKeys(candidateSkipped);

        try {
          return JSON.parse(utf8Decode(ptBytes));
        } finally {
          zeroize(ptBytes);
        }
      }
    } catch (err) {
      cleanupTemporaries();
      throw err;
    }
  }

  /**
   * Zeroize all sensitive cryptographic material in memory.
   */
  destroy() {
    this.destroyed = true;
    zeroize(this.RK);
    zeroize(this.CKs);
    zeroize(this.CKr);
    for (const mk of this.mkSkipped.values()) {
      zeroize(mk);
    }
    this.mkSkipped.clear();
    this.RK = null;
    this.CKs = null;
    this.CKr = null;
    this.DHs = null;
    this.DHr = null;
  }
}
