/**
 * Cryptographic utilities, bounded compression, room secret generation,
 * and authenticated signaling envelope (AES-256-GCM + HKDF-SHA256).
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

const ROOM_CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // 32 unambiguous chars

/**
 * Encode UTF-8 string to Uint8Array.
 * @param {string} str
 * @returns {Uint8Array}
 */
export function utf8Encode(str) {
  return textEncoder.encode(str);
}

/**
 * Decode UTF-8 Uint8Array to string.
 * @param {Uint8Array} u8
 * @returns {string}
 */
export function utf8Decode(u8) {
  return textDecoder.decode(u8);
}

/**
 * Concatenate multiple Uint8Arrays into a single Uint8Array.
 * @param {...Uint8Array} arrays
 * @returns {Uint8Array}
 */
export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) {
    total += a.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.byteLength;
  }
  return out;
}

/**
 * Encode bytes to unpadded Base64URL string.
 * Uses chunked conversion to avoid call-stack overflow on large buffers.
 * @param {Uint8Array | ArrayBuffer} input
 * @returns {string}
 */
export function toB64Url(input) {
  const u8 = input instanceof Uint8Array ? input : new Uint8Array(input);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < u8.length; i += chunkSize) {
    binary += String.fromCharCode(...u8.subarray(i, i + chunkSize));
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Decode Base64URL string to Uint8Array.
 * @param {string} str
 * @returns {Uint8Array}
 */
export function fromB64Url(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9\-_]*$/.test(str)) {
    throw new Error('Invalid base64url string');
  }
  const padLen = (4 - (str.length % 4)) % 4;
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Generate cryptographically secure random bytes.
 * @param {number} n
 * @returns {Uint8Array}
 */
export function randomBytes(n) {
  if (!Number.isInteger(n) || n < 0) {
    throw new RangeError('randomBytes length must be a non-negative integer');
  }
  const out = new Uint8Array(n);
  const maxChunk = 65536;
  for (let offset = 0; offset < n; offset += maxChunk) {
    const end = Math.min(offset + maxChunk, n);
    globalThis.crypto.getRandomValues(out.subarray(offset, end));
  }
  return out;
}

/**
 * Overwrite a typed array / byte buffer with zeros to reduce key residency in memory.
 * @param {Uint8Array | ArrayBufferView | null | undefined} u8
 */
export function zeroize(u8) {
  if (!u8) return;
  if (u8 instanceof Uint8Array) {
    u8.fill(0);
  } else if (ArrayBuffer.isView(u8)) {
    new Uint8Array(u8.buffer, u8.byteOffset, u8.byteLength).fill(0);
  }
}

/**
 * Compute SHA-256 digest.
 * @param {Uint8Array | ArrayBuffer | string} input
 * @returns {Promise<Uint8Array>}
 */
export async function sha256(input) {
  const bytes =
    typeof input === 'string'
      ? utf8Encode(input)
      : input instanceof Uint8Array
        ? input
        : new Uint8Array(input);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return new Uint8Array(digest);
}

/**
 * Constant-time equality comparison for two Uint8Arrays.
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
export function timingSafeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) {
    return false;
  }
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Convert Uint8Array to lowercase hex string.
 * @param {Uint8Array} u8
 * @returns {string}
 */
export function bytesToHex(u8) {
  let hex = '';
  for (let i = 0; i < u8.byteLength; i++) {
    hex += u8[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Deterministic canonical JSON serialization (recursively sorted object keys).
 * Used for AES-GCM Additional Authenticated Data (AAD).
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => (item === undefined ? 'null' : canonicalJson(item))).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  const parts = [];
  for (const k of keys) {
    const v = value[k];
    if (v === undefined) continue;
    parts.push(JSON.stringify(k) + ':' + canonicalJson(v));
  }
  return '{' + parts.join(',') + '}';
}

/**
 * HKDF-SHA256 raw byte derivation helper.
 * @param {Uint8Array} ikm
 * @param {Uint8Array} salt
 * @param {Uint8Array} info
 * @param {number} lengthBytes
 * @returns {Promise<Uint8Array>}
 */
export async function hkdfDeriveBytes(ikm, salt, info, lengthBytes) {
  const baseKey = await globalThis.crypto.subtle.importKey(
    'raw',
    ikm,
    'HKDF',
    false,
    ['deriveBits']
  );
  const bits = await globalThis.crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt,
      info,
    },
    baseKey,
    lengthBytes * 8
  );
  return new Uint8Array(bits);
}

/**
 * Compress a UTF-8 string using deflate-raw via CompressionStream.
 * @param {string} str
 * @returns {Promise<Uint8Array>}
 */
export async function compressBounded(str) {
  if (typeof str !== 'string') {
    throw new TypeError('compressBounded expects a string');
  }
  const input = utf8Encode(str);
  const cs = new CompressionStream('deflate-raw');
  const writer = cs.writable.getWriter();
  const writePromise = writer.write(input).then(() => writer.close());

  const reader = cs.readable.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  await writePromise;

  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

/**
 * Decompress deflate-raw bytes with a strict hard cap against decompression bombs.
 * @param {Uint8Array} u8
 * @param {number} [maxBytes=65536]
 * @returns {Promise<string>}
 */
export async function decompressBounded(u8, maxBytes = 65536) {
  if (!(u8 instanceof Uint8Array)) {
    throw new TypeError('decompressBounded expects a Uint8Array');
  }
  if (!Number.isInteger(maxBytes) || maxBytes <= 0) {
    throw new RangeError('maxBytes must be a positive integer');
  }

  const ds = new DecompressionStream('deflate-raw');
  const writer = ds.writable.getWriter();
  // Swallow writer errors if reader aborts early due to size cap or corrupt stream
  const writePromise = writer
    .write(u8)
    .then(() => writer.close())
    .catch(() => {});

  const reader = ds.readable.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel('Decompression limit exceeded').catch(() => {});
        throw new Error(`Decompressed payload exceeds maximum allowed size (${maxBytes} bytes)`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
    await writePromise;
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return utf8Decode(out);
}

/**
 * Derive a blinded SHA-256 hex topic tag from a roomId so relays cannot correlate room IDs.
 * @param {string} roomId
 * @returns {Promise<string>}
 */
export async function deriveTopicTag(roomId) {
  if (typeof roomId !== 'string' || roomId.length === 0) {
    throw new Error('roomId must be a non-empty string');
  }
  const digest = await sha256(concatBytes(utf8Encode('PAWN-TOPIC-v1:'), utf8Encode(roomId)));
  return bytesToHex(digest);
}

/**
 * Generate a fresh room secret: roomId, human-readable roomCode (XXX-XXX),
 * 256-bit PSK (bytes + b64url), and blinded Nostr topicTag.
 * @returns {Promise<{ roomId: string, roomCode: string, pskBytes: Uint8Array, pskB64: string, topicTag: string }>}
 */
export async function generateRoomSecret() {
  const pskBytes = randomBytes(32);
  const pskB64 = toB64Url(pskBytes);
  const roomIdBytes = randomBytes(12); // 96 bits -> 16 b64url chars
  const roomId = toB64Url(roomIdBytes);

  // Derive deterministic human-friendly 6-char roomCode (XXX-XXX) from roomId
  const codeDigest = await sha256(concatBytes(utf8Encode('PAWN-CODE-v1:'), utf8Encode(roomId)));
  let codeChars = '';
  for (let i = 0; i < 6; i++) {
    codeChars += ROOM_CODE_ALPHABET[codeDigest[i] & 31];
  }
  const roomCode = `${codeChars.slice(0, 3)}-${codeChars.slice(3, 6)}`;
  const topicTag = await deriveTopicTag(roomId);

  return { roomId, roomCode, pskBytes, pskB64, topicTag };
}

/**
 * Derive a non-extractable AES-256-GCM signaling key from the room PSK via HKDF-SHA256.
 * @param {Uint8Array} pskBytes
 * @returns {Promise<CryptoKey>}
 */
export async function deriveSignalingKey(pskBytes) {
  if (!(pskBytes instanceof Uint8Array) || pskBytes.byteLength < 16) {
    throw new Error('pskBytes must be a Uint8Array of at least 16 bytes');
  }
  const baseKey = await globalThis.crypto.subtle.importKey(
    'raw',
    pskBytes,
    'HKDF',
    false,
    ['deriveKey']
  );
  return globalThis.crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: utf8Encode('PAWN-SIG-SALT-v1'),
      info: utf8Encode('PAWN-SIG-v1'),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypt a signaling payload with AES-256-GCM, random 96-bit IV, and canonical JSON AAD.
 * @param {CryptoKey} sigKey
 * @param {object} payloadObj
 * @param {object} [aadObj]
 * @returns {Promise<{ iv: string, ct: string }>}
 */
export async function encryptSignal(sigKey, payloadObj, aadObj = {}) {
  const iv = randomBytes(12);
  const aad = utf8Encode(canonicalJson(aadObj ?? {}));
  const pt = utf8Encode(JSON.stringify(payloadObj));
  try {
    const ctBuf = await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      sigKey,
      pt
    );
    return {
      iv: toB64Url(iv),
      ct: toB64Url(new Uint8Array(ctBuf)),
    };
  } finally {
    zeroize(pt);
  }
}

/**
 * Decrypt and authenticate a signaling envelope with AES-256-GCM and canonical JSON AAD.
 * @param {CryptoKey} sigKey
 * @param {{ iv: string, ct: string }} envelope
 * @param {object} [aadObj]
 * @returns {Promise<object>}
 */
export async function decryptSignal(sigKey, envelope, aadObj = {}) {
  if (!envelope || typeof envelope.iv !== 'string' || typeof envelope.ct !== 'string') {
    throw new Error('Invalid signaling envelope');
  }
  const iv = fromB64Url(envelope.iv);
  if (iv.byteLength !== 12) {
    throw new Error('Invalid signaling IV length');
  }
  const ct = fromB64Url(envelope.ct);
  const aad = utf8Encode(canonicalJson(aadObj ?? {}));

  const ptBuf = await globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    sigKey,
    ct
  );
  const pt = new Uint8Array(ptBuf);
  try {
    return JSON.parse(utf8Decode(pt));
  } finally {
    zeroize(pt);
  }
}
