/**
 * 100% zero-network 2-step offline offer/answer token encoder & decoder (`PAWN1:...`).
 * Uses SDP line pruning + bounded deflate-raw compression (64KB cap) + base64url.
 * Clearly detects common user mistakes (wrong prefix, truncated token, pasting own offer as answer).
 */

import {
  toB64Url,
  fromB64Url,
  compressBounded,
  decompressBounded,
} from '../crypto/index.js';

export const OFFLINE_TOKEN_PREFIX = 'PAWN1:';
export const MAX_OFFLINE_DECOMPRESSED_BYTES = 65536;

// Safe-to-prune non-essential SDP lines for DataChannel-only sessions
const PRUNABLE_SDP_PREFIXES = [
  'a=extmap-allow-mixed',
  'a=rtcp-mux',
];

/**
 * Prune non-essential lines from a WebRTC SDP string and normalize line endings to `\n`.
 * Preserves all ICE, DTLS fingerprint, SCTP, setup, mid, and candidate lines.
 * @param {string} sdp
 * @returns {string}
 */
export function pruneSdp(sdp) {
  if (typeof sdp !== 'string' || !sdp.trim()) {
    throw new Error('SDP vacío o inválido.');
  }
  const lines = sdp.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  const kept = [];
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    if (PRUNABLE_SDP_PREFIXES.some((prefix) => line === prefix || line.startsWith(prefix + ':'))) {
      continue;
    }
    kept.push(line);
  }
  return kept.join('\n');
}

/**
 * Restore canonical `\r\n` SDP line endings required by RTCSessionDescription.
 * @param {string} prunedSdp
 * @returns {string}
 */
export function restoreSdp(prunedSdp) {
  if (typeof prunedSdp !== 'string' || !prunedSdp.trim()) {
    throw new Error('SDP restaurado vacío o inválido.');
  }
  const normalized = prunedSdp.replace(/\r\n/g, '\n').replace(/\r/g, '\n').trim();
  return normalized.replace(/\n/g, '\r\n') + '\r\n';
}

/**
 * Encode an offline WebRTC offer or answer into a compact `PAWN1:...` token.
 *
 * @param {object} params
 * @param {'offer' | 'answer'} params.type
 * @param {string} params.sdp
 * @param {string} [params.pskB64]
 * @param {{ turnUrl: string, turnUser?: string, turnPass?: string }} [params.turn]
 * @returns {Promise<string>}
 */
export async function encodeOfflineToken({ type, sdp, pskB64, turn }) {
  if (type !== 'offer' && type !== 'answer') {
    throw new Error(`Tipo de token offline inválido: ${String(type)}`);
  }
  const pruned = pruneSdp(sdp);
  const payload = {
    v: 1,
    t: type === 'offer' ? 'o' : 'a',
    s: pruned,
  };
  if (typeof pskB64 === 'string' && pskB64.length > 0) {
    payload.k = pskB64;
  }
  if (turn && typeof turn.turnUrl === 'string' && turn.turnUrl.trim()) {
    payload.turn = {
      u: turn.turnUrl.trim(),
      ...(turn.turnUser ? { n: turn.turnUser } : {}),
      ...(turn.turnPass ? { p: turn.turnPass } : {}),
    };
  }

  const json = JSON.stringify(payload);
  const compressed = await compressBounded(json);
  return OFFLINE_TOKEN_PREFIX + toB64Url(compressed);
}

/**
 * Decode and validate a `PAWN1:...` offline token.
 *
 * @param {string} token
 * @param {object} [options]
 * @param {'offer' | 'answer'} [options.expectedType]
 * @returns {Promise<{ type: 'offer' | 'answer', sdp: string, pskB64?: string, turn?: { turnUrl: string, turnUser: string, turnPass: string } }>}
 */
export async function decodeOfflineToken(token, { expectedType } = {}) {
  if (typeof token !== 'string') {
    throw new Error('Token inválido: se esperaba una cadena de texto.');
  }

  // Strip surrounding whitespace and any accidental line breaks from copy-paste
  const cleaned = token.replace(/\s+/g, '');
  if (!cleaned) {
    throw new Error('Token vacío. Pega el código completo que empieza por PAWN1:.');
  }

  if (!cleaned.startsWith(OFFLINE_TOKEN_PREFIX)) {
    throw new Error(
      `Prefijo de token inválido. El código debe empezar por "${OFFLINE_TOKEN_PREFIX}".`,
    );
  }

  const b64Part = cleaned.slice(OFFLINE_TOKEN_PREFIX.length);
  if (b64Part.length < 16) {
    throw new Error('Token truncado o incompleto. Copia el código entero e inténtalo de nuevo.');
  }

  let bytes;
  try {
    bytes = fromB64Url(b64Part);
  } catch {
    throw new Error('Token corrupto o con caracteres inválidos (error Base64URL).');
  }

  let jsonStr;
  try {
    jsonStr = await decompressBounded(bytes, MAX_OFFLINE_DECOMPRESSED_BYTES);
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    if (/limit|max|exceed|size|bomb/i.test(msg)) {
      throw new Error('Token rechazado: excede el límite máximo seguro de descompresión (64 KB).');
    }
    throw new Error('Token truncado o corrupto: no se pudo descomprimir el código.');
  }

  let parsed;
  try {
    parsed = JSON.parse(jsonStr);
  } catch {
    throw new Error('Token corrupto: el contenido descomprimido no es JSON válido.');
  }

  if (!parsed || typeof parsed !== 'object' || parsed.v !== 1) {
    throw new Error('Versión de token no soportada o formato inválido.');
  }

  const type = parsed.t === 'o' ? 'offer' : parsed.t === 'a' ? 'answer' : null;
  if (!type) {
    throw new Error('Token inválido: tipo de señalización desconocido.');
  }

  if (expectedType && type !== expectedType) {
    if (expectedType === 'answer' && type === 'offer') {
      throw new Error(
        'Has pegado una OFERTA en el campo de RESPUESTA. Pega el código de respuesta que te envió tu contacto.',
      );
    }
    if (expectedType === 'offer' && type === 'answer') {
      throw new Error(
        'Has pegado una RESPUESTA en el campo de OFERTA. Pega el código de oferta inicial del creador de la sala.',
      );
    }
    throw new Error(`Tipo de token incorrecto: se esperaba "${expectedType}", se recibió "${type}".`);
  }

  if (typeof parsed.s !== 'string' || !parsed.s.includes('v=0') || !parsed.s.includes('a=fingerprint:')) {
    throw new Error('Token inválido: SDP incompleto o sin huella DTLS.');
  }

  const result = {
    type,
    sdp: restoreSdp(parsed.s),
  };

  if (typeof parsed.k === 'string' && parsed.k.length > 0) {
    result.pskB64 = parsed.k;
  }

  if (parsed.turn && typeof parsed.turn === 'object' && typeof parsed.turn.u === 'string') {
    result.turn = {
      turnUrl: parsed.turn.u,
      turnUser: typeof parsed.turn.n === 'string' ? parsed.turn.n : '',
      turnPass: typeof parsed.turn.p === 'string' ? parsed.turn.p : '',
    };
  }

  return result;
}
