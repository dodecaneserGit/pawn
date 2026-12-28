/**
 * Public entry point for PAWN networking, signaling, and session orchestration.
 */

export {
  DEFAULT_STUN_SERVERS,
  buildTurnUrls,
  buildIceConfig,
  generateTurnRestCredentials,
  resolveIceConfig,
  testTurnServer,
  redactLog,
} from './ice.js';

export {
  DEFAULT_NOSTR_RELAYS,
  NOSTR_EPHEMERAL_KIND,
  computeNostrEventId,
  createSignedNostrEvent,
  verifyNostrEvent,
  NostrSignaling,
} from './nostr-signaling.js';

export {
  FALLBACK_DTLS_TAG,
  FALLBACK_PING_INTERVAL_MS,
  NostrFallbackTransport,
} from './nostr-transport.js';

export {
  OFFLINE_TOKEN_PREFIX,
  MAX_OFFLINE_DECOMPRESSED_BYTES,
  pruneSdp,
  restoreSdp,
  encodeOfflineToken,
  decodeOfflineToken,
} from './offline-signaling.js';

export {
  MAX_DC_MESSAGE_BYTES,
  HEARTBEAT_INTERVAL_MS,
  HEARTBEAT_TIMEOUT_MS,
  OFFLINE_ICE_GATHER_TIMEOUT_MS,
  extractDtlsFingerprint,
  WebRTCTransport,
} from './webrtc.js';

export {
  MSG_ID_REGEX,
  validateMessageId,
  validateEphSeconds,
  parseInviteHash,
  PawnSession,
} from './session.js';
