import { describe, it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { schnorr } from '@noble/curves/secp256k1.js';
import {
  DEFAULT_STUN_SERVERS,
  buildTurnUrls,
  buildIceConfig,
  generateTurnRestCredentials,
  resolveIceConfig,
  testTurnServer,
  redactLog,
  DEFAULT_NOSTR_RELAYS,
  NOSTR_EPHEMERAL_KIND,
  FALLBACK_DTLS_TAG,
  createSignedNostrEvent,
  verifyNostrEvent,
  NostrSignaling,
  OFFLINE_TOKEN_PREFIX,
  encodeOfflineToken,
  decodeOfflineToken,
  extractDtlsFingerprint,
  MAX_DC_MESSAGE_BYTES,
  WebRTCTransport,
  validateMessageId,
  validateEphSeconds,
  parseInviteHash,
  PawnSession,
} from '../src/net/index.js';
import { generateRoomSecret, randomBytes, toB64Url } from '../src/crypto/index.js';

const SAMPLE_OFFER_SDP = [
  'v=0',
  'o=- 4611731400430051336 2 IN IP4 127.0.0.1',
  's=-',
  't=0 0',
  'a=group:BUNDLE 0',
  'a=extmap-allow-mixed',
  'a=msid-semantic: WMS',
  'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
  'c=IN IP4 0.0.0.0',
  'a=ice-ufrag:abcd',
  'a=ice-pwd:abcdefghijklmnopqrstuvwx',
  'a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99',
  'a=setup:actpass',
  'a=mid:0',
  'a=sctp-port:5000',
  'a=candidate:1 1 udp 2122260223 192.168.1.10 54321 typ host',
  '',
].join('\r\n');

const SAMPLE_ANSWER_SDP = SAMPLE_OFFER_SDP
  .replace('a=setup:actpass', 'a=setup:active')
  .replace(
    'AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99',
    '11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00',
  );

// ---------------------------------------------------------------------------
// 1. ICE / STUN / TURN Configuration & Log Redaction
// ---------------------------------------------------------------------------

describe('ICE config & strict forceRelay', () => {
  it('returns Cloudflare + Google STUN defaults with iceCandidatePoolSize 2', () => {
    const cfg = buildIceConfig();
    expect(cfg.iceTransportPolicy).toBe('all');
    expect(cfg.iceCandidatePoolSize).toBe(2);
    expect(cfg.iceServers).toHaveLength(1);
    expect(cfg.iceServers[0].urls).toEqual(DEFAULT_STUN_SERVERS);
    expect(cfg.iceServers[0].urls.some((u) => u.includes('cloudflare'))).toBe(true);
    expect(cfg.iceServers[0].urls.some((u) => u.includes('google'))).toBe(true);
  });

  it('expands bare TURN host to UDP, TCP, and TURNS:443/TCP', () => {
    const urls = buildTurnUrls('turn.example.com');
    expect(urls).toEqual([
      'turn:turn.example.com:3478?transport=udp',
      'turn:turn.example.com:3478?transport=tcp',
      'turns:turn.example.com:443?transport=tcp',
    ]);
  });

  it('expands turn:host:port and turns:host:5349 properly', () => {
    expect(buildTurnUrls('turn:relay.myhost.org:3479')).toEqual([
      'turn:relay.myhost.org:3479?transport=udp',
      'turn:relay.myhost.org:3479?transport=tcp',
      'turns:relay.myhost.org:443?transport=tcp',
    ]);
    expect(buildTurnUrls('turns:relay.myhost.org:5349')).toEqual([
      'turns:relay.myhost.org:5349?transport=tcp',
      'turns:relay.myhost.org:443?transport=tcp',
    ]);
    expect(buildTurnUrls('turns:relay.myhost.org:443?transport=tcp')).toEqual([
      'turns:relay.myhost.org:443?transport=tcp',
    ]);
  });

  it('rejects disallowed schemes or malformed TURN URLs', () => {
    expect(buildTurnUrls('https://evil.com')).toEqual([]);
    expect(buildTurnUrls('javascript:alert(1)')).toEqual([]);
    expect(buildTurnUrls('stun:stun.l.google.com:19302')).toEqual([]);
    expect(buildTurnUrls('turn:user:pass@host.com')).toEqual([]);
  });

  it('throws strictly when forceRelay is true and no valid TURN server is configured', () => {
    expect(() => buildIceConfig({ forceRelay: true })).toThrow(/Force Relay/i);
    expect(() => buildIceConfig({ forceRelay: true, turnUrl: '' })).toThrow(/Force Relay/i);
    expect(() => buildIceConfig({ forceRelay: true, turnUrl: 'http://invalid' })).toThrow(/Force Relay/i);
  });

  it('omits ALL STUN servers and sets iceTransportPolicy=relay when forceRelay is true with valid TURN', () => {
    const cfg = buildIceConfig({
      forceRelay: true,
      turnUrl: 'turn.example.com',
      turnUser: 'alice',
      turnPass: 'secret123',
    });

    expect(cfg.iceTransportPolicy).toBe('relay');
    expect(cfg.iceCandidatePoolSize).toBe(2);
    expect(cfg.iceServers).toHaveLength(1);
    expect(cfg.iceServers[0].username).toBe('alice');
    expect(cfg.iceServers[0].credential).toBe('secret123');
    for (const s of cfg.iceServers) {
      for (const u of s.urls) {
        expect(u.startsWith('stun:')).toBe(false);
      }
    }
  });
});

describe('redactLog & zero console.log hygiene', () => {
  it('redacts IPv4, IPv6, and TURN credentials from log lines', () => {
    const raw =
      'ICE cand 192.168.1.42 and 203.0.113.9 ipv6 [2001:db8::1] fe80::1ff:fe23:4567:890a ' +
      'turn:bob:mySuperSecret@turn.example.com {"credential":"pw999","username":"bob"} turnPass=abc123';
    const clean = redactLog(raw);

    expect(clean).not.toContain('192.168.1.42');
    expect(clean).not.toContain('203.0.113.9');
    expect(clean).not.toContain('2001:db8::1');
    expect(clean).not.toContain('fe80::1ff:fe23:4567:890a');
    expect(clean).not.toContain('mySuperSecret');
    expect(clean).not.toContain('pw999');
    expect(clean).not.toContain('abc123');
    expect(clean).toContain('[IPv4]');
    expect(clean).toContain('[IPv6]');
    expect(clean).toContain('[REDACTED]');
  });

  it('contains zero console.log calls across src/net/', () => {
    const files = [
      'ice.js',
      'nostr-signaling.js',
      'offline-signaling.js',
      'webrtc.js',
      'session.js',
      'index.js',
    ];
    for (const f of files) {
      const src = readFileSync(join(process.cwd(), 'src/net', f), 'utf8');
      expect(src).not.toMatch(/\bconsole\.log\s*\(/);
    }
  });
});

// ---------------------------------------------------------------------------
// 2. Offline Signaling (`PAWN1:...`)
// ---------------------------------------------------------------------------

describe('Offline signaling tokens (PAWN1:...)', () => {
  it('roundtrips offer and answer tokens with SDP pruning and CRLF restoration', async () => {
    const offerToken = await encodeOfflineToken({
      type: 'offer',
      sdp: SAMPLE_OFFER_SDP,
      turn: { turnUrl: 'turn.example.com', turnUser: 'u1', turnPass: 'p1' },
    });
    expect(offerToken.startsWith(OFFLINE_TOKEN_PREFIX)).toBe(true);

    // Tolerates accidental whitespace/newlines from copy-paste
    const spaced = `  ${offerToken.slice(0, 20)}\n${offerToken.slice(20)}  `;
    const decoded = await decodeOfflineToken(spaced, { expectedType: 'offer' });
    expect(decoded.type).toBe('offer');
    expect(decoded.sdp).toContain('\r\n');
    expect(decoded.sdp).not.toContain('a=extmap-allow-mixed');
    expect(decoded.sdp).toContain('a=fingerprint:sha-256');
    expect(decoded.turn).toEqual({
      turnUrl: 'turn.example.com',
      turnUser: 'u1',
      turnPass: 'p1',
    });

    const answerToken = await encodeOfflineToken({ type: 'answer', sdp: SAMPLE_ANSWER_SDP });
    const decodedAns = await decodeOfflineToken(answerToken, { expectedType: 'answer' });
    expect(decodedAns.type).toBe('answer');
    expect(decodedAns.sdp).toContain('a=setup:active');
  });

  it('detects pasting own Offer into Answer field and vice versa', async () => {
    const offerToken = await encodeOfflineToken({ type: 'offer', sdp: SAMPLE_OFFER_SDP });
    const answerToken = await encodeOfflineToken({ type: 'answer', sdp: SAMPLE_ANSWER_SDP });

    await expect(decodeOfflineToken(offerToken, { expectedType: 'answer' })).rejects.toThrow(
      /OFERTA.*RESPUESTA/i,
    );
    await expect(decodeOfflineToken(answerToken, { expectedType: 'offer' })).rejects.toThrow(
      /RESPUESTA.*OFERTA/i,
    );
  });

  it('detects invalid prefix and truncated tokens clearly', async () => {
    await expect(decodeOfflineToken('INVALID:abc1234567890123456')).rejects.toThrow(/Prefijo/i);
    await expect(decodeOfflineToken('PAWN1:short')).rejects.toThrow(/truncado/i);
    await expect(decodeOfflineToken('PAWN1:aaaaaaaaaaaaaaaaaaaaaaaaaaaa')).rejects.toThrow(
      /truncado|corrupto/i,
    );
  });
});

// ---------------------------------------------------------------------------
// 3. Nostr NIP-01 Ephemeral Signaling & Verification
// ---------------------------------------------------------------------------

function createMockRelayHub() {
  const clients = new Set();

  class MockWebSocket {
    constructor(url) {
      this.url = url;
      this.readyState = 0; // CONNECTING
      this.onopen = null;
      this.onmessage = null;
      this.onerror = null;
      this.onclose = null;
      this.subId = null;
      this.filter = null;
      clients.add(this);

      queueMicrotask(() => {
        if (this.readyState !== 0) return;
        this.readyState = 1; // OPEN
        this.onopen?.({});
      });
    }

    send(raw) {
      const msg = JSON.parse(raw);
      if (msg[0] === 'REQ') {
        this.subId = msg[1];
        this.filter = msg[2];
      } else if (msg[0] === 'EVENT') {
        const ev = msg[1];
        const tagVal = ev.tags?.find((t) => t[0] === 't')?.[1];
        // Broadcast to all connected sockets matching #t filter
        for (const peer of clients) {
          if (peer.readyState !== 1 || !peer.filter) continue;
          const wantedTags = peer.filter['#t'] || [];
          if (wantedTags.includes(tagVal)) {
            peer.onmessage?.({ data: JSON.stringify(['EVENT', peer.subId, ev]) });
          }
        }
      }
    }

    close() {
      this.readyState = 3; // CLOSED
      clients.delete(this);
      this.onclose?.({});
    }
  }

  return { MockWebSocket, clients };
}

describe('Nostr NIP-01 signing, verification & signaling', () => {
  it('signs and verifies NIP-01 kind 25050 events and rejects tampering', async () => {
    const { secretKey } = schnorr.keygen();
    const ev = await createSignedNostrEvent({
      secretKey,
      kind: NOSTR_EPHEMERAL_KIND,
      tags: [['t', 'deadbeef']],
      content: '{"v":1}',
    });

    expect(ev.kind).toBe(25050);
    expect(ev.id).toMatch(/^[0-9a-f]{64}$/);
    expect(ev.sig).toMatch(/^[0-9a-f]{128}$/);
    expect(await verifyNostrEvent(ev)).toBe(true);

    // Tampered content fails
    expect(await verifyNostrEvent({ ...ev, content: '{"v":2}' })).toBe(false);
    // Tampered signature fails
    const badSig = (ev.sig[0] === 'a' ? 'b' : 'a') + ev.sig.slice(1);
    expect(await verifyNostrEvent({ ...ev, sig: badSig })).toBe(false);
  });

  it('encrypts payloads under blinded #t tag, deduplicates across relays, closes & reconnects', async () => {
    const hub = createMockRelayHub();
    const secret = await generateRoomSecret();
    const relays = ['wss://relay-a.test', 'wss://relay-b.test'];

    const receivedByGuest = [];
    const hostSig = new NostrSignaling({
      roomId: secret.roomId,
      pskBytes: secret.pskBytes,
      role: 'initiator',
      relays,
      WebSocketImpl: hub.MockWebSocket,
    });
    const guestSig = new NostrSignaling({
      roomId: secret.roomId,
      pskBytes: secret.pskBytes,
      role: 'responder',
      relays,
      WebSocketImpl: hub.MockWebSocket,
      onSignal: (msg) => receivedByGuest.push(msg),
    });

    await Promise.all([hostSig.connect(), guestSig.connect()]);
    expect(hub.clients.size).toBe(4); // 2 relays x 2 peers

    const sentEvent = await hostSig.send('offer', { type: 'offer', sdp: 'v=0\r\n' });
    // Blinded #t tag must NOT expose raw roomId
    expect(sentEvent.tags[0][1]).not.toContain(secret.roomId);
    // Ciphertext must NOT expose SDP plaintext
    expect(sentEvent.content).not.toContain('v=0');

    // Allow microtasks to settle
    await new Promise((r) => setTimeout(r, 20));
    // Even though 2 relays delivered the same event, guest deduplicates to 1
    expect(receivedByGuest).toHaveLength(1);
    expect(receivedByGuest[0].type).toBe('offer');
    expect(receivedByGuest[0].payload).toEqual({ type: 'offer', sdp: 'v=0\r\n' });

    // close() immediately disconnects all WebSockets
    hostSig.close();
    guestSig.close();
    expect(hub.clients.size).toBe(0);

    // reconnect() rotates ephemeral pubkey and re-opens relays
    const oldPubkey = hostSig._pubkeyHex;
    await hostSig.reconnect();
    expect(hostSig._pubkeyHex).not.toBe(oldPubkey);
    expect(hub.clients.size).toBe(2);

    hostSig.destroy();
    guestSig.destroy();
    expect(hub.clients.size).toBe(0);
  });

  it('exports default public Nostr relays', () => {
    expect(DEFAULT_NOSTR_RELAYS.length).toBeGreaterThanOrEqual(3);
    for (const r of DEFAULT_NOSTR_RELAYS) {
      expect(r.startsWith('wss://')).toBe(true);
    }
  });
});

// ---------------------------------------------------------------------------
// 4. WebRTC Transport Helpers & Mock PeerConnection Integration
// ---------------------------------------------------------------------------

function createMockPeerConnectionPair() {
  const pcs = [];

  class MockDataChannel {
    constructor(label) {
      this.label = label;
      this.readyState = 'connecting';
      this.onopen = null;
      this.onmessage = null;
      this.onclose = null;
      this.onerror = null;
      this._peer = null;
    }

    send(data) {
      if (this.readyState !== 'open') throw new Error('DC not open');
      if (this._peer && this._peer.readyState === 'open') {
        queueMicrotask(() => {
          this._peer?.onmessage?.({ data });
        });
      }
    }

    close() {
      this.readyState = 'closed';
      this.onclose?.({});
    }
  }

  class MockRTCPeerConnection {
    constructor(iceConfig) {
      this.iceConfig = iceConfig;
      this.localDescription = null;
      this.remoteDescription = null;
      this.signalingState = 'stable';
      this.iceGatheringState = 'complete';
      this.iceConnectionState = 'new';
      this.connectionState = 'new';
      this.ondatachannel = null;
      this.onicecandidate = null;
      this.onnegotiationneeded = null;
      this.oniceconnectionstatechange = null;
      this.onconnectionstatechange = null;
      this._listeners = new Map();
      this._dc = null;
      this._isOfferer = false;
      this._statsMap = new Map([
        ['tp1', { id: 'tp1', type: 'transport', selectedCandidatePairId: 'pair1' }],
        [
          'pair1',
          {
            id: 'pair1',
            type: 'candidate-pair',
            state: 'succeeded',
            nominated: true,
            localCandidateId: 'lc1',
            remoteCandidateId: 'rc1',
            currentRoundTripTime: 0.024,
          },
        ],
        ['lc1', { id: 'lc1', type: 'local-candidate', candidateType: 'srflx' }],
        ['rc1', { id: 'rc1', type: 'remote-candidate', candidateType: 'host' }],
      ]);
      pcs.push(this);
    }

    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, new Set());
      this._listeners.get(type).add(fn);
    }

    removeEventListener(type, fn) {
      this._listeners.get(type)?.delete(fn);
    }

    createDataChannel(label) {
      this._isOfferer = true;
      this._dc = new MockDataChannel(label);
      return this._dc;
    }

    async createOffer() {
      return { type: 'offer', sdp: SAMPLE_OFFER_SDP };
    }

    async createAnswer() {
      return { type: 'answer', sdp: SAMPLE_ANSWER_SDP };
    }

    async setLocalDescription(desc) {
      this.localDescription = desc || (await this.createOffer());
      this.signalingState = this.localDescription.type === 'offer' ? 'have-local-offer' : 'stable';
    }

    async setRemoteDescription(desc) {
      this.remoteDescription = desc;
      this.signalingState = desc.type === 'offer' ? 'have-remote-offer' : 'stable';

      // When answer is applied, link the two MockDataChannels and open both
      if (desc.type === 'answer' && pcs.length >= 2) {
        const peerPc = pcs.find((p) => p !== this);
        if (peerPc && this._dc) {
          const remoteDc = new MockDataChannel(this._dc.label);
          this._dc._peer = remoteDc;
          remoteDc._peer = this._dc;
          peerPc._dc = remoteDc;

          queueMicrotask(() => {
            peerPc.ondatachannel?.({ channel: remoteDc });
            this._dc.readyState = 'open';
            remoteDc.readyState = 'open';
            this.connectionState = 'connected';
            peerPc.connectionState = 'connected';
            this._dc.onopen?.({});
            remoteDc.onopen?.({});
          });
        }
      }
    }

    async addIceCandidate() {}

    restartIce() {}

    async getStats() {
      return this._statsMap;
    }

    close() {
      this.connectionState = 'closed';
      this._dc?.close();
    }
  }

  return { MockRTCPeerConnection, pcs };
}

describe('WebRTCTransport helpers & safety caps', () => {
  it('extracts DTLS SHA-256 fingerprint from SDP', () => {
    const fp = extractDtlsFingerprint(SAMPLE_OFFER_SDP);
    expect(fp).toBe(
      'AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99',
    );
    expect(extractDtlsFingerprint('v=0\r\n')).toBeNull();
  });

  it('reports p2p vs relay route and rttMs from getTransportStats()', async () => {
    const { MockRTCPeerConnection, pcs } = createMockPeerConnectionPair();
    const transport = new WebRTCTransport({
      iceConfig: buildIceConfig(),
      isInitiator: true,
      PeerConnectionImpl: MockRTCPeerConnection,
    });

    const p2pStats = await transport.getTransportStats();
    expect(p2pStats).toEqual({
      route: 'p2p',
      localType: 'srflx',
      remoteType: 'host',
      rttMs: 24,
    });

    // Switch local candidate to relay
    pcs[0]._statsMap.set('lc1', { id: 'lc1', type: 'local-candidate', candidateType: 'relay' });
    const relayStats = await transport.getTransportStats();
    expect(relayStats.route).toBe('relay');
    expect(relayStats.localType).toBe('relay');

    transport.close();
  });

  it('drops oversized DataChannel messages (> 64 KB) and answers PING with PONG', () => {
    const { MockRTCPeerConnection } = createMockPeerConnectionPair();
    const received = [];
    const logs = [];
    const transport = new WebRTCTransport({
      iceConfig: buildIceConfig(),
      isInitiator: true,
      PeerConnectionImpl: MockRTCPeerConnection,
      onMessage: (m) => received.push(m),
      onLog: (lvl, msg) => logs.push({ lvl, msg }),
    });

    const sentFrames = [];
    transport.dc.readyState = 'open';
    transport.dc.send = (s) => sentFrames.push(JSON.parse(s));

    // Oversized message must be dropped
    transport.dc.onmessage({ data: 'x'.repeat(MAX_DC_MESSAGE_BYTES + 10) });
    expect(received).toHaveLength(0);
    expect(logs.some((l) => l.msg.includes('65536'))).toBe(true);

    // PING receives PONG
    transport.dc.onmessage({ data: JSON.stringify({ t: 'PING', ts: 12345 }) });
    expect(sentFrames).toEqual([{ t: 'PONG', ts: 12345 }]);

    transport.close();
  });
});

// ---------------------------------------------------------------------------
// 5. Invite Hash Parsing, Validation & End-to-End PawnSession
// ---------------------------------------------------------------------------

describe('parseInviteHash & message validators', () => {
  it('parses valid invite hashes and full URLs', () => {
    const psk = toB64Url(randomBytes(32));
    expect(parseInviteHash(`#r=room_1234&k=${psk}`)).toEqual({
      roomId: 'room_1234',
      pskB64: psk,
    });
    expect(parseInviteHash(`https://pawn.example.com/app/#r=room_1234&k=${psk}`)).toEqual({
      roomId: 'room_1234',
      pskB64: psk,
    });
  });

  it('rejects malformed or unsafe invite hashes', () => {
    expect(parseInviteHash('')).toBeNull();
    expect(parseInviteHash('#r=abc&k=short')).toBeNull();
    expect(parseInviteHash('#r=<script>&k=aaaaaaaaaaaaaaaaaaaaaaaa')).toBeNull();
    expect(parseInviteHash('#foo=bar')).toBeNull();
  });

  it('validates msg.id and msg.eph strictly', () => {
    expect(validateMessageId('msg_123-ABC')).toBe(true);
    expect(validateMessageId('')).toBe(false);
    expect(validateMessageId('a'.repeat(65))).toBe(false);
    expect(validateMessageId('1" onclick="alert(1)')).toBe(false);

    expect(validateEphSeconds(0)).toBe(true);
    expect(validateEphSeconds(5)).toBe(true);
    expect(validateEphSeconds(30)).toBe(true);
    expect(validateEphSeconds(86400)).toBe(true);
    expect(validateEphSeconds(-1)).toBe(false);
    expect(validateEphSeconds(4)).toBe(false);
    expect(validateEphSeconds(86401)).toBe(false);
    expect(validateEphSeconds(10.5)).toBe(false);
    expect(validateEphSeconds('30')).toBe(false);
  });
});

describe('PawnSession end-to-end (Nostr 1-click + TURN propagation + DoubleRatchet + burn)', () => {
  it('connects host and guest, closes Nostr relays, propagates TURN, exchanges E2EE messages, and burns cleanly', async () => {
    const hub = createMockRelayHub();
    const { MockRTCPeerConnection } = createMockPeerConnectionPair();

    const host = new PawnSession({
      WebSocketImpl: hub.MockWebSocket,
      PeerConnectionImpl: MockRTCPeerConnection,
    });
    const guest = new PawnSession({
      WebSocketImpl: hub.MockWebSocket,
      PeerConnectionImpl: MockRTCPeerConnection,
    });

    // Host configures TURN with shareTurnWithPeer enabled
    host.setNetworkConfig({
      turnUrl: 'turn.example.com',
      turnUser: 'hostuser',
      turnPass: 'hostpass',
      shareTurnWithPeer: true,
      relays: ['wss://relay.test'],
    });
    guest.setNetworkConfig({
      relays: ['wss://relay.test'],
    });

    // Strict forceRelay without TURN throws immediately
    expect(() => guest.setNetworkConfig({ forceRelay: true })).toThrow(/Force Relay/i);

    let hostSecurity = null;
    let guestSecurity = null;
    const guestMessages = [];
    const hostAcks = [];
    const hostTyping = [];

    host.on('security', (s) => { hostSecurity = s; });
    guest.on('security', (s) => { guestSecurity = s; });
    guest.on('message', (m) => guestMessages.push(m));
    host.on('ack', (a) => hostAcks.push(a));
    host.on('typing', (t) => hostTyping.push(t));

    const room = await host.createRoom();
    const parsed = parseInviteHash(room.inviteHash);
    expect(parsed).toEqual({ roomId: room.roomId, pskB64: room.pskB64 });

    await guest.joinRoom(parsed);

    // Wait for signaling -> WebRTC DC open -> Commit-then-Reveal Handshake completion
    await vi.waitFor(() => {
      expect(hostSecurity).not.toBeNull();
      expect(guestSecurity).not.toBeNull();
    }, { timeout: 3000 });

    // Both peers derived the exact same SAS emojis & fingerprint
    expect(hostSecurity.fingerprint).toBe(guestSecurity.fingerprint);
    expect(hostSecurity.emojis).toEqual(guestSecurity.emojis);

    // Nostr WebSockets were immediately closed once DataChannel opened
    expect(hub.clients.size).toBe(0);

    // Guest received host's TURN config over the encrypted signaling channel
    expect(guest._netConfig.turnUrl).toBe('turn.example.com');
    expect(guest._netConfig.turnUser).toBe('hostuser');

    // Send E2EE message with ephemeral timer
    const sent = await host.sendMessage('Hola seguro 🔒', { ephSeconds: 30 });
    expect(validateMessageId(sent.id)).toBe(true);

    await vi.waitFor(() => {
      expect(guestMessages).toHaveLength(1);
    }, { timeout: 2000 });

    expect(guestMessages[0].text).toBe('Hola seguro 🔒');
    expect(guestMessages[0].id).toBe(sent.id);
    expect(guestMessages[0].eph).toBe(30);

    // ACK and typing indicators work
    guest.sendAck(sent.id);
    guest.sendTyping(true);

    await vi.waitFor(() => {
      expect(hostAcks).toEqual([{ id: sent.id }]);
      expect(hostTyping).toEqual([{ active: true }]);
    }, { timeout: 2000 });

    // Burn tears down and clears sensitive credentials
    const stages = [];
    host.on('stage', (s) => stages.push(s.stage));
    host.burn();
    guest.burn();

    expect(stages).toContain('burned');
    expect(host._netConfig.turnPass).toBe('');
    expect(host._ratchet).toBeNull();
  });

  it('ignores onnegotiationneeded before initial open and avoids null origin on file://', async () => {
    const { MockRTCPeerConnection } = createMockPeerConnectionPair();
    const signals = [];
    const transport = new WebRTCTransport({
      iceConfig: buildIceConfig(),
      isInitiator: true,
      PeerConnectionImpl: MockRTCPeerConnection,
      onSignal: (s) => signals.push(s),
    });

    // Firing negotiationneeded before DataChannel opens must not emit duplicate offer
    await transport.pc.onnegotiationneeded();
    expect(signals).toHaveLength(0);
    transport.close();

    // Simulate file:// window.location where origin is literal "null"
    const hub = createMockRelayHub();
    const origWindow = globalThis.window;
    try {
      globalThis.window = {
        location: { protocol: 'file:', origin: 'null', pathname: '/Users/alice/pawn.html' },
        addEventListener: () => {},
        removeEventListener: () => {},
      };
      const session = new PawnSession({
        WebSocketImpl: hub.MockWebSocket,
        PeerConnectionImpl: MockRTCPeerConnection,
      });
      session.setNetworkConfig({ relays: ['wss://relay.test'] });
      const room = await session.createRoom();
      expect(room.inviteUrl).toBe(room.inviteHash);
      expect(room.inviteUrl.startsWith('#r=')).toBe(true);
      expect(room.inviteUrl).not.toContain('null');
      session.burn();
    } finally {
      globalThis.window = origWindow;
    }
  });
});

// ---------------------------------------------------------------------------
// 6. Regression Tests: PC <-> Mobile & TURN Fixes
// ---------------------------------------------------------------------------

describe('TURN normalization, strict credentials & testTurnServer', () => {
  it('normalizes turn:// and turns://, splits multiline/semicolon lists, avoids turns:<IP>:443, and still rejects @', () => {
    expect(buildTurnUrls('turn://turn.example.com:3478')).toEqual([
      'turn:turn.example.com:3478?transport=udp',
      'turn:turn.example.com:3478?transport=tcp',
      'turns:turn.example.com:443?transport=tcp',
    ]);
    expect(buildTurnUrls('turns://turn.example.com:5349')).toEqual([
      'turns:turn.example.com:5349?transport=tcp',
      'turns:turn.example.com:443?transport=tcp',
    ]);
    // Raw IPv4 / IPv6 hosts must NOT auto-append turns:<IP>:443
    expect(buildTurnUrls('turn:203.0.113.10:3478')).toEqual([
      'turn:203.0.113.10:3478?transport=udp',
      'turn:203.0.113.10:3478?transport=tcp',
    ]);
    expect(buildTurnUrls('turns:203.0.113.10:5349')).toEqual([
      'turns:203.0.113.10:5349?transport=tcp',
    ]);
    expect(buildTurnUrls('turn:[2001:db8::1]:3478')).toEqual([
      'turn:[2001:db8::1]:3478?transport=udp',
      'turn:[2001:db8::1]:3478?transport=tcp',
    ]);
    // Multiline and semicolon delimiters
    expect(buildTurnUrls('turn:a.example.com:3478?transport=udp;\nturn:b.example.com:3478?transport=tcp')).toEqual([
      'turn:a.example.com:3478?transport=udp',
      'turn:b.example.com:3478?transport=tcp',
    ]);
    // Embedded credentials in URI remain rejected
    expect(buildTurnUrls('turn:user:pass@host.com')).toEqual([]);
  });

  it('throws on malformed TURN URL even when forceRelay is false, and enforces username + credential', () => {
    expect(() => buildIceConfig({ turnUrl: 'https://bad.example.com' })).toThrow(/no es válida/i);
    expect(() => buildIceConfig({ turnUrl: 'turn:user:pass@host.com' })).toThrow(/usuario:contraseña/i);
    expect(() => buildIceConfig({ turnUrl: 'turn:turn.example.com:3478' })).toThrow(/Usuario y Contraseña/i);
    expect(() => buildIceConfig({ turnUrl: 'turn:turn.example.com:3478', turnUser: 'alice' })).toThrow(
      /Usuario y Contraseña/i,
    );
    expect(() => buildIceConfig({ turnUrl: 'turn:turn.example.com:3478', turnPass: 'secret' })).toThrow(
      /Usuario y Contraseña/i,
    );
    const okCfg = buildIceConfig({
      turnUrl: 'turn:turn.example.com:3478',
      turnUser: 'alice',
      turnPass: 'secret',
    });
    expect(okCfg.iceServers).toHaveLength(2);
    expect(okCfg.iceServers[1].username).toBe('alice');
    expect(okCfg.iceServers[1].credential).toBe('secret');
  });

  it('testTurnServer resolves ok on relay candidate, reports 401 auth errors, and reports timeout', async () => {
    class RelaySuccessPC {
      constructor() {
        this.iceGatheringState = 'gathering';
        this.onicecandidate = null;
        this.onicecandidateerror = null;
        this.onicegatheringstatechange = null;
      }
      createDataChannel() {}
      async createOffer() { return { type: 'offer', sdp: SAMPLE_OFFER_SDP }; }
      async setLocalDescription() {
        queueMicrotask(() => {
          this.onicecandidate?.({
            candidate: {
              type: 'relay',
              protocol: 'udp',
              candidate: 'candidate:1 1 udp 16777215 198.51.100.1 40000 typ relay',
            },
          });
        });
      }
      close() {}
    }

    const okRes = await testTurnServer(
      { turnUrl: 'turn:turn.example.com:3478', turnUser: 'u', turnPass: 'p' },
      { PeerConnectionImpl: RelaySuccessPC, timeoutMs: 500 },
    );
    expect(okRes.ok).toBe(true);
    expect(okRes.relayCount).toBe(1);
    expect(okRes.protocols).toEqual(['udp']);

    class AuthErrorPC extends RelaySuccessPC {
      async setLocalDescription() {
        queueMicrotask(() => {
          this.onicecandidateerror?.({ errorCode: 401, errorText: 'Unauthorized', url: 'turn:turn.example.com:3478' });
          this.iceGatheringState = 'complete';
          this.onicegatheringstatechange?.();
        });
      }
    }

    const authRes = await testTurnServer(
      { turnUrl: 'turn:turn.example.com:3478', turnUser: 'u', turnPass: 'bad' },
      { PeerConnectionImpl: AuthErrorPC, timeoutMs: 500 },
    );
    expect(authRes.ok).toBe(false);
    expect(authRes.errorCode).toBe(401);
    expect(authRes.message).toMatch(/401/);

    class TimeoutPC extends RelaySuccessPC {
      async setLocalDescription() {}
    }

    const timeoutRes = await testTurnServer(
      { turnUrl: 'turn:turn.example.com:3478', turnUser: 'u', turnPass: 'p' },
      { PeerConnectionImpl: TimeoutPC, timeoutMs: 40 },
    );
    expect(timeoutRes.ok).toBe(false);
    expect(timeoutRes.errorCode).toBe('TIMEOUT');
  });
});

describe('NostrSignaling reliability & relay diagnostics', () => {
  it('excludes dead relay.damus.io and logs OK false, CLOSED, and NOTICE frames', async () => {
    expect(DEFAULT_NOSTR_RELAYS).not.toContain('wss://relay.damus.io');

    const logs = [];
    const secret = await generateRoomSecret();
    const { MockWebSocket, clients } = createMockRelayHub();
    const sig = new NostrSignaling({
      roomId: secret.roomId,
      pskBytes: secret.pskBytes,
      role: 'initiator',
      relays: ['wss://relay-a.test'],
      WebSocketImpl: MockWebSocket,
      onLog: (lvl, msg) => logs.push({ lvl, msg }),
    });

    await sig.connect();
    const [ws] = [...clients];
    ws.onmessage({ data: JSON.stringify(['OK', 'abc', false, 'rate-limited']) });
    ws.onmessage({ data: JSON.stringify(['CLOSED', 'sub1', 'restricted']) });
    ws.onmessage({ data: JSON.stringify(['NOTICE', 'maintenance soon']) });
    await new Promise((r) => setTimeout(r, 15));

    expect(logs.some((l) => l.lvl === 'warn' && l.msg.includes('rate-limited'))).toBe(true);
    expect(logs.some((l) => l.lvl === 'warn' && l.msg.includes('restricted'))).toBe(true);
    expect(logs.some((l) => l.lvl === 'info' && l.msg.includes('maintenance soon'))).toBe(true);
    sig.destroy();
  });
});

describe('WebRTCTransport race & error regressions', () => {
  it('invokes onOpen when responder ondatachannel delivers an already-open DataChannel', async () => {
    const { MockRTCPeerConnection } = createMockPeerConnectionPair();
    let openCalls = 0;
    const transport = new WebRTCTransport({
      iceConfig: buildIceConfig(),
      isInitiator: false,
      PeerConnectionImpl: MockRTCPeerConnection,
      onOpen: () => { openCalls += 1; },
    });

    const alreadyOpenDc = {
      label: 'pawn',
      readyState: 'open',
      onopen: null,
      onmessage: null,
      onclose: null,
      onerror: null,
      close() { this.readyState = 'closed'; },
    };
    transport.pc.ondatachannel({ channel: alreadyOpenDc });
    await new Promise((r) => queueMicrotask(r));
    await new Promise((r) => setTimeout(r, 10));

    expect(openCalls).toBe(1);
    expect(transport.hasOpenedOnce).toBe(true);
    transport.close();
  });

  it('batches local ICE candidates during offer creation, handles ice-batch, ignores duplicate answer, emits initial-failed & onIceError', async () => {
    const { MockRTCPeerConnection } = createMockPeerConnectionPair();
    const signals = [];
    const states = [];
    const iceErrors = [];
    const addedCandidates = [];

    const transport = new WebRTCTransport({
      iceConfig: buildIceConfig(),
      isInitiator: true,
      trickle: true,
      PeerConnectionImpl: MockRTCPeerConnection,
      onSignal: (s) => signals.push(s),
      onStateChange: (st) => states.push(st),
      onIceError: (e) => iceErrors.push(e),
    });

    transport.pc.addIceCandidate = async (c) => { addedCandidates.push(c); };

    // Simulate ICE candidates firing while createOffer() holds them
    await transport.createOffer();
    transport.pc.onicecandidate({ candidate: { candidate: 'c1', sdpMid: '0', sdpMLineIndex: 0 } });
    transport.pc.onicecandidate({ candidate: { candidate: 'c2', sdpMid: '0', sdpMLineIndex: 0 } });
    expect(signals).toHaveLength(0);

    transport.releaseLocalIce();
    expect(signals).toHaveLength(1);
    expect(signals[0].type).toBe('ice-batch');
    expect(signals[0].candidates).toHaveLength(2);

    // Handle remote ice-batch before remoteDescription -> queued, then flushed after answer
    await transport.handleSignal({
      type: 'ice-batch',
      candidates: [{ candidate: 'r1' }, { candidate: 'r2' }],
    });
    expect(addedCandidates).toHaveLength(0);

    await transport.handleSignal({ type: 'answer', sdp: SAMPLE_ANSWER_SDP });
    expect(addedCandidates).toEqual([{ candidate: 'r1' }, { candidate: 'r2' }]);

    // Duplicate answer in stable state must not throw
    await expect(
      transport.handleSignal({ type: 'answer', sdp: SAMPLE_ANSWER_SDP }),
    ).resolves.toBeUndefined();

    // ICE candidate error propagates to onIceError
    transport.pc.onicecandidateerror({
      errorCode: 401,
      errorText: 'Unauthorized',
      url: 'turn:relay.example.com:3478',
    });
    expect(iceErrors).toHaveLength(1);
    expect(iceErrors[0].errorCode).toBe(401);
    expect(iceErrors[0].isTurn).toBe(true);

    // Failure before hasOpenedOnce emits initial-failed and does NOT trigger restartIce
    const restartSpy = vi.spyOn(transport, 'restartIce');
    transport.pc.iceConnectionState = 'failed';
    transport.pc.oniceconnectionstatechange();
    expect(states).toContain('initial-failed');
    expect(restartSpy).not.toHaveBeenCalled();

    transport.close();
  });
});

describe('PawnSession race & bfcache regressions', () => {
  it('buffers early ICE candidates before offer arrives, retries offer on ready after cooldown, and preserves session on persisted pagehide', async () => {
    const hub = createMockRelayHub();
    const { MockRTCPeerConnection } = createMockPeerConnectionPair();

    const listeners = new Map();
    const origWindow = globalThis.window;
    try {
      globalThis.window = {
        location: { protocol: 'https:', origin: 'https://pawn.test', pathname: '/' },
        addEventListener: (ev, fn) => listeners.set(ev, fn),
        removeEventListener: (ev) => listeners.delete(ev),
      };

      const guest = new PawnSession({
        WebSocketImpl: hub.MockWebSocket,
        PeerConnectionImpl: MockRTCPeerConnection,
      });
      guest.setNetworkConfig({ relays: ['wss://relay.test'] });
      const secret = await generateRoomSecret();
      await guest.joinRoom({ roomId: secret.roomId, pskB64: secret.pskB64 });

      // Early ice-batch before offer must be buffered
      await guest._handleNostrSignal('ice-batch', {
        candidates: [{ candidate: 'early-1' }, { candidate: 'early-2' }],
      });
      expect(guest._transport).toBeNull();
      expect(guest._pendingRemoteIce).toHaveLength(2);

      // Persisted pagehide (mobile bfcache) must NOT burn the session
      const pagehideFn = listeners.get('pagehide');
      expect(typeof pagehideFn).toBe('function');
      pagehideFn({ persisted: true });
      expect(guest._burned).toBe(false);

      // Host retries offer on ready after cooldown
      const host = new PawnSession({
        WebSocketImpl: hub.MockWebSocket,
        PeerConnectionImpl: MockRTCPeerConnection,
      });
      host.setNetworkConfig({ relays: ['wss://relay.test'] });
      await host.createRoom();
      const sendSpy = vi.spyOn(host._signaling, 'send');

      await host._handleNostrSignal('ready', { v: 1 });
      expect(sendSpy.mock.calls.filter(([t]) => t === 'offer')).toHaveLength(1);

      // Simulate cooldown elapsed and retry ready arriving
      host._lastOfferSentAt = Date.now() - 3500;
      await host._handleNostrSignal('ready', { v: 1 });
      expect(sendSpy.mock.calls.filter(([t]) => t === 'offer')).toHaveLength(2);

      // Non-persisted pagehide burns cleanly
      pagehideFn({ persisted: false });
      expect(guest._burned).toBe(true);
      host.burn();
    } finally {
      globalThis.window = origWindow;
    }
  });
});

// ---------------------------------------------------------------------------
// 7. TURN Auth Secret (HMAC-SHA1) & Tier-3 Serverless Relay Fallback
// ---------------------------------------------------------------------------

function createBlockedPeerConnectionClass(instances = []) {
  return class BlockedRTCPeerConnection {
    constructor(iceConfig) {
      this.iceConfig = iceConfig;
      this.localDescription = null;
      this.remoteDescription = null;
      this.signalingState = 'stable';
      this.iceGatheringState = 'complete';
      this.iceConnectionState = 'new';
      this.connectionState = 'new';
      this.ondatachannel = null;
      this.onicecandidate = null;
      this.onicecandidateerror = null;
      this.onnegotiationneeded = null;
      this.oniceconnectionstatechange = null;
      this.onconnectionstatechange = null;
      instances.push(this);
    }
    addEventListener() {}
    removeEventListener() {}
    createDataChannel(label) {
      return {
        label,
        readyState: 'connecting',
        onopen: null,
        onmessage: null,
        onclose: null,
        onerror: null,
        close() { this.readyState = 'closed'; },
      };
    }
    async createOffer() { return { type: 'offer', sdp: SAMPLE_OFFER_SDP }; }
    async createAnswer() { return { type: 'answer', sdp: SAMPLE_ANSWER_SDP }; }
    async setLocalDescription(d) {
      this.localDescription = d || { type: 'offer', sdp: SAMPLE_OFFER_SDP };
      this.signalingState = this.localDescription.type === 'offer' ? 'have-local-offer' : 'stable';
    }
    async setRemoteDescription(d) {
      this.remoteDescription = d;
      this.signalingState = d.type === 'offer' ? 'have-remote-offer' : 'stable';
    }
    async addIceCandidate() {}
    restartIce() {}
    async getStats() { return new Map(); }
    close() { this.connectionState = 'closed'; }
  };
}

describe('TURN Auth Secret (coturn use-auth-secret) & resolveIceConfig', () => {
  it('generates HMAC-SHA1 REST credentials matching RFC/coturn format and resolves iceConfig', async () => {
    const creds = await generateTurnRestCredentials('my-super-secret', { label: 'pawn', ttlSeconds: 3600 });
    expect(creds.username).toMatch(/^\d+:pawn$/);
    expect(creds.credential.length).toBeGreaterThanOrEqual(24);
    expect(creds.expiresAt).toBeGreaterThan(Date.now());

    // Verify exact HMAC-SHA1 base64 match using node:crypto
    const { createHmac } = await import('node:crypto');
    const expected = createHmac('sha1', 'my-super-secret').update(creds.username).digest('base64');
    expect(creds.credential).toBe(expected);

    const cfg = await resolveIceConfig({
      turnUrl: 'turn:relay.example.com:3478',
      turnAuthMode: 'secret',
      turnSecret: 'my-super-secret',
    });
    expect(cfg.iceServers).toHaveLength(2);
    expect(cfg.iceServers[1].username).toMatch(/^\d+:pawn$/);
    expect(cfg.iceServers[1].credential).toBe(
      createHmac('sha1', 'my-super-secret').update(cfg.iceServers[1].username).digest('base64'),
    );

    await expect(
      resolveIceConfig({ turnUrl: 'turn:relay.example.com:3478', turnAuthMode: 'secret', turnSecret: '' }),
    ).rejects.toThrow(/Auth Secret/i);
  });
});

describe('Tier-3 Serverless Relay Fallback (VPN / 4G / 5G)', () => {
  it('auto-falls back when WebRTC hits initial-failed, completes E2EE handshake, exchanges messages, ACK, RTT, and burns cleanly', async () => {
    const hub = createMockRelayHub();
    const pcs = [];
    const BlockedPC = createBlockedPeerConnectionClass(pcs);

    const host = new PawnSession({ WebSocketImpl: hub.MockWebSocket, PeerConnectionImpl: BlockedPC });
    const guest = new PawnSession({ WebSocketImpl: hub.MockWebSocket, PeerConnectionImpl: BlockedPC });
    host.setNetworkConfig({ relays: ['wss://relay.test'] });
    guest.setNetworkConfig({ relays: ['wss://relay.test'] });

    let hostSec = null;
    let guestSec = null;
    let hostRoute = null;
    const guestMsgs = [];
    const hostMsgs = [];
    const hostAcks = [];
    host.on('security', (s) => { hostSec = s; });
    guest.on('security', (s) => { guestSec = s; });
    host.on('route', (r) => { hostRoute = r; });
    guest.on('message', (m) => guestMsgs.push(m));
    host.on('message', (m) => hostMsgs.push(m));
    host.on('ack', (a) => hostAcks.push(a));

    const room = await host.createRoom();
    await guest.joinRoom(parseInviteHash(room.inviteHash));

    await vi.waitFor(() => {
      expect(pcs.length).toBeGreaterThanOrEqual(2);
    }, { timeout: 2000 });

    // Simulate VPN / symmetric NAT blocking ICE on guest first (asymmetric failure)
    pcs[1].iceConnectionState = 'failed';
    pcs[1].oniceconnectionstatechange();

    await vi.waitFor(() => {
      expect(hostSec).not.toBeNull();
      expect(guestSec).not.toBeNull();
    }, { timeout: 3000 });

    expect(FALLBACK_DTLS_TAG).toBe('RELAY-E2EE-v1');
    expect(hostSec.fingerprint).toBe(guestSec.fingerprint);
    expect(hostSec.emojis).toEqual(guestSec.emojis);
    expect(hostRoute?.route).toBe('nostr-relay');

    // Exchange bidirectional Double Ratchet messages + ACK
    const sent = await host.sendMessage('Hola sobre VPN + 4G!', { ephSeconds: 30 });
    await vi.waitFor(() => expect(guestMsgs).toHaveLength(1), { timeout: 2000 });
    expect(guestMsgs[0].text).toBe('Hola sobre VPN + 4G!');
    guest.sendAck(sent.id);
    await vi.waitFor(() => expect(hostAcks).toEqual([{ id: sent.id }]), { timeout: 2000 });

    await guest.sendMessage('Respuesta segura ok', { ephSeconds: 0 });
    await vi.waitFor(() => expect(hostMsgs).toHaveLength(1), { timeout: 2000 });
    expect(hostMsgs[0].text).toBe('Respuesta segura ok');

    host.burn();
    guest.burn();
    expect(hub.clients.size).toBe(0);
  });

  it('auto-falls back on WebRTC blackhole timeout', async () => {
    const hub = createMockRelayHub();
    const BlockedPC = createBlockedPeerConnectionClass();

    const host = new PawnSession({
      WebSocketImpl: hub.MockWebSocket,
      PeerConnectionImpl: BlockedPC,
      webrtcFallbackTimeoutMs: 120,
    });
    const guest = new PawnSession({
      WebSocketImpl: hub.MockWebSocket,
      PeerConnectionImpl: BlockedPC,
      webrtcFallbackTimeoutMs: 120,
    });
    host.setNetworkConfig({ relays: ['wss://relay.test'] });
    guest.setNetworkConfig({ relays: ['wss://relay.test'] });

    let hostSec = null;
    let guestSec = null;
    host.on('security', (s) => { hostSec = s; });
    guest.on('security', (s) => { guestSec = s; });

    const room = await host.createRoom();
    await guest.joinRoom(parseInviteHash(room.inviteHash));

    await vi.waitFor(() => {
      expect(hostSec).not.toBeNull();
      expect(guestSec).not.toBeNull();
    }, { timeout: 3000 });

    expect(hostSec.fingerprint).toBe(guestSec.fingerprint);
    host.burn();
    guest.burn();
  });

  it('connects immediately via preferRelayFallback without creating any RTCPeerConnection', async () => {
    const hub = createMockRelayHub();
    const pcs = [];
    const BlockedPC = createBlockedPeerConnectionClass(pcs);

    const host = new PawnSession({ WebSocketImpl: hub.MockWebSocket, PeerConnectionImpl: BlockedPC });
    const guest = new PawnSession({ WebSocketImpl: hub.MockWebSocket, PeerConnectionImpl: BlockedPC });
    host.setNetworkConfig({ relays: ['wss://relay.test'], preferRelayFallback: true });
    guest.setNetworkConfig({ relays: ['wss://relay.test'], preferRelayFallback: true });

    let hostSec = null;
    let guestSec = null;
    host.on('security', (s) => { hostSec = s; });
    guest.on('security', (s) => { guestSec = s; });

    const room = await host.createRoom();
    await guest.joinRoom(parseInviteHash(room.inviteHash));

    await vi.waitFor(() => {
      expect(hostSec).not.toBeNull();
      expect(guestSec).not.toBeNull();
    }, { timeout: 3000 });

    expect(pcs).toHaveLength(0);
    expect(hostSec.fingerprint).toBe(guestSec.fingerprint);
    host.burn();
    guest.burn();
  });

  it('strictly refuses fallback when forceRelay is true and emits ICE_FAILED', async () => {
    const hub = createMockRelayHub();
    const pcs = [];
    const BlockedPC = createBlockedPeerConnectionClass(pcs);

    const host = new PawnSession({
      WebSocketImpl: hub.MockWebSocket,
      PeerConnectionImpl: BlockedPC,
      webrtcFallbackTimeoutMs: 80,
    });
    const guest = new PawnSession({
      WebSocketImpl: hub.MockWebSocket,
      PeerConnectionImpl: BlockedPC,
      webrtcFallbackTimeoutMs: 80,
    });
    host.setNetworkConfig({
      turnUrl: 'turn:relay.example.com:3478',
      turnUser: 'u',
      turnPass: 'p',
      forceRelay: true,
      relays: ['wss://relay.test'],
    });
    guest.setNetworkConfig({
      turnUrl: 'turn:relay.example.com:3478',
      turnUser: 'u',
      turnPass: 'p',
      forceRelay: true,
      relays: ['wss://relay.test'],
    });

    const hostErrors = [];
    host.on('error', (e) => hostErrors.push(e));

    const room = await host.createRoom();
    await guest.joinRoom(parseInviteHash(room.inviteHash));

    await vi.waitFor(() => expect(pcs.length).toBeGreaterThanOrEqual(1), { timeout: 2000 });
    pcs[0].iceConnectionState = 'failed';
    pcs[0].oniceconnectionstatechange();

    await vi.waitFor(() => {
      expect(hostErrors.some((e) => e.code === 'ICE_FAILED')).toBe(true);
    }, { timeout: 1500 });
    expect(host._isFallbackTransport).toBe(false);

    host.burn();
    guest.burn();
  });
});


