import { describe, it, expect } from 'vitest';
import {
  toB64Url,
  fromB64Url,
  randomBytes,
  zeroize,
  sha256,
  timingSafeEqual,
  compressBounded,
  decompressBounded,
  generateRoomSecret,
  deriveTopicTag,
  deriveSignalingKey,
  encryptSignal,
  decryptSignal,
  HandshakeSession,
  SAS_DICTIONARY,
  DoubleRatchet,
  MAX_SKIP,
  MAX_SKIPPED_KEYS,
} from '../src/crypto/index.js';

async function runHandshake({
  pskBytes = randomBytes(32),
  dtlsInit = 'AA:BB:CC:DD:EE:FF:00:11',
  dtlsResp = '11:22:33:44:55:66:77:88',
} = {}) {
  const aliceHs = new HandshakeSession({
    isInitiator: true,
    pskBytes,
    localDtlsFp: dtlsInit,
    remoteDtlsFp: dtlsResp,
  });
  const bobHs = new HandshakeSession({
    isInitiator: false,
    pskBytes,
    localDtlsFp: dtlsResp,
    remoteDtlsFp: dtlsInit,
  });

  const commitMsg = await aliceHs.start();
  const bobStep1 = await bobHs.handleMessage(commitMsg);
  const aliceStep2 = await aliceHs.handleMessage(bobStep1.reply);
  const bobStep2 = await bobHs.handleMessage(aliceStep2.reply);

  return {
    aliceHs,
    bobHs,
    aliceSas: aliceStep2.sas,
    bobSas: bobStep2.sas,
    alice: aliceStep2.ratchet,
    bob: bobStep2.ratchet,
    commitMsg,
    keyMsg: bobStep1.reply,
    revealMsg: aliceStep2.reply,
  };
}

describe('Crypto Utils', () => {
  it('encodes and decodes base64url cleanly including large buffers', () => {
    const empty = new Uint8Array(0);
    expect(toB64Url(empty)).toBe('');
    expect(fromB64Url('')).toEqual(empty);

    const sample = randomBytes(257);
    const encoded = toB64Url(sample);
    expect(encoded).not.toMatch(/[+/=]/);
    expect(fromB64Url(encoded)).toEqual(sample);

    const large = randomBytes(100_000);
    expect(fromB64Url(toB64Url(large))).toEqual(large);

    expect(() => fromB64Url('invalid+char/here=')).toThrow();
  });

  it('zeroizes buffers and performs constant-time equality checks', () => {
    const a = new Uint8Array([1, 2, 3, 4]);
    const b = new Uint8Array([1, 2, 3, 4]);
    const c = new Uint8Array([1, 2, 3, 5]);
    const d = new Uint8Array([1, 2, 3]);

    expect(timingSafeEqual(a, b)).toBe(true);
    expect(timingSafeEqual(a, c)).toBe(false);
    expect(timingSafeEqual(a, d)).toBe(false);
    expect(timingSafeEqual(a, null)).toBe(false);

    zeroize(a);
    expect(a).toEqual(new Uint8Array([0, 0, 0, 0]));
    expect(() => zeroize(null)).not.toThrow();
  });

  it('computes SHA-256 digests consistently', async () => {
    const d1 = await sha256('pawn');
    const d2 = await sha256(new TextEncoder().encode('pawn'));
    expect(d1.byteLength).toBe(32);
    expect(timingSafeEqual(d1, d2)).toBe(true);
  });

  it('compresses and decompresses bounded payloads and blocks deflate bombs', async () => {
    const text = JSON.stringify({ type: 'offer', sdp: 'v=0\r\n' + 'a=candidate:1 1 udp 2122260223 192.0.2.1 54321 typ host\r\n'.repeat(20) });
    const compressed = await compressBounded(text);
    expect(compressed.byteLength).toBeLessThan(text.length);

    const restored = await decompressBounded(compressed, 65536);
    expect(restored).toBe(text);

    // Deflate bomb: 256 KB of repeated 'A' compresses to < 1 KB, must reject at 64 KB cap
    const bombPlaintext = 'A'.repeat(256 * 1024);
    const bombCompressed = await compressBounded(bombPlaintext);
    expect(bombCompressed.byteLength).toBeLessThan(2048);

    await expect(decompressBounded(bombCompressed, 65536)).rejects.toThrow(/exceeds maximum/i);
  });

  it('generates room secrets with blinded topicTag and formatted roomCode', async () => {
    const secret = await generateRoomSecret();
    expect(secret.pskBytes).toBeInstanceOf(Uint8Array);
    expect(secret.pskBytes.byteLength).toBe(32);
    expect(fromB64Url(secret.pskB64)).toEqual(secret.pskBytes);
    expect(secret.roomCode).toMatch(/^[A-Z2-9]{3}-[A-Z2-9]{3}$/);
    expect(secret.topicTag).toMatch(/^[0-9a-f]{64}$/);
    expect(secret.topicTag).not.toContain(secret.roomId);

    const recomputedTag = await deriveTopicTag(secret.roomId);
    expect(recomputedTag).toBe(secret.topicTag);
  });
});

describe('Authenticated Signaling Envelope (AEAD)', () => {
  it('derives non-extractable AES-256-GCM key and encrypts/decrypts with canonical AAD', async () => {
    const psk = randomBytes(32);
    const sigKey = await deriveSignalingKey(psk);
    expect(sigKey.extractable).toBe(false);
    expect(sigKey.algorithm.name).toBe('AES-GCM');

    const payload = { type: 'offer', sdp: 'v=0\r\n...' };
    const env1 = await encryptSignal(sigKey, payload, { roomId: 'r1', role: 'host', type: 'offer' });
    const env2 = await encryptSignal(sigKey, payload, { roomId: 'r1', role: 'host', type: 'offer' });

    // Random 96-bit IVs ensure distinct ciphertexts
    expect(env1.iv).not.toBe(env2.iv);
    expect(env1.ct).not.toBe(env2.ct);

    // Canonical AAD: different property insertion order still decrypts
    const dec = await decryptSignal(sigKey, env1, { type: 'offer', roomId: 'r1', role: 'host' });
    expect(dec).toEqual(payload);

    // Wrong AAD must reject
    await expect(
      decryptSignal(sigKey, env1, { roomId: 'r1', role: 'guest', type: 'offer' })
    ).rejects.toThrow();

    // Tampered ciphertext must reject
    const ctBytes = fromB64Url(env1.ct);
    ctBytes[0] ^= 0xff;
    await expect(
      decryptSignal(sigKey, { iv: env1.iv, ct: toB64Url(ctBytes) }, { roomId: 'r1', role: 'host', type: 'offer' })
    ).rejects.toThrow();

    // Wrong PSK must reject
    const wrongKey = await deriveSignalingKey(randomBytes(32));
    await expect(
      decryptSignal(wrongKey, env1, { roomId: 'r1', role: 'host', type: 'offer' })
    ).rejects.toThrow();
  });
});

describe('Commit-then-Reveal Handshake (HandshakeSession)', () => {
  it('has a 64-emoji unambiguous Spanish SAS dictionary', () => {
    expect(SAS_DICTIONARY.length).toBe(64);
    const uniqueEmojis = new Set(SAS_DICTIONARY.map((e) => e.emoji));
    const uniqueLabels = new Set(SAS_DICTIONARY.map((e) => e.label));
    expect(uniqueEmojis.size).toBe(64);
    expect(uniqueLabels.size).toBe(64);
  });

  it('completes COMMIT -> KEY -> REVEAL with matching SAS, fingerprint, and non-extractable keys', async () => {
    const { aliceSas, bobSas, alice, bob, commitMsg, keyMsg, revealMsg } = await runHandshake();

    expect(commitMsg.t).toBe('COMMIT');
    expect(keyMsg.t).toBe('KEY');
    expect(revealMsg.t).toBe('REVEAL');

    expect(aliceSas.emojis).toHaveLength(6);
    expect(aliceSas.emojis).toEqual(bobSas.emojis);
    expect(aliceSas.fingerprint).toBe(bobSas.fingerprint);
    expect(aliceSas.fingerprint).toMatch(/^[0-9A-F]{4} [0-9A-F]{4} [0-9A-F]{4} [0-9A-F]{4}$/);

    // Verify non-extractable private keys on both ratchets
    expect(alice.DHs.privateKey.extractable).toBe(false);
    expect(bob.DHs.privateKey.extractable).toBe(false);
    await expect(globalThis.crypto.subtle.exportKey('pkcs8', alice.DHs.privateKey)).rejects.toThrow();

    alice.destroy();
    bob.destroy();
  });

  it('produces different SAS when DTLS fingerprints or PSK differ (MITM detection)', async () => {
    const psk = randomBytes(32);
    const aliceHs = new HandshakeSession({
      isInitiator: true,
      pskBytes: psk,
      localDtlsFp: 'AA:AA:AA',
      remoteDtlsFp: 'BB:BB:BB',
    });
    const bobHs = new HandshakeSession({
      isInitiator: false,
      pskBytes: psk,
      localDtlsFp: 'CC:CC:CC', // Mismatched DTLS fingerprint!
      remoteDtlsFp: 'AA:AA:AA',
    });

    const commit = await aliceHs.start();
    const step1 = await bobHs.handleMessage(commit);
    const step2 = await aliceHs.handleMessage(step1.reply);
    const step3 = await bobHs.handleMessage(step2.reply);

    expect(step2.sas.fingerprint).not.toBe(step3.sas.fingerprint);
    step2.ratchet.destroy();
    step3.ratchet.destroy();
  });

  it('rejects MITM commitment tampering in REVEAL', async () => {
    const psk = randomBytes(32);
    const aliceHs = new HandshakeSession({ isInitiator: true, pskBytes: psk });
    const bobHs = new HandshakeSession({ isInitiator: false, pskBytes: psk });

    const commit = await aliceHs.start();
    const bobKey = await bobHs.handleMessage(commit);
    const reveal = await aliceHs.handleMessage(bobKey.reply);

    // MITM substitutes a different nonce
    const forgedNonce = toB64Url(randomBytes(32));
    await expect(
      bobHs.handleMessage({ t: 'REVEAL', k: reveal.reply.k, n: forgedNonce })
    ).rejects.toThrow(/commitment verification failed/i);

    // MITM substitutes a different public key
    const mitmKey = await globalThis.crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      ['deriveBits']
    );
    const mitmPubRaw = new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', mitmKey.publicKey));
    await expect(
      bobHs.handleMessage({ t: 'REVEAL', k: toB64Url(mitmPubRaw), n: reveal.reply.n })
    ).rejects.toThrow(/commitment verification failed/i);

    reveal.ratchet.destroy();
    bobHs.destroy();
  });

  it('rejects duplicate or re-injected COMMIT/KEY/REVEAL after completion', async () => {
    const { aliceHs, bobHs, alice, bob, commitMsg, keyMsg, revealMsg } = await runHandshake();

    await expect(aliceHs.handleMessage(keyMsg)).rejects.toThrow(/already completed/i);
    await expect(aliceHs.handleMessage(commitMsg)).rejects.toThrow(/already completed/i);
    await expect(bobHs.handleMessage(keyMsg)).rejects.toThrow(/already completed/i);
    await expect(bobHs.handleMessage(revealMsg)).rejects.toThrow(/already completed/i);
    await expect(bobHs.handleMessage(commitMsg)).rejects.toThrow(/already completed/i);

    alice.destroy();
    bob.destroy();
  });
});

describe('Full Signal DoubleRatchet', () => {
  it('encrypts and decrypts normal bidirectional chat and alternating DH ratchets', async () => {
    const { alice, bob } = await runHandshake();

    const seenAliceDH = new Set();
    const seenBobDH = new Set();

    for (let round = 0; round < 5; round++) {
      const mA = { text: `Alice round ${round}`, id: `a-${round}`, eph: 30 };
      const pktA = await alice.encrypt(mA);
      seenAliceDH.add(pktA.h.dh);
      expect(await bob.decrypt(pktA)).toEqual(mA);

      const mB = { text: `Bob round ${round}`, id: `b-${round}`, eph: 60 };
      const pktB = await bob.encrypt(mB);
      seenBobDH.add(pktB.h.dh);
      expect(await alice.decrypt(pktB)).toEqual(mB);

      // Every newly generated DH ratchet private key must remain non-extractable
      expect(alice.DHs.privateKey.extractable).toBe(false);
      expect(bob.DHs.privateKey.extractable).toBe(false);
    }

    // DH public keys rotated on every single turn
    expect(seenAliceDH.size).toBe(5);
    expect(seenBobDH.size).toBe(5);

    alice.destroy();
    bob.destroy();
  });

  it('supports Responder speaking first and simultaneous initial messages', async () => {
    // Case 1: Bob (Responder) speaks first
    {
      const { alice, bob } = await runHandshake();
      const b1 = await bob.encrypt({ text: 'Hola Alice!', id: 'b1', eph: 0 });
      const b2 = await bob.encrypt({ text: '¿Estás ahí?', id: 'b2', eph: 0 });
      expect(await alice.decrypt(b1)).toEqual({ text: 'Hola Alice!', id: 'b1', eph: 0 });
      expect(await alice.decrypt(b2)).toEqual({ text: '¿Estás ahí?', id: 'b2', eph: 0 });

      const a1 = await alice.encrypt({ text: '¡Sí, aquí estoy!', id: 'a1', eph: 30 });
      expect(await bob.decrypt(a1)).toEqual({ text: '¡Sí, aquí estoy!', id: 'a1', eph: 30 });

      const b3 = await bob.encrypt({ text: 'Genial', id: 'b3', eph: 30 });
      expect(await alice.decrypt(b3)).toEqual({ text: 'Genial', id: 'b3', eph: 30 });

      alice.destroy();
      bob.destroy();
    }

    // Case 2: Both Alice and Bob send simultaneously before receiving anything
    {
      const { alice, bob } = await runHandshake();
      const a0 = await alice.encrypt({ text: 'Simultaneous A', id: 'a0', eph: 0 });
      const b0 = await bob.encrypt({ text: 'Simultaneous B', id: 'b0', eph: 0 });

      expect(await alice.decrypt(b0)).toEqual({ text: 'Simultaneous B', id: 'b0', eph: 0 });
      expect(await bob.decrypt(a0)).toEqual({ text: 'Simultaneous A', id: 'a0', eph: 0 });

      const b1 = await bob.encrypt({ text: 'After simultaneous', id: 'b1', eph: 0 });
      expect(await alice.decrypt(b1)).toEqual({ text: 'After simultaneous', id: 'b1', eph: 0 });

      alice.destroy();
      bob.destroy();
    }
  });

  it('handles out-of-order messages within a chain and across DH ratchet turns', async () => {
    const { alice, bob } = await runHandshake();

    const p0 = await alice.encrypt({ text: 'msg 0', id: 'm0', eph: 0 });
    const p1 = await alice.encrypt({ text: 'msg 1', id: 'm1', eph: 0 });
    const p2 = await alice.encrypt({ text: 'msg 2', id: 'm2', eph: 0 });
    const p3 = await alice.encrypt({ text: 'msg 3', id: 'm3', eph: 0 });

    // Deliver p3 first, then p1
    expect(await bob.decrypt(p3)).toEqual({ text: 'msg 3', id: 'm3', eph: 0 });
    expect(await bob.decrypt(p1)).toEqual({ text: 'msg 1', id: 'm1', eph: 0 });

    // Bob replies (triggers DH ratchet on Alice)
    const b0 = await bob.encrypt({ text: 'bob reply', id: 'b0', eph: 0 });
    expect(await alice.decrypt(b0)).toEqual({ text: 'bob reply', id: 'b0', eph: 0 });

    // Alice sends on new DH chain
    const p4 = await alice.encrypt({ text: 'msg 4 new chain', id: 'm4', eph: 0 });
    expect(await bob.decrypt(p4)).toEqual({ text: 'msg 4 new chain', id: 'm4', eph: 0 });

    // Now delayed p0 and p2 from the OLD chain finally arrive!
    expect(await bob.decrypt(p2)).toEqual({ text: 'msg 2', id: 'm2', eph: 0 });
    expect(await bob.decrypt(p0)).toEqual({ text: 'msg 0', id: 'm0', eph: 0 });

    // Replaying p0 must now fail
    await expect(bob.decrypt(p0)).rejects.toThrow();

    alice.destroy();
    bob.destroy();
  });

  it('leaves ratchet state completely intact when ciphertext or header AAD is tampered', async () => {
    const { alice, bob } = await runHandshake();

    const p0 = await alice.encrypt({ text: 'legit 0', id: 'l0', eph: 0 });
    const p1 = await alice.encrypt({ text: 'legit 1', id: 'l1', eph: 0 });

    // 1. Tamper ciphertext of p0 (which also triggers initial DH ratchet on Bob!)
    const badCtBytes = fromB64Url(p0.ct);
    badCtBytes[0] ^= 0x80;
    const tamperedCt = { ...p0, ct: toB64Url(badCtBytes) };
    await expect(bob.decrypt(tamperedCt)).rejects.toThrow();

    // 2. Tamper header AAD (h.n)
    const tamperedN = { ...p0, h: { ...p0.h, n: p0.h.n + 1 } };
    await expect(bob.decrypt(tamperedN)).rejects.toThrow();

    // 3. Tamper header AAD (h.pn)
    const tamperedPn = { ...p0, h: { ...p0.h, pn: 42 } };
    await expect(bob.decrypt(tamperedPn)).rejects.toThrow();

    // Bob's state must still be untouched, so original p0 and p1 decrypt cleanly!
    expect(await bob.decrypt(p0)).toEqual({ text: 'legit 0', id: 'l0', eph: 0 });

    // Tamper p1 on same chain
    const badP1Ct = fromB64Url(p1.ct);
    badP1Ct[badP1Ct.length - 1] ^= 0x01;
    await expect(bob.decrypt({ ...p1, ct: toB64Url(badP1Ct) })).rejects.toThrow();

    // Original p1 still decrypts cleanly!
    expect(await bob.decrypt(p1)).toEqual({ text: 'legit 1', id: 'l1', eph: 0 });

    alice.destroy();
    bob.destroy();
  });

  it('enforces MAX_SKIP and bounded MKSKIPPED eviction with zeroization', async () => {
    const { alice, bob } = await runHandshake();

    const p0 = await alice.encrypt({ text: 'ok', id: 'ok', eph: 0 });
    expect(await bob.decrypt(p0)).toEqual({ text: 'ok', id: 'ok', eph: 0 });

    // Forged header jumping beyond MAX_SKIP must reject without mutating state
    const hugeSkip = { ...p0, h: { ...p0.h, n: MAX_SKIP + 10 } };
    await expect(bob.decrypt(hugeSkip)).rejects.toThrow(/MAX_SKIP/i);

    // Legitimate next message still works
    const p1 = await alice.encrypt({ text: 'still ok', id: 'ok2', eph: 0 });
    expect(await bob.decrypt(p1)).toEqual({ text: 'still ok', id: 'ok2', eph: 0 });

    // Test bounded MKSKIPPED eviction (max 1000) across two chains of 600 skipped messages each
    for (let i = 0; i < 600; i++) {
      await alice.encrypt({ text: `skipA-${i}`, id: `sa-${i}`, eph: 0 });
    }
    const lastA = await alice.encrypt({ text: 'lastA', id: 'la', eph: 0 });
    expect(await bob.decrypt(lastA)).toEqual({ text: 'lastA', id: 'la', eph: 0 });
    expect(bob.mkSkipped.size).toBe(600);

    // Track reference to the oldest skipped key buffer to confirm zeroization on eviction
    const oldestKeyRef = bob.mkSkipped.values().next().value;
    expect(oldestKeyRef.some((b) => b !== 0)).toBe(true);

    // Rotate turn so Alice starts a new chain
    const bobTurn = await bob.encrypt({ text: 'turn', id: 't1', eph: 0 });
    await alice.decrypt(bobTurn);

    for (let i = 0; i < 600; i++) {
      await alice.encrypt({ text: `skipB-${i}`, id: `sb-${i}`, eph: 0 });
    }
    const lastB = await alice.encrypt({ text: 'lastB', id: 'lb', eph: 0 });
    expect(await bob.decrypt(lastB)).toEqual({ text: 'lastB', id: 'lb', eph: 0 });

    expect(bob.mkSkipped.size).toBe(MAX_SKIPPED_KEYS);
    // Evicted oldest key must have been zeroized
    expect(oldestKeyRef.every((b) => b === 0)).toBe(true);

    // Destroy zeroizes all remaining key buffers
    const rkRef = bob.RK;
    const cksRef = bob.CKs;
    const ckrRef = bob.CKr;
    const remainingSkippedRef = bob.mkSkipped.values().next().value;

    bob.destroy();
    expect(rkRef.every((b) => b === 0)).toBe(true);
    expect(cksRef.every((b) => b === 0)).toBe(true);
    expect(ckrRef.every((b) => b === 0)).toBe(true);
    expect(remainingSkippedRef.every((b) => b === 0)).toBe(true);
    expect(bob.mkSkipped.size).toBe(0);

    await expect(bob.encrypt({ text: 'after destroy', id: 'x', eph: 0 })).rejects.toThrow(/destroyed/i);
    alice.destroy();
  });
});
