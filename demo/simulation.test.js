'use strict';
/**
 * UV — Deep Simulation & Stress Tests
 * Tests edge cases not covered by the unit suite:
 *  - High-volume ratchet (1000 messages)
 *  - Out-of-order delivery
 *  - Concurrent CIC sessions
 *  - Replay attack under load
 *  - Large media payloads
 *  - WebSocket frame encode/decode
 *  - Sealed sender round-trip
 *  - Key rotation mid-session
 *  - Multiple identity pairs
 */

const { identity, x3dh, ratchet, cic, media, kdf, sealedSender } = require('../packages/uv-crypto/src/index');

let passed = 0, failed = 0, warnings = 0;

function test(name, fn) {
  try {
    const result = fn();
    if (result && typeof result.then === 'function') {
      return result.then(() => { console.log(`  ✓ ${name}`); passed++; })
                   .catch(e => { console.error(`  ✗ ${name}\n      ${e.message}`); failed++; });
    }
    console.log(`  ✓ ${name}`); passed++;
  } catch(e) {
    console.error(`  ✗ ${name}\n      ${e.message}`); failed++;
  }
}

function assert(cond, msg) { if (!cond) throw new Error(msg || 'Assertion failed'); }
function assertEqual(a, b, msg) {
  const as = Buffer.isBuffer(a) ? a.toString('hex') : String(a);
  const bs = Buffer.isBuffer(b) ? b.toString('hex') : String(b);
  if (as !== bs) throw new Error(`${msg || 'Not equal'}: ${as.slice(0,40)} !== ${bs.slice(0,40)}`);
}

// ── Helpers ───────────────────────────────────────────────────────────────────
function makeIdentityPair() {
  const alice  = identity.generateIdentityKeypair();
  const bob    = identity.generateIdentityKeypair();
  const bundle = identity.generatePreKeyBundle(bob, 20);
  return { alice, bob, bundle };
}

function makeRatchetPair(alice, bob, bundle) {
  const s   = x3dh.x3dhSend(alice, bundle.upload);
  const msg = x3dh.buildX3DHInitMessage(alice, s.ephemeralPublicDer, s.usedOneTimeKeyId, s.spkId, s.kyberCiphertext);
  const r   = x3dh.x3dhReceive(bob, bundle.local, x3dh.parseX3DHInitMessage(msg));
  const bobSPK = Buffer.from(bundle.upload.signedPreKey.publicKey, 'base64');
  const bobSPKsec = Buffer.from(bundle.local.signedPreKeySecret, 'base64');
  const stateA = ratchet.initSender(s.sharedSecret, bobSPK);
  const stateB = ratchet.initReceiver(r.sharedSecret, { publicKeyDer: bobSPK, secretKeyDer: bobSPKsec });
  return { stateA, stateB };
}

function runCIC(alice, bob, bundle) {
  const tlsExp = kdf.randomBytes(32);
  const sA = new cic.CICSession('initiator', alice, `dev-${Date.now()}-A`);
  const sB = new cic.CICSession('responder', bob,   `dev-${Date.now()}-B`);
  cic.processHELLO(sB, cic.buildHELLO(sA), alice.publicKeyDer);
  cic.processHELLO_ACK(sA, cic.buildHELLO_ACK(sB, null), bob.publicKeyDer);
  cic.processKBP(sB, cic.buildKBP(sA));
  cic.processKBP(sA, cic.buildKBP(sB));
  const cfA = cic.buildChannelFingerprint(sA, tlsExp);
  const cfB = cic.buildChannelFingerprint(sB, tlsExp);
  sA.peerChannelFingerprint = Buffer.from(cfB.cf,'hex');
  sB.peerChannelFingerprint = Buffer.from(cfA.cf,'hex');
  sA.stage=3; sB.stage=3;
  const kaMsg = cic.buildKeyAgreement(sA, bundle.upload);
  const r4    = cic.processKeyAgreement(sB, kaMsg, bob, bundle.local);
  if (!r4.ok) return { ok: false, abort: r4.abort };
  sA.stage=4;
  const r5A = cic.performReplayCheck(sA);
  const r5B = cic.performReplayCheck(sB);
  if (!r5A.ok || !r5B.ok) return { ok: false, abort: r5A.abort || r5B.abort };
  sA.peerKBP = sB.kbp || Buffer.alloc(32);
  sB.peerKBP = sA.kbp || Buffer.alloc(32);
  const r6B = cic.processCAT(sB, cic.buildCAT(sA));
  const r6A = cic.processCAT(sA, cic.buildCAT(sB));
  if (!r6B.ok || !r6A.ok) return { ok: false, abort: r6B.abort || r6A.abort };
  return { ok: true, sA, sB };
}

// ─────────────────────────────────────────────────────────────────────────────
console.log('\n╔══════════════════════════════════════════════════════════════╗');
console.log('║       UV — Deep Simulation & Stress Tests                    ║');
console.log('╚══════════════════════════════════════════════════════════════╝\n');

// ── 1. High-volume ratchet ────────────────────────────────────────────────────
console.log('── [SIM-01] High-Volume Ratchet (1000 messages) ─────────────────');

test('1000 sequential A→B messages all decrypt correctly', () => {
  const { alice, bob, bundle } = makeIdentityPair();
  const { stateA, stateB } = makeRatchetPair(alice, bob, bundle);
  for (let i = 0; i < 1000; i++) {
    const pt = Buffer.from(`Message #${i} — payload ${kdf.randomBytes(16).toString('hex')}`);
    const wire = ratchet.ratchetEncrypt(stateA, pt);
    const dec  = ratchet.ratchetDecrypt(stateB, wire);
    if (!pt.equals(dec)) throw new Error(`Mismatch at message ${i}`);
  }
});

test('500-message bidirectional session with alternating senders', () => {
  const { alice, bob, bundle } = makeIdentityPair();
  const { stateA, stateB } = makeRatchetPair(alice, bob, bundle);
  // Send one A→B to init stateB's send chain, then alternate
  const init = Buffer.from('init');
  ratchet.ratchetDecrypt(stateB, ratchet.ratchetEncrypt(stateA, init));
  for (let i = 0; i < 250; i++) {
    const m1 = Buffer.from(`A#${i}`);
    const m2 = Buffer.from(`B#${i}`);
    assertEqual(m1, ratchet.ratchetDecrypt(stateB, ratchet.ratchetEncrypt(stateA, m1)));
    assertEqual(m2, ratchet.ratchetDecrypt(stateA, ratchet.ratchetEncrypt(stateB, m2)));
  }
});

test('Each of 100 messages produces a unique ciphertext (forward secrecy)', () => {
  const { alice, bob, bundle } = makeIdentityPair();
  const { stateA } = makeRatchetPair(alice, bob, bundle);
  const seen = new Set();
  const pt = Buffer.from('constant plaintext');
  for (let i = 0; i < 100; i++) {
    const wire = ratchet.ratchetEncrypt(stateA, pt);
    const hex  = wire.toString('hex');
    assert(!seen.has(hex), `Duplicate ciphertext at message ${i}`);
    seen.add(hex);
  }
});

// ── 2. Out-of-order delivery ──────────────────────────────────────────────────
console.log('\n── [SIM-02] Out-of-Order Message Delivery ───────────────────────');

test('5 messages delivered out-of-order all decrypt correctly', () => {
  const { alice, bob, bundle } = makeIdentityPair();
  const { stateA, stateB } = makeRatchetPair(alice, bob, bundle);
  const msgs = ['alpha','beta','gamma','delta','epsilon'].map((t,i) => ({
    pt:   Buffer.from(t),
    wire: ratchet.ratchetEncrypt(stateA, Buffer.from(t)),
    idx:  i,
  }));
  // Deliver in reverse order — ratchet skips and caches
  for (const m of [...msgs].reverse()) {
    const dec = ratchet.ratchetDecrypt(stateB, m.wire);
    assertEqual(m.pt, dec, `Out-of-order msg ${m.idx}`);
  }
});

test('50 skipped messages with cached keys all recoverable', () => {
  const { alice, bob, bundle } = makeIdentityPair();
  const { stateA, stateB } = makeRatchetPair(alice, bob, bundle);
  const wires = [];
  for (let i = 0; i < 50; i++) wires.push(ratchet.ratchetEncrypt(stateA, Buffer.from(`skip#${i}`)));
  // Deliver last first
  assertEqual(Buffer.from('skip#49'), ratchet.ratchetDecrypt(stateB, wires[49]));
  // Deliver remaining in random order
  const indices = Array.from({length:49},(_,i)=>i).sort(()=>Math.random()-.5);
  for (const i of indices) {
    const dec = ratchet.ratchetDecrypt(stateB, wires[i]);
    assertEqual(Buffer.from(`skip#${i}`), dec);
  }
});

// ── 3. Concurrent CIC sessions ───────────────────────────────────────────────
console.log('\n── [SIM-03] Concurrent CIC Sessions ────────────────────────────');

test('10 simultaneous CIC sessions all pass independently', () => {
  const sessions = [];
  for (let i = 0; i < 10; i++) {
    const { alice, bob, bundle } = makeIdentityPair();
    const result = runCIC(alice, bob, bundle);
    assert(result.ok, `Session ${i} failed: ${result.abort}`);
    sessions.push(result.sA.sessionId.toString('hex'));
  }
  // All session IDs must be unique
  const unique = new Set(sessions);
  assert(unique.size === 10, `Only ${unique.size}/10 session IDs are unique`);
});

test('Same identity pair can open sequential CIC sessions', () => {
  const alice = identity.generateIdentityKeypair();
  const bob   = identity.generateIdentityKeypair();
  for (let i = 0; i < 5; i++) {
    const bundle = identity.generatePreKeyBundle(bob, 10);
    const result = runCIC(alice, bob, bundle);
    assert(result.ok, `Sequential session ${i} failed: ${result.abort}`);
  }
});

test('CIC session IDs are cryptographically unique across 50 runs', () => {
  const alice = identity.generateIdentityKeypair();
  const bob   = identity.generateIdentityKeypair();
  const ids = new Set();
  for (let i = 0; i < 50; i++) {
    const bundle = identity.generatePreKeyBundle(bob, 5);
    const result = runCIC(alice, bob, bundle);
    assert(result.ok, `Run ${i} failed`);
    ids.add(result.sA.sessionId.toString('hex'));
  }
  assert(ids.size === 50, `Collision detected: only ${ids.size}/50 unique session IDs`);
});

// ── 4. Replay attack simulation ───────────────────────────────────────────────
console.log('\n── [SIM-04] Replay Attack Simulation ───────────────────────────');

test('Replayed HELLO nonce detected by replay cache', () => {
  const cache = new cic.ReplayCache();
  const nonce = kdf.randomBytes(32);
  assert(!cache.checkAndRecord('device-x', nonce), 'First: ok');
  assert(cache.checkAndRecord('device-x', nonce),  'Second: replay caught');
  assert(cache.checkAndRecord('device-x', nonce),  'Third: replay caught');
  cache.destroy();
});

test('100 distinct nonces all accepted (no false positives)', () => {
  const cache = new cic.ReplayCache();
  for (let i = 0; i < 100; i++) {
    const n = kdf.randomBytes(32);
    assert(!cache.checkAndRecord(`dev-${i}`, n), `False positive at nonce ${i}`);
  }
  cache.destroy();
});

test('Replayed wire message rejected by ratchet (different counter)', () => {
  const { alice, bob, bundle } = makeIdentityPair();
  const { stateA, stateB } = makeRatchetPair(alice, bob, bundle);
  const wire = ratchet.ratchetEncrypt(stateA, Buffer.from('replay me'));
  ratchet.ratchetDecrypt(stateB, wire); // first delivery ok
  // Second delivery: counter already advanced, skipped-key cache won't have it
  let threw = false;
  try { ratchet.ratchetDecrypt(stateB, wire); }
  catch { threw = true; }
  assert(threw, 'Replayed message should throw');
});

test('Tampered ciphertext rejected by AES-GCM authentication', () => {
  const { alice, bob, bundle } = makeIdentityPair();
  const { stateA, stateB } = makeRatchetPair(alice, bob, bundle);
  const wire = Buffer.from(ratchet.ratchetEncrypt(stateA, Buffer.from('tamper test')));
  // Flip a bit deep in payload
  wire[wire.length - 5] ^= 0xFF;
  let threw = false;
  try { ratchet.ratchetDecrypt(stateB, wire); } catch { threw = true; }
  assert(threw, 'Tampered ciphertext should be rejected');
});

// ── 5. Large media payloads ───────────────────────────────────────────────────
console.log('\n── [SIM-05] Media Encryption (Large Payloads) ───────────────────');

test('1MB file: encrypt/key-wrap roundtrip', () => {
  const data = kdf.randomBytes(1024 * 1024);
  const { envelope, mediaKey, chunkCount } = media.encryptMedia(data);
  assert(chunkCount === 16, `Expected 16 chunks, got ${chunkCount}`);
  assert(envelope.length > data.length, 'Envelope must be larger');
  const sk = kdf.randomBytes(32);
  const wrapped   = media.encryptMediaKey(mediaKey, sk);
  const unwrapped = media.decryptMediaKey(wrapped, sk);
  assertEqual(mediaKey, unwrapped, '1MB media key roundtrip');
});

test('4MB file: chunked encryption produces correct chunk count', () => {
  const data = kdf.randomBytes(4 * 1024 * 1024);
  const { chunkCount } = media.encryptMedia(data);
  assert(chunkCount === 64, `Expected 64 chunks for 4MB, got ${chunkCount}`);
});

test('1 byte file: edge case encryption', () => {
  const data = Buffer.from([0x42]);
  const { envelope, mediaKey } = media.encryptMedia(data);
  assert(envelope.length > 0, 'Envelope must exist');
  assert(mediaKey.length === 32, '32-byte key');
});

test('Zero-byte file: handled gracefully', () => {
  const data = Buffer.alloc(0);
  const { envelope, mediaKey } = media.encryptMedia(data);
  assert(mediaKey.length === 32, '32-byte key even for empty file');
});

test('10 different files produce 10 different media keys', () => {
  const keys = new Set();
  for (let i = 0; i < 10; i++) {
    const { mediaKey } = media.encryptMedia(kdf.randomBytes(1024));
    keys.add(mediaKey.toString('hex'));
  }
  assert(keys.size === 10, 'Media keys must be unique');
});

// ── 6. WebSocket frame encode/decode ─────────────────────────────────────────
console.log('\n── [SIM-06] WebSocket Wire Protocol ────────────────────────────');

test('Frame encode/decode roundtrip — all message types', () => {
  const { encodeFrame, decodeFrame, MSG } = require('../packages/uv-server/src/relay/wsRelay');
  const types = [MSG.CIC_HELLO, MSG.CIC_CAT, MSG.MSG_TEXT, MSG.MSG_CALL_INIT, MSG.MSG_COVER, MSG.CTRL_PING];
  for (const t of types) {
    const sid     = kdf.randomBytes(16);
    const payload = { foo: 'bar', num: 42, buf: 'base64data' };
    const encoded = encodeFrame(t, sid, 99, payload);
    const decoded = decodeFrame(encoded);
    assert(decoded !== null, `Decode failed for type 0x${t.toString(16)}`);
    assert(decoded.msgType === t, `Type mismatch: ${decoded.msgType} !== ${t}`);
    assert(decoded.seqNum === 99, `SeqNum mismatch: ${decoded.seqNum}`);
    assert(decoded.payload?.foo === 'bar', 'Payload mismatch');
  }
});

test('Frame with empty payload decodes correctly', () => {
  const { encodeFrame, decodeFrame, MSG } = require('../packages/uv-server/src/relay/wsRelay');
  const frame = encodeFrame(MSG.CTRL_PING, null, 0, null);
  const dec   = decodeFrame(frame);
  assert(dec !== null, 'Empty-payload frame must decode');
  assert(dec.msgType === MSG.CTRL_PING);
  assert(dec.payload === null, 'Payload should be null');
});

test('Truncated frame returns null (no crash)', () => {
  const { decodeFrame } = require('../packages/uv-server/src/relay/wsRelay');
  assert(decodeFrame(Buffer.alloc(5)) === null, 'Short buffer → null');
  assert(decodeFrame(Buffer.alloc(0)) === null, 'Empty buffer → null');
  assert(decodeFrame(null) === null, 'Null input → null');
});

test('Frame with wrong magic bytes returns null', () => {
  const { encodeFrame, decodeFrame, MSG } = require('../packages/uv-server/src/relay/wsRelay');
  const frame = encodeFrame(MSG.MSG_TEXT, null, 1, { x: 1 });
  const tampered = Buffer.from(frame);
  tampered[0] = 0xAA; tampered[1] = 0xBB; // corrupt magic
  assert(decodeFrame(tampered) === null, 'Wrong magic → null');
});

test('1000 frames encode/decode without error', () => {
  const { encodeFrame, decodeFrame, MSG } = require('../packages/uv-server/src/relay/wsRelay');
  for (let i = 0; i < 1000; i++) {
    const frame = encodeFrame(MSG.MSG_TEXT, kdf.randomBytes(16), i, { i, data: kdf.randomBytes(32).toString('base64') });
    const dec   = decodeFrame(frame);
    assert(dec?.seqNum === i, `Frame ${i} seqNum mismatch`);
  }
});

// ── 7. Sealed sender ─────────────────────────────────────────────────────────
console.log('\n── [SIM-07] Sealed Sender Protocol ─────────────────────────────');

test('Sender certificate is valid and not expired', () => {
  const alice = identity.generateIdentityKeypair();
  const { cert, signature } = sealedSender.generateSenderCertificate(alice);
  assert(cert.expiresAt > Date.now(), 'Cert not expired');
  assert(cert.expiresAt - cert.issuedAt >= 23 * 3600 * 1000, 'Cert valid for ~24h');
  assert(cert.uvAddress === alice.uvAddress, 'UV address matches');
  assert(signature.length > 0, 'Signature present');
});

test('50 delivery tokens are all unique', () => {
  const tokens = new Set();
  for (let i = 0; i < 50; i++) {
    const t = sealedSender.generateDeliveryToken('uv1:test', kdf.randomBytes(16));
    tokens.add(t);
  }
  assert(tokens.size === 50, 'Tokens must be unique');
});

test('Delivery token is exactly 64 hex chars (32 bytes)', () => {
  const t = sealedSender.generateDeliveryToken('uv1:addr', kdf.randomBytes(16));
  assert(t.length === 64, `Expected 64, got ${t.length}`);
  assert(/^[0-9a-f]+$/.test(t), 'Must be lowercase hex');
});

// ── 8. Identity & address stress ─────────────────────────────────────────────
console.log('\n── [SIM-08] Identity Generation & Addressing ────────────────────');

test('100 identity keypairs all have valid UV addresses', () => {
  for (let i = 0; i < 100; i++) {
    const id = identity.generateIdentityKeypair();
    assert(identity.verifyUVAddress(id.uvAddress), `Invalid address at identity ${i}: ${id.uvAddress}`);
    assert(id.uvAddress.startsWith('uv1:'), 'Must start with uv1:');
  }
});

test('100 identity keypairs all have unique UV addresses', () => {
  const addrs = new Set();
  for (let i = 0; i < 100; i++) {
    const id = identity.generateIdentityKeypair();
    assert(!addrs.has(id.uvAddress), `Duplicate address at identity ${i}`);
    addrs.add(id.uvAddress);
  }
});

test('Safety numbers are identical regardless of who initiates comparison', () => {
  for (let i = 0; i < 20; i++) {
    const a = identity.generateIdentityKeypair();
    const b = identity.generateIdentityKeypair();
    const sn1 = identity.computeSafetyNumber(a.publicKeyRaw, b.publicKeyRaw);
    const sn2 = identity.computeSafetyNumber(b.publicKeyRaw, a.publicKeyRaw);
    assert(sn1 === sn2, `Safety number asymmetric at pair ${i}`);
    assert(sn1.split(' ').length === 12, '12 groups');
  }
});

test('Sign/verify roundtrip under 200 different messages', () => {
  const id = identity.generateIdentityKeypair();
  for (let i = 0; i < 200; i++) {
    const data = kdf.randomBytes(64 + i);
    const sig  = identity.sign(id.secretKeyDer, data);
    assert(identity.verify(id.publicKeyDer, data, sig), `Verify failed at ${i}`);
    // Tamper check
    const tampered = Buffer.from(data);
    tampered[0] ^= 1;
    assert(!identity.verify(id.publicKeyDer, tampered, sig), `Tamper not caught at ${i}`);
  }
});

// ── 9. KDF determinism & independence ────────────────────────────────────────
console.log('\n── [SIM-09] KDF Determinism & Output Independence ───────────────');

test('HKDF is deterministic across 1000 calls with same inputs', () => {
  const ikm  = kdf.randomBytes(32);
  const salt = kdf.randomBytes(32);
  const info = Buffer.from('UV_TEST');
  const ref  = kdf.hkdf(ikm, salt, info, 64);
  for (let i = 0; i < 1000; i++) {
    const out = kdf.hkdf(ikm, salt, info, 64);
    if (!ref.equals(out)) throw new Error(`Non-deterministic at call ${i}`);
  }
});

test('HKDF with different info strings produces independent outputs', () => {
  const ikm  = kdf.randomBytes(32);
  const salt = kdf.randomBytes(32);
  const outs = new Set();
  for (let i = 0; i < 20; i++) {
    const out = kdf.hkdf(ikm, salt, Buffer.from(`INFO_${i}`), 32);
    outs.add(out.toString('hex'));
  }
  assert(outs.size === 20, 'Different info → different outputs');
});

test('Chain key ratchet advances correctly 500 steps', () => {
  let chainKey = kdf.randomBytes(32);
  const seen = new Set();
  for (let i = 0; i < 500; i++) {
    const { msgAesKey, nextChainKey } = kdf.kdfChainKey(chainKey);
    assert(!seen.has(chainKey.toString('hex')), `Chain key repeated at step ${i}`);
    seen.add(chainKey.toString('hex'));
    chainKey = nextChainKey;
  }
});

// ── 10. Full session simulation ───────────────────────────────────────────────
console.log('\n── [SIM-10] Full Session Simulation (CIC → X3DH → Chat) ─────────');

test('Complete session: CIC → X3DH → 100 messages → media → state export', () => {
  const { alice, bob, bundle } = makeIdentityPair();

  // CIC
  const cicResult = runCIC(alice, bob, bundle);
  assert(cicResult.ok, `CIC failed: ${cicResult.abort}`);

  // X3DH + ratchet
  const { stateA, stateB } = makeRatchetPair(alice, bob, bundle);

  // 100 messages A→B
  for (let i = 0; i < 100; i++) {
    const pt = Buffer.from(`Chat msg ${i} — ${kdf.randomBytes(20).toString('hex')}`);
    assertEqual(pt, ratchet.ratchetDecrypt(stateB, ratchet.ratchetEncrypt(stateA, pt)));
  }

  // Media
  const file = kdf.randomBytes(512 * 1024);
  const { envelope, mediaKey } = media.encryptMedia(file);
  const sk = kdf.randomBytes(32);
  assertEqual(mediaKey, media.decryptMediaKey(media.encryptMediaKey(mediaKey, sk), sk));

  // State export
  const exp = ratchet.exportState(stateA);
  const imp = ratchet.importState(exp);
  assert(imp.sendCount === stateA.sendCount, 'State export/import: send count');
  assert(imp.rootKey.equals(stateA.rootKey), 'State export/import: root key');
});

test('3-party scenario: Alice→Bob and Alice→Carol independent sessions', () => {
  const alice = identity.generateIdentityKeypair();
  const bob   = identity.generateIdentityKeypair();
  const carol = identity.generateIdentityKeypair();
  const bundleB = identity.generatePreKeyBundle(bob, 5);
  const bundleC = identity.generatePreKeyBundle(carol, 5);

  const AB = makeRatchetPair(alice, bob,   bundleB);
  const AC = makeRatchetPair(alice, carol, bundleC);

  const msgToB = Buffer.from('Secret for Bob only');
  const msgToC = Buffer.from('Secret for Carol only');

  const wireB = ratchet.ratchetEncrypt(AB.stateA, msgToB);
  const wireC = ratchet.ratchetEncrypt(AC.stateA, msgToC);

  // Bob decrypts his message
  assertEqual(msgToB, ratchet.ratchetDecrypt(AB.stateB, wireB));
  // Carol decrypts her message
  assertEqual(msgToC, ratchet.ratchetDecrypt(AC.stateB, wireC));

  // Wire for Bob cannot be decrypted by Carol's state
  let threw = false;
  try { ratchet.ratchetDecrypt(AC.stateB, wireB); } catch { threw = true; }
  assert(threw, 'Cross-session decryption must fail');
});

// ── Results ───────────────────────────────────────────────────────────────────
Promise.resolve().then(() => {
  const sep = '═'.repeat(64);
  console.log(`\n╔${sep}╗`);
  console.log(`║  SIMULATION RESULTS                                              ║`);
  console.log(`╠${sep}╣`);
  console.log(`║  ✓  Passed : ${String(passed).padEnd(4)} tests                                        ║`);
  console.log(`║  ✗  Failed : ${String(failed).padEnd(4)} tests                                        ║`);
  console.log(`╚${sep}╝\n`);
  if (failed > 0) process.exit(1);
});
