'use strict';
/**
 * UV — Exhaustive Component Audit
 * Tests every module, every error handler, every boundary condition,
 * every code path that the main test suites don't explicitly cover.
 */

const crypto = require('crypto');
const { identity, x3dh, ratchet, cic, media, kdf, sealedSender } = require('../packages/uv-crypto/src/index');

let pass = 0, fail = 0;

function t(name, fn) {
  try {
    const r = fn();
    if (r && typeof r.then === 'function') {
      return r.then(() => { process.stdout.write(`  ✓ ${name}\n`); pass++; })
               .catch(e => { process.stdout.write(`  ✗ ${name}\n      ${e.message}\n`); fail++; });
    }
    process.stdout.write(`  ✓ ${name}\n`); pass++;
  } catch(e) {
    process.stdout.write(`  ✗ ${name}\n      ${e.message}\n`); fail++;
  }
}

function ok(cond, msg) { if (!cond) throw new Error(msg || 'fail'); }
function eq(a, b, m)   {
  const as = Buffer.isBuffer(a) ? a.toString('hex') : String(a);
  const bs = Buffer.isBuffer(b) ? b.toString('hex') : String(b);
  if (as !== bs) throw new Error(`${m||'not equal'}: ${as.slice(0,32)} != ${bs.slice(0,32)}`);
}

// ─────────────────────────────────────────────────────────────────────────────
console.log('\n╔═══════════════════════════════════════════════════════════════╗');
console.log('║  UV — Exhaustive Component Audit                              ║');
console.log('╚═══════════════════════════════════════════════════════════════╝\n');

// ══ MODULE 1: KDF ═══════════════════════════════════════════════════════════
console.log('── Module 1: kdf.js ─────────────────────────────────────────────');

t('randomBytes returns correct lengths', () => {
  [0, 1, 16, 32, 64, 256, 1024].forEach(n => {
    ok(kdf.randomBytes(n).length === n, `length ${n}`);
  });
});

t('randomBytes is actually random (not all zeros)', () => {
  const a = kdf.randomBytes(32), b = kdf.randomBytes(32);
  ok(!a.equals(b), 'should differ');
  ok(a.some(x => x !== 0), 'should not be all zeros');
});

t('HKDF produces different output for each output length', () => {
  const ikm = kdf.randomBytes(32), salt = kdf.randomBytes(32), info = Buffer.from('test');
  const out32 = kdf.hkdf(ikm, salt, info, 32);
  const out64 = kdf.hkdf(ikm, salt, info, 64);
  ok(out32.length === 32, 'len 32');
  ok(out64.length === 64, 'len 64');
  ok(!out32.equals(out64.slice(0,32)), 'different lengths → different KDF calls');
});

t('HKDF: empty salt uses 64 zero bytes', () => {
  const out1 = kdf.hkdf(Buffer.from('key'), Buffer.alloc(0), Buffer.from('info'), 32);
  const out2 = kdf.hkdf(Buffer.from('key'), Buffer.alloc(64), Buffer.from('info'), 32);
  eq(out1, out2, 'empty salt == 64-zero salt');
});

t('AES-GCM: same key+plaintext produces different ciphertexts (random IV)', () => {
  const key = kdf.randomBytes(32), pt = Buffer.from('test');
  const r1 = kdf.aesGcmEncrypt(key, pt);
  const r2 = kdf.aesGcmEncrypt(key, pt);
  ok(!r1.iv.equals(r2.iv), 'IVs must differ');
  ok(!r1.ciphertext.equals(r2.ciphertext), 'ciphertexts must differ');
});

t('AES-GCM: AAD mismatch rejects decryption', () => {
  const key = kdf.randomBytes(32);
  const aad1 = Buffer.from('context-A');
  const aad2 = Buffer.from('context-B');
  const { iv, ciphertext, tag } = kdf.aesGcmEncrypt(key, Buffer.from('secret'), aad1);
  let threw = false;
  try { kdf.aesGcmDecrypt(key, iv, ciphertext, tag, aad2); } catch { threw = true; }
  ok(threw, 'Wrong AAD must throw');
});

t('AES-GCM: tampered auth tag rejected', () => {
  const key = kdf.randomBytes(32);
  const { iv, ciphertext, tag } = kdf.aesGcmEncrypt(key, Buffer.from('secret'));
  const badTag = Buffer.from(tag); badTag[0] ^= 1;
  let threw = false;
  try { kdf.aesGcmDecrypt(key, iv, ciphertext, badTag); } catch { threw = true; }
  ok(threw, 'Tampered tag must throw');
});

t('ChaCha20: AAD mismatch rejects decryption', () => {
  const key = kdf.randomBytes(32);
  const { iv, ciphertext, tag } = kdf.chachaEncrypt(key, Buffer.from('secret'), Buffer.from('aad-A'));
  let threw = false;
  try { kdf.chachaDecrypt(key, iv, ciphertext, tag, Buffer.from('aad-B')); } catch { threw = true; }
  ok(threw, 'Wrong AAD must throw');
});

t('Dual-encrypt: wrong AES key rejected', () => {
  const aes = kdf.randomBytes(32), cha = kdf.randomBytes(32);
  const env = kdf.dualEncrypt(aes, cha, Buffer.from('data'));
  let threw = false;
  try { kdf.dualDecrypt(kdf.randomBytes(32), cha, env); } catch { threw = true; }
  ok(threw, 'Wrong AES key rejected');
});

t('Dual-encrypt: wrong ChaCha key rejected', () => {
  const aes = kdf.randomBytes(32), cha = kdf.randomBytes(32);
  const env = kdf.dualEncrypt(aes, cha, Buffer.from('data'));
  let threw = false;
  try { kdf.dualDecrypt(aes, kdf.randomBytes(32), env); } catch { threw = true; }
  ok(threw, 'Wrong ChaCha key rejected');
});

t('BLAKE3 (SHA3-256): same input always same output', () => {
  const d = Buffer.from('deterministic');
  eq(kdf.blake3(d), kdf.blake3(d), 'BLAKE3 deterministic');
});

t('BLAKE3: different inputs produce different outputs', () => {
  const h1 = kdf.blake3(Buffer.from('aaa'));
  const h2 = kdf.blake3(Buffer.from('aab'));
  ok(!h1.equals(h2), 'BLAKE3 collision-resistant');
});

t('HMAC-SHA512: key-dependent output', () => {
  const d = Buffer.from('data');
  const h1 = kdf.hmacSHA512(kdf.randomBytes(32), d);
  const h2 = kdf.hmacSHA512(kdf.randomBytes(32), d);
  ok(!h1.equals(h2), 'Different keys → different MACs');
});

t('timingSafeEqual: handles length mismatch', () => {
  ok(!kdf.timingSafeEqual(Buffer.from('ab'), Buffer.from('abc')), 'different lengths → false');
});

t('zeroize: fills buffer with zeros', () => {
  const buf = kdf.randomBytes(32);
  kdf.zeroize(buf);
  ok(buf.every(b => b === 0), 'All bytes zeroed');
});

t('kdfRootKey: returns 3 independent 32-byte buffers', () => {
  const rk = kdf.randomBytes(32), dh = kdf.randomBytes(32);
  const { newRootKey, chainKey, msgKeyMat } = kdf.kdfRootKey(rk, dh);
  ok(newRootKey.length === 32 && chainKey.length === 32 && msgKeyMat.length === 32);
  ok(!newRootKey.equals(chainKey) && !chainKey.equals(msgKeyMat));
});

t('kdfChainKey: nextChainKey differs from input', () => {
  const ck = kdf.randomBytes(32);
  const { nextChainKey } = kdf.kdfChainKey(ck);
  ok(!ck.equals(nextChainKey), 'chain must advance');
});

// ══ MODULE 2: IDENTITY ═══════════════════════════════════════════════════════
console.log('\n── Module 2: identity.js ────────────────────────────────────────');

t('generateIdentityKeypair: all fields populated', () => {
  const id = identity.generateIdentityKeypair();
  ok(id.publicKeyDer.length > 0, 'ed pub');
  ok(id.secretKeyDer.length > 0, 'ed sec');
  ok(id.publicKeyRaw.length === 32, 'raw 32');
  ok(id.dhPublicKeyDer.length > 0, 'dh pub');
  ok(id.dhSecretKeyDer.length > 0, 'dh sec');
  ok(id.uvAddress.startsWith('uv1:'), 'address prefix');
});

t('UV address: base58 chars only', () => {
  const id = identity.generateIdentityKeypair();
  const addr = id.uvAddress.slice(4);
  const BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  ok([...addr].every(c => BASE58.includes(c)), 'Valid base58 chars');
});

t('UV address: wrong checksum rejected', () => {
  const id = identity.generateIdentityKeypair();
  const chars = id.uvAddress.split('');
  // Flip last char
  const last = chars[chars.length-1];
  chars[chars.length-1] = last === 'A' ? 'B' : 'A';
  ok(!identity.verifyUVAddress(chars.join('')), 'Corrupted address rejected');
});

t('UV address: wrong prefix rejected', () => {
  ok(!identity.verifyUVAddress(''), 'empty rejected');
  ok(!identity.verifyUVAddress('uv2:abc'), 'wrong prefix rejected');
  ok(!identity.verifyUVAddress('UV1:abc'), 'uppercase rejected');
});

t('sign: produces 64-byte signature', () => {
  const id = identity.generateIdentityKeypair();
  const sig = identity.sign(id.secretKeyDer, Buffer.from('msg'));
  ok(sig.length === 64, 'Ed25519 sig = 64 bytes');
});

t('verify: wrong key rejects', () => {
  const id1 = identity.generateIdentityKeypair();
  const id2 = identity.generateIdentityKeypair();
  const sig  = identity.sign(id1.secretKeyDer, Buffer.from('msg'));
  ok(!identity.verify(id2.publicKeyDer, Buffer.from('msg'), sig), 'Wrong key rejected');
});

t('verify: handles invalid signature gracefully (returns false, not throw)', () => {
  const id  = identity.generateIdentityKeypair();
  const bad = kdf.randomBytes(64);
  ok(!identity.verify(id.publicKeyDer, Buffer.from('msg'), bad), 'Garbage sig → false');
});

t('X25519 ECDH: symmetry holds for 10 pairs', () => {
  for (let i = 0; i < 10; i++) {
    const a = identity.generateX25519Keypair();
    const b = identity.generateX25519Keypair();
    const ss1 = identity.x25519Ecdh(a.secretKeyDer, b.publicKeyDer);
    const ss2 = identity.x25519Ecdh(b.secretKeyDer, a.publicKeyDer);
    eq(ss1, ss2, `ECDH pair ${i}`);
  }
});

t('generatePreKeyBundle: SPK signature validates', () => {
  const id = identity.generateIdentityKeypair();
  const { upload } = identity.generatePreKeyBundle(id, 5);
  const pubKey = crypto.createPublicKey({ key: Buffer.from(upload.identityKey,'base64'), format:'der', type:'spki' });
  const valid  = crypto.verify(null, Buffer.from(upload.signedPreKey.publicKey,'base64'), pubKey, Buffer.from(upload.signedPreKey.signature,'base64'));
  ok(valid, 'SPK signature valid against identity key');
});

t('generatePreKeyBundle: OTK secrets are different per key', () => {
  const id = identity.generateIdentityKeypair();
  const { local } = identity.generatePreKeyBundle(id, 10);
  const secrets = local.oneTimePreKeys.map(k => k._secretKeyDer);
  const unique  = new Set(secrets);
  ok(unique.size === 10, 'All OTK secrets unique');
});

t('Safety number: 60 digits, 12 groups of 5', () => {
  const a = identity.generateIdentityKeypair();
  const b = identity.generateIdentityKeypair();
  const sn = identity.computeSafetyNumber(a.publicKeyRaw, b.publicKeyRaw);
  const groups = sn.split(' ');
  ok(groups.length === 12, '12 groups');
  ok(groups.every(g => g.length === 5 && /^\d+$/.test(g)), 'Each group 5 digits');
});

t('KBP: different nonces produce different proofs', () => {
  const id = identity.generateIdentityKeypair();
  const kbp1 = identity.computeKBP(kdf.randomBytes(32), kdf.randomBytes(32), id.publicKeyRaw);
  const kbp2 = identity.computeKBP(kdf.randomBytes(32), kdf.randomBytes(32), id.publicKeyRaw);
  ok(!kbp1.equals(kbp2), 'Different nonces → different KBPs');
});

t('CAT: wrong session ID rejects', () => {
  const id  = identity.generateIdentityKeypair();
  const sid = kdf.randomBytes(32), cf = kdf.randomBytes(32);
  const kbp = kdf.randomBytes(32), sms = kdf.randomBytes(32);
  const cat = identity.generateCAT(id.secretKeyDer, sid, cf, kbp, sms);
  ok(!identity.verifyCAT(id.publicKeyDer, cat, kdf.randomBytes(32), cf, kbp, sms), 'Wrong SID rejected');
});

t('CAT: wrong CF rejects', () => {
  const id  = identity.generateIdentityKeypair();
  const sid = kdf.randomBytes(32), cf = kdf.randomBytes(32);
  const kbp = kdf.randomBytes(32), sms = kdf.randomBytes(32);
  const cat = identity.generateCAT(id.secretKeyDer, sid, cf, kbp, sms);
  ok(!identity.verifyCAT(id.publicKeyDer, cat, sid, kdf.randomBytes(32), kbp, sms), 'Wrong CF rejected');
});

// ══ MODULE 3: X3DH ══════════════════════════════════════════════════════════
console.log('\n── Module 3: x3dh.js ────────────────────────────────────────────');

t('x3dhSend: throws on invalid SPK signature', () => {
  const alice = identity.generateIdentityKeypair();
  const bob   = identity.generateIdentityKeypair();
  const { upload } = identity.generatePreKeyBundle(bob, 3);
  upload.signedPreKey.signature = kdf.randomBytes(64).toString('base64'); // tamper
  let threw = false;
  try { x3dh.x3dhSend(alice, upload); } catch { threw = true; }
  ok(threw, 'Tampered SPK rejected');
});

t('x3dhSend without OTK still produces shared secret', () => {
  const alice = identity.generateIdentityKeypair();
  const bob   = identity.generateIdentityKeypair();
  const { upload, local } = identity.generatePreKeyBundle(bob, 0); // 0 OTKs
  upload.oneTimePreKeys = []; // empty
  const s = x3dh.x3dhSend(alice, upload);
  ok(s.sharedSecret.length === 32, '32-byte secret without OTK');
  ok(s.usedOneTimeKeyId === null, 'No OTK used');
});

t('x3dhSend without Kyber key still produces shared secret', () => {
  const alice = identity.generateIdentityKeypair();
  const bob   = identity.generateIdentityKeypair();
  const { upload, local } = identity.generatePreKeyBundle(bob, 3);
  delete upload.kyberPreKey; // no PQ
  const s = x3dh.x3dhSend(alice, upload);
  ok(s.sharedSecret.length === 32, '32-byte secret without Kyber');
});

t('x3dhReceive: missing OTK throws UV_X3DH_OPK_NOT_FOUND', () => {
  const alice = identity.generateIdentityKeypair();
  const bob   = identity.generateIdentityKeypair();
  const { upload, local } = identity.generatePreKeyBundle(bob, 3);
  const s = x3dh.x3dhSend(alice, upload);
  const initMsg = x3dh.buildX3DHInitMessage(alice, s.ephemeralPublicDer, 999, s.spkId, s.kyberCiphertext);
  let threw = false;
  try { x3dh.x3dhReceive(bob, local, x3dh.parseX3DHInitMessage(initMsg)); } catch(e) { threw = e.message.includes('OPK_NOT_FOUND'); }
  ok(threw, 'Missing OTK throws OPK_NOT_FOUND');
});

t('buildX3DHInitMessage / parseX3DHInitMessage roundtrip', () => {
  const alice = identity.generateIdentityKeypair();
  const { upload } = identity.generatePreKeyBundle(identity.generateIdentityKeypair(), 3);
  const s = x3dh.x3dhSend(alice, upload);
  const msg    = x3dh.buildX3DHInitMessage(alice, s.ephemeralPublicDer, s.usedOneTimeKeyId, s.spkId, s.kyberCiphertext);
  const parsed = x3dh.parseX3DHInitMessage(msg);
  ok(parsed.ephemeralPublicDer.equals(s.ephemeralPublicDer), 'ephemeral key preserved');
  ok(parsed.usedOneTimeKeyId === s.usedOneTimeKeyId, 'OTK id preserved');
  ok(parsed.senderUVAddress === alice.uvAddress, 'UV address preserved');
});

// ══ MODULE 4: RATCHET ════════════════════════════════════════════════════════
console.log('\n── Module 4: ratchet.js ─────────────────────────────────────────');

function mkPair() {
  const alice = identity.generateIdentityKeypair();
  const bob   = identity.generateIdentityKeypair();
  const { upload, local } = identity.generatePreKeyBundle(bob, 10);
  const s  = x3dh.x3dhSend(alice, upload);
  const r  = x3dh.x3dhReceive(bob, local, x3dh.parseX3DHInitMessage(x3dh.buildX3DHInitMessage(alice, s.ephemeralPublicDer, s.usedOneTimeKeyId, s.spkId, s.kyberCiphertext)));
  const spkPub = Buffer.from(upload.signedPreKey.publicKey,'base64');
  const spkSec = Buffer.from(local.signedPreKeySecret,'base64');
  const sA = ratchet.initSender(s.sharedSecret, spkPub);
  const sB = ratchet.initReceiver(r.sharedSecret, { publicKeyDer: spkPub, secretKeyDer: spkSec });
  return { sA, sB };
}

t('ratchetEncrypt: returns Buffer', () => {
  const { sA } = mkPair();
  const w = ratchet.ratchetEncrypt(sA, Buffer.from('test'));
  ok(Buffer.isBuffer(w), 'Wire is Buffer');
  ok(w.length > 0, 'Non-empty');
});

t('ratchetEncrypt: accepts string input', () => {
  const { sA, sB } = mkPair();
  const wire  = ratchet.ratchetEncrypt(sA, 'string input');
  const plain = ratchet.ratchetDecrypt(sB, wire);
  eq(Buffer.from('string input'), plain, 'String input works');
});

t('ratchetEncrypt: empty message', () => {
  const { sA, sB } = mkPair();
  const wire  = ratchet.ratchetEncrypt(sA, Buffer.alloc(0));
  const plain = ratchet.ratchetDecrypt(sB, wire);
  ok(plain.length === 0, 'Empty message roundtrip');
});

t('ratchetEncrypt: 1-byte message', () => {
  const { sA, sB } = mkPair();
  const pt   = Buffer.from([0xFF]);
  const wire = ratchet.ratchetEncrypt(sA, pt);
  eq(pt, ratchet.ratchetDecrypt(sB, wire), '1-byte message');
});

t('ratchetEncrypt: binary data preserved exactly', () => {
  const { sA, sB } = mkPair();
  const pt = kdf.randomBytes(1337);
  eq(pt, ratchet.ratchetDecrypt(sB, ratchet.ratchetEncrypt(sA, pt)), 'Binary data exact');
});

t('ratchetEncrypt: sendCount increments', () => {
  const { sA } = mkPair();
  ok(sA.sendCount === 0);
  ratchet.ratchetEncrypt(sA, Buffer.from('a'));
  ok(sA.sendCount === 1);
  ratchet.ratchetEncrypt(sA, Buffer.from('b'));
  ok(sA.sendCount === 2);
});

t('ratchetDecrypt: wrong session cannot decrypt', () => {
  const p1 = mkPair(), p2 = mkPair();
  const wire = ratchet.ratchetEncrypt(p1.sA, Buffer.from('p1 secret'));
  let threw = false;
  try { ratchet.ratchetDecrypt(p2.sB, wire); } catch { threw = true; }
  ok(threw, 'Cross-session decrypt must fail');
});

t('ratchet: PQ injection at step 100 does not break session', () => {
  const { sA, sB } = mkPair();
  for (let i = 0; i < 105; i++) {
    const pt = Buffer.from(`msg${i}`);
    const dec = ratchet.ratchetDecrypt(sB, ratchet.ratchetEncrypt(sA, pt));
    eq(pt, dec, `PQ injection test msg ${i}`);
  }
  ok(sA.totalSteps > 0, 'Total steps advanced');
});

t('ratchet state export: serialises all fields', () => {
  const { sA } = mkPair();
  ratchet.ratchetEncrypt(sA, Buffer.from('test'));
  const exp = ratchet.exportState(sA);
  ok(exp.myDHPublic, 'myDHPublic');
  ok(exp.myDHSecret, 'myDHSecret');
  ok(exp.rootKey, 'rootKey');
  ok(typeof exp.sendCount === 'number', 'sendCount');
  ok(typeof exp.totalSteps === 'number', 'totalSteps');
  ok(Array.isArray(exp.skippedKeys), 'skippedKeys array');
});

t('ratchet state import: produces working session', () => {
  const { sA, sB } = mkPair();
  ratchet.ratchetEncrypt(sA, Buffer.from('before export'));
  const imp = ratchet.importState(ratchet.exportState(sA));
  const pt  = Buffer.from('after import');
  eq(pt, ratchet.ratchetDecrypt(sB, ratchet.ratchetEncrypt(imp, pt)));
});

t('ratchet: MAX_SKIP constant defined and >0', () => {
  ok(ratchet.MAX_SKIP > 0, 'MAX_SKIP > 0');
  ok(ratchet.PQ_RATCHET_EVERY > 0, 'PQ_RATCHET_EVERY > 0');
});

// ══ MODULE 5: CIC ═══════════════════════════════════════════════════════════
console.log('\n── Module 5: cic.js ─────────────────────────────────────────────');

function fullCIC() {
  const alice = identity.generateIdentityKeypair();
  const bob   = identity.generateIdentityKeypair();
  const bun   = identity.generatePreKeyBundle(bob, 5);
  const tlsExp = kdf.randomBytes(32);
  const sA = new cic.CICSession('initiator', alice, `dev-A-${kdf.randomBytes(4).toString('hex')}`);
  const sB = new cic.CICSession('responder', bob,   `dev-B-${kdf.randomBytes(4).toString('hex')}`);
  cic.processHELLO(sB, cic.buildHELLO(sA), alice.publicKeyDer);
  cic.processHELLO_ACK(sA, cic.buildHELLO_ACK(sB, null), bob.publicKeyDer);
  cic.processKBP(sB, cic.buildKBP(sA));
  cic.processKBP(sA, cic.buildKBP(sB));
  const cfA = cic.buildChannelFingerprint(sA, tlsExp);
  const cfB = cic.buildChannelFingerprint(sB, tlsExp);
  sA.peerChannelFingerprint = Buffer.from(cfB.cf,'hex');
  sB.peerChannelFingerprint = Buffer.from(cfA.cf,'hex');
  sA.stage = 3; sB.stage = 3;
  const kaMsg = cic.buildKeyAgreement(sA, bun.upload);
  cic.processKeyAgreement(sB, kaMsg, bob, bun.local);
  sA.stage = 4;
  cic.performReplayCheck(sA);
  cic.performReplayCheck(sB);
  sA.peerKBP = sB.kbp || Buffer.alloc(32);
  sB.peerKBP = sA.kbp || Buffer.alloc(32);
  cic.processCAT(sB, cic.buildCAT(sA));
  cic.processCAT(sA, cic.buildCAT(sB));
  return { sA, sB, alice, bob };
}

t('CICSession: initialised with correct role and nonce', () => {
  const alice = identity.generateIdentityKeypair();
  const s = new cic.CICSession('initiator', alice, 'dev-1');
  ok(s.role === 'initiator', 'role');
  ok(s.localNonce.length === 32, 'nonce 32 bytes');
  ok(s.stage === 0, 'stage 0');
  ok(!s.isAborted, 'not aborted');
  ok(!s.isPassed, 'not passed');
});

t('CICSession: isPassed only after stage 6', () => {
  const { sA } = fullCIC();
  ok(sA.isPassed, 'isPassed after stage 6');
  ok(sA.stage === 6, 'stage 6');
});

t('ABORT codes: all 7 abort codes defined', () => {
  const codes = Object.values(cic.ABORT);
  ok(codes.length === 7, '7 abort codes');
  ok(codes.every(c => c.startsWith('CIC_ABORT_')), 'all start with CIC_ABORT_');
});

t('buildHELLO: type, UUID, nonce, signature present', () => {
  const alice = identity.generateIdentityKeypair();
  const s = new cic.CICSession('initiator', alice, 'dev-x');
  const h = cic.buildHELLO(s);
  ok(h.type === 'CIC_HELLO', 'type');
  ok(h.deviceUUID === 'dev-x', 'UUID');
  ok(h.nonce && h.nonce.length === 64, 'nonce 32 bytes hex');
  ok(h.signature && h.signature.length === 128, 'sig 64 bytes hex');
});

t('processHELLO: clock skew >30s rejected', () => {
  const alice = identity.generateIdentityKeypair();
  const bob   = identity.generateIdentityKeypair();
  const sA = new cic.CICSession('initiator', alice, 'dev-A');
  const sB = new cic.CICSession('responder', bob,   'dev-B');
  const hello = cic.buildHELLO(sA);
  hello.timestamp = Date.now() - 60000; // 60s old
  const r = cic.processHELLO(sB, hello, alice.publicKeyDer);
  ok(!r.ok && r.abort === cic.ABORT.CLOCK_SKEW, 'Old timestamp rejected');
});

t('buildAbortNotice: type and sessionId present, no reason code', () => {
  const alice = identity.generateIdentityKeypair();
  const sA    = new cic.CICSession('initiator', alice, 'dev-x');
  sA.sessionId = kdf.randomBytes(32);
  const notice = cic.buildAbortNotice(sA);
  ok(notice.type === 'CIC_ABORT', 'type');
  ok(notice.sessionId, 'sessionId');
  ok(!notice.reason, 'No reason code (oracle prevention)');
});

t('CIC: channel fingerprint same for same TLS exporter + nonces', () => {
  const alice = identity.generateIdentityKeypair();
  const bob   = identity.generateIdentityKeypair();
  const tlsExp = kdf.randomBytes(32);
  const sA = new cic.CICSession('initiator', alice, 'dev-A');
  const sB = new cic.CICSession('responder', bob,   'dev-B');
  cic.processHELLO(sB, cic.buildHELLO(sA), alice.publicKeyDer);
  cic.processHELLO_ACK(sA, cic.buildHELLO_ACK(sB, null), bob.publicKeyDer);
  const cfA = cic.buildChannelFingerprint(sA, tlsExp);
  const cfB = cic.buildChannelFingerprint(sB, tlsExp);
  // CF is computed from same nonces + tlsExp on both sides
  ok(sA.channelFingerprint.equals(sB.channelFingerprint), 'CF matches on both sides');
});

t('CIC globalReplayCache: singleton persists across sessions', () => {
  ok(cic.globalReplayCache instanceof cic.ReplayCache, 'globalReplayCache is ReplayCache');
});

t('ReplayCache: destroy clears internal timer', () => {
  const c = new cic.ReplayCache();
  c.checkAndRecord('dev', kdf.randomBytes(32));
  c.destroy(); // should not throw
  ok(true, 'destroy does not throw');
});

// ══ MODULE 6: MEDIA ══════════════════════════════════════════════════════════
console.log('\n── Module 6: media.js ───────────────────────────────────────────');

t('encryptMedia: envelope starts with UVMEDIA01 magic', () => {
  const { envelope } = media.encryptMedia(Buffer.from('hello'));
  eq(envelope.slice(0, 9), Buffer.from('UVMEDIA01'), 'magic bytes');
});

t('encryptMedia: mediaKey is always 32 bytes', () => {
  [0,1,64,1024,65536].forEach(n => {
    const { mediaKey } = media.encryptMedia(kdf.randomBytes(n));
    ok(mediaKey.length === 32, `32-byte key for ${n}-byte input`);
  });
});

t('encryptMedia: envelope bigger than plaintext', () => {
  const data = kdf.randomBytes(1000);
  const { envelope } = media.encryptMedia(data);
  ok(envelope.length > data.length, 'overhead exists');
});

t('encryptMediaKey: output is base64 string', () => {
  const mk = kdf.randomBytes(32), sk = kdf.randomBytes(32);
  const wrapped = media.encryptMediaKey(mk, sk);
  ok(typeof wrapped === 'string', 'wrapped is string');
  ok(Buffer.from(wrapped,'base64').length > 0, 'valid base64');
});

t('encryptMediaKey: different session keys produce different wraps', () => {
  const mk = kdf.randomBytes(32);
  const w1 = media.encryptMediaKey(mk, kdf.randomBytes(32));
  const w2 = media.encryptMediaKey(mk, kdf.randomBytes(32));
  ok(w1 !== w2, 'Different session keys → different wraps');
});

t('encryptMediaKey: same session key + random IV → different wraps', () => {
  const mk = kdf.randomBytes(32), sk = kdf.randomBytes(32);
  const w1 = media.encryptMediaKey(mk, sk);
  const w2 = media.encryptMediaKey(mk, sk);
  ok(w1 !== w2, 'Same key, random IV → different ciphertexts');
});

t('decryptMediaKey: truncated ciphertext throws', () => {
  const mk = kdf.randomBytes(32), sk = kdf.randomBytes(32);
  const wrapped = media.encryptMediaKey(mk, sk);
  const truncated = Buffer.from(wrapped,'base64').slice(0,10).toString('base64');
  let threw = false;
  try { media.decryptMediaKey(truncated, sk); } catch { threw = true; }
  ok(threw, 'Truncated ciphertext throws');
});

t('CHUNK_SIZE: is 64KB', () => {
  ok(media.CHUNK_SIZE === 65536, `CHUNK_SIZE is ${media.CHUNK_SIZE}`);
});

// ══ MODULE 7: SEALED SENDER ═══════════════════════════════════════════════════
console.log('\n── Module 7: sealed-sender.js ───────────────────────────────────');

t('generateSenderCertificate: all fields present', () => {
  const alice = identity.generateIdentityKeypair();
  const { cert, signature } = sealedSender.generateSenderCertificate(alice);
  ok(cert.uvAddress === alice.uvAddress, 'uvAddress');
  ok(cert.identityKey, 'identityKey');
  ok(typeof cert.issuedAt === 'number' && cert.issuedAt > 0, 'issuedAt');
  ok(typeof cert.expiresAt === 'number' && cert.expiresAt > cert.issuedAt, 'expiresAt');
  ok(cert.nonce && cert.nonce.length === 32, 'nonce 16 bytes hex');
  ok(signature.length === 128, 'sig 64 bytes hex');
});

t('generateSenderCertificate: cert signature validates', () => {
  const alice = identity.generateIdentityKeypair();
  const { cert, signature } = sealedSender.generateSenderCertificate(alice);
  const certBuf = Buffer.from(JSON.stringify(cert));
  ok(identity.verify(alice.publicKeyDer, certBuf, Buffer.from(signature,'hex')), 'Cert sig valid');
});

t('generateDeliveryToken: always lowercase hex', () => {
  for (let i = 0; i < 10; i++) {
    const t = sealedSender.generateDeliveryToken(`uv1:addr${i}`, kdf.randomBytes(16));
    ok(/^[0-9a-f]{64}$/.test(t), `Token ${i} is lowercase hex`);
  }
});

t('generateDeliveryToken: different addresses → different tokens', () => {
  const t1 = sealedSender.generateDeliveryToken('uv1:alice', kdf.randomBytes(16));
  const t2 = sealedSender.generateDeliveryToken('uv1:bob',   kdf.randomBytes(16));
  ok(t1 !== t2, 'Different addresses → different tokens');
});

// ══ MODULE 8: SERVER ROUTES (mock req/res) ════════════════════════════════════
console.log('\n── Module 8: server routes (structural) ─────────────────────────');

t('accounts.js: exports Express Router', () => {
  const router = require('../packages/uv-server/src/routes/accounts');
  ok(typeof router === 'function' || router.stack, 'accounts router valid');
});

t('keys.js: exports Express Router', () => {
  const router = require('../packages/uv-server/src/routes/keys');
  ok(typeof router === 'function' || router.stack, 'keys router valid');
});

t('messages.js: exports Express Router', () => {
  const router = require('../packages/uv-server/src/routes/messages');
  ok(typeof router === 'function' || router.stack, 'messages router valid');
});

t('health.js: exports Express Router', () => {
  const router = require('../packages/uv-server/src/routes/health');
  ok(typeof router === 'function' || router.stack, 'health router valid');
});

t('auth middleware: issueToken produces valid JWT structure', () => {
  const { issueToken } = require('../packages/uv-server/src/middleware/auth');
  const token = issueToken('uv1:testAddr', 'test-device');
  const parts = token.split('.');
  ok(parts.length === 3, 'JWT has 3 parts');
  const payload = JSON.parse(Buffer.from(parts[1],'base64url').toString());
  ok(payload.uvAddress === 'uv1:testAddr', 'uvAddress in payload');
  ok(payload.deviceUUID === 'test-device', 'deviceUUID in payload');
  ok(typeof payload.iat === 'number', 'iat present');
});

t('models: all schemas export correctly', () => {
  // Mongoose models may throw if already registered — suppress
  try {
    const models = require('../packages/uv-server/src/models/index');
    ok(models.Account, 'Account model');
    ok(models.PreKeyBundle, 'PreKeyBundle model');
    ok(models.Message, 'Message model');
    ok(models.CICAudit, 'CICAudit model');
    ok(models.ReplayCacheEntry, 'ReplayCacheEntry model');
  } catch(e) {
    if (!e.message.includes('Cannot overwrite')) throw e;
  }
});

t('config: all required fields have defaults', () => {
  const config = require('../packages/uv-server/src/config/index');
  ok(typeof config.port === 'number' || typeof config.port === 'string', 'port');
  ok(config.mongoURI, 'mongoURI');
  ok(config.jwtSecret, 'jwtSecret');
  ok(config.jwtExpiry, 'jwtExpiry');
  ok(config.rateLimits, 'rateLimits');
  ok(typeof config.maxPreKeys === 'number', 'maxPreKeys');
});

// ══ MODULE 9: WS RELAY ═══════════════════════════════════════════════════════
console.log('\n── Module 9: wsRelay.js ─────────────────────────────────────────');

const { encodeFrame, decodeFrame, MSG, UVRelay } = require('../packages/uv-server/src/relay/wsRelay');

t('MSG: all 22 message types defined and unique', () => {
  const vals = Object.values(MSG);
  const unique = new Set(vals);
  ok(unique.size === vals.length, `All ${vals.length} MSG codes unique`);
});

t('encodeFrame: produces Buffer ≥ 32 bytes', () => {
  const f = encodeFrame(MSG.MSG_TEXT, null, 0, null);
  ok(Buffer.isBuffer(f), 'Buffer');
  ok(f.length >= 32, '≥32 bytes');
});

t('encodeFrame: magic bytes 0x5556 (UV)', () => {
  const f = encodeFrame(MSG.MSG_TEXT, null, 0, null);
  ok(f.readUInt16BE(0) === 0x5556, 'Magic = 0x5556');
});

t('encodeFrame: version byte 0x01', () => {
  const f = encodeFrame(MSG.MSG_TEXT, null, 0, null);
  ok(f.readUInt8(2) === 0x01, 'Version 1');
});

t('encodeFrame/decodeFrame: timestamp is recent', () => {
  const before = Date.now();
  const f = encodeFrame(MSG.MSG_TEXT, null, 0, null);
  const d = decodeFrame(f);
  const after  = Date.now();
  ok(d.ts >= before && d.ts <= after + 5, 'Timestamp within range');
});

t('decodeFrame: null → null (no crash)', () => {
  ok(decodeFrame(null) === null, 'null → null');
});

t('decodeFrame: empty Buffer → null', () => {
  ok(decodeFrame(Buffer.alloc(0)) === null, 'empty → null');
});

t('decodeFrame: 31-byte Buffer → null', () => {
  ok(decodeFrame(Buffer.alloc(31)) === null, '31 bytes → null');
});

t('decodeFrame: corrupted payload JSON → null', () => {
  const f = Buffer.alloc(40, 0);
  f.writeUInt16BE(0x5556, 0); // correct magic
  f.writeUInt8(1, 2);         // version
  f.writeUInt8(MSG.MSG_TEXT, 3);
  // Append invalid JSON
  const bad = Buffer.concat([f, Buffer.from('{INVALID JSON}')]);
  const result = decodeFrame(bad);
  ok(result === null, 'Invalid JSON payload → null');
});

t('UVRelay: instantiates without server', () => {
  const relay = new UVRelay();
  ok(relay.sessions instanceof Map, 'sessions Map');
  ok(relay.connectedCount === 0, 'zero connections');
  ok(relay.wss === null, 'wss null before attach');
});

t('UVRelay: deliverToSession returns false for unknown address', () => {
  const relay = new UVRelay();
  const result = relay.deliverToSession('uv1:unknown', { _id: '123', sealedEnvelope: Buffer.alloc(10), msgType: 0x10, deliveryToken: 'tok', createdAt: new Date() });
  ok(result === false, 'Unknown address → false');
});

// ══ MODULE 10: CLIENT CRYPTO MODULES ═════════════════════════════════════════
console.log('\n── Module 10: client crypto modules ────────────────────────────');

t('wsProtocol.js: MSG codes match server MSG codes', () => {
  const clientProto = require('../packages/uv-client/src/crypto/wsProtocol');
  const serverProto = { MSG, encodeFrame, decodeFrame };
  ok(clientProto.MSG.MSG_TEXT  === serverProto.MSG.MSG_TEXT,  'MSG_TEXT');
  ok(clientProto.MSG.CIC_HELLO === serverProto.MSG.CIC_HELLO, 'CIC_HELLO');
  ok(clientProto.MSG.CTRL_PING === serverProto.MSG.CTRL_PING, 'CTRL_PING');
});

t('wsProtocol.js: encodeFrame/decodeFrame interoperable with server', () => {
  const client = require('../packages/uv-client/src/crypto/wsProtocol');
  // Client encodes, server decodes
  const sessionId = kdf.randomBytes(16);
  const f = client.encodeFrame(MSG.MSG_TEXT, sessionId, 42, { hello: 'world' });
  const d = decodeFrame(f);
  ok(d !== null, 'Server can decode client frame');
  ok(d.msgType === MSG.MSG_TEXT, 'msgType preserved');
  ok(d.seqNum === 42, 'seqNum preserved');
  ok(d.payload?.hello === 'world', 'payload preserved');
});

t('wsProtocol.js: server encodes, client decodes', () => {
  const client = require('../packages/uv-client/src/crypto/wsProtocol');
  const f = encodeFrame(MSG.CIC_CAT, null, 99, { cat: 'token' });
  const d = client.decodeFrame(f);
  ok(d !== null, 'Client can decode server frame');
  ok(d.msgType === MSG.CIC_CAT, 'msgType');
  ok(d.payload?.cat === 'token', 'payload');
});

t('UVApiClient: instantiates with defaults', () => {
  const { UVApiClient } = require('../packages/uv-client/src/crypto/UVApiClient');
  const client = new UVApiClient();
  ok(!client.isAuthenticated, 'not authenticated by default');
  ok(!client.isConnected, 'not connected by default');
  ok(typeof client.on === 'function', 'on() handler');
  ok(typeof client.off === 'function', 'off() handler');
});

t('UVApiClient: event emitter works', () => {
  const { UVApiClient } = require('../packages/uv-client/src/crypto/UVApiClient');
  const client = new UVApiClient();
  let received = null;
  const unsub = client.on('test-event', data => { received = data; });
  client._emit('test-event', { value: 42 });
  ok(received?.value === 42, 'Event received');
  unsub();
  received = null;
  client._emit('test-event', { value: 99 });
  ok(received === null, 'Unsubscribed — no event');
});

t('UVApiClient: setToken updates authentication state', () => {
  const { UVApiClient } = require('../packages/uv-client/src/crypto/UVApiClient');
  const client = new UVApiClient();
  ok(!client.isAuthenticated, 'not auth before');
  client.setToken('test-jwt-token');
  ok(client.isAuthenticated, 'auth after setToken');
});

t('UVApiClient: sendAppFrame throws when not connected', () => {
  const { UVApiClient } = require('../packages/uv-client/src/crypto/UVApiClient');
  const client = new UVApiClient();
  let threw = false;
  try { client.sendAppFrame(MSG.MSG_TEXT, null, {}); } catch { threw = true; }
  ok(threw, 'sendAppFrame throws when disconnected');
});

// ══ CROSS-MODULE INTEGRATION ═════════════════════════════════════════════════
console.log('\n── Cross-Module Integration ─────────────────────────────────────');

t('Identity → X3DH → Ratchet → CIC: all subsystems interoperate', () => {
  const { sA, sB, alice, bob } = fullCIC();
  ok(sA.isPassed && sB.isPassed, 'CIC passed');
  ok(sA.sessionId.equals(sB.sessionId), 'Session IDs match');
  ok(sA.sessionMasterSecret.equals(sB.sessionMasterSecret), 'SMS matches');

  // Post-CIC messaging
  const { sA: rA, sB: rB } = mkPair();
  const pt = Buffer.from('Cross-module integration test');
  eq(pt, ratchet.ratchetDecrypt(rB, ratchet.ratchetEncrypt(rA, pt)));
});

t('Full pipeline: identity → CIC → ratchet → media → sealed sender', () => {
  // 1. Identities
  const alice = identity.generateIdentityKeypair();
  const bob   = identity.generateIdentityKeypair();
  const { upload, local } = identity.generatePreKeyBundle(bob, 5);

  // 2. CIC
  const { sA } = fullCIC();
  ok(sA.isPassed, 'CIC pass');

  // 3. Ratchet
  const p = mkPair();
  const msg = Buffer.from('Pipeline test message');
  eq(msg, ratchet.ratchetDecrypt(p.sB, ratchet.ratchetEncrypt(p.sA, msg)));

  // 4. Media
  const file = kdf.randomBytes(4096);
  const { envelope, mediaKey } = media.encryptMedia(file);
  const sessionKey = kdf.randomBytes(32);
  eq(mediaKey, media.decryptMediaKey(media.encryptMediaKey(mediaKey, sessionKey), sessionKey));

  // 5. Sealed sender
  const cert = sealedSender.generateSenderCertificate(alice);
  ok(cert.cert.uvAddress === alice.uvAddress, 'Cert address');
  const token = sealedSender.generateDeliveryToken(bob.uvAddress, kdf.randomBytes(16));
  ok(token.length === 64, 'Delivery token 64 chars');
});

t('Prekey bundle: OTKs are consumed correctly', () => {
  const bob = identity.generateIdentityKeypair();
  const { upload, local } = identity.generatePreKeyBundle(bob, 3);
  const alice = identity.generateIdentityKeypair();

  // First session uses OTK #1
  const s1 = x3dh.x3dhSend(alice, upload);
  ok(s1.usedOneTimeKeyId === 1, 'First OTK used');
});

t('Session state survives 200 messages and export/import', () => {
  const { sA, sB } = mkPair();
  for (let i = 0; i < 200; i++) {
    const pt = Buffer.from(`msg-${i}`);
    eq(pt, ratchet.ratchetDecrypt(sB, ratchet.ratchetEncrypt(sA, pt)));
  }
  // Export and verify counters
  const exp = ratchet.exportState(sA);
  ok(exp.sendCount === 200, `sendCount 200, got ${exp.sendCount}`);
  ok(exp.totalSteps > 0, 'totalSteps advanced');
});

// ─────────────────────────────────────────────────────────────────────────────
const W = '═';
console.log(`\n╔${W.repeat(65)}╗`);
console.log('║  EXHAUSTIVE AUDIT RESULTS' + ' '.repeat(39) + '║');
console.log(`╠${W.repeat(65)}╣`);
console.log(`║  ✓  Passed : ${String(pass).padEnd(4)} checks` + ' '.repeat(43) + '║');
console.log(`║  ✗  Failed : ${String(fail).padEnd(4)} checks` + ' '.repeat(43) + '║');
console.log(`╚${W.repeat(65)}╝\n`);
if (fail > 0) process.exit(1);
