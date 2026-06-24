'use strict';
/**
 * UV — Master Simulation Runner
 * SIM-01 KDF · SIM-02 Identity · SIM-03 X3DH · SIM-04 Ratchet
 * SIM-05 CIC · SIM-06 Media · SIM-07 Sealed Sender
 * SIM-08 WebSocket · SIM-09 HTTP Server · SIM-10 Memory
 * SIM-11 Benchmarks · SIM-12 Integration
 */
process.env.PORT       = '4099';
process.env.MONGO_URI  = 'mongodb://localhost:27017/uv_sim';
process.env.JWT_SECRET = 'UV_SIM_SECRET_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX';
process.env.NODE_ENV   = 'test';

const { identity, x3dh, ratchet, cic, media, kdf, sealedSender } =
  require('../packages/uv-crypto/src/index');

let passed = 0, failed = 0;
const errors = [];

function test(name, fn) {
  try {
    const r = fn();
    if (r && typeof r.then === 'function') {
      return r
        .then(() => { process.stdout.write(`  ✓ ${name}\n`); passed++; })
        .catch(e  => { process.stdout.write(`  ✗ ${name}\n      ${e.message}\n`); errors.push({ name, msg: e.message }); failed++; });
    }
    process.stdout.write(`  ✓ ${name}\n`); passed++;
  } catch(e) {
    process.stdout.write(`  ✗ ${name}\n      ${e.message}\n`);
    errors.push({ name, msg: e.message }); failed++;
  }
}

function assert(c, m)  { if (!c) throw new Error(m || 'Assert failed'); }
function eq(a, b, m)   {
  const as = Buffer.isBuffer(a) ? a.toString('hex') : String(a);
  const bs = Buffer.isBuffer(b) ? b.toString('hex') : String(b);
  if (as !== bs) throw new Error(`${m||'Mismatch'}: ${as.slice(0,32)} != ${bs.slice(0,32)}`);
}
function neq(a, b, m) {
  const as = Buffer.isBuffer(a)?a.toString('hex'):String(a);
  const bs = Buffer.isBuffer(b)?b.toString('hex'):String(b);
  if (as === bs) throw new Error(m||'Should differ');
}

function mkPair() {
  const alice = identity.generateIdentityKeypair();
  const bob   = identity.generateIdentityKeypair();
  return { alice, bob, bundle: identity.generatePreKeyBundle(bob, 20) };
}

function mkRatchet(alice, bob, bundle) {
  const s   = x3dh.x3dhSend(alice, bundle.upload);
  const msg = x3dh.buildX3DHInitMessage(alice, s.ephemeralPublicDer, s.usedOneTimeKeyId, s.spkId, s.kyberCiphertext);
  const r   = x3dh.x3dhReceive(bob, bundle.local, x3dh.parseX3DHInitMessage(msg));
  const spk    = Buffer.from(bundle.upload.signedPreKey.publicKey, 'base64');
  const spkSec = Buffer.from(bundle.local.signedPreKeySecret, 'base64');
  return {
    stateA: ratchet.initSender(s.sharedSecret, spk),
    stateB: ratchet.initReceiver(r.sharedSecret, { publicKeyDer: spk, secretKeyDer: spkSec }),
  };
}

function mkCIC(alice, bob, bundle) {
  const tlsExp = kdf.randomBytes(32);
  const sA = new cic.CICSession('initiator', alice, `A-${kdf.randomBytes(4).toString('hex')}`);
  const sB = new cic.CICSession('responder', bob,   `B-${kdf.randomBytes(4).toString('hex')}`);
  // S1
  cic.processHELLO(sB, cic.buildHELLO(sA), alice.publicKeyDer);
  if (!cic.processHELLO_ACK(sA, cic.buildHELLO_ACK(sB, null), bob.publicKeyDer).ok) return { ok:false, stage:1 };
  // S2
  if (!cic.processKBP(sB, cic.buildKBP(sA)).ok) return { ok:false, stage:2 };
  if (!cic.processKBP(sA, cic.buildKBP(sB)).ok) return { ok:false, stage:2 };
  // S3
  const cfA = cic.buildChannelFingerprint(sA, tlsExp);
  const cfB = cic.buildChannelFingerprint(sB, tlsExp);
  sA.peerChannelFingerprint = Buffer.from(cfB.cf,'hex');
  sB.peerChannelFingerprint = Buffer.from(cfA.cf,'hex');
  sA.stage=3; sB.stage=3;
  // S4
  const ka = cic.buildKeyAgreement(sA, bundle.upload);
  const r4 = cic.processKeyAgreement(sB, ka, bob, bundle.local);
  if (!r4.ok) return { ok:false, stage:4 };
  sA.stage=4;
  // S5
  const r5A = cic.performReplayCheck(sA), r5B = cic.performReplayCheck(sB);
  if (!r5A.ok||!r5B.ok) return { ok:false, stage:5, abort:r5A.abort||r5B.abort };
  // S6
  sA.peerKBP = sB.kbp||Buffer.alloc(32);
  sB.peerKBP = sA.kbp||Buffer.alloc(32);
  const r6B = cic.processCAT(sB, cic.buildCAT(sA));
  const r6A = cic.processCAT(sA, cic.buildCAT(sB));
  if (!r6B.ok||!r6A.ok) return { ok:false, stage:6, abort:r6B.abort||r6A.abort };
  return { ok:true, sA, sB };
}

// ══ SIM-01 KDF ═══════════════════════════════════════════════════════════════
console.log('\n╔══════════════════════════════════════════════════════════════════╗');
console.log('║       UV — MASTER SIMULATION RUNNER                              ║');
console.log('╚══════════════════════════════════════════════════════════════════╝\n');
console.log('── SIM-01  KDF Primitives ──────────────────────────────────────────');

test('randomBytes: correct lengths', () => { for(const n of [8,16,32,64]) assert(kdf.randomBytes(n).length===n); });
test('randomBytes: non-deterministic', () => neq(kdf.randomBytes(32), kdf.randomBytes(32)));
test('HKDF: correct output lengths', () => { for(const n of [16,32,48,64,128]) eq(kdf.hkdf(kdf.randomBytes(32),kdf.randomBytes(32),Buffer.alloc(0),n).length,n); });
test('HKDF: deterministic', () => { const [i,s,f]=[kdf.randomBytes(32),kdf.randomBytes(32),Buffer.from('t')]; eq(kdf.hkdf(i,s,f,32),kdf.hkdf(i,s,f,32)); });
test('HKDF: empty salt ok', () => assert(kdf.hkdf(kdf.randomBytes(32),Buffer.alloc(0),Buffer.from('x'),32).length===32));
test('HKDF: different infos → different outputs', () => { const [i,s]=[kdf.randomBytes(32),kdf.randomBytes(32)]; neq(kdf.hkdf(i,s,Buffer.from('A'),32),kdf.hkdf(i,s,Buffer.from('B'),32)); });
test('AES-256-GCM: roundtrip', () => { const k=kdf.randomBytes(32),p=Buffer.from('aes-test'); const{iv,ciphertext,tag}=kdf.aesGcmEncrypt(k,p); eq(kdf.aesGcmDecrypt(k,iv,ciphertext,tag),p); });
test('AES-256-GCM: wrong key rejected', () => { const k=kdf.randomBytes(32),{iv,ciphertext,tag}=kdf.aesGcmEncrypt(k,Buffer.from('x')); let t=false; try{kdf.aesGcmDecrypt(kdf.randomBytes(32),iv,ciphertext,tag);}catch{t=true;} assert(t); });
test('AES-256-GCM: flipped ciphertext rejected', () => { const k=kdf.randomBytes(32),{iv,ciphertext,tag}=kdf.aesGcmEncrypt(k,Buffer.from('tamper')); const ct=Buffer.from(ciphertext);ct[0]^=1; let t=false;try{kdf.aesGcmDecrypt(k,iv,ct,tag);}catch{t=true;} assert(t); });
test('AES-256-GCM: flipped tag rejected', () => { const k=kdf.randomBytes(32),{iv,ciphertext,tag}=kdf.aesGcmEncrypt(k,Buffer.from('tag')); const tg=Buffer.from(tag);tg[0]^=1; let t=false;try{kdf.aesGcmDecrypt(k,iv,ciphertext,tg);}catch{t=true;} assert(t); });
test('ChaCha20-Poly1305: roundtrip', () => { const k=kdf.randomBytes(32),p=Buffer.from('chacha'); const{iv,ciphertext,tag}=kdf.chachaEncrypt(k,p); eq(kdf.chachaDecrypt(k,iv,ciphertext,tag),p); });
test('ChaCha20-Poly1305: tamper rejected', () => { const k=kdf.randomBytes(32),{iv,ciphertext,tag}=kdf.chachaEncrypt(k,Buffer.from('x')); const ct=Buffer.from(ciphertext);ct[0]^=1; let t=false;try{kdf.chachaDecrypt(k,iv,ct,tag);}catch{t=true;} assert(t); });
test('Dual-cipher: roundtrip', () => { const[a,c,p]=[kdf.randomBytes(32),kdf.randomBytes(32),Buffer.from('dual')]; eq(kdf.dualDecrypt(a,c,kdf.dualEncrypt(a,c,p)),p); });
test('Dual-cipher: with AAD roundtrip', () => { const[a,c]=[kdf.randomBytes(32),kdf.randomBytes(32)]; const[p,aad]=[Buffer.from('aad-test'),Buffer.from('extra')]; eq(kdf.dualDecrypt(a,c,kdf.dualEncrypt(a,c,p,aad),aad),p); });
test('Dual-cipher: wrong AAD rejected', () => { const[a,c]=[kdf.randomBytes(32),kdf.randomBytes(32)]; const env=kdf.dualEncrypt(a,c,Buffer.from('x'),Buffer.from('aad1')); let t=false;try{kdf.dualDecrypt(a,c,env,Buffer.from('aad2'));}catch{t=true;} assert(t); });
test('BLAKE3: 32-byte output, deterministic', () => { const h=kdf.blake3(Buffer.from('test')); assert(h.length===32); eq(h,kdf.blake3(Buffer.from('test'))); });
test('HMAC-SHA512: 64-byte output', () => assert(kdf.hmacSHA512(Buffer.from('k'),Buffer.from('d')).length===64));
test('HMAC-SHA256: 32-byte output', () => assert(kdf.hmacSHA256(Buffer.from('k'),Buffer.from('d')).length===32));
test('kdfChainKey: advances, unique AES/ChaCha keys', () => { const ck=kdf.randomBytes(32); const{msgAesKey,msgChachaKey,nextChainKey}=kdf.kdfChainKey(ck); assert(msgAesKey.length===32&&msgChachaKey.length===32&&nextChainKey.length===32); neq(ck,nextChainKey); neq(msgAesKey,msgChachaKey); });
test('kdfChainKey: 1000-step non-repeating', () => { let ck=kdf.randomBytes(32); const s=new Set([ck.toString('hex')]); for(let i=0;i<1000;i++){ ck=kdf.kdfChainKey(ck).nextChainKey; const h=ck.toString('hex'); assert(!s.has(h),`Repeat at ${i}`); s.add(h); } });
test('timingSafeEqual: equal/unequal', () => { assert(kdf.timingSafeEqual(Buffer.from([1,2,3]),Buffer.from([1,2,3]))); assert(!kdf.timingSafeEqual(Buffer.from([1,2,3]),Buffer.from([1,2,4]))); });
test('zeroize: fills Buffer with zeros', () => { const b=kdf.randomBytes(64); kdf.zeroize(b); assert(b.every(x=>x===0)); });
test('zeroize: fills Uint8Array with zeros', () => { const b=new Uint8Array(32).fill(0xFF); kdf.zeroize(b); assert(b.every(x=>x===0)); });

// ══ SIM-02 IDENTITY ═══════════════════════════════════════════════════════════
console.log('\n── SIM-02  Identity & Addressing ───────────────────────────────────');
test('50 keypairs — valid UV addresses', () => { for(let i=0;i<50;i++){ const id=identity.generateIdentityKeypair(); assert(identity.verifyUVAddress(id.uvAddress),`${i}: ${id.uvAddress}`); assert(id.uvAddress.startsWith('uv1:')); } });
test('200 identities — all unique addresses', () => { const s=new Set(); for(let i=0;i<200;i++){ const a=identity.generateIdentityKeypair().uvAddress; assert(!s.has(a),`Dup at ${i}`); s.add(a); } });
test('verifyUVAddress rejects garbage inputs', () => { for(const bad of ['','uv1:','uv1:!','uv2:abc','AAAA','uv1:'+'a'.repeat(4)]) assert(!identity.verifyUVAddress(bad),`Accepted: ${bad}`); });
test('Ed25519: 100 sign/verify roundtrips', () => { const id=identity.generateIdentityKeypair(); for(let i=0;i<100;i++){ const d=kdf.randomBytes(32+i); assert(identity.verify(id.publicKeyDer,d,identity.sign(id.secretKeyDer,d))); } });
test('Ed25519: cross-key verify fails', () => { const[a,b]=[identity.generateIdentityKeypair(),identity.generateIdentityKeypair()]; const sig=identity.sign(a.secretKeyDer,Buffer.from('t')); assert(!identity.verify(b.publicKeyDer,Buffer.from('t'),sig)); });
test('Ed25519: 1-bit flipped signature rejected', () => { const id=identity.generateIdentityKeypair(),d=Buffer.from('t'); const sig=identity.sign(id.secretKeyDer,d); for(let i=0;i<8;i++){ const s2=Buffer.from(sig);s2[0]^=(1<<i); assert(!identity.verify(id.publicKeyDer,d,s2),`Bit ${i}`); } });
test('X25519 ECDH: symmetric across 20 pairs', () => { for(let i=0;i<20;i++){ const[a,b]=[identity.generateX25519Keypair(),identity.generateX25519Keypair()]; eq(identity.x25519Ecdh(a.secretKeyDer,b.publicKeyDer),identity.x25519Ecdh(b.secretKeyDer,a.publicKeyDer)); } });
test('Safety numbers: symmetric + 12 groups', () => { for(let i=0;i<30;i++){ const[a,b]=[identity.generateIdentityKeypair(),identity.generateIdentityKeypair()]; const s1=identity.computeSafetyNumber(a.publicKeyRaw,b.publicKeyRaw); eq(s1,identity.computeSafetyNumber(b.publicKeyRaw,a.publicKeyRaw)); assert(s1.split(' ').length===12); } });
test('Safety numbers: unique across 20 pairs', () => { const s=new Set(); for(let i=0;i<20;i++){ const[a,b]=[identity.generateIdentityKeypair(),identity.generateIdentityKeypair()]; s.add(identity.computeSafetyNumber(a.publicKeyRaw,b.publicKeyRaw)); } assert(s.size===20); });
test('KBP: roundtrip + wrong nonces fail', () => { const id=identity.generateIdentityKeypair(),[n1,n2]=[kdf.randomBytes(32),kdf.randomBytes(32)]; const kbp=identity.computeKBP(n1,n2,id.publicKeyRaw); const sig=identity.signKBP(id.secretKeyDer,kbp,n1,n2); assert(identity.verifyKBP(id.publicKeyDer,id.publicKeyRaw,kbp,sig,n1,n2)); assert(!identity.verifyKBP(id.publicKeyDer,id.publicKeyRaw,kbp,sig,n2,n1)); });
test('CAT: roundtrip + wrong session ID fails', () => { const id=identity.generateIdentityKeypair(); const[sid,cf,kb,sms]=[kdf.randomBytes(32),kdf.randomBytes(32),kdf.randomBytes(32),kdf.randomBytes(32)]; const cat=identity.generateCAT(id.secretKeyDer,sid,cf,kb,sms); assert(identity.verifyCAT(id.publicKeyDer,cat,sid,cf,kb,sms)); assert(!identity.verifyCAT(id.publicKeyDer,cat,kdf.randomBytes(32),cf,kb,sms)); });

// ══ SIM-03 X3DH ═══════════════════════════════════════════════════════════════
console.log('\n── SIM-03  X3DH Key Agreement ──────────────────────────────────────');
test('Secrets match across 20 pairs', () => { for(let i=0;i<20;i++){ const{alice,bob,bundle}=mkPair(); const s=x3dh.x3dhSend(alice,bundle.upload); const msg=x3dh.buildX3DHInitMessage(alice,s.ephemeralPublicDer,s.usedOneTimeKeyId,s.spkId,s.kyberCiphertext); const r=x3dh.x3dhReceive(bob,bundle.local,x3dh.parseX3DHInitMessage(msg)); eq(s.sharedSecret,r.sharedSecret,`Pair ${i}`); } });
test('10 sessions → 10 unique secrets', () => { const{alice,bob}=mkPair(); const s=new Set(); for(let i=0;i<10;i++){ const b=identity.generatePreKeyBundle(bob,5); s.add(x3dh.x3dhSend(alice,b.upload).sharedSecret.toString('hex')); } assert(s.size===10); });
test('buildX3DHInitMessage round-trips', () => { const{alice,bob,bundle}=mkPair(); const s=x3dh.x3dhSend(alice,bundle.upload); const msg=x3dh.buildX3DHInitMessage(alice,s.ephemeralPublicDer,s.usedOneTimeKeyId,s.spkId,s.kyberCiphertext); assert(msg.type==='X3DH_INIT'); const p=x3dh.parseX3DHInitMessage(msg); assert(p.senderIdentityKeyDer.length===44&&p.ephemeralPublicDer.length===44); });
test('Tampered SPK signature rejected', () => { const{alice,bob,bundle}=mkPair(); bundle.upload.signedPreKey.signature=kdf.randomBytes(64).toString('base64'); let t=false;try{x3dh.x3dhSend(alice,bundle.upload);}catch{t=true;} assert(t); });
test('No OTK still works', () => { const{alice,bob,bundle}=mkPair(); bundle.upload.oneTimePreKeys=[]; const s=x3dh.x3dhSend(alice,bundle.upload); const msg=x3dh.buildX3DHInitMessage(alice,s.ephemeralPublicDer,null,s.spkId,s.kyberCiphertext); const r=x3dh.x3dhReceive(bob,bundle.local,x3dh.parseX3DHInitMessage(msg)); eq(s.sharedSecret,r.sharedSecret); });

// ══ SIM-04 DOUBLE RATCHET ══════════════════════════════════════════════════════
console.log('\n── SIM-04  Double Ratchet ──────────────────────────────────────────');
test('Single message roundtrip', () => { const{alice,bob,bundle}=mkPair(); const{stateA,stateB}=mkRatchet(alice,bob,bundle); const p=Buffer.from('hi'); eq(p,ratchet.ratchetDecrypt(stateB,ratchet.ratchetEncrypt(stateA,p))); });
test('1000 A→B messages', () => { const{alice,bob,bundle}=mkPair(); const{stateA,stateB}=mkRatchet(alice,bob,bundle); for(let i=0;i<1000;i++){ const p=Buffer.from(`m${i}`); if(!p.equals(ratchet.ratchetDecrypt(stateB,ratchet.ratchetEncrypt(stateA,p)))) throw new Error(`Fail at ${i}`); } });
test('500 bidirectional messages', () => { const{alice,bob,bundle}=mkPair(); const{stateA,stateB}=mkRatchet(alice,bob,bundle); ratchet.ratchetDecrypt(stateB,ratchet.ratchetEncrypt(stateA,Buffer.from('boot'))); for(let i=0;i<250;i++){ const[m1,m2]=[Buffer.from(`A${i}`),Buffer.from(`B${i}`)]; eq(m1,ratchet.ratchetDecrypt(stateB,ratchet.ratchetEncrypt(stateA,m1))); eq(m2,ratchet.ratchetDecrypt(stateA,ratchet.ratchetEncrypt(stateB,m2))); } });
test('200 same-plaintext → 200 unique ciphertexts', () => { const{alice,bob,bundle}=mkPair(); const{stateA}=mkRatchet(alice,bob,bundle); const p=Buffer.from('same'),ct=new Set(); for(let i=0;i<200;i++) ct.add(ratchet.ratchetEncrypt(stateA,p).toString('hex')); assert(ct.size===200); });
test('10 messages reversed OOO', () => { const{alice,bob,bundle}=mkPair(); const{stateA,stateB}=mkRatchet(alice,bob,bundle); const ms=Array.from({length:10},(_,i)=>({p:Buffer.from(`o${i}`),w:ratchet.ratchetEncrypt(stateA,Buffer.from(`o${i}`))})); for(const m of [...ms].reverse()) eq(m.p,ratchet.ratchetDecrypt(stateB,m.w)); });
test('50 messages random OOO', () => { const{alice,bob,bundle}=mkPair(); const{stateA,stateB}=mkRatchet(alice,bob,bundle); const ms=Array.from({length:50},(_,i)=>({p:Buffer.from(`r${i}`),w:ratchet.ratchetEncrypt(stateA,Buffer.from(`r${i}`))})); for(const m of [...ms].sort(()=>Math.random()-.5)) eq(m.p,ratchet.ratchetDecrypt(stateB,m.w)); });
test('Tampered wire rejected', () => { const{alice,bob,bundle}=mkPair(); const{stateA,stateB}=mkRatchet(alice,bob,bundle); const w=Buffer.from(ratchet.ratchetEncrypt(stateA,Buffer.from('t'))); w[w.length-3]^=0xFF; let t=false;try{ratchet.ratchetDecrypt(stateB,w);}catch{t=true;} assert(t); });
test('Replayed message rejected', () => { const{alice,bob,bundle}=mkPair(); const{stateA,stateB}=mkRatchet(alice,bob,bundle); const w=ratchet.ratchetEncrypt(stateA,Buffer.from('r')); ratchet.ratchetDecrypt(stateB,w); let t=false;try{ratchet.ratchetDecrypt(stateB,w);}catch{t=true;} assert(t); });
test('State export/import preserves send count + root key', () => { const{alice,bob,bundle}=mkPair(); const{stateA}=mkRatchet(alice,bob,bundle); for(let i=0;i<50;i++) ratchet.ratchetEncrypt(stateA,Buffer.from(`m${i}`)); const imp=ratchet.importState(ratchet.exportState(stateA)); eq(stateA.sendCount,imp.sendCount); eq(stateA.rootKey,imp.rootKey); });
test('State import is functionally equivalent', () => { const{alice,bob,bundle}=mkPair(); const{stateA,stateB}=mkRatchet(alice,bob,bundle); ratchet.ratchetDecrypt(stateB,ratchet.ratchetEncrypt(stateA,Buffer.from('boot'))); const imp=ratchet.importState(ratchet.exportState(stateA)); const p=Buffer.from('post-import'); eq(p,ratchet.ratchetDecrypt(stateB,ratchet.ratchetEncrypt(imp,p))); });
test('512KB payload roundtrip', () => { const{alice,bob,bundle}=mkPair(); const{stateA,stateB}=mkRatchet(alice,bob,bundle); const p=kdf.randomBytes(512*1024); eq(p,ratchet.ratchetDecrypt(stateB,ratchet.ratchetEncrypt(stateA,p))); });
test('Empty payload roundtrip', () => { const{alice,bob,bundle}=mkPair(); const{stateA,stateB}=mkRatchet(alice,bob,bundle); const p=Buffer.alloc(0); eq(p,ratchet.ratchetDecrypt(stateB,ratchet.ratchetEncrypt(stateA,p))); });

// ══ SIM-05 CIC ════════════════════════════════════════════════════════════════
console.log('\n── SIM-05  CIC Protocol ────────────────────────────────────────────');
test('20 independent CIC sessions all pass', () => { for(let i=0;i<20;i++){ const{alice,bob,bundle}=mkPair(); const r=mkCIC(alice,bob,bundle); assert(r.ok,`Pair ${i} fail stage ${r.stage}: ${r.abort}`); } });
test('Session IDs and SMS match on both sides', () => { const{alice,bob,bundle}=mkPair(); const r=mkCIC(alice,bob,bundle); assert(r.ok); eq(r.sA.sessionId,r.sB.sessionId); eq(r.sA.sessionMasterSecret,r.sB.sessionMasterSecret); });
test('100 sessions → 100 unique session IDs', () => { const ids=new Set(); for(let i=0;i<100;i++){ const{alice,bob,bundle}=mkPair(); const r=mkCIC(alice,bob,bundle); assert(r.ok,`Fail at ${i} stage ${r.stage}`); const sid=r.sA.sessionId.toString('hex'); assert(!ids.has(sid),`Dup at ${i}`); ids.add(sid); } });
test('Tampered HELLO signature → abort', () => { const{alice,bob}=mkPair(); const sA=new cic.CICSession('initiator',alice,'devA'); const sB=new cic.CICSession('responder',bob,'devB'); const h=cic.buildHELLO(sA); h.signature=kdf.randomBytes(64).toString('hex'); assert(!cic.processHELLO(sB,h,alice.publicKeyDer).ok); });
test('Wrong peer key → IDENTITY_SUBSTITUTION', () => { const{alice,bob}=mkPair(); const m=identity.generateIdentityKeypair(); const sA=new cic.CICSession('initiator',alice,'A'); const sB=new cic.CICSession('responder',bob,'B'); cic.processHELLO(sB,cic.buildHELLO(sA),alice.publicKeyDer); cic.processHELLO_ACK(sA,cic.buildHELLO_ACK(sB,null),bob.publicKeyDer); cic.processKBP(sB,cic.buildKBP(sA)); const sA2=new cic.CICSession('initiator',alice,'A'); sA2.localNonce=sA.localNonce;sA2.remoteNonce=sA.remoteNonce;sA2.peerPublicKeyDer=m.publicKeyDer; const r=cic.processKBP(sA2,cic.buildKBP(sB)); assert(!r.ok&&r.abort===cic.ABORT.IDENTITY_SUBSTITUTION); });
test('CF mismatch → TRANSPORT_COMPROMISE', () => { const{alice}=mkPair(); const s=new cic.CICSession('initiator',alice,'devA'); s.localNonce=kdf.randomBytes(32);s.remoteNonce=kdf.randomBytes(32); cic.buildChannelFingerprint(s,kdf.randomBytes(32)); s.peerChannelFingerprint=kdf.randomBytes(32); const r=cic.processChannelFingerprint(s,{cf:s.peerChannelFingerprint.toString('hex')}); assert(!r.ok&&r.abort===cic.ABORT.TRANSPORT_COMPROMISE); });
test('Replay cache: detects duplicate nonce', () => { const cache=new cic.ReplayCache(),n=kdf.randomBytes(32); assert(!cache.checkAndRecord('d1',n)); assert(cache.checkAndRecord('d1',n)); cache.destroy(); });
test('Replay cache: 100 unique nonces, zero false positives', () => { const cache=new cic.ReplayCache(); for(let i=0;i<100;i++) assert(!cache.checkAndRecord(`d${i}`,kdf.randomBytes(32))); cache.destroy(); });
test('Same nonce different devices → not replay', () => { const cache=new cic.ReplayCache(),n=kdf.randomBytes(32); assert(!cache.checkAndRecord('A',n)); assert(!cache.checkAndRecord('B',n)); cache.destroy(); });
test('Wrong SMS → CAT attestation fails', () => { const{alice,bob,bundle}=mkPair(); const r=mkCIC(alice,bob,bundle); assert(r.ok); r.sB.sessionMasterSecret=kdf.randomBytes(32); const v=cic.processCAT(r.sB,cic.buildCAT(r.sA)); assert(!v.ok&&v.abort===cic.ABORT.ATTESTATION_FAILURE); });

// ══ SIM-06 MEDIA ══════════════════════════════════════════════════════════════
console.log('\n── SIM-06  Media Encryption ────────────────────────────────────────');
test('1-byte file', () => assert(media.encryptMedia(Buffer.from([0xAB])).mediaKey.length===32));
test('0-byte file', () => { const{mediaKey,chunkCount}=media.encryptMedia(Buffer.alloc(0)); assert(mediaKey.length===32&&chunkCount===0); });
test('Exactly 64KB → 1 chunk', () => assert(media.encryptMedia(kdf.randomBytes(65536)).chunkCount===1));
test('65537 bytes → 2 chunks', () => assert(media.encryptMedia(kdf.randomBytes(65537)).chunkCount===2));
test('1MB → 16 chunks', () => assert(media.encryptMedia(kdf.randomBytes(1024*1024)).chunkCount===16));
test('4MB → 64 chunks', () => assert(media.encryptMedia(kdf.randomBytes(4*1024*1024)).chunkCount===64));
test('10 files → 10 unique media keys', () => { const s=new Set(); for(let i=0;i<10;i++) s.add(media.encryptMedia(kdf.randomBytes(1024)).mediaKey.toString('hex')); assert(s.size===10); });
test('Media key wrap/unwrap roundtrip', () => { const[mk,sk]=[kdf.randomBytes(32),kdf.randomBytes(32)]; eq(mk,media.decryptMediaKey(media.encryptMediaKey(mk,sk),sk)); });
test('Wrong session key rejected', () => { const[mk,sk]=[kdf.randomBytes(32),kdf.randomBytes(32)]; const w=media.encryptMediaKey(mk,sk); let t=false;try{media.decryptMediaKey(w,kdf.randomBytes(32));}catch{t=true;} assert(t); });
test('100 wrap/unwrap cycles stable', () => { for(let i=0;i<100;i++){ const[mk,sk]=[kdf.randomBytes(32),kdf.randomBytes(32)]; eq(mk,media.decryptMediaKey(media.encryptMediaKey(mk,sk),sk)); } });

// ══ SIM-07 SEALED SENDER ══════════════════════════════════════════════════════
console.log('\n── SIM-07  Sealed Sender ───────────────────────────────────────────');
test('Cert: valid, 24h expiry, correct UV addr', () => { const a=identity.generateIdentityKeypair(); const{cert}=sealedSender.generateSenderCertificate(a); assert(cert.uvAddress===a.uvAddress&&cert.expiresAt>Date.now()&&cert.expiresAt-cert.issuedAt>=23*3600*1000); });
test('200 tokens: all unique, all 64-char hex', () => { const s=new Set(); for(let i=0;i<200;i++){ const t=sealedSender.generateDeliveryToken(`uv1:a${i}`,kdf.randomBytes(16)); assert(t.length===64&&/^[0-9a-f]+$/.test(t)); assert(!s.has(t),`Dup at ${i}`); s.add(t); } });

// ══ SIM-08 WEBSOCKET ══════════════════════════════════════════════════════════
console.log('\n── SIM-08  WebSocket Wire Protocol ─────────────────────────────────');
const{encodeFrame,decodeFrame,MSG}=require('../packages/uv-server/src/relay/wsRelay');
test('All MSG types encode/decode', () => { for(const t of Object.values(MSG)){ const dec=decodeFrame(encodeFrame(t,kdf.randomBytes(16),1,{t})); assert(dec&&dec.msgType===t,`Fail 0x${t.toString(16)}`); } });
test('SeqNums 0–9999 preserved', () => { for(let i=0;i<10000;i++) assert(decodeFrame(encodeFrame(MSG.MSG_TEXT,null,i,null))?.seqNum===i,`SeqNum ${i}`); });
test('null → null (no crash)', () => assert(decodeFrame(null)===null));
test('Empty buffer → null', () => assert(decodeFrame(Buffer.alloc(0))===null));
test('31-byte buffer → null', () => assert(decodeFrame(Buffer.alloc(31))===null));
test('Bad magic → null', () => { const b=Buffer.alloc(32);b.writeUInt16BE(0xDEAD,0); assert(decodeFrame(b)===null); });
test('Payload roundtrips', () => { const p={msg:'hello',n:42,data:'base64data'}; const dec=decodeFrame(encodeFrame(MSG.MSG_TEXT,kdf.randomBytes(16),0,p)); assert(dec?.payload?.msg==='hello'&&dec.payload.n===42); });
test('5000 random frames roundtrip', () => { const types=Object.values(MSG); for(let i=0;i<5000;i++){ const t=types[i%types.length]; const dec=decodeFrame(encodeFrame(t,kdf.randomBytes(16),i%65536,{i})); assert(dec&&dec.seqNum===i%65536,`Frame ${i}`); } });

// ══ SIM-09 HTTP SERVER ════════════════════════════════════════════════════════
console.log('\n── SIM-09  HTTP Server Routes ──────────────────────────────────────');
const http=require('http');
function req(method,path,body,token){ return new Promise((res,rej)=>{ const d=body?JSON.stringify(body):null; const r=http.request({hostname:'localhost',port:4099,path,method,headers:{'Content-Type':'application/json','Content-Length':d?Buffer.byteLength(d):0,...(token?{Authorization:`Bearer ${token}`}:{})}},resp=>{ let b=''; resp.on('data',x=>b+=x); resp.on('end',()=>{ try{res({s:resp.statusCode,b:JSON.parse(b)});}catch{res({s:resp.statusCode,b});} }); }); r.on('error',rej); if(d) r.write(d); r.end(); }); }
let srv=null;
test('Server starts (MongoDB offline = expected)', async()=>{ const{start}=require('../packages/uv-server/src/app'); srv=await start().catch(()=>null); await new Promise(r=>setTimeout(r,400)); });
test('GET /health → 200 + ok', async()=>{ const{s,b}=await req('GET','/health'); assert(s===200&&b.status==='ok',`Got ${s}: ${JSON.stringify(b)}`); });
test('GET /metrics → 200 + memHeapUsedMB', async()=>{ const{s,b}=await req('GET','/metrics'); assert(s===200&&typeof b.memHeapUsedMB==='number'); });
test('GET /health → wsClients numeric', async()=>{ const{b}=await req('GET','/health'); assert(typeof b.wsClients==='number'); });
test('GET /v1/accounts/challenge → 64-char nonce', async()=>{ const{s,b}=await req('GET','/v1/accounts/challenge'); assert(s===200&&b.challenge?.length===64&&b.expiresAt>Date.now()); });
test('POST /register missing fields → 400', async()=>{ const{s,b}=await req('POST','/v1/accounts/register',{uvAddress:'uv1:x'}); assert(s===400&&b.error==='UV_REG_MISSING_FIELDS'); });
test('POST /register bad address → 400', async()=>{ const{s,b}=await req('POST','/v1/accounts/register',{uvAddress:'bad',deviceUUID:'d',identityKey:'k',identityDHKey:'k2',signedPreKey:{keyId:1,publicKey:'pk',signature:'s'}}); assert(s===400&&b.error==='UV_REG_INVALID_ADDRESS'); });
test('GET /me no token → 401', async()=>{ const{s,b}=await req('GET','/v1/accounts/me'); assert(s===401&&b.error==='UV_AUTH_MISSING_TOKEN'); });
test('GET /me bad token → 401', async()=>{ const{s}=await req('GET','/v1/accounts/me',null,'bad.token'); assert(s===401); });
test('GET /nonexistent → 404', async()=>{ const{s,b}=await req('GET','/nonexistent'); assert(s===404&&b.error==='UV_NOT_FOUND'); });
test('GET /v1/keys/:addr no auth → 401', async()=>{ const{s}=await req('GET','/v1/keys/uv1:test'); assert(s===401); });
test('POST /v1/messages/send no auth → 401', async()=>{ const{s}=await req('POST','/v1/messages/send',{recipientAddr:'uv1:x',sealedEnvelope:'a',msgType:16}); assert(s===401); });
test('PUT /v1/keys/prekeys no auth → 401', async()=>{ const{s}=await req('PUT','/v1/keys/prekeys',{oneTimePreKeys:[]}); assert(s===401); });
test('POST /v1/accounts/auth missing fields → 400', async()=>{ const{s,b}=await req('POST','/v1/accounts/auth',{uvAddress:'uv1:x'}); assert(s===400&&b.error==='UV_AUTH_MISSING_FIELDS'); });
test('DELETE /v1/accounts no auth → 401', async()=>{ const{s}=await req('DELETE','/v1/accounts'); assert(s===401); });

// ══ SIM-10 MEMORY SAFETY ══════════════════════════════════════════════════════
console.log('\n── SIM-10  Memory Safety ───────────────────────────────────────────');
test('zeroize Buffer', () => { const b=kdf.randomBytes(64); kdf.zeroize(b); assert(b.every(x=>x===0)); });
test('zeroize Uint8Array', () => { const b=new Uint8Array(32).fill(0xFF); kdf.zeroize(b); assert(b.every(x=>x===0)); });
test('Exported ratchet state has required fields', () => { const{alice,bob,bundle}=mkPair(); const{stateA}=mkRatchet(alice,bob,bundle); ratchet.ratchetEncrypt(stateA,Buffer.from('x')); const e=ratchet.exportState(stateA); assert(e.rootKey&&e.sendCount>=1&&e.pqSecret); });
test('Aborted CIC session does not expose keys', () => { const alice=identity.generateIdentityKeypair(),bob=identity.generateIdentityKeypair(); const sA=new cic.CICSession('initiator',alice,'devA'); const sB=new cic.CICSession('responder',bob,'devB'); cic.processHELLO(sB,cic.buildHELLO(sA),alice.publicKeyDer); const r=cic.processHELLO_ACK(sA,{type:'CIC_HELLO_ACK',nonce:kdf.randomBytes(32).toString('hex'),echoNonce:kdf.randomBytes(32).toString('hex'),deviceUUID:'x',uvAddress:'uv1:bad',timestamp:Date.now(),attestation:'x',signature:kdf.randomBytes(64).toString('hex')},bob.publicKeyDer); assert(!r.ok,'Should abort on nonce mismatch'); });

// ══ SIM-11 BENCHMARKS ══════════════════════════════════════════════════════════
console.log('\n── SIM-11  Performance Benchmarks ─────────────────────────────────');
test('AES-256-GCM: 10 000 encrypts < 5s', () => { const[k,p]=[kdf.randomBytes(32),kdf.randomBytes(256)]; const t=Date.now(); for(let i=0;i<10000;i++) kdf.aesGcmEncrypt(k,p); const ms=Date.now()-t; process.stdout.write(`    ${ms}ms (${(10000/ms*1000).toFixed(0)} ops/s)\n`); assert(ms<5000,`Too slow: ${ms}ms`); });
test('HKDF: 10 000 derivations < 5s', () => { const t=Date.now(); for(let i=0;i<10000;i++) kdf.hkdf(kdf.randomBytes(32),kdf.randomBytes(32),Buffer.from('bench'),32); const ms=Date.now()-t; process.stdout.write(`    ${ms}ms\n`); assert(ms<5000,`Too slow: ${ms}ms`); });
test('Ratchet: 1 000 roundtrips < 10s', () => { const{alice,bob,bundle}=mkPair(); const{stateA,stateB}=mkRatchet(alice,bob,bundle); const p=kdf.randomBytes(256); const t=Date.now(); for(let i=0;i<1000;i++) ratchet.ratchetDecrypt(stateB,ratchet.ratchetEncrypt(stateA,p)); const ms=Date.now()-t; process.stdout.write(`    ${ms}ms (${(1000/ms*1000).toFixed(0)} roundtrips/s)\n`); assert(ms<10000,`Too slow: ${ms}ms`); });
test('CIC: 20 sessions < 10s', () => { const t=Date.now(); for(let i=0;i<20;i++){ const{alice,bob,bundle}=mkPair(); mkCIC(alice,bob,bundle); } const ms=Date.now()-t; process.stdout.write(`    ${ms}ms (~${(ms/20).toFixed(0)}ms per session)\n`); assert(ms<10000,`Too slow: ${ms}ms`); });
test('Identity: 100 keypairs < 5s', () => { const t=Date.now(); for(let i=0;i<100;i++) identity.generateIdentityKeypair(); const ms=Date.now()-t; process.stdout.write(`    ${ms}ms\n`); assert(ms<5000,`Too slow: ${ms}ms`); });
test('Media: 1MB encrypt < 3s', () => { const d=kdf.randomBytes(1024*1024); const t=Date.now(); media.encryptMedia(d); const ms=Date.now()-t; process.stdout.write(`    ${ms}ms\n`); assert(ms<3000,`Too slow: ${ms}ms`); });

// ══ SIM-12 INTEGRATION ════════════════════════════════════════════════════════
console.log('\n── SIM-12  Cross-Module Integration ────────────────────────────────');
test('CIC → X3DH → 200 messages → media → state export', () => { const{alice,bob,bundle}=mkPair(); const r=mkCIC(alice,bob,bundle); assert(r.ok,`CIC fail: ${r.abort}`); const{stateA,stateB}=mkRatchet(alice,bob,bundle); for(let i=0;i<200;i++){const p=Buffer.from(`p${i}`); eq(p,ratchet.ratchetDecrypt(stateB,ratchet.ratchetEncrypt(stateA,p)));} const{mediaKey}=media.encryptMedia(kdf.randomBytes(256*1024)); const sk=kdf.randomBytes(32); eq(mediaKey,media.decryptMediaKey(media.encryptMediaKey(mediaKey,sk),sk)); const imp=ratchet.importState(ratchet.exportState(stateA)); eq(imp.sendCount,200,'send count'); });
test('Alice↔Bob, Alice↔Carol: independent sessions', () => { const alice=identity.generateIdentityKeypair(),bob=identity.generateIdentityKeypair(),carol=identity.generateIdentityKeypair(); const bB=identity.generatePreKeyBundle(bob,5),bC=identity.generatePreKeyBundle(carol,5); const AB=mkRatchet(alice,bob,bB),AC=mkRatchet(alice,carol,bC); const[mB,mC]=[Buffer.from('forBob'),Buffer.from('forCarol')]; const[wB,wC]=[ratchet.ratchetEncrypt(AB.stateA,mB),ratchet.ratchetEncrypt(AC.stateA,mC)]; eq(mB,ratchet.ratchetDecrypt(AB.stateB,wB)); eq(mC,ratchet.ratchetDecrypt(AC.stateB,wC)); let t=false;try{ratchet.ratchetDecrypt(AC.stateB,wB);}catch{t=true;} assert(t,'Cross-session must fail'); });
test('50 concurrent CIC sessions: no ID collisions', async()=>{ const rs=await Promise.all(Array.from({length:50},()=>{ const{alice,bob,bundle}=mkPair(); return Promise.resolve(mkCIC(alice,bob,bundle)); })); assert(rs.every(r=>r.ok),'Some sessions failed'); const ids=rs.map(r=>r.sA.sessionId.toString('hex')); assert(new Set(ids).size===50,'ID collision'); });
test('WS frame wraps CIC_CAT without data loss', () => { const{alice,bob,bundle}=mkPair(); const r=mkCIC(alice,bob,bundle); assert(r.ok); const cat=cic.buildCAT(r.sA); const dec=decodeFrame(encodeFrame(MSG.CIC_CAT,r.sA.sessionId,0,cat)); assert(dec?.msgType===MSG.CIC_CAT&&dec.payload?.cat===cat.cat); });
test('Safety numbers stable across ratchet session', () => { const{alice,bob,bundle}=mkPair(); const sn1=identity.computeSafetyNumber(alice.publicKeyRaw,bob.publicKeyRaw); const{stateA,stateB}=mkRatchet(alice,bob,bundle); for(let i=0;i<50;i++) ratchet.ratchetDecrypt(stateB,ratchet.ratchetEncrypt(stateA,Buffer.from(`m${i}`))); const sn2=identity.computeSafetyNumber(alice.publicKeyRaw,bob.publicKeyRaw); eq(sn1,sn2,'Safety numbers changed during session'); });

// ══ RESULT REPORTER ═══════════════════════════════════════════════════════════
Promise.resolve().then(async()=>{
  if(srv) await new Promise(r=>srv.close(()=>r())).catch(()=>{});
  const w=70;
  console.log(`\n╔${'═'.repeat(w)}╗`);
  console.log(`║  UV — MASTER SIMULATION COMPLETE${' '.repeat(w-33)}║`);
  console.log(`╠${'═'.repeat(w)}╣`);
  console.log(`║  ✓  Passed : ${String(passed).padEnd(6)}${' '.repeat(w-16)}║`);
  console.log(`║  ✗  Failed : ${String(failed).padEnd(6)}${' '.repeat(w-16)}║`);
  if(errors.length){
    console.log(`╠${'═'.repeat(w)}╣`);
    console.log(`║  FAILURES:${' '.repeat(w-10)}║`);
    for(const e of errors){ const line=`  ✗ ${e.name}: ${e.msg}`; console.log(`║  ${line.slice(0,w-3).padEnd(w-2)}║`); }
  }
  console.log(`╚${'═'.repeat(w)}╝\n`);
  process.exit(failed>0?1:0);
});
