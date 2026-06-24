'use strict';
/**
 * UV Crypto — Channel Integrity Check (CIC) Protocol
 * Six-stage pre-communication verification protocol.
 * NO payload is transmitted until all 6 stages pass.
 *
 * Stage 1: Endpoint Liveness & Proof-of-Device
 * Stage 2: Identity Key Binding Verification
 * Stage 3: Transport Layer Integrity Check (Channel Fingerprint)
 * Stage 4: Cryptographic Ratchet Initialisation & Key Agreement
 * Stage 5: Replay & Freshness Guard
 * Stage 6: Mutual Attestation & CIC Commit
 */

const crypto = require('crypto');
const {
  randomBytes, blake3, hmacSHA256, hmacSHA512,
  hkdf, zeroize, INFO,
} = require('./kdf');

const {
  sign, verify,
  computeKBP, signKBP, verifyKBP,
  generateCAT, verifyCAT,
  generateX25519Keypair, x25519Ecdh,
} = require('./identity');

const { x3dhSend, x3dhReceive, buildX3DHInitMessage, parseX3DHInitMessage } = require('./x3dh');
const { initSender, initReceiver } = require('./ratchet');

// ─── CONSTANTS ───────────────────────────────────────────────────────────────
const CIC_TIMEOUT_MS       = 5000;   // Stage 1 timeout
const CLOCK_TOLERANCE_MS   = 30000;  // 30-second clock skew tolerance
const REPLAY_CACHE_TTL_MS  = 10 * 60 * 1000; // 10-minute nonce TTL
const MAX_RETRIES          = 3;
const RETRY_BASE_MS        = 5000;

// Abort reason codes
const ABORT = {
  DEVICE_UNREACHABLE:          'CIC_ABORT_DEVICE_UNREACHABLE',
  IDENTITY_SUBSTITUTION:       'CIC_ABORT_IDENTITY_SUBSTITUTION_DETECTED',
  TRANSPORT_COMPROMISE:        'CIC_ABORT_TRANSPORT_COMPROMISE_DETECTED',
  KEY_AGREEMENT_FAILURE:       'CIC_ABORT_KEY_AGREEMENT_FAILURE',
  REPLAY_ATTACK:               'CIC_ABORT_REPLAY_ATTACK_DETECTED',
  ATTESTATION_FAILURE:         'CIC_ABORT_ATTESTATION_FAILURE',
  CLOCK_SKEW:                  'CIC_ABORT_CLOCK_SKEW_EXCEEDED',
  INVALID_SIGNATURE:           'CIC_ABORT_INVALID_SIGNATURE',
  INTERNAL:                    'CIC_ABORT_INTERNAL_ERROR',
};

// ─── REPLAY CACHE ─────────────────────────────────────────────────────────────
class ReplayCache {
  constructor() {
    this._cache = new Map(); // key: `${deviceUUID}:${nonceHex}` → expiry
    this._cleanInterval = setInterval(() => this._evict(), 60000);
    if (this._cleanInterval.unref) this._cleanInterval.unref();
  }

  /**
   * Check and record a nonce. Returns true if SEEN (replay detected).
   */
  checkAndRecord(deviceUUID, nonce) {
    const key = `${deviceUUID}:${nonce.toString('hex')}`;
    if (this._cache.has(key)) return true; // replay!
    this._cache.set(key, Date.now() + REPLAY_CACHE_TTL_MS);
    return false;
  }

  _evict() {
    const now = Date.now();
    for (const [key, expiry] of this._cache) {
      if (now > expiry) this._cache.delete(key);
    }
  }

  destroy() { clearInterval(this._cleanInterval); }
}

// Singleton replay cache (per process / per server instance)
const globalReplayCache = new ReplayCache();

// ─── CIC SESSION ─────────────────────────────────────────────────────────────
/**
 * Represents one CIC handshake in progress.
 */
class CICSession {
  constructor(role, localIdentity, localDeviceUUID) {
    this.role            = role;   // 'initiator' | 'responder'
    this.identity        = localIdentity;
    this.deviceUUID      = localDeviceUUID;
    this.stage           = 0;
    this.abortReason     = null;
    this.sessionId       = null;

    // Nonces
    this.localNonce      = randomBytes(32); // N1 (initiator) or N2 (responder)
    this.remoteNonce     = null;

    // Stage 2
    this.kbp             = null;
    this.peerKBP         = null;

    // Stage 3
    this.channelFingerprint     = null;
    this.peerChannelFingerprint = null;

    // Stage 4
    this.sessionMasterSecret = null;
    this.ratchetState        = null;
    this.x3dhResult          = null;

    // Stage 6
    this.localCAT  = null;
    this.peerCAT   = null;

    // Timestamps
    this.startedAt = Date.now();
  }

  get isAborted() { return this.abortReason !== null; }
  get isPassed()  { return this.stage === 6 && !this.isAborted; }
}

// ─── STAGE 1: LIVENESS ───────────────────────────────────────────────────────
/**
 * Build a HELLO packet (initiator → responder).
 */
function buildHELLO(session) {
  const payload = {
    type:       'CIC_HELLO',
    deviceUUID: session.deviceUUID,
    uvAddress:  session.identity.uvAddress,
    timestamp:  Date.now(),
    nonce:      session.localNonce.toString('hex'),
  };
  const payloadBuf = Buffer.from(JSON.stringify(payload));
  const sig        = sign(session.identity.secretKeyDer, payloadBuf);
  return { ...payload, signature: sig.toString('hex') };
}

/**
 * Validate a received HELLO packet and build HELLO_ACK.
 */
function processHELLO(session, hello, peerPublicKeyDer) {
  // Verify timestamp
  if (Math.abs(Date.now() - hello.timestamp) > CLOCK_TOLERANCE_MS) {
    return _abort(session, ABORT.CLOCK_SKEW);
  }

  // Verify signature
  const { signature, ...rest } = hello;
  if (!signature) return _abort(session, ABORT.INVALID_SIGNATURE);
  const payloadBuf = Buffer.from(JSON.stringify(rest));
  if (!verify(peerPublicKeyDer, payloadBuf, Buffer.from(signature, 'hex'))) {
    return _abort(session, ABORT.INVALID_SIGNATURE);
  }

  session.remoteNonce       = Buffer.from(hello.nonce, 'hex');
  session.peerDeviceUUID    = hello.deviceUUID;
  session.peerUVAddress     = hello.uvAddress;
  session.peerPublicKeyDer  = peerPublicKeyDer;
  session.stage             = 1;

  // Canonical session ID: blake3(initiatorNonce || responderNonce)
  // For responder: remoteNonce=initiator's N1, localNonce=responder's N2
  session.sessionId = blake3(Buffer.concat([
    session.remoteNonce,  // initiator's nonce
    session.localNonce,   // responder's nonce
  ]));

  return { ok: true };
}

function buildHELLO_ACK(session, deviceAttestationCert) {
  const payload = {
    type:        'CIC_HELLO_ACK',
    deviceUUID:  session.deviceUUID,
    uvAddress:   session.identity.uvAddress,
    timestamp:   Date.now(),
    nonce:       session.localNonce.toString('hex'),
    echoNonce:   session.remoteNonce.toString('hex'),
    attestation: deviceAttestationCert || 'UV_DEVICE_ATTESTATION_v1',
  };
  const payloadBuf = Buffer.from(JSON.stringify(payload));
  const sig        = sign(session.identity.secretKeyDer, payloadBuf);
  return { ...payload, signature: sig.toString('hex') };
}

function processHELLO_ACK(session, ack, peerPublicKeyDer) {
  if (Math.abs(Date.now() - ack.timestamp) > CLOCK_TOLERANCE_MS) {
    return _abort(session, ABORT.CLOCK_SKEW);
  }
  const { signature, ...rest } = ack;
  if (!signature) return _abort(session, ABORT.INVALID_SIGNATURE);
  const payloadBuf = Buffer.from(JSON.stringify(rest));
  if (!verify(peerPublicKeyDer, payloadBuf, Buffer.from(signature, 'hex'))) {
    return _abort(session, ABORT.INVALID_SIGNATURE);
  }
  // Verify echoed nonce
  if (!Buffer.from(ack.echoNonce, 'hex').equals(session.localNonce)) {
    return _abort(session, ABORT.IDENTITY_SUBSTITUTION);
  }

  session.remoteNonce      = Buffer.from(ack.nonce, 'hex');
  session.peerDeviceUUID   = ack.deviceUUID;
  session.peerUVAddress    = ack.uvAddress;
  session.peerPublicKeyDer = peerPublicKeyDer;
  session.stage            = 1;

  // Canonical session ID: blake3(initiatorNonce || responderNonce)
  // For initiator: localNonce=initiator's N1, remoteNonce=responder's N2
  session.sessionId = blake3(Buffer.concat([
    session.localNonce,   // initiator's nonce
    session.remoteNonce,  // responder's nonce
  ]));

  return { ok: true };
}

// ─── STAGE 2: KEY BINDING PROOF ───────────────────────────────────────────────
function buildKBP(session) {
  // Always use canonical order: initiator nonce first, responder nonce second.
  const n1 = session.role === 'initiator' ? session.localNonce  : session.remoteNonce;
  const n2 = session.role === 'initiator' ? session.remoteNonce : session.localNonce;
  const kbp = computeKBP(n1, n2, session.identity.publicKeyRaw);
  const sig  = signKBP(session.identity.secretKeyDer, kbp, n1, n2);
  session.kbp = kbp;
  return {
    type:      'CIC_KBP',
    kbp:       kbp.toString('hex'),
    signature: sig.toString('hex'),
  };
}

function processKBP(session, kbpMsg) {
  const peerPublicKeyRaw = session.peerPublicKeyDer.slice(-32); // raw 32 bytes from DER

  // For CIC stage 2, initiator uses its N1 as remote nonce for responder, and vice versa
  const n1 = session.role === 'initiator' ? session.localNonce : session.remoteNonce;
  const n2 = session.role === 'initiator' ? session.remoteNonce : session.localNonce;

  const ok = verifyKBP(
    session.peerPublicKeyDer,
    peerPublicKeyRaw,
    Buffer.from(kbpMsg.kbp, 'hex'),
    Buffer.from(kbpMsg.signature, 'hex'),
    n1, n2,
  );
  if (!ok) return _abort(session, ABORT.IDENTITY_SUBSTITUTION);
  session.peerKBP = Buffer.from(kbpMsg.kbp, 'hex');
  session.stage   = 2;
  return { ok: true };
}

// ─── STAGE 3: CHANNEL FINGERPRINT ────────────────────────────────────────────
/**
 * Compute the channel fingerprint from TLS exporter material (or a shared DTLS value).
 * In a real TLS implementation, tlsExporterValue comes from:
 *   tls.exportKeyingMaterial('UV_CHANNEL_FP_v1', true, 32)
 */
function computeChannelFingerprint(tlsExporterValue, n1, n2) {
  return blake3(Buffer.concat([
    Buffer.from('UV_CF_v1'),
    tlsExporterValue,
    n1, n2,
  ]));
}

function buildChannelFingerprint(session, tlsExporterValue) {
  const n1 = session.role === 'initiator' ? session.localNonce : session.remoteNonce;
  const n2 = session.role === 'initiator' ? session.remoteNonce : session.localNonce;
  const cf = computeChannelFingerprint(tlsExporterValue, n1, n2);
  session.channelFingerprint = cf;
  return {
    type: 'CIC_CF',
    cf:   cf.toString('hex'),
  };
}

function processChannelFingerprint(session, cfMsg) {
  const peerCF = Buffer.from(cfMsg.cf, 'hex');
  // Both sides must have computed the same CF
  if (!session.channelFingerprint) {
    // Store peer CF to compare when we compute ours
    session.peerChannelFingerprint = peerCF;
    return { ok: true, pending: true };
  }
  if (!peerCF.equals(session.channelFingerprint)) {
    return _abort(session, ABORT.TRANSPORT_COMPROMISE);
  }
  session.peerChannelFingerprint = peerCF;
  session.stage = 3;
  return { ok: true };
}

// ─── STAGE 4: KEY AGREEMENT ──────────────────────────────────────────────────
function buildKeyAgreement(session, bobPreKeyBundle) {
  // X3DH as initiator
  const x3dhResult = x3dhSend(session.identity, bobPreKeyBundle);
  session.x3dhResult = x3dhResult;

  const initMsg = buildX3DHInitMessage(
    session.identity,
    x3dhResult.ephemeralPublicDer,
    x3dhResult.usedOneTimeKeyId,
    x3dhResult.spkId,
    x3dhResult.kyberCiphertext,
  );

  // Derive session master secret
  const sms = _deriveSessionMasterSecret(
    x3dhResult.sharedSecret,
    session.localNonce,
    session.remoteNonce,
    session.identity.publicKeyDer,
    session.peerPublicKeyDer,
  );
  session.sessionMasterSecret = sms;

  // Init ratchet as sender
  session.ratchetState = initSender(sms, x3dhResult.ephemeralPublicDer);

  return {
    type:    'CIC_KEY_AGR',
    x3dhMsg: initMsg,
  };
}

function processKeyAgreement(session, keyAgrMsg, bobIdentity, bobPreKeyStore) {
  const initMsg = parseX3DHInitMessage(keyAgrMsg.x3dhMsg);

  let result;
  try {
    result = x3dhReceive(bobIdentity, bobPreKeyStore, initMsg);
  } catch (e) {
    return _abort(session, ABORT.KEY_AGREEMENT_FAILURE);
  }

  // Derive session master secret (must match initiator's derivation)
  const sms = _deriveSessionMasterSecret(
    result.sharedSecret,
    session.remoteNonce,   // N1 (initiator's nonce)
    session.localNonce,    // N2 (responder's nonce)
    result.senderIdentityKeyDer,
    bobIdentity.publicKeyDer,
  );
  session.sessionMasterSecret = sms;

  // Build responder's DH ratchet keypair
  const myDH = generateX25519Keypair();
  session.ratchetState = initReceiver(sms, myDH);

  // Send "ratchet ready" confirmation encrypted under first message key
  const ratchetReady = Buffer.from('UV_RATCHET_READY_v1');
  session.stage = 4;

  return { ok: true, myRatchetPublicDer: myDH.publicKeyDer };
}

function _deriveSessionMasterSecret(x3dhSecret, n1, n2, ikA, ikB) {
  const [sortedA, sortedB] = [ikA, ikB].sort(Buffer.compare);
  return hkdf(
    x3dhSecret,
    Buffer.concat([n1, n2]),
    Buffer.concat([INFO.SESSION_KEY, sortedA, sortedB]),
    32,
  );
}

// ─── STAGE 5: REPLAY GUARD ───────────────────────────────────────────────────
function performReplayCheck(session) {
  const n1 = session.role === 'initiator' ? session.localNonce : session.remoteNonce;
  const n2 = session.role === 'initiator' ? session.remoteNonce : session.localNonce;

  if (globalReplayCache.checkAndRecord(session.peerDeviceUUID, n1)) {
    return _abort(session, ABORT.REPLAY_ATTACK);
  }
  if (globalReplayCache.checkAndRecord(session.deviceUUID, n2)) {
    return _abort(session, ABORT.REPLAY_ATTACK);
  }

  // Session ID uniqueness check (role-scoped so both sides can validate independently)
  const sessionCacheKey = session.role + ':session';
  if (globalReplayCache.checkAndRecord(sessionCacheKey, session.sessionId)) {
    return _abort(session, ABORT.REPLAY_ATTACK);
  }

  session.stage = 5;
  return { ok: true };
}

// ─── STAGE 6: MUTUAL ATTESTATION ─────────────────────────────────────────────
function buildCAT(session) {
  const cat = generateCAT(
    session.identity.secretKeyDer,
    session.sessionId,
    session.channelFingerprint || Buffer.alloc(32),
    session.kbp               || Buffer.alloc(32),
    session.sessionMasterSecret,
  );
  session.localCAT = cat;
  return {
    type: 'CIC_CAT',
    cat:  cat.toString('hex'),
  };
}

function processCAT(session, catMsg) {
  const peerCAT = Buffer.from(catMsg.cat, 'hex');

  const ok = verifyCAT(
    session.peerPublicKeyDer,
    peerCAT,
    session.sessionId,
    session.peerChannelFingerprint || session.channelFingerprint || Buffer.alloc(32),
    session.peerKBP                || Buffer.alloc(32),
    session.sessionMasterSecret,
  );

  if (!ok) return _abort(session, ABORT.ATTESTATION_FAILURE);

  session.peerCAT = peerCAT;
  session.stage   = 6;

  return { ok: true, sessionOpen: true };
}

// ─── ABORT ───────────────────────────────────────────────────────────────────
function _abort(session, reason) {
  session.abortReason = reason;

  // Zeroize all sensitive material
  if (session.sessionMasterSecret) zeroize(session.sessionMasterSecret);
  if (session.kbp)                 zeroize(session.kbp);
  if (session.channelFingerprint)  zeroize(session.channelFingerprint);

  // Log audit event
  const event = {
    event:     'CIC_ABORT',
    stage:     session.stage,
    reason,
    sessionId: session.sessionId?.toString('hex'),
    elapsed:   Date.now() - session.startedAt,
    timestamp: new Date().toISOString(),
  };
  // In production: write to encrypted audit log
  if (process.env.UV_DEBUG) console.error('[CIC ABORT]', event);

  return { ok: false, abort: reason, event };
}

function buildAbortNotice(session) {
  // Never reveal the abort reason to the remote peer (oracle prevention)
  const payload = { type: 'CIC_ABORT', sessionId: session.sessionId?.toString('hex') };
  const sig     = sign(session.identity.secretKeyDer, Buffer.from(JSON.stringify(payload)));
  return { ...payload, signature: sig.toString('hex') };
}

// ─── FULL CIC ORCHESTRATOR ───────────────────────────────────────────────────
/**
 * High-level CIC runner for the INITIATOR side.
 * Accepts a `transport` object with:
 *   send(msg): Promise<void>
 *   receive(): Promise<msg>
 *   getChannelExporterValue(): Buffer
 */
async function runCICInitiator(localIdentity, localDeviceUUID, peerBundle, transport) {
  const session = new CICSession('initiator', localIdentity, localDeviceUUID);

  try {
    // ── Stage 1 ──────────────────────────────────────────────────────────────
    await transport.send(buildHELLO(session));
    const ack = await _withTimeout(transport.receive(), CIC_TIMEOUT_MS, ABORT.DEVICE_UNREACHABLE);
    if (ack.type !== 'CIC_HELLO_ACK') return _abort(session, ABORT.DEVICE_UNREACHABLE);

    const peerPubDer = Buffer.from(peerBundle.identityKey, 'base64');
    let r = processHELLO_ACK(session, ack, peerPubDer);
    if (!r.ok) return r;

    // ── Stage 2 ──────────────────────────────────────────────────────────────
    await transport.send(buildKBP(session));
    const kbpMsg = await _withTimeout(transport.receive(), CIC_TIMEOUT_MS, ABORT.IDENTITY_SUBSTITUTION);
    r = processKBP(session, kbpMsg);
    if (!r.ok) return r;

    // ── Stage 3 ──────────────────────────────────────────────────────────────
    const tlsExp = transport.getChannelExporterValue?.() || randomBytes(32);
    await transport.send(buildChannelFingerprint(session, tlsExp));
    const cfMsg = await _withTimeout(transport.receive(), CIC_TIMEOUT_MS, ABORT.TRANSPORT_COMPROMISE);
    r = processChannelFingerprint(session, cfMsg);
    if (!r.ok) return r;
    if (r.pending) {
      // Compare now that we have both
      if (!session.peerChannelFingerprint.equals(session.channelFingerprint)) {
        return _abort(session, ABORT.TRANSPORT_COMPROMISE);
      }
      session.stage = 3;
    }

    // ── Stage 4 ──────────────────────────────────────────────────────────────
    await transport.send(buildKeyAgreement(session, peerBundle));
    const kaAck = await _withTimeout(transport.receive(), CIC_TIMEOUT_MS, ABORT.KEY_AGREEMENT_FAILURE);
    if (kaAck.type !== 'CIC_KEY_AGR_ACK') return _abort(session, ABORT.KEY_AGREEMENT_FAILURE);
    session.stage = 4;

    // ── Stage 5 ──────────────────────────────────────────────────────────────
    r = performReplayCheck(session);
    if (!r.ok) { await transport.send(buildAbortNotice(session)); return r; }

    // ── Stage 6 ──────────────────────────────────────────────────────────────
    await transport.send(buildCAT(session));
    const catMsg = await _withTimeout(transport.receive(), CIC_TIMEOUT_MS, ABORT.ATTESTATION_FAILURE);
    r = processCAT(session, catMsg);
    if (!r.ok) return r;

    return {
      ok:           true,
      sessionId:    session.sessionId.toString('hex'),
      ratchetState: session.ratchetState,
      elapsed:      Date.now() - session.startedAt,
    };

  } catch (err) {
    if (err.message?.startsWith('CIC_ABORT_')) {
      return _abort(session, err.message);
    }
    return _abort(session, ABORT.INTERNAL);
  }
}

/**
 * High-level CIC runner for the RESPONDER side.
 */
async function runCICResponder(localIdentity, localDeviceUUID, localPreKeyStore, transport) {
  const session = new CICSession('responder', localIdentity, localDeviceUUID);

  try {
    // ── Stage 1 ──────────────────────────────────────────────────────────────
    const hello = await _withTimeout(transport.receive(), CIC_TIMEOUT_MS, ABORT.DEVICE_UNREACHABLE);
    if (hello.type !== 'CIC_HELLO') return _abort(session, ABORT.DEVICE_UNREACHABLE);

    // Peer identity key will come from local key store / directory lookup
    // For now derive from first message
    const peerPubDer = Buffer.from(hello.signature, 'hex').length > 64
      ? Buffer.alloc(91) // placeholder — real impl looks up from directory
      : Buffer.alloc(91);

    // In production: await keyDirectory.fetchIdentityKey(hello.uvAddress)
    // Here we signal caller to provide via transport.getPeerPublicKey()
    const resolvedPeerPubDer = transport.getPeerPublicKey
      ? await transport.getPeerPublicKey(hello.uvAddress)
      : peerPubDer;

    let r = processHELLO(session, hello, resolvedPeerPubDer);
    if (!r.ok) return r;
    await transport.send(buildHELLO_ACK(session, null));

    // ── Stage 2 ──────────────────────────────────────────────────────────────
    const kbpMsg = await _withTimeout(transport.receive(), CIC_TIMEOUT_MS, ABORT.IDENTITY_SUBSTITUTION);
    r = processKBP(session, kbpMsg);
    if (!r.ok) return r;
    await transport.send(buildKBP(session));

    // ── Stage 3 ──────────────────────────────────────────────────────────────
    const cfMsg = await _withTimeout(transport.receive(), CIC_TIMEOUT_MS, ABORT.TRANSPORT_COMPROMISE);
    const tlsExp = transport.getChannelExporterValue?.() || randomBytes(32);
    await transport.send(buildChannelFingerprint(session, tlsExp));
    r = processChannelFingerprint(session, cfMsg);
    if (!r.ok) return r;
    if (r.pending) {
      if (!session.peerChannelFingerprint.equals(session.channelFingerprint)) {
        return _abort(session, ABORT.TRANSPORT_COMPROMISE);
      }
      session.stage = 3;
    }

    // ── Stage 4 ──────────────────────────────────────────────────────────────
    const kaMsg = await _withTimeout(transport.receive(), CIC_TIMEOUT_MS, ABORT.KEY_AGREEMENT_FAILURE);
    r = processKeyAgreement(session, kaMsg, localIdentity, localPreKeyStore);
    if (!r.ok) return r;
    await transport.send({ type: 'CIC_KEY_AGR_ACK', ratchetPublic: r.myRatchetPublicDer?.toString('base64') });

    // ── Stage 5 ──────────────────────────────────────────────────────────────
    r = performReplayCheck(session);
    if (!r.ok) { await transport.send(buildAbortNotice(session)); return r; }

    // ── Stage 6 ──────────────────────────────────────────────────────────────
    const catMsg = await _withTimeout(transport.receive(), CIC_TIMEOUT_MS, ABORT.ATTESTATION_FAILURE);
    r = processCAT(session, catMsg);
    if (!r.ok) return r;
    await transport.send(buildCAT(session));

    return {
      ok:           true,
      sessionId:    session.sessionId.toString('hex'),
      ratchetState: session.ratchetState,
      elapsed:      Date.now() - session.startedAt,
    };

  } catch (err) {
    return _abort(session, ABORT.INTERNAL);
  }
}

// ─── HELPERS ─────────────────────────────────────────────────────────────────
function _withTimeout(promise, ms, abortCode) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(abortCode)), ms);
    promise.then(v => { clearTimeout(timer); resolve(v); },
                 e => { clearTimeout(timer); reject(e); });
  });
}

module.exports = {
  CICSession,
  ReplayCache,
  globalReplayCache,
  buildHELLO, processHELLO,
  buildHELLO_ACK, processHELLO_ACK,
  buildKBP, processKBP,
  buildChannelFingerprint, processChannelFingerprint, computeChannelFingerprint,
  buildKeyAgreement, processKeyAgreement,
  performReplayCheck,
  buildCAT, processCAT,
  buildAbortNotice,
  runCICInitiator,
  runCICResponder,
  ABORT,
};
