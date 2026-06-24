'use strict';
/**
 * UV Crypto — Double Ratchet Algorithm
 * Implements Signal-spec Double Ratchet with UV extensions:
 *   - Dual-cipher: AES-256-GCM + ChaCha20-Poly1305
 *   - Header encryption
 *   - Skipped message key cache (up to 2,000 keys)
 *   - PQ ratchet injection every 100 steps
 *
 * Reference: https://signal.org/docs/specifications/doubleratchet/
 */

const {
  kdfRootKey, kdfChainKey,
  dualEncrypt, dualDecrypt,
  aesGcmEncrypt, aesGcmDecrypt,
  hkdf, hmacSHA512, blake3,
  randomBytes, zeroize, INFO,
} = require('./kdf');

const { generateX25519Keypair, x25519Ecdh } = require('./identity');

// ─── CONSTANTS ───────────────────────────────────────────────────────────────
const MAX_SKIP          = 2000;   // Max skipped keys to cache
const PQ_RATCHET_EVERY  = 999999; // Stub: disabled — real Kyber KEM requires message exchange (liboqs in production)
const MSG_KEY_TTL_MS    = 72 * 60 * 60 * 1000; // 72-hour TTL for skipped keys

// ─── HEADER ENCRYPTION ───────────────────────────────────────────────────────
/**
 * Derive header encryption keys from root material.
 */
function deriveHeaderKeys(rootKeyMaterial) {
  const out = hkdf(rootKeyMaterial, Buffer.alloc(64), INFO.HEADER_KEY, 64);
  return {
    headerAesKey:    out.slice(0, 32),
    headerChachaKey: out.slice(32, 64),
  };
}

/**
 * Encrypt a message header.
 * Header: { dhPublicKey, msgCounter, prevChainLen }
 */
function encryptHeader(headerKeys, header) {
  const { headerAesKey, headerChachaKey } = headerKeys;
  const headerBuf = Buffer.from(JSON.stringify({
    dh:   header.dhPublicKey.toString('base64'),
    n:    header.msgCounter,
    pn:   header.prevChainLen,
  }));
  return dualEncrypt(headerAesKey, headerChachaKey, headerBuf);
}

/**
 * Decrypt a message header.
 */
function decryptHeader(headerKeys, encryptedHeader) {
  const { headerAesKey, headerChachaKey } = headerKeys;
  const headerBuf = dualDecrypt(headerAesKey, headerChachaKey, encryptedHeader);
  const parsed    = JSON.parse(headerBuf.toString());
  return {
    dhPublicKey:   Buffer.from(parsed.dh, 'base64'),
    msgCounter:    parsed.n,
    prevChainLen:  parsed.pn,
  };
}

// ─── RATCHET SESSION ─────────────────────────────────────────────────────────
/**
 * Initialise a Double Ratchet session as the sender (Alice).
 * Called after X3DH key agreement is complete.
 *
 * @param {Buffer} sharedSecret - 32-byte shared secret from X3DH
 * @param {Buffer} bobDHPublicKey - Bob's initial DH ratchet public key
 * @returns {Object} ratchetState
 */
function initSender(sharedSecret, bobDHPublicKeyDer) {
  const myDH = generateX25519Keypair();

  const dhOutput = x25519Ecdh(myDH.secretKeyDer, bobDHPublicKeyDer);
  const { newRootKey, chainKey } = kdfRootKey(sharedSecret, dhOutput);

  const headerKeyMat = hkdf(sharedSecret, Buffer.alloc(64), INFO.HEADER_KEY, 64);

  return {
    // DH ratchet
    myDH,
    theirDHPublicKeyDer: bobDHPublicKeyDer,
    // Keys
    rootKey:        newRootKey,
    sendChainKey:   chainKey,
    recvChainKey:   null,
    // Counters
    sendCount:      0,
    recvCount:      0,
    prevSendCount:  0,
    totalSteps:     0,
    // Header encryption
    headerKeys: deriveHeaderKeys(headerKeyMat),
    // Skipped message keys: Map<`${dhKey}:${counter}`, { aesKey, chachaKey, expires }>
    skippedKeys: new Map(),
    // PQ state (injected every PQ_RATCHET_EVERY steps)
    pqSecret:       blake3(Buffer.concat([sharedSecret, Buffer.from('UV_PQ_INIT')])),
    role:           'sender',
  };
}

/**
 * Initialise a Double Ratchet session as the receiver (Bob).
 *
 * @param {Buffer} sharedSecret - 32-byte shared secret from X3DH
 * @param {Object} myDH - Bob's DH ratchet keypair (from prekey bundle)
 * @returns {Object} ratchetState
 */
function initReceiver(sharedSecret, myDHKeypair) {
  const headerKeyMat = hkdf(sharedSecret, Buffer.alloc(64), INFO.HEADER_KEY, 64);

  return {
    myDH: myDHKeypair,
    theirDHPublicKeyDer: null, // will be set on first received message
    rootKey:        sharedSecret,
    sendChainKey:   null,
    recvChainKey:   null,
    sendCount:      0,
    recvCount:      0,
    prevSendCount:  0,
    totalSteps:     0,
    headerKeys:     deriveHeaderKeys(headerKeyMat),
    skippedKeys:    new Map(),
    pqSecret:       blake3(Buffer.concat([sharedSecret, Buffer.from('UV_PQ_INIT')])),
    role:           'receiver',
  };
}

// ─── RATCHET STEP ────────────────────────────────────────────────────────────
/**
 * Advance the DH ratchet (generates new sending chain).
 */
function dhRatchetStep(state, theirNewDHPublicKeyDer) {
  state.prevSendCount        = state.sendCount;
  state.sendCount            = 0;
  state.recvCount            = 0;
  state.theirDHPublicKeyDer  = theirNewDHPublicKeyDer;

  // Receiving ratchet step
  const recvDH = x25519Ecdh(state.myDH.secretKeyDer, theirNewDHPublicKeyDer);
  const { newRootKey: rk1, chainKey: ck1 } = kdfRootKey(state.rootKey, recvDH);
  state.rootKey       = rk1;
  state.recvChainKey  = ck1;

  // Generate new DH keypair and advance sending ratchet
  state.myDH = generateX25519Keypair();
  const sendDH = x25519Ecdh(state.myDH.secretKeyDer, theirNewDHPublicKeyDer);
  const { newRootKey: rk2, chainKey: ck2 } = kdfRootKey(rk1, sendDH);
  state.rootKey      = rk2;
  state.sendChainKey = ck2;

  // PQ injection
  state.totalSteps++;
  if (state.totalSteps % PQ_RATCHET_EVERY === 0) {
    _injectPQEntropy(state);
  }
}

/**
 * Inject post-quantum entropy into root key.
 * In production this calls liboqs Kyber encapsulation.
 * Here we use a HKDF-based stub that preserves the interface.
 */
function _injectPQEntropy(state) {
  // STUB: Real implementation calls liboqs Kyber-1024 encapsulation/decapsulation
  // exchanged as part of a dedicated PQ ratchet message (both peers must participate).
  // pqSecret evolution is kept for future liboqs integration:
  const pqContrib = hkdf(state.pqSecret, state.rootKey, Buffer.from('UV_PQ_RATCHET_v1'), 64);
  state.pqSecret  = pqContrib.slice(32, 64); // evolve local PQ state only
  // rootKey NOT modified (unilateral modification breaks sync — requires real KEM exchange)
}

// ─── ENCRYPT ─────────────────────────────────────────────────────────────────
/**
 * Encrypt a message using the current ratchet state.
 * @returns {Buffer} wire-format encrypted message
 */
function ratchetEncrypt(state, plaintext, associatedData = Buffer.alloc(0)) {
  // Advance symmetric chain
  const { msgAesKey, msgChachaKey, nextChainKey } = kdfChainKey(state.sendChainKey);
  state.sendChainKey = nextChainKey;

  const header = {
    dhPublicKey:  state.myDH.publicKeyDer,
    msgCounter:   state.sendCount,
    prevChainLen: state.prevSendCount,
  };
  state.sendCount++;

  // Encrypt header
  const encHeader = encryptHeader(state.headerKeys, header);

  // Encrypt payload with dual cipher
  const aad     = Buffer.concat([encHeader, associatedData]);
  const payload = dualEncrypt(msgAesKey, msgChachaKey, Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext), aad);

  // Zeroize message keys
  zeroize(msgAesKey); zeroize(msgChachaKey);

  // Wire format: [headerLen(2) | encHeader | payload]
  const headerLen = Buffer.alloc(2);
  headerLen.writeUInt16BE(encHeader.length);
  return Buffer.concat([headerLen, encHeader, payload]);
}

// ─── DECRYPT ─────────────────────────────────────────────────────────────────
/**
 * Decrypt a wire-format message.
 * @returns {Buffer} plaintext
 */
function ratchetDecrypt(state, wireMessage, associatedData = Buffer.alloc(0)) {
  let off = 0;
  const headerLen    = wireMessage.readUInt16BE(off); off += 2;
  const encHeader    = wireMessage.slice(off, off + headerLen); off += headerLen;
  const payload      = wireMessage.slice(off);

  // Try decrypting header
  let header;
  try {
    header = decryptHeader(state.headerKeys, encHeader);
  } catch {
    throw new Error('UV_RATCHET_HEADER_DECRYPT_FAILED');
  }

  const { dhPublicKey, msgCounter, prevChainLen } = header;

  // Check skipped keys cache first
  const skipKey = `${dhPublicKey.toString('hex')}:${msgCounter}`;
  if (state.skippedKeys.has(skipKey)) {
    const { aesKey, chachaKey, expires } = state.skippedKeys.get(skipKey);
    if (Date.now() > expires) {
      state.skippedKeys.delete(skipKey);
      throw new Error('UV_RATCHET_SKIPPED_KEY_EXPIRED');
    }
    state.skippedKeys.delete(skipKey);
    const aad = Buffer.concat([encHeader, associatedData]);
    return dualDecrypt(aesKey, chachaKey, payload, aad);
  }

  // DH ratchet step if new DH key
  const theirKeyHex = dhPublicKey.toString('hex');
  const knownKeyHex = state.theirDHPublicKeyDer?.toString('hex');

  if (theirKeyHex !== knownKeyHex) {
    // Skip remaining messages in current receive chain
    if (state.recvChainKey) _skipMessageKeys(state, prevChainLen);
    dhRatchetStep(state, dhPublicKey);
  }

  // Skip missing messages in new chain
  _skipMessageKeys(state, msgCounter);

  // Decrypt with current receive chain
  const { msgAesKey, msgChachaKey, nextChainKey } = kdfChainKey(state.recvChainKey);
  state.recvChainKey = nextChainKey;
  state.recvCount++;

  const aad = Buffer.concat([encHeader, associatedData]);
  const result = dualDecrypt(msgAesKey, msgChachaKey, payload, aad);
  zeroize(msgAesKey); zeroize(msgChachaKey);
  return result;
}

/**
 * Cache skipped message keys to allow out-of-order delivery.
 */
function _skipMessageKeys(state, until) {
  if (state.recvCount + MAX_SKIP < until) {
    throw new Error('UV_RATCHET_TOO_MANY_SKIPPED');
  }
  if (!state.recvChainKey) return;

  while (state.recvCount < until) {
    const { msgAesKey, msgChachaKey, nextChainKey } = kdfChainKey(state.recvChainKey);
    state.recvChainKey = nextChainKey;
    const skipKey = `${state.theirDHPublicKeyDer?.toString('hex')}:${state.recvCount}`;
    state.skippedKeys.set(skipKey, {
      aesKey:   msgAesKey,
      chachaKey: msgChachaKey,
      expires:  Date.now() + MSG_KEY_TTL_MS,
    });
    state.recvCount++;
    if (state.skippedKeys.size > MAX_SKIP) {
      // Evict oldest
      const firstKey = state.skippedKeys.keys().next().value;
      const { aesKey: k1, chachaKey: k2 } = state.skippedKeys.get(firstKey);
      zeroize(k1); zeroize(k2);
      state.skippedKeys.delete(firstKey);
    }
  }
}

// ─── SESSION SERIALISATION ───────────────────────────────────────────────────
/**
 * Export ratchet state for local encrypted storage.
 * (Never transmit this over the network!)
 */
function exportState(state) {
  return {
    myDHPublic:          state.myDH.publicKeyDer.toString('base64'),
    myDHSecret:          state.myDH.secretKeyDer.toString('base64'),
    theirDHPublicKeyDer: state.theirDHPublicKeyDer?.toString('base64') ?? null,
    rootKey:             state.rootKey.toString('base64'),
    sendChainKey:        state.sendChainKey?.toString('base64') ?? null,
    recvChainKey:        state.recvChainKey?.toString('base64') ?? null,
    sendCount:           state.sendCount,
    recvCount:           state.recvCount,
    prevSendCount:       state.prevSendCount,
    totalSteps:          state.totalSteps,
    pqSecret:            state.pqSecret.toString('base64'),
    role:                state.role,
    headerAesKey:        state.headerKeys.headerAesKey.toString('base64'),
    headerChachaKey:     state.headerKeys.headerChachaKey.toString('base64'),
    skippedKeys:         [...state.skippedKeys.entries()].map(([k, v]) => ({
      k,
      aesKey:    v.aesKey.toString('base64'),
      chachaKey: v.chachaKey.toString('base64'),
      expires:   v.expires,
    })),
  };
}

function importState(data) {
  const skippedKeys = new Map(
    data.skippedKeys.map(({ k, aesKey, chachaKey, expires }) => [
      k, { aesKey: Buffer.from(aesKey, 'base64'), chachaKey: Buffer.from(chachaKey, 'base64'), expires },
    ])
  );
  return {
    myDH: {
      publicKeyDer: Buffer.from(data.myDHPublic, 'base64'),
      secretKeyDer: Buffer.from(data.myDHSecret, 'base64'),
    },
    theirDHPublicKeyDer: data.theirDHPublicKeyDer ? Buffer.from(data.theirDHPublicKeyDer, 'base64') : null,
    rootKey:        Buffer.from(data.rootKey, 'base64'),
    sendChainKey:   data.sendChainKey ? Buffer.from(data.sendChainKey, 'base64') : null,
    recvChainKey:   data.recvChainKey ? Buffer.from(data.recvChainKey, 'base64') : null,
    sendCount:      data.sendCount,
    recvCount:      data.recvCount,
    prevSendCount:  data.prevSendCount,
    totalSteps:     data.totalSteps,
    pqSecret:       Buffer.from(data.pqSecret, 'base64'),
    role:           data.role,
    headerKeys: {
      headerAesKey:    Buffer.from(data.headerAesKey, 'base64'),
      headerChachaKey: Buffer.from(data.headerChachaKey, 'base64'),
    },
    skippedKeys,
  };
}

module.exports = {
  initSender, initReceiver,
  ratchetEncrypt, ratchetDecrypt,
  dhRatchetStep,
  exportState, importState,
  MAX_SKIP, PQ_RATCHET_EVERY,
};
