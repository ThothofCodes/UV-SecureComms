'use strict';
/**
 * UV Crypto — X3DH Key Agreement
 * Uses Ed25519 identity keys for signing, X25519 DH keys for agreement.
 */

const { hkdf, blake3, randomBytes, zeroize, INFO } = require('./kdf');
const { generateX25519Keypair, x25519Ecdh, sign, verify } = require('./identity');

const X3DH_INFO = Buffer.from('UV_X3DH_v1_0_0');
const F         = Buffer.alloc(32, 0xFF);

// ─── SENDER (Alice) ──────────────────────────────────────────────────────────
function x3dhSend(aliceIdentity, bobBundle) {
  const bobIK_sign_der = Buffer.from(bobBundle.identityKey,   'base64'); // Ed25519 pub
  const bobIK_dh_der   = Buffer.from(bobBundle.identityDHKey, 'base64'); // X25519 pub
  const bobSPK_der     = Buffer.from(bobBundle.signedPreKey.publicKey, 'base64');
  const bobSPKsig      = Buffer.from(bobBundle.signedPreKey.signature, 'base64');
  const spkId          = bobBundle.signedPreKey.keyId;

  // Verify SPK signature with Bob's Ed25519 key
  if (!verify(bobIK_sign_der, bobSPK_der, bobSPKsig)) {
    throw new Error('UV_X3DH_INVALID_SPK_SIGNATURE');
  }

  const EK = generateX25519Keypair();

  // DH1 = DH(IK_A_dh, SPK_B)
  const dh1 = x25519Ecdh(aliceIdentity.dhSecretKeyDer, bobSPK_der);
  // DH2 = DH(EK_A, IK_B_dh)
  const dh2 = x25519Ecdh(EK.secretKeyDer, bobIK_dh_der);
  // DH3 = DH(EK_A, SPK_B)
  const dh3 = x25519Ecdh(EK.secretKeyDer, bobSPK_der);

  let components = Buffer.concat([F, dh1, dh2, dh3]);
  let usedOTK    = null;

  if (bobBundle.oneTimePreKeys?.[0]) {
    const opk = bobBundle.oneTimePreKeys[0];
    const dh4 = x25519Ecdh(EK.secretKeyDer, Buffer.from(opk.publicKey, 'base64'));
    components = Buffer.concat([components, dh4]);
    usedOTK    = opk.keyId;
    zeroize(dh4);
  }

  // PQ KEM stub
  const pq = _kyberEnc(bobBundle.kyberPreKey ? Buffer.from(bobBundle.kyberPreKey.publicKey, 'base64') : null);

  const combined = Buffer.concat([components, pq.sharedSecret]);
  const sharedSecret = hkdf(combined, Buffer.alloc(64),
    X3DH_INFO, 32);

  zeroize(dh1); zeroize(dh2); zeroize(dh3); zeroize(components);

  return { sharedSecret, ephemeralPublicDer: EK.publicKeyDer, usedOneTimeKeyId: usedOTK, spkId, kyberCiphertext: pq.ciphertext };
}

// ─── RECEIVER (Bob) ──────────────────────────────────────────────────────────
function x3dhReceive(bobIdentity, bobPreKeyStore, initMsg) {
  const { senderIdentityDHKeyDer, senderIdentityKeyDer, ephemeralPublicDer, usedOneTimeKeyId, kyberCiphertext } = initMsg;
  const spkSecret = Buffer.from(bobPreKeyStore.signedPreKeySecret, 'base64');

  // DH1 = DH(SPK_B, IK_A_dh)
  const dh1 = x25519Ecdh(spkSecret, senderIdentityDHKeyDer);
  // DH2 = DH(IK_B_dh, EK_A)
  const dh2 = x25519Ecdh(bobIdentity.dhSecretKeyDer, ephemeralPublicDer);
  // DH3 = DH(SPK_B, EK_A)
  const dh3 = x25519Ecdh(spkSecret, ephemeralPublicDer);

  let components = Buffer.concat([F, dh1, dh2, dh3]);

  if (usedOneTimeKeyId !== null && usedOneTimeKeyId !== undefined) {
    const opk = bobPreKeyStore.oneTimePreKeys?.find(k => k.keyId === usedOneTimeKeyId);
    if (!opk) throw new Error('UV_X3DH_OPK_NOT_FOUND: ' + usedOneTimeKeyId);
    const dh4 = x25519Ecdh(Buffer.from(opk._secretKeyDer, 'base64'), ephemeralPublicDer);
    components = Buffer.concat([components, dh4]);
    zeroize(dh4);
  }

  const pqSecret = _kyberDec(
    bobPreKeyStore.kyberPreKey ? Buffer.from(bobPreKeyStore.kyberPreKey._secretKey, 'base64') : null,
    kyberCiphertext,
  );

  const combined = Buffer.concat([components, pqSecret]);
  const sharedSecret = hkdf(combined, Buffer.alloc(64),
    X3DH_INFO, 32);

  zeroize(dh1); zeroize(dh2); zeroize(dh3); zeroize(components);
  return { sharedSecret, senderIdentityKeyDer };
}

// PQ stubs
function _kyberEnc(publicKey) {
  if (!publicKey) return { ciphertext: Buffer.alloc(0), sharedSecret: Buffer.alloc(32) };
  const nonce = randomBytes(32);
  const sharedSecret = blake3(nonce);
  return { ciphertext: Buffer.concat([nonce, blake3(sharedSecret)]), sharedSecret };
}
function _kyberDec(secretKey, ciphertext) {
  if (!secretKey || !ciphertext || ciphertext.length === 0) return Buffer.alloc(32);
  return blake3(ciphertext.slice(0, 32));
}

function buildX3DHInitMessage(aliceIdentity, ephemeralPublicDer, usedOneTimeKeyId, spkId, kyberCiphertext) {
  return {
    type:                   'X3DH_INIT',
    senderIdentityKey:      aliceIdentity.publicKeyDer.toString('base64'),
    senderIdentityDHKey:    aliceIdentity.dhPublicKeyDer.toString('base64'),
    senderUVAddress:        aliceIdentity.uvAddress || '',
    ephemeralPublicKey:     ephemeralPublicDer.toString('base64'),
    usedOneTimeKeyId,
    spkId,
    kyberCiphertext:        kyberCiphertext.toString('base64'),
    timestamp:              Date.now(),
  };
}

function parseX3DHInitMessage(msg) {
  return {
    senderIdentityKeyDer:   Buffer.from(msg.senderIdentityKey,   'base64'),
    senderIdentityDHKeyDer: Buffer.from(msg.senderIdentityDHKey, 'base64'),
    senderUVAddress:        msg.senderUVAddress,
    ephemeralPublicDer:     Buffer.from(msg.ephemeralPublicKey,  'base64'),
    usedOneTimeKeyId:       msg.usedOneTimeKeyId,
    spkId:                  msg.spkId,
    kyberCiphertext:        Buffer.from(msg.kyberCiphertext,     'base64'),
  };
}

module.exports = { x3dhSend, x3dhReceive, buildX3DHInitMessage, parseX3DHInitMessage };
