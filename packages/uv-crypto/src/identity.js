'use strict';
/**
 * UV Crypto — Identity Module
 * Ed25519 for signing, X25519 for DH key agreement (Signal spec).
 */

const crypto  = require('crypto');
const { blake3, hmacSHA256, hmacSHA512, randomBytes, INFO, hkdf } = require('./kdf');

// ─── UV ADDRESS ──────────────────────────────────────────────────────────────
const NETWORK_ID  = Buffer.from('UV_MAINNET_v1');
const ADDRESS_VER = 0x01;
const BASE58      = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function base58Encode(buf) {
  let num = BigInt('0x' + buf.toString('hex'));
  let out = '';
  const B = BigInt(58);
  while (num > 0n) { out = BASE58[Number(num % 58n)] + out; num = num / 58n; }
  for (const b of buf) { if (b !== 0) break; out = '1' + out; }
  return out;
}

function base58Decode(str) {
  const bytes = [0];
  for (const ch of str) {
    const idx = BASE58.indexOf(ch);
    if (idx < 0) throw new Error('Invalid base58: ' + ch);
    let carry = idx;
    for (let i = 0; i < bytes.length; i++) {
      carry += bytes[i] * 58;
      bytes[i] = carry & 0xff;
      carry >>= 8;
    }
    while (carry) { bytes.push(carry & 0xff); carry >>= 8; }
  }
  const result = Buffer.from(bytes.reverse());
  let leadingZeros = 0;
  for (const ch of str) { if (ch !== '1') break; leadingZeros++; }
  return Buffer.concat([Buffer.alloc(leadingZeros), result]);
}

function deriveUVAddress(ed25519RawPublic) {
  const payload  = Buffer.concat([Buffer.from([ADDRESS_VER]), ed25519RawPublic, NETWORK_ID]);
  const hash     = blake3(payload);
  const checksum = blake3(hash).slice(0, 4);
  return 'uv1:' + base58Encode(Buffer.concat([Buffer.from([ADDRESS_VER]), hash, checksum]));
}

function verifyUVAddress(addr) {
  if (!addr || !addr.startsWith('uv1:')) return false;
  try {
    const buf      = base58Decode(addr.slice(4));
    const payload  = buf.slice(0, -4);
    const checksum = buf.slice(-4);
    return blake3(buf.slice(1, -4)).slice(0, 4).equals(checksum);
  } catch { return false; }
}

// ─── IDENTITY KEY GENERATION ─────────────────────────────────────────────────
/**
 * Generate full UV identity:
 *   - Ed25519 keypair for signing
 *   - X25519 keypair for DH key agreement (Signal IK_DH)
 */
function generateIdentityKeypair() {
  // Ed25519 signing key
  const edKP = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding:  { type: 'spki',  format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });

  // X25519 DH key (used in X3DH as IK_A / IK_B)
  const dhKP = crypto.generateKeyPairSync('x25519', {
    publicKeyEncoding:  { type: 'spki',  format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });

  // Raw 32-byte Ed25519 public key for address derivation
  const edRaw = edKP.publicKey.slice(-32);

  return {
    // Ed25519 — signing only
    publicKeyDer:     edKP.publicKey,
    secretKeyDer:     edKP.privateKey,
    publicKeyRaw:     edRaw,

    // X25519 — DH key agreement in X3DH
    dhPublicKeyDer:   dhKP.publicKey,
    dhSecretKeyDer:   dhKP.privateKey,

    uvAddress: deriveUVAddress(edRaw),
  };
}

// Ed25519 sign/verify
function sign(secretKeyDer, data) {
  const key = crypto.createPrivateKey({ key: secretKeyDer, format: 'der', type: 'pkcs8' });
  return crypto.sign(null, Buffer.isBuffer(data) ? data : Buffer.from(data), key);
}

function verify(publicKeyDer, data, signature) {
  try {
    const key = crypto.createPublicKey({ key: publicKeyDer, format: 'der', type: 'spki' });
    return crypto.verify(null, Buffer.isBuffer(data) ? data : Buffer.from(data), key, signature);
  } catch { return false; }
}

// X25519 keypair + ECDH
function generateX25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519', {
    publicKeyEncoding:  { type: 'spki',  format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });
  return { publicKeyDer: publicKey, secretKeyDer: privateKey };
}

function x25519Ecdh(mySecretDer, theirPublicDer) {
  return crypto.diffieHellman({
    privateKey: crypto.createPrivateKey({ key: mySecretDer,    format: 'der', type: 'pkcs8' }),
    publicKey:  crypto.createPublicKey({ key: theirPublicDer,  format: 'der', type: 'spki'  }),
  });
}

// ─── PREKEY BUNDLE ───────────────────────────────────────────────────────────
function generatePreKeyBundle(identityKeypair, count = 10) {
  // Signed prekey: X25519 key signed by Ed25519 identity
  const spk = generateX25519Keypair();
  const spkSig = sign(identityKeypair.secretKeyDer, spk.publicKeyDer);

  const oneTimePreKeys = Array.from({ length: count }, (_, i) => {
    const kp = generateX25519Keypair();
    return {
      keyId:         i + 1,
      publicKeyDer:  kp.publicKeyDer.toString('base64'),
      _secretKeyDer: kp.secretKeyDer.toString('base64'),
    };
  });

  const kyberPreKey = {
    keyId:      1,
    publicKey:  randomBytes(1568).toString('base64'),
    _secretKey: randomBytes(3168).toString('base64'),
  };

  return {
    upload: {
      identityKey:    identityKeypair.publicKeyDer.toString('base64'),  // Ed25519 pub (for verification)
      identityDHKey:  identityKeypair.dhPublicKeyDer.toString('base64'), // X25519 pub (for DH)
      uvAddress:      identityKeypair.uvAddress,
      signedPreKey: {
        keyId:     1,
        publicKey: spk.publicKeyDer.toString('base64'),
        signature: spkSig.toString('base64'),
      },
      oneTimePreKeys: oneTimePreKeys.map(({ keyId, publicKeyDer }) => ({ keyId, publicKey: publicKeyDer })),
      kyberPreKey:    { keyId: kyberPreKey.keyId, publicKey: kyberPreKey.publicKey },
    },
    local: {
      signedPreKeySecret: spk.secretKeyDer.toString('base64'),
      oneTimePreKeys,
      kyberPreKey,
    },
  };
}

// ─── SAFETY NUMBERS ──────────────────────────────────────────────────────────
function computeSafetyNumber(myRaw, theirRaw) {
  const [a, b] = [myRaw, theirRaw].sort(Buffer.compare);
  const input = Buffer.concat([Buffer.from('UV_SAFETY_v1'), a, b]);
  let result = '';
  let counter = 0;
  while (result.length < 60) {
    const h = crypto.createHash('sha512').update(input).update(Buffer.from([counter++])).digest();
    for (const byte of h) { if (result.length >= 60) break; result += String(byte).padStart(3, '0'); }
  }
  return result.slice(0, 60).match(/.{5}/g).join(' ');
}

// ─── KBP ─────────────────────────────────────────────────────────────────────
function computeKBP(n1, n2, identityPublicKeyRaw) {
  return hmacSHA256(identityPublicKeyRaw, Buffer.concat([n1, n2]));
}

function signKBP(secretKeyDer, kbp, n1, n2) {
  return sign(secretKeyDer, Buffer.concat([Buffer.from('UV_KBP_v1'), kbp, n1, n2]));
}

function verifyKBP(peerPublicKeyDer, peerPublicKeyRaw, kbp, kbpSig, n1, n2) {
  const expected = computeKBP(n1, n2, peerPublicKeyRaw);
  if (!expected.equals(kbp)) return false;
  return verify(peerPublicKeyDer, Buffer.concat([Buffer.from('UV_KBP_v1'), kbp, n1, n2]), kbpSig);
}

// ─── CAT ─────────────────────────────────────────────────────────────────────
function generateCAT(secretKeyDer, sessionId, cf, kbp, sms) {
  const commitment = blake3(Buffer.concat([cf, kbp, sms]));
  return sign(secretKeyDer, Buffer.concat([Buffer.from('UV_CIC_PASS_v1'), sessionId, commitment]));
}

function verifyCAT(publicKeyDer, cat, sessionId, cf, kbp, sms) {
  const commitment = blake3(Buffer.concat([cf, kbp, sms]));
  return verify(publicKeyDer, Buffer.concat([Buffer.from('UV_CIC_PASS_v1'), sessionId, commitment]), cat);
}

module.exports = {
  generateIdentityKeypair, generateX25519Keypair, x25519Ecdh,
  generatePreKeyBundle, deriveUVAddress, verifyUVAddress,
  sign, verify,
  computeSafetyNumber, computeKBP, signKBP, verifyKBP,
  generateCAT, verifyCAT, base58Encode, base58Decode,
};
