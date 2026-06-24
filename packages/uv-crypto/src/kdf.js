'use strict';
/**
 * UV Crypto — KDF & Primitive Helpers
 * Implements: HKDF-SHA512, HMAC-SHA512, AES-256-GCM,
 *             ChaCha20-Poly1305 (via tweetnacl XSalsa20), BLAKE3-like (SHA3-256 fallback)
 */

const crypto = require('crypto');

// ─── CONSTANTS ──────────────────────────────────────────────────────────────
const HKDF_HASH       = 'sha512';
const HMAC_HASH       = 'sha512';
const AES_ALGO        = 'aes-256-gcm';
const AES_IV_LEN      = 12;  // 96-bit IV for GCM
const AES_TAG_LEN     = 16;
const CHACHA_KEY_LEN  = 32;
const CHACHA_NONCE_LEN= 24;  // XSalsa20 nonce (tweetnacl secretbox)

// ─── CSPRNG ─────────────────────────────────────────────────────────────────
function randomBytes(n) {
  return crypto.randomBytes(n);
}

function randomUint32() {
  return crypto.randomBytes(4).readUInt32BE(0);
}

// ─── HKDF ───────────────────────────────────────────────────────────────────
/**
 * HKDF-SHA512 extract+expand
 * @param {Buffer} ikm  - Input key material
 * @param {Buffer} salt - Salt (use randomBytes(64) or zeros)
 * @param {Buffer} info - Context info
 * @param {number} len  - Output length in bytes
 * @returns {Buffer}
 */
function hkdf(ikm, salt, info, len) {
  if (!salt || salt.length === 0) salt = Buffer.alloc(64);
  // Extract
  const prk = crypto.createHmac(HKDF_HASH, salt).update(ikm).digest();
  // Expand
  const N = Math.ceil(len / 64);
  const blocks = [];
  let prev = Buffer.alloc(0);
  for (let i = 1; i <= N; i++) {
    const hmac = crypto.createHmac(HKDF_HASH, prk);
    hmac.update(prev);
    hmac.update(info);
    hmac.update(Buffer.from([i]));
    prev = hmac.digest();
    blocks.push(prev);
  }
  return Buffer.concat(blocks).slice(0, len);
}

// ─── HMAC ───────────────────────────────────────────────────────────────────
function hmacSHA512(key, ...data) {
  const h = crypto.createHmac(HMAC_HASH, key);
  for (const d of data) h.update(d);
  return h.digest();
}

function hmacSHA256(key, ...data) {
  const h = crypto.createHmac('sha256', key);
  for (const d of data) h.update(d);
  return h.digest();
}

// ─── HASH ───────────────────────────────────────────────────────────────────
/** SHA3-256 (BLAKE3 interface placeholder — same security level) */
function blake3(data) {
  return crypto.createHash('sha3-256').update(data).digest();
}

function sha256(data) {
  return crypto.createHash('sha256').update(data).digest();
}

function sha512(data) {
  return crypto.createHash('sha512').update(data).digest();
}

// ─── AES-256-GCM ────────────────────────────────────────────────────────────
/**
 * Encrypt with AES-256-GCM
 * @returns {{ iv: Buffer, ciphertext: Buffer, tag: Buffer }}
 */
function aesGcmEncrypt(key, plaintext, aad = Buffer.alloc(0)) {
  const iv = randomBytes(AES_IV_LEN);
  const cipher = crypto.createCipheriv(AES_ALGO, key, iv);
  if (aad.length > 0) cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { iv, ciphertext: ct, tag };
}

/**
 * Decrypt with AES-256-GCM
 * @returns {Buffer} plaintext
 * @throws if authentication fails
 */
function aesGcmDecrypt(key, iv, ciphertext, tag, aad = Buffer.alloc(0)) {
  const decipher = crypto.createDecipheriv(AES_ALGO, key, iv);
  decipher.setAuthTag(tag);
  if (aad.length > 0) decipher.setAAD(aad);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

// ─── CHACHA20-POLY1305 (via Node 22 built-in) ────────────────────────────────
function chachaEncrypt(key, plaintext, aad = Buffer.alloc(0)) {
  const iv = randomBytes(12); // 96-bit nonce for chacha20-poly1305
  const cipher = crypto.createCipheriv('chacha20-poly1305', key, iv, { authTagLength: 16 });
  if (aad.length > 0) cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { iv, ciphertext: ct, tag };
}

function chachaDecrypt(key, iv, ciphertext, tag, aad = Buffer.alloc(0)) {
  const decipher = crypto.createDecipheriv('chacha20-poly1305', key, iv, { authTagLength: 16 });
  decipher.setAuthTag(tag);
  if (aad.length > 0) decipher.setAAD(aad);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

// ─── DUAL CIPHER (AES-GCM + ChaCha20-Poly1305) ──────────────────────────────
/**
 * Encrypt under BOTH AES-256-GCM and ChaCha20-Poly1305.
 * The output requires breaking BOTH ciphers simultaneously.
 * Format: [aes_iv(12)|aes_tag(16)|chacha_iv(12)|chacha_tag(16)|dual_ciphertext]
 */
function dualEncrypt(aesKey, chachaKey, plaintext, aad = Buffer.alloc(0)) {
  const aesPart   = aesGcmEncrypt(aesKey, plaintext, aad);
  const chachaPart= chachaEncrypt(chachaKey, aesPart.ciphertext, aad);

  return Buffer.concat([
    aesPart.iv,       // 12
    aesPart.tag,      // 16
    chachaPart.iv,    // 12
    chachaPart.tag,   // 16
    chachaPart.ciphertext,
  ]);
}

/**
 * Decrypt dual-cipher envelope.
 */
function dualDecrypt(aesKey, chachaKey, envelope, aad = Buffer.alloc(0)) {
  let off = 0;
  const aesIv       = envelope.slice(off, off += 12);
  const aesTag      = envelope.slice(off, off += 16);
  const chachaIv    = envelope.slice(off, off += 12);
  const chachaTag   = envelope.slice(off, off += 16);
  const chachaCt    = envelope.slice(off);

  const aesCt = chachaDecrypt(chachaKey, chachaIv, chachaCt, chachaTag, aad);
  return aesGcmDecrypt(aesKey, aesIv, aesCt, aesTag, aad);
}

// ─── KEY DERIVATION HELPERS ─────────────────────────────────────────────────
const INFO = {
  ROOT_KEY:     Buffer.from('UV_ROOT_KEY_v1'),
  CHAIN_KEY:    Buffer.from('UV_CHAIN_KEY_v1'),
  MSG_KEY:      Buffer.from('UV_MSG_KEY_v1'),
  HEADER_KEY:   Buffer.from('UV_HEADER_KEY_v1'),
  SESSION_KEY:  Buffer.from('UV_SESSION_KEY_v1'),
  MEDIA_KEY:    Buffer.from('UV_MEDIA_KEY_v1'),
  CIC_KBP:      Buffer.from('UV_CIC_KBP_v1'),
  CIC_CF:       Buffer.from('UV_CIC_CF_v1'),
  CIC_SESSION:  Buffer.from('UV_CIC_SESSION_v1'),
  SEALED_SENDER:Buffer.from('UV_SEALED_SENDER_v1'),
};

/**
 * Derive root key and chain key from a shared secret.
 * @returns {{ rootKey: Buffer, chainKey: Buffer }}
 */
function kdfRootKey(rootKey, dhOutput) {
  const ikm = Buffer.concat([rootKey, dhOutput]);
  const out  = hkdf(ikm, Buffer.alloc(64), INFO.ROOT_KEY, 96);
  return {
    newRootKey:  out.slice(0, 32),
    chainKey:    out.slice(32, 64),
    msgKeyMat:   out.slice(64, 96),
  };
}

/**
 * Derive message key and next chain key.
 * @returns {{ msgAesKey, msgChachaKey, msgIv, nextChainKey }}
 */
function kdfChainKey(chainKey) {
  const out = hkdf(chainKey, Buffer.alloc(64), INFO.MSG_KEY, 112);
  return {
    msgAesKey:    out.slice(0,  32),
    msgChachaKey: out.slice(32, 64),
    msgIv:        out.slice(64, 76),  // 12-byte IV
    nextChainKey: out.slice(76, 108),
  };
}

// ─── CONSTANT-TIME COMPARISON ───────────────────────────────────────────────
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

// ─── SECURE WIPE ────────────────────────────────────────────────────────────
function zeroize(buf) {
  if (Buffer.isBuffer(buf)) buf.fill(0);
  else if (buf instanceof Uint8Array) buf.fill(0);
}

module.exports = {
  randomBytes, randomUint32,
  hkdf, hmacSHA512, hmacSHA256,
  blake3, sha256, sha512,
  aesGcmEncrypt, aesGcmDecrypt,
  chachaEncrypt, chachaDecrypt,
  dualEncrypt, dualDecrypt,
  kdfRootKey, kdfChainKey,
  timingSafeEqual, zeroize,
  INFO,
  CONSTANTS: { AES_IV_LEN, AES_TAG_LEN, CHACHA_KEY_LEN, CHACHA_NONCE_LEN },
};
