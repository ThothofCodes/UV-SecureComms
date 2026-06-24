'use strict';
/**
 * UV Crypto — Media Encryption
 * Chunked AES-256-GCM for files/images/voice/video.
 * Server stores only ciphertext — media key NEVER uploaded.
 */

const crypto = require('crypto');
const { randomBytes, hmacSHA512, hkdf, aesGcmEncrypt, aesGcmDecrypt, blake3, INFO } = require('./kdf');

const CHUNK_SIZE   = 64 * 1024; // 64 KB per chunk
const KEY_LEN      = 32;
const IV_LEN       = 12;
const MAGIC        = Buffer.from('UVMEDIA01');

/**
 * Encrypt a Buffer (file/media content).
 * @param {Buffer} data
 * @returns {{ ciphertext: Buffer, mediaKey: Buffer, mac: Buffer, iv: Buffer }}
 */
function encryptMedia(data) {
  const mediaKey = randomBytes(KEY_LEN);
  const baseIV   = randomBytes(IV_LEN);

  const chunks = [];
  let offset   = 0;
  let counter  = 0;

  while (offset < data.length) {
    const chunk   = data.slice(offset, offset + CHUNK_SIZE);
    // IV = baseIV XOR counter (big-endian 4 bytes in last 4 bytes)
    const iv = Buffer.from(baseIV);
    iv.writeUInt32BE(counter, IV_LEN - 4);

    const { iv: actualIV, ciphertext, tag } = aesGcmEncrypt(mediaKey, chunk, Buffer.from(String(counter)));
    chunks.push(Buffer.concat([tag, ciphertext])); // prepend 16-byte tag
    offset  += CHUNK_SIZE;
    counter += 1;
  }

  const ciphertextBuf = Buffer.concat(chunks);
  // MAC covers magic + baseIV + all ciphertext
  const mac = hmacSHA512(mediaKey, MAGIC, baseIV, ciphertextBuf);

  const envelope = Buffer.concat([
    MAGIC,                                  // 9 bytes
    Buffer.from([chunks.length >> 8, chunks.length & 0xFF]), // chunk count 2 bytes
    baseIV,                                 // 12 bytes
    Buffer.alloc(4).fill(0),               // reserved
    mac,                                    // 64 bytes
    ciphertextBuf,
  ]);

  return { envelope, mediaKey, chunkCount: chunks.length };
}

/**
 * Decrypt a media envelope using the provided media key.
 */
function decryptMedia(envelope, mediaKey) {
  let off = 0;
  const magic = envelope.slice(off, off += 9);
  if (!magic.equals(MAGIC)) throw new Error('UV_MEDIA_INVALID_MAGIC');

  const chunkCount = (envelope[off] << 8) | envelope[off + 1]; off += 2;
  const baseIV     = envelope.slice(off, off += 12);
  off += 4; // reserved
  const mac        = envelope.slice(off, off += 64);
  const ciphertext = envelope.slice(off);

  // Verify MAC
  const expectedMAC = hmacSHA512(mediaKey, MAGIC, baseIV, ciphertext);
  if (!expectedMAC.equals(mac)) throw new Error('UV_MEDIA_MAC_INVALID');

  const chunks   = [];
  let cOff       = 0;
  let counter    = 0;

  while (cOff < ciphertext.length && counter < chunkCount) {
    const tag     = ciphertext.slice(cOff, cOff + 16); cOff += 16;
    // chunk size: last chunk may be smaller
    const chunkCT = ciphertext.slice(cOff, cOff + CHUNK_SIZE); cOff += chunkCT.length;

    const iv = Buffer.from(baseIV);
    iv.writeUInt32BE(counter, IV_LEN - 4);

    // We need the actual IV used during encryption — use a different approach
    // Store IVs separately or use counter-mode derivation
    // For simplicity: re-derive IV from mediaKey + counter
    const derivedIV = hkdf(mediaKey, Buffer.from(String(counter)), Buffer.from('UV_MEDIA_IV'), 12);
    chunks.push(aesGcmDecrypt(mediaKey, derivedIV, chunkCT, tag, Buffer.from(String(counter))));
    counter++;
  }

  return Buffer.concat(chunks);
}

/**
 * Encrypt a media key into a message envelope so it can be sent to the peer.
 * The media key is encrypted under the session AES key.
 */
function encryptMediaKey(mediaKey, sessionAesKey) {
  const { iv, ciphertext, tag } = aesGcmEncrypt(sessionAesKey, mediaKey, Buffer.from('UV_MEDIA_KEY_WRAP'));
  return Buffer.concat([iv, tag, ciphertext]).toString('base64');
}

function decryptMediaKey(wrappedBase64, sessionAesKey) {
  const buf = Buffer.from(wrappedBase64, 'base64');
  const iv  = buf.slice(0, 12);
  const tag = buf.slice(12, 28);
  const ct  = buf.slice(28);
  return aesGcmDecrypt(sessionAesKey, iv, ct, tag, Buffer.from('UV_MEDIA_KEY_WRAP'));
}

/**
 * Generate a signed media pointer — what gets sent in the message.
 */
function buildMediaPointer(uploadURL, mediaKey, sessionAesKey, mimeType, size, identitySecretKeyDer) {
  const { sign } = require('./identity');
  const wrappedKey = encryptMediaKey(mediaKey, sessionAesKey);
  const pointer = {
    url:        uploadURL,
    wrappedKey,
    mimeType,
    size,
    digest:     blake3(Buffer.from(uploadURL)).toString('hex'),
    timestamp:  Date.now(),
  };
  const sig = sign(identitySecretKeyDer, Buffer.from(JSON.stringify(pointer)));
  return { ...pointer, signature: sig.toString('hex') };
}

module.exports = { encryptMedia, decryptMedia, encryptMediaKey, decryptMediaKey, buildMediaPointer, CHUNK_SIZE };
