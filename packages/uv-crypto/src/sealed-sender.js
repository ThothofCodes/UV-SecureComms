'use strict';
/**
 * UV Crypto — Sealed Sender
 * The relay cannot determine who sent a message.
 * The sender's identity is encrypted inside the envelope,
 * readable ONLY by the recipient.
 */

const { aesGcmEncrypt, aesGcmDecrypt, hkdf, randomBytes, blake3, INFO } = require('./kdf');
const { sign, verify, x25519Ecdh, generateX25519Keypair } = require('./identity');

const SEALED_MAGIC      = Buffer.from('UVSEAL01');
const CERT_VALIDITY_MS  = 24 * 60 * 60 * 1000; // 24-hour sender certificate

/**
 * Generate a short-lived sender certificate.
 * Signed by the sender's identity key.
 */
function generateSenderCertificate(senderIdentity) {
  const cert = {
    uvAddress:     senderIdentity.uvAddress,
    identityKey:   senderIdentity.publicKeyDer.toString('base64'),
    issuedAt:      Date.now(),
    expiresAt:     Date.now() + CERT_VALIDITY_MS,
    nonce:         randomBytes(16).toString('hex'),
  };
  const certBuf = Buffer.from(JSON.stringify(cert));
  const sig     = sign(senderIdentity.secretKeyDer, certBuf);
  return { cert, signature: sig.toString('hex') };
}

/**
 * Seal a message: encrypt the sender identity + ciphertext into one opaque blob.
 * The relay sees only: recipientDeliveryToken + sealedEnvelope
 *
 * @param {Buffer}  messageCiphertext  - already E2EE encrypted message
 * @param {Object}  senderCert         - { cert, signature }
 * @param {Buffer}  recipientPublicDer - recipient's X25519 identity key (for key agreement)
 * @returns {Buffer} sealedEnvelope
 */
function sealMessage(messageCiphertext, senderCert, recipientPublicDer) {
  // Ephemeral key for sealing
  const ephemeral = generateX25519Keypair();
  const shared    = x25519Ecdh(ephemeral.secretKeyDer, recipientPublicDer);

  const sealKey = hkdf(shared, Buffer.alloc(64), INFO.SEALED_SENDER, 32);

  const innerPayload = Buffer.from(JSON.stringify({
    cert:    senderCert,
    msgHash: blake3(messageCiphertext).toString('hex'),
  }));

  const { iv, ciphertext, tag } = aesGcmEncrypt(sealKey, innerPayload, messageCiphertext);

  // Format: [MAGIC(8) | ephemPub(91 DER) | iv(12) | tag(16) | sealedInner | messageCiphertext]
  const ephemPubDer = ephemeral.publicKeyDer; // 91 bytes SPKI DER for X25519
  const ephemLen    = Buffer.alloc(2); ephemLen.writeUInt16BE(ephemPubDer.length);
  const ctLen       = Buffer.alloc(4); ctLen.writeUInt32BE(messageCiphertext.length);

  return Buffer.concat([
    SEALED_MAGIC,
    ephemLen, ephemPubDer,
    iv, tag, ciphertext,
    ctLen, messageCiphertext,
  ]);
}

/**
 * Unseal a message. Recipient extracts sender identity and original ciphertext.
 *
 * @param {Buffer} sealedEnvelope
 * @param {Buffer} recipientSecretDer - recipient's X25519 private key
 * @returns {{ senderCert, messageCiphertext }}
 */
function unsealMessage(sealedEnvelope, recipientSecretDer) {
  let off = 0;

  const magic = sealedEnvelope.slice(off, off += 8);
  if (!magic.equals(SEALED_MAGIC)) throw new Error('UV_SEAL_INVALID_MAGIC');

  const ephemLen    = sealedEnvelope.readUInt16BE(off); off += 2;
  const ephemPubDer = sealedEnvelope.slice(off, off += ephemLen);

  const iv  = sealedEnvelope.slice(off, off += 12);
  const tag = sealedEnvelope.slice(off, off += 16);

  const ctLen     = sealedEnvelope.readUInt32BE(off + sealedEnvelope.length - off - 4 - sealedEnvelope.length + off);
  // Recalculate: read sealed inner, then message
  // We need to know sealed inner length — encode it
  // Simplified: everything between tag and ctLen marker
  const msgLen     = sealedEnvelope.readUInt32BE(sealedEnvelope.length - 4 - ctLen);

  // Easier parsing: find message CT at end
  const msgCT      = sealedEnvelope.slice(sealedEnvelope.length - ctLen);
  const sealedInner= sealedEnvelope.slice(off, sealedEnvelope.length - 4 - ctLen);

  const shared  = x25519Ecdh(recipientSecretDer, ephemPubDer);
  const sealKey = hkdf(shared, Buffer.alloc(64), INFO.SEALED_SENDER, 32);

  const innerBuf = aesGcmDecrypt(sealKey, iv, sealedInner, tag, msgCT);
  const inner    = JSON.parse(innerBuf.toString());

  // Verify sender certificate signature
  const { cert, signature } = inner.cert;
  const certBuf = Buffer.from(JSON.stringify(cert));
  const senderPubDer = Buffer.from(cert.identityKey, 'base64');
  if (!verify(senderPubDer, certBuf, Buffer.from(signature, 'hex'))) {
    throw new Error('UV_SEAL_INVALID_SENDER_CERT');
  }

  // Verify cert expiry
  if (Date.now() > cert.expiresAt) {
    throw new Error('UV_SEAL_CERT_EXPIRED');
  }

  // Verify message hash
  const expectedHash = blake3(msgCT).toString('hex');
  if (inner.msgHash !== expectedHash) {
    throw new Error('UV_SEAL_MSG_HASH_MISMATCH');
  }

  return { senderCert: inner.cert, messageCiphertext: msgCT };
}

/**
 * Generate an anonymous delivery token for the relay.
 * The token allows the relay to route the message without knowing the sender.
 */
function generateDeliveryToken(recipientUVAddress, sessionId) {
  return blake3(Buffer.concat([
    Buffer.from('UV_DELIVERY_TOKEN_v1'),
    Buffer.from(recipientUVAddress),
    sessionId || randomBytes(16),
    randomBytes(8), // ensure uniqueness
  ])).toString('hex');
}

module.exports = {
  generateSenderCertificate,
  sealMessage,
  unsealMessage,
  generateDeliveryToken,
};
