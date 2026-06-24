'use strict';
const mongoose = require('mongoose');
const { Schema } = mongoose;

// ─── Account ──────────────────────────────────────────────────────────────────
const AccountSchema = new Schema({
  uvAddress:      { type: String, required: true, unique: true, index: true },
  deviceUUID:     { type: String, required: true, unique: true, index: true },

  // Public keys (server stores only public material)
  identityKey:    { type: String, required: true },   // Ed25519 public key (base64 DER)
  identityDHKey:  { type: String, required: true },   // X25519 public key (base64 DER)

  // Registration
  registrationLockEnabled: { type: Boolean, default: false },
  registrationLockPINHash: { type: String },          // PBKDF2 hash of PIN, never plain

  // Push notification token (for wakeup only — no message content)
  pushToken:      { type: String },
  pushPlatform:   { type: String, enum: ['fcm', 'apns', 'web', null], default: null },

  // Status
  isActive:       { type: Boolean, default: true },
  keyChangeAlert: { type: Boolean, default: false },

  // Profile (encrypted blob — server cannot read)
  encryptedProfile: { type: String },

  // Timestamps
  registeredAt:   { type: Date, default: Date.now },
  lastSeenAt:     { type: Date, default: Date.now },
}, { timestamps: true });

// ─── PreKeyBundle ─────────────────────────────────────────────────────────────
const SignedPreKeySchema = new Schema({
  keyId:     { type: Number, required: true },
  publicKey: { type: String, required: true },  // base64 DER
  signature: { type: String, required: true },  // base64 Ed25519 sig
  uploadedAt:{ type: Date, default: Date.now },
});

const OneTimePreKeySchema = new Schema({
  keyId:     { type: Number, required: true },
  publicKey: { type: String, required: true },  // base64 DER
  used:      { type: Boolean, default: false },
  usedAt:    { type: Date },
});

const KyberPreKeySchema = new Schema({
  keyId:     { type: Number, required: true },
  publicKey: { type: String, required: true },  // base64 (1568 bytes Kyber-1024)
});

const PreKeyBundleSchema = new Schema({
  accountId:      { type: Schema.Types.ObjectId, ref: 'Account', required: true, unique: true },
  uvAddress:      { type: String, required: true, index: true },
  signedPreKey:   { type: SignedPreKeySchema, required: true },
  oneTimePreKeys: [OneTimePreKeySchema],
  kyberPreKey:    { type: KyberPreKeySchema },
  updatedAt:      { type: Date, default: Date.now },
});

// ─── Message (sealed ciphertext only) ────────────────────────────────────────
const MessageSchema = new Schema({
  // Anonymous delivery token — server does NOT know real sender
  deliveryToken:  { type: String, required: true, index: true },
  recipientAddr:  { type: String, required: true, index: true },

  // Sealed ciphertext envelope (server cannot read content)
  sealedEnvelope: { type: Buffer, required: true },
  msgType:        { type: Number, required: true },  // wire protocol message type byte

  // Delivery state
  delivered:      { type: Boolean, default: false },
  deliveredAt:    { type: Date },
  expiresAt:      { type: Date, required: true },   // auto-purge TTL

  createdAt:      { type: Date, default: Date.now },
});
MessageSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 }); // MongoDB TTL index

// ─── CIC Session Audit Log ────────────────────────────────────────────────────
const CICAuditSchema = new Schema({
  event:        { type: String, required: true }, // CIC_ABORT | CIC_PASS
  stage:        { type: Number },
  reason:       { type: String },
  sessionId:    { type: String },
  initiatorDev: { type: String },
  responderDev: { type: String },
  elapsed:      { type: Number },
  timestamp:    { type: Date, default: Date.now },
});
CICAuditSchema.index({ timestamp: 1 }, { expireAfterSeconds: 90 * 24 * 3600 }); // 90 day retention

// ─── Replay Cache (for server-side CIC sessions) ──────────────────────────────
const ReplayCacheEntrySchema = new Schema({
  key:       { type: String, required: true, unique: true, index: true },  // `deviceUUID:nonceHex`
  expiresAt: { type: Date, required: true },
});
ReplayCacheEntrySchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

module.exports = {
  Account:        mongoose.model('Account',        AccountSchema),
  PreKeyBundle:   mongoose.model('PreKeyBundle',   PreKeyBundleSchema),
  Message:        mongoose.model('Message',        MessageSchema),
  CICAudit:       mongoose.model('CICAudit',       CICAuditSchema),
  ReplayCacheEntry: mongoose.model('ReplayCacheEntry', ReplayCacheEntrySchema),
};
