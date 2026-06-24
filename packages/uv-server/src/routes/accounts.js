'use strict';
const router  = require('express').Router();
const { v4: uuidv4 } = require('uuid');
const crypto  = require('crypto');
const { Account, PreKeyBundle } = require('../models');
const { issueToken, requireAuth, requireSignedRequest } = require('../middleware/auth');
const { registerLimiter } = require('../middleware/rateLimiter');
const logger  = require('../config/logger');

// ─── POST /v1/accounts/register ──────────────────────────────────────────────
router.post('/register', registerLimiter, async (req, res) => {
  try {
    const {
      uvAddress, deviceUUID, identityKey, identityDHKey,
      signedPreKey, oneTimePreKeys, kyberPreKey,
      pushToken, pushPlatform,
    } = req.body;

    // Validate required fields
    if (!uvAddress || !deviceUUID || !identityKey || !identityDHKey) {
      return res.status(400).json({ error: 'UV_REG_MISSING_FIELDS' });
    }

    // Validate UV address format
    if (!uvAddress.startsWith('uv1:') || uvAddress.length < 20) {
      return res.status(400).json({ error: 'UV_REG_INVALID_ADDRESS' });
    }

    // Check for existing account
    const existing = await Account.findOne({ $or: [{ uvAddress }, { deviceUUID }] });
    if (existing) {
      return res.status(409).json({ error: 'UV_REG_ADDRESS_TAKEN' });
    }

    // Validate SPK signature format
    if (!signedPreKey?.publicKey || !signedPreKey?.signature) {
      return res.status(400).json({ error: 'UV_REG_INVALID_SPK' });
    }

    // Create account
    const account = await Account.create({
      uvAddress, deviceUUID, identityKey, identityDHKey,
      pushToken: pushToken || null,
      pushPlatform: pushPlatform || null,
    });

    // Create prekey bundle
    const otkDocs = (oneTimePreKeys || []).slice(0, 100).map(k => ({
      keyId:     k.keyId,
      publicKey: k.publicKey,
      used:      false,
    }));

    await PreKeyBundle.create({
      accountId:    account._id,
      uvAddress,
      signedPreKey: { keyId: signedPreKey.keyId, publicKey: signedPreKey.publicKey, signature: signedPreKey.signature },
      oneTimePreKeys: otkDocs,
      kyberPreKey:  kyberPreKey ? { keyId: kyberPreKey.keyId, publicKey: kyberPreKey.publicKey } : undefined,
    });

    const token = issueToken(uvAddress, deviceUUID);
    logger.info('Account registered', { uvAddress, deviceUUID });

    res.status(201).json({
      ok:         true,
      token,
      uvAddress,
      serverTime: Date.now(),
    });

  } catch (err) {
    logger.error('Registration error', { err: err.message });
    res.status(500).json({ error: 'UV_REG_INTERNAL' });
  }
});

// ─── POST /v1/accounts/auth ──────────────────────────────────────────────────
router.post('/auth', async (req, res) => {
  try {
    const { uvAddress, deviceUUID, challenge, challengeSig } = req.body;
    if (!uvAddress || !deviceUUID || !challenge || !challengeSig) {
      return res.status(400).json({ error: 'UV_AUTH_MISSING_FIELDS' });
    }

    const account = await Account.findOne({ uvAddress, deviceUUID, isActive: true });
    if (!account) return res.status(401).json({ error: 'UV_AUTH_NOT_FOUND' });

    // Verify challenge signature with stored identity key
    try {
      const pubKey = crypto.createPublicKey({
        key:    Buffer.from(account.identityKey, 'base64'),
        format: 'der', type: 'spki',
      });
      const challengeBuf = Buffer.from(challenge, 'hex');
      const sigBuf       = Buffer.from(challengeSig, 'hex');
      const valid = crypto.verify(null, challengeBuf, pubKey, sigBuf);
      if (!valid) return res.status(401).json({ error: 'UV_AUTH_INVALID_CHALLENGE_SIG' });
    } catch {
      return res.status(401).json({ error: 'UV_AUTH_SIG_VERIFY_FAILED' });
    }

    const token = issueToken(uvAddress, deviceUUID);
    account.lastSeenAt = new Date();
    await account.save();

    res.json({ ok: true, token, serverTime: Date.now() });

  } catch (err) {
    logger.error('Auth error', { err: err.message });
    res.status(500).json({ error: 'UV_AUTH_INTERNAL' });
  }
});

// ─── GET /v1/accounts/me ─────────────────────────────────────────────────────
router.get('/me', requireAuth, async (req, res) => {
  res.json({
    uvAddress:   req.account.uvAddress,
    deviceUUID:  req.account.deviceUUID,
    registeredAt: req.account.registeredAt,
    lastSeenAt:  req.account.lastSeenAt,
  });
});

// ─── PUT /v1/accounts/profile ────────────────────────────────────────────────
router.put('/profile', requireAuth, async (req, res) => {
  const { encryptedProfile } = req.body;
  if (!encryptedProfile) return res.status(400).json({ error: 'UV_PROFILE_MISSING' });

  req.account.encryptedProfile = encryptedProfile;
  await req.account.save();
  res.json({ ok: true });
});

// ─── PUT /v1/accounts/push-token ──────────────────────────────────────────────
router.put('/push-token', requireAuth, async (req, res) => {
  const { pushToken, pushPlatform } = req.body;
  req.account.pushToken    = pushToken || null;
  req.account.pushPlatform = pushPlatform || null;
  await req.account.save();
  res.json({ ok: true });
});

// ─── DELETE /v1/accounts ─────────────────────────────────────────────────────
router.delete('/', requireAuth, requireSignedRequest, async (req, res) => {
  try {
    await PreKeyBundle.deleteOne({ uvAddress: req.uvAddress });
    req.account.isActive = false;
    req.account.identityKey   = '[DELETED]';
    req.account.identityDHKey = '[DELETED]';
    await req.account.save();
    logger.info('Account deleted', { uvAddress: req.uvAddress });
    res.json({ ok: true });
  } catch (err) {
    logger.error('Delete error', { err: err.message });
    res.status(500).json({ error: 'UV_DELETE_INTERNAL' });
  }
});

// ─── GET /v1/accounts/challenge ──────────────────────────────────────────────
// Returns a random challenge nonce for authentication
router.get('/challenge', async (req, res) => {
  const challenge = crypto.randomBytes(32).toString('hex');
  res.json({ challenge, expiresAt: Date.now() + 60000 });
});

module.exports = router;
