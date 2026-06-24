'use strict';
const router  = require('express').Router();
const { Account, PreKeyBundle } = require('../models');
const { requireAuth }  = require('../middleware/auth');
const { keysLimiter }  = require('../middleware/rateLimiter');
const logger           = require('../config/logger');

// ─── GET /v1/keys/:uvAddress  (fetch peer bundle for CIC Stage 4) ─────────────
router.get('/:uvAddress', requireAuth, keysLimiter, async (req, res) => {
  try {
    const { uvAddress } = req.params;

    const account = await Account.findOne({ uvAddress, isActive: true });
    if (!account) return res.status(404).json({ error: 'UV_KEYS_NOT_FOUND' });

    const bundle = await PreKeyBundle.findOne({ uvAddress });
    if (!bundle) return res.status(404).json({ error: 'UV_KEYS_BUNDLE_NOT_FOUND' });

    // Pop a one-time prekey (mark used)
    let oneTimePreKey = null;
    const otkIndex = bundle.oneTimePreKeys.findIndex(k => !k.used);
    if (otkIndex >= 0) {
      bundle.oneTimePreKeys[otkIndex].used   = true;
      bundle.oneTimePreKeys[otkIndex].usedAt = new Date();
      oneTimePreKey = {
        keyId:     bundle.oneTimePreKeys[otkIndex].keyId,
        publicKey: bundle.oneTimePreKeys[otkIndex].publicKey,
      };
      await bundle.save();
    } else {
      logger.warn('No OTK available', { uvAddress });
    }

    // Flag key change alert if set
    if (account.keyChangeAlert) {
      account.keyChangeAlert = false;
      await account.save();
    }

    res.json({
      identityKey:    account.identityKey,
      identityDHKey:  account.identityDHKey,
      uvAddress:      account.uvAddress,
      signedPreKey:   bundle.signedPreKey,
      oneTimePreKeys: oneTimePreKey ? [oneTimePreKey] : [],
      kyberPreKey:    bundle.kyberPreKey || null,
      keyChangeAlert: account.keyChangeAlert,
      serverTime:     Date.now(),
    });

  } catch (err) {
    logger.error('Keys fetch error', { err: err.message });
    res.status(500).json({ error: 'UV_KEYS_INTERNAL' });
  }
});

// ─── PUT /v1/keys/prekeys (replenish one-time prekeys) ───────────────────────
router.put('/prekeys', requireAuth, async (req, res) => {
  try {
    const { oneTimePreKeys } = req.body;
    if (!Array.isArray(oneTimePreKeys) || oneTimePreKeys.length === 0) {
      return res.status(400).json({ error: 'UV_KEYS_INVALID_OTK' });
    }

    const bundle = await PreKeyBundle.findOne({ uvAddress: req.uvAddress });
    if (!bundle) return res.status(404).json({ error: 'UV_KEYS_BUNDLE_NOT_FOUND' });

    const unusedCount = bundle.oneTimePreKeys.filter(k => !k.used).length;
    const maxToAdd    = Math.min(oneTimePreKeys.length, 100 - unusedCount);

    const newKeys = oneTimePreKeys.slice(0, maxToAdd).map(k => ({
      keyId:     k.keyId,
      publicKey: k.publicKey,
      used:      false,
    }));

    bundle.oneTimePreKeys.push(...newKeys);
    await bundle.save();

    logger.info('OTKs replenished', { uvAddress: req.uvAddress, added: newKeys.length });
    res.json({ ok: true, added: newKeys.length, remaining: unusedCount + newKeys.length });

  } catch (err) {
    logger.error('Replenish OTK error', { err: err.message });
    res.status(500).json({ error: 'UV_KEYS_OTK_INTERNAL' });
  }
});

// ─── POST /v1/keys/signed-prekey (rotate signed prekey) ──────────────────────
router.post('/signed-prekey', requireAuth, async (req, res) => {
  try {
    const { signedPreKey } = req.body;
    if (!signedPreKey?.publicKey || !signedPreKey?.signature || !signedPreKey?.keyId) {
      return res.status(400).json({ error: 'UV_KEYS_INVALID_SPK' });
    }

    // Verify signature is valid Ed25519
    const crypto  = require('crypto');
    const account = req.account;
    try {
      const pubKey = crypto.createPublicKey({
        key:    Buffer.from(account.identityKey, 'base64'),
        format: 'der', type: 'spki',
      });
      const valid = crypto.verify(
        null,
        Buffer.from(signedPreKey.publicKey, 'base64'),
        pubKey,
        Buffer.from(signedPreKey.signature, 'base64'),
      );
      if (!valid) return res.status(400).json({ error: 'UV_KEYS_SPK_SIG_INVALID' });
    } catch {
      return res.status(400).json({ error: 'UV_KEYS_SPK_SIG_VERIFY_FAILED' });
    }

    const bundle = await PreKeyBundle.findOne({ uvAddress: req.uvAddress });
    if (!bundle) return res.status(404).json({ error: 'UV_KEYS_BUNDLE_NOT_FOUND' });

    bundle.signedPreKey = { keyId: signedPreKey.keyId, publicKey: signedPreKey.publicKey, signature: signedPreKey.signature, uploadedAt: new Date() };
    bundle.updatedAt    = new Date();
    await bundle.save();

    // Alert contacts that key changed
    account.keyChangeAlert = true;
    await account.save();

    logger.info('Signed prekey rotated', { uvAddress: req.uvAddress });
    res.json({ ok: true });

  } catch (err) {
    logger.error('SPK rotate error', { err: err.message });
    res.status(500).json({ error: 'UV_KEYS_SPK_INTERNAL' });
  }
});

// ─── GET /v1/keys/prekey-count (how many OTKs remain) ────────────────────────
router.get('/prekey-count', requireAuth, async (req, res) => {
  const bundle = await PreKeyBundle.findOne({ uvAddress: req.uvAddress });
  if (!bundle) return res.status(404).json({ error: 'UV_KEYS_BUNDLE_NOT_FOUND' });
  const count = bundle.oneTimePreKeys.filter(k => !k.used).length;
  res.json({ count, low: count < 10 });
});

// ─── GET /v1/keys/profile/:uvAddress ─────────────────────────────────────────
router.get('/profile/:uvAddress', requireAuth, async (req, res) => {
  const account = await Account.findOne({ uvAddress: req.params.uvAddress, isActive: true });
  if (!account) return res.status(404).json({ error: 'UV_PROFILE_NOT_FOUND' });
  res.json({ encryptedProfile: account.encryptedProfile || null, uvAddress: account.uvAddress });
});

module.exports = router;
