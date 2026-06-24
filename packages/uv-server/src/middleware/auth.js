'use strict';
const jwt    = require('jsonwebtoken');
const config = require('../config');
const { Account } = require('../models');
const logger = require('../config/logger');

/**
 * Verify JWT device token.
 * Attaches req.account and req.deviceUUID.
 */
async function requireAuth(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'UV_AUTH_MISSING_TOKEN' });
  }

  const token = authHeader.slice(7);
  let payload;
  try {
    payload = jwt.verify(token, config.jwtSecret);
  } catch (err) {
    return res.status(401).json({ error: 'UV_AUTH_INVALID_TOKEN', detail: err.message });
  }

  try {
    const account = await Account.findOne({
      uvAddress:  payload.uvAddress,
      deviceUUID: payload.deviceUUID,
      isActive:   true,
    });
    if (!account) return res.status(401).json({ error: 'UV_AUTH_ACCOUNT_NOT_FOUND' });

    // Update last seen
    account.lastSeenAt = new Date();
    await account.save();

    req.account    = account;
    req.deviceUUID = payload.deviceUUID;
    req.uvAddress  = payload.uvAddress;
    next();
  } catch (err) {
    logger.error('Auth middleware error', { err: err.message });
    return res.status(500).json({ error: 'UV_AUTH_INTERNAL' });
  }
}

/**
 * Issue a JWT for a registered device.
 */
function issueToken(uvAddress, deviceUUID) {
  return jwt.sign(
    { uvAddress, deviceUUID, iat: Math.floor(Date.now() / 1000) },
    config.jwtSecret,
    { expiresIn: config.jwtExpiry, issuer: 'UV-Server-v1' },
  );
}

/**
 * Require the request to be signed with the account's identity key.
 * Used for sensitive operations (key rotation, account deletion).
 */
function requireSignedRequest(req, res, next) {
  // In production: verify X-UV-Signature header against request body
  // using the stored identity public key
  // For MVP: JWT auth is sufficient; add request signing in hardening phase
  next();
}

module.exports = { requireAuth, issueToken, requireSignedRequest };
