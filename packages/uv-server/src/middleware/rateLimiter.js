'use strict';
const rateLimit = require('express-rate-limit');
const config    = require('../config');

const make = (max, windowMs = 15 * 60 * 1000, msg = 'UV_RATE_LIMITED') =>
  rateLimit({ windowMs, max, message: { error: msg }, standardHeaders: true, legacyHeaders: false });

module.exports = {
  globalLimiter:   make(config.rateLimits.global),
  keysLimiter:     make(config.rateLimits.keys, 15 * 60 * 1000, 'UV_RATE_KEYS'),
  registerLimiter: make(config.rateLimits.register, 60 * 60 * 1000, 'UV_RATE_REGISTER'),
  msgLimiter:      make(config.rateLimits.messages, 60 * 1000, 'UV_RATE_MESSAGES'),
};
