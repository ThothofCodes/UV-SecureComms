'use strict';
require('dotenv').config();

module.exports = {
  port:          process.env.PORT          || 4000,
  wsPort:        process.env.WS_PORT       || 4001,
  mongoURI:      process.env.MONGO_URI     || 'mongodb://localhost:27017/uv_db',
  jwtSecret:     process.env.JWT_SECRET    || 'UV_DEV_JWT_SECRET_CHANGE_IN_PROD',
  jwtExpiry:     process.env.JWT_EXPIRY    || '7d',
  env:           process.env.NODE_ENV      || 'development',
  rateLimits: {
    global:      parseInt(process.env.RATE_LIMIT_GLOBAL  || '200'),
    keys:        parseInt(process.env.RATE_LIMIT_KEYS    || '60'),
    register:    parseInt(process.env.RATE_LIMIT_REG     || '5'),
    messages:    parseInt(process.env.RATE_LIMIT_MSG     || '500'),
  },
  maxPreKeys:    parseInt(process.env.MAX_PREKEYS        || '100'),
  maxOTPKeys:    parseInt(process.env.MAX_OTP_KEYS       || '100'),
  mediaTTLDays:  parseInt(process.env.MEDIA_TTL_DAYS     || '30'),
  replayCacheTTL: parseInt(process.env.REPLAY_CACHE_TTL || String(10 * 60 * 1000)),
};
