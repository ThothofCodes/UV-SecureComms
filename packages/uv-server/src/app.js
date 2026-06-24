'use strict';
require('dotenv').config();

const http      = require('http');
const express   = require('express');
const mongoose  = require('mongoose');
const helmet    = require('helmet');
const cors      = require('cors');
const config    = require('./config');
const logger    = require('./config/logger');
const { globalLimiter } = require('./middleware/rateLimiter');
const { UVRelay }       = require('./relay/wsRelay');

// ─── Routes ──────────────────────────────────────────────────────────────────
const accountsRouter = require('./routes/accounts');
const keysRouter     = require('./routes/keys');
const messagesRouter = require('./routes/messages');
const healthRouter   = require('./routes/health');

// ─── App Setup ────────────────────────────────────────────────────────────────
const app = express();

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      connectSrc: ["'self'", 'wss:', 'ws:'],
    },
  },
}));

app.use(cors({
  origin:      process.env.ALLOWED_ORIGINS?.split(',') || '*',
  credentials: true,
}));

app.use(express.json({ limit: '4mb' }));
app.use(express.urlencoded({ extended: false }));
app.use(globalLimiter);

// Security headers
app.use((req, res, next) => {
  res.setHeader('X-UV-Server', 'UV/1.0');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  next();
});

// ─── Route Mounting ───────────────────────────────────────────────────────────
app.use('/v1/accounts', accountsRouter);
app.use('/v1/keys',     keysRouter);
app.use('/v1/messages', messagesRouter);
app.use('/',            healthRouter);

// 404 handler
app.use((req, res) => res.status(404).json({ error: 'UV_NOT_FOUND' }));

// Error handler
app.use((err, req, res, next) => {
  logger.error('Unhandled error', { err: err.message, stack: err.stack });
  res.status(500).json({ error: 'UV_INTERNAL_ERROR' });
});

// ─── Server Bootstrap ────────────────────────────────────────────────────────
async function start() {
  // Connect MongoDB
  try {
    await mongoose.connect(config.mongoURI, {
      serverSelectionTimeoutMS: 5000,
      maxPoolSize: 20,
    });
    logger.info('MongoDB connected', { uri: config.mongoURI.replace(/\/\/.*@/, '//**@') });
  } catch (err) {
    logger.error('MongoDB connection failed', { err: err.message });
    logger.warn('Running without database (limited functionality)');
  }

  // HTTP server
  const server = http.createServer(app);

  // WebSocket relay
  const relay = new UVRelay();
  relay.attach(server);
  app.set('wsRelay', relay);

  server.listen(config.port, () => {
    logger.info(`UV Server started`, {
      port:    config.port,
      env:     config.env,
      version: '1.0.0',
    });
    logger.info('UV WebSocket relay on ws://localhost:' + config.port + '/relay');
  });

  // Graceful shutdown
  const shutdown = async (signal) => {
    logger.info(`${signal} received — shutting down`);
    server.close(async () => {
      await mongoose.disconnect();
      logger.info('UV Server stopped cleanly');
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10000);
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT',  () => shutdown('SIGINT'));
  process.on('uncaughtException',  err => logger.error('Uncaught exception', { err: err.message }));
  process.on('unhandledRejection', err => logger.error('Unhandled rejection', { err: String(err) }));

  return server;
}

// Start if run directly
if (require.main === module) start();

module.exports = { app, start };
