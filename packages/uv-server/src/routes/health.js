'use strict';
const router = require('express').Router();
const mongoose = require('mongoose');

router.get('/health', (req, res) => {
  const relay = req.app.get('wsRelay');
  res.json({
    status:     'ok',
    version:    '1.0.0',
    db:         mongoose.connection.readyState === 1 ? 'connected' : 'disconnected',
    wsClients:  relay ? relay.connectedCount : 0,
    uptime:     Math.floor(process.uptime()),
    serverTime: Date.now(),
  });
});

router.get('/metrics', (req, res) => {
  const mem = process.memoryUsage();
  res.json({
    memHeapUsedMB:  Math.round(mem.heapUsed / 1024 / 1024),
    memRssMB:       Math.round(mem.rss / 1024 / 1024),
    uptime:         Math.floor(process.uptime()),
    nodeVersion:    process.version,
    platform:       process.platform,
  });
});

module.exports = router;
