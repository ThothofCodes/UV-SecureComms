'use strict';
const router  = require('express').Router();
const crypto  = require('crypto');
const { Message, Account } = require('../models');
const { requireAuth } = require('../middleware/auth');
const { msgLimiter }  = require('../middleware/rateLimiter');
const logger          = require('../config/logger');

const MSG_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

// ─── POST /v1/messages/send ──────────────────────────────────────────────────
// Sealed sender: server doesn't know who sent — only delivery token + recipient addr
router.post('/send', requireAuth, msgLimiter, async (req, res) => {
  try {
    const {
      recipientAddr,
      deliveryToken,
      sealedEnvelope,  // base64
      msgType,
    } = req.body;

    if (!recipientAddr || !sealedEnvelope || msgType === undefined) {
      return res.status(400).json({ error: 'UV_MSG_MISSING_FIELDS' });
    }

    // Verify recipient exists
    const recipient = await Account.findOne({ uvAddress: recipientAddr, isActive: true });
    if (!recipient) return res.status(404).json({ error: 'UV_MSG_RECIPIENT_NOT_FOUND' });

    // Server NEVER reads sealedEnvelope — just stores and forwards
    const envelopeBuf = Buffer.from(sealedEnvelope, 'base64');

    const message = await Message.create({
      deliveryToken: deliveryToken || crypto.randomBytes(32).toString('hex'),
      recipientAddr,
      sealedEnvelope: envelopeBuf,
      msgType:        Number(msgType),
      expiresAt:      new Date(Date.now() + MSG_TTL_MS),
    });

    // Notify relay WebSocket if recipient is connected
    const relay = req.app.get('wsRelay');
    if (relay) relay.deliverToSession(recipientAddr, message);

    logger.info('Message relayed', { recipientAddr, msgType, size: envelopeBuf.length });
    res.status(201).json({ ok: true, messageId: message._id });

  } catch (err) {
    logger.error('Message send error', { err: err.message });
    res.status(500).json({ error: 'UV_MSG_INTERNAL' });
  }
});

// ─── GET /v1/messages/pending ────────────────────────────────────────────────
// Pull pending messages for this account
router.get('/pending', requireAuth, async (req, res) => {
  try {
    const messages = await Message.find({
      recipientAddr: req.uvAddress,
      delivered:     false,
    }).limit(100).sort({ createdAt: 1 });

    res.json({
      messages: messages.map(m => ({
        id:             m._id,
        sealedEnvelope: m.sealedEnvelope.toString('base64'),
        msgType:        m.msgType,
        deliveryToken:  m.deliveryToken,
        createdAt:      m.createdAt,
      })),
      count: messages.length,
    });

  } catch (err) {
    logger.error('Pending messages error', { err: err.message });
    res.status(500).json({ error: 'UV_MSG_PENDING_INTERNAL' });
  }
});

// ─── POST /v1/messages/ack ───────────────────────────────────────────────────
// Acknowledge delivery of messages
router.post('/ack', requireAuth, async (req, res) => {
  const { messageIds } = req.body;
  if (!Array.isArray(messageIds)) return res.status(400).json({ error: 'UV_MSG_ACK_INVALID' });

  await Message.updateMany(
    { _id: { $in: messageIds }, recipientAddr: req.uvAddress },
    { $set: { delivered: true, deliveredAt: new Date() } },
  );
  res.json({ ok: true, acked: messageIds.length });
});

module.exports = router;
