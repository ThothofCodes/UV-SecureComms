'use strict';
const { WebSocketServer, WebSocket } = require('ws');
const jwt    = require('jsonwebtoken');
const config = require('../config');
const logger = require('../config/logger');

// ─── Wire Protocol Message Types ─────────────────────────────────────────────
const MSG = {
  // CIC handshake
  CIC_HELLO:       0x01, CIC_HELLO_ACK:  0x02,
  CIC_KBP:         0x03, CIC_CF:         0x04,
  CIC_KEY_AGR:     0x05, CIC_KEY_AGR_ACK:0x06,
  CIC_REPLAY:      0x07, CIC_CAT:        0x08,
  CIC_ABORT:       0x09,
  // Messaging
  MSG_TEXT:        0x10, MSG_MEDIA:      0x11,
  MSG_CALL_INIT:   0x12, MSG_CALL_ANSWER:0x13,
  MSG_CALL_ICE:    0x14, MSG_CALL_END:   0x15,
  MSG_RECEIPT:     0x20, MSG_TYPING:     0x21,
  MSG_COVER:       0xFF,
  // Control
  CTRL_PING:       0xA0, CTRL_PONG:      0xA1,
  CTRL_IDENTIFY:   0xA2, CTRL_IDENTIFIED:0xA3,
  CTRL_DELIVER:    0xA4, CTRL_ERROR:     0xA5,
};

// ─── Frame encode/decode ──────────────────────────────────────────────────────
function encodeFrame(msgType, sessionId, seqNum, payload) {
  const sessionIdBuf = Buffer.isBuffer(sessionId) ? sessionId : Buffer.from(sessionId || '', 'hex').slice(0, 16);
  const paddedSession = Buffer.alloc(16);
  sessionIdBuf.copy(paddedSession, 0, 0, Math.min(16, sessionIdBuf.length));

  const header = Buffer.alloc(4 + 16 + 4 + 8); // magic(2) + ver(1) + type(1) + session(16) + seq(4) + ts(8)
  header.writeUInt16BE(0x5556, 0);  // 'UV' magic
  header.writeUInt8(0x01, 2);       // version
  header.writeUInt8(msgType, 3);    // message type
  paddedSession.copy(header, 4);    // session ID
  header.writeUInt32BE(seqNum || 0, 20);
  header.writeBigInt64BE(BigInt(Date.now()), 24);

  const payloadBuf = payload ? Buffer.from(JSON.stringify(payload)) : Buffer.alloc(0);
  return Buffer.concat([header, payloadBuf]);
}

function decodeFrame(buf) {
  if (!buf || buf.length < 32) return null;
  const magic   = buf.readUInt16BE(0);
  if (magic !== 0x5556) return null;
  const version = buf.readUInt8(2);
  const msgType = buf.readUInt8(3);
  const sessionId = buf.slice(4, 20).toString('hex');
  const seqNum  = buf.readUInt32BE(20);
  const ts      = Number(buf.readBigInt64BE(24));
  const payload = buf.length > 32 ? JSON.parse(buf.slice(32).toString()) : null;
  return { magic, version, msgType, sessionId, seqNum, ts, payload };
}

// ─── UV WebSocket Relay ───────────────────────────────────────────────────────
class UVRelay {
  constructor() {
    // Map<uvAddress, Set<WebSocket>>
    this.sessions  = new Map();
    // Map<wsConnection, { uvAddress, deviceUUID, seqNum, pingTimer }>
    this.connMeta  = new Map();
    this.wss       = null;
  }

  attach(server) {
    this.wss = new WebSocketServer({ server, path: '/relay' });
    this.wss.on('connection', (ws, req) => this._onConnect(ws, req));
    logger.info('UV WebSocket relay attached');
    return this;
  }

  // ── Connection lifecycle ──────────────────────────────────────────────────
  _onConnect(ws, req) {
    logger.debug('WS connection', { ip: req.socket.remoteAddress });

    const meta = { uvAddress: null, deviceUUID: null, seqNum: 0, pingTimer: null };
    this.connMeta.set(ws, meta);

    ws.on('message', (data) => this._onMessage(ws, data));
    ws.on('close',   ()     => this._onClose(ws));
    ws.on('error',   (err)  => logger.error('WS error', { err: err.message }));

    // Require identification within 10 seconds
    meta.identTimeout = setTimeout(() => {
      if (!meta.uvAddress) {
        ws.close(4001, 'UV_WS_IDENTIFY_TIMEOUT');
      }
    }, 10000);

    // Start ping loop
    meta.pingTimer = setInterval(() => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(encodeFrame(MSG.CTRL_PING, null, meta.seqNum++, { ts: Date.now() }));
      }
    }, 30000);
  }

  _onClose(ws) {
    const meta = this.connMeta.get(ws);
    if (meta) {
      clearTimeout(meta.identTimeout);
      clearInterval(meta.pingTimer);
      if (meta.uvAddress) {
        const set = this.sessions.get(meta.uvAddress);
        if (set) { set.delete(ws); if (set.size === 0) this.sessions.delete(meta.uvAddress); }
        logger.debug('WS disconnected', { uvAddress: meta.uvAddress });
      }
      this.connMeta.delete(ws);
    }
  }

  // ── Message handling ──────────────────────────────────────────────────────
  _onMessage(ws, rawData) {
    let frame;
    try {
      frame = decodeFrame(Buffer.isBuffer(rawData) ? rawData : Buffer.from(rawData));
      if (!frame) return this._sendError(ws, 'UV_WS_INVALID_FRAME');
    } catch {
      return this._sendError(ws, 'UV_WS_DECODE_ERROR');
    }

    const meta = this.connMeta.get(ws);

    switch (frame.msgType) {
      case MSG.CTRL_IDENTIFY:   return this._handleIdentify(ws, frame, meta);
      case MSG.CTRL_PING:       return ws.send(encodeFrame(MSG.CTRL_PONG, frame.sessionId, meta.seqNum++, { ts: Date.now() }));
      case MSG.CTRL_PONG:       return; // ignore

      // CIC handshake: forward to peer
      case MSG.CIC_HELLO:
      case MSG.CIC_HELLO_ACK:
      case MSG.CIC_KBP:
      case MSG.CIC_CF:
      case MSG.CIC_KEY_AGR:
      case MSG.CIC_KEY_AGR_ACK:
      case MSG.CIC_REPLAY:
      case MSG.CIC_CAT:
      case MSG.CIC_ABORT:
        return this._forwardCIC(ws, frame, meta);

      // Application messages: relay to recipient
      case MSG.MSG_TEXT:
      case MSG.MSG_MEDIA:
      case MSG.MSG_CALL_INIT:
      case MSG.MSG_CALL_ANSWER:
      case MSG.MSG_CALL_ICE:
      case MSG.MSG_CALL_END:
      case MSG.MSG_RECEIPT:
      case MSG.MSG_TYPING:
      case MSG.MSG_COVER:
        return this._forwardMsg(ws, frame, meta);

      default:
        return this._sendError(ws, 'UV_WS_UNKNOWN_TYPE');
    }
  }

  _handleIdentify(ws, frame, meta) {
    const { token } = frame.payload || {};
    if (!token) return this._sendError(ws, 'UV_WS_IDENTIFY_NO_TOKEN');

    let payload;
    try {
      payload = jwt.verify(token, config.jwtSecret);
    } catch {
      ws.close(4003, 'UV_WS_AUTH_FAILED');
      return;
    }

    clearTimeout(meta.identTimeout);
    meta.uvAddress  = payload.uvAddress;
    meta.deviceUUID = payload.deviceUUID;

    // Register session
    if (!this.sessions.has(payload.uvAddress)) this.sessions.set(payload.uvAddress, new Set());
    this.sessions.get(payload.uvAddress).add(ws);

    ws.send(encodeFrame(MSG.CTRL_IDENTIFIED, null, meta.seqNum++, {
      uvAddress:  payload.uvAddress,
      serverTime: Date.now(),
    }));

    logger.info('WS session identified', { uvAddress: payload.uvAddress });
  }

  _forwardCIC(ws, frame, meta) {
    if (!meta.uvAddress) return this._sendError(ws, 'UV_WS_NOT_IDENTIFIED');
    const { targetAddr } = frame.payload || {};
    if (!targetAddr) return this._sendError(ws, 'UV_WS_CIC_NO_TARGET');

    const sent = this._sendToAddress(targetAddr, frame.msgType, frame.sessionId, frame.seqNum, {
      ...frame.payload,
      _fromAddr: meta.uvAddress, // server adds source for routing; peer ignores for sealed sender
    });

    if (!sent) {
      // Target offline — queue CIC as pending
      this._sendError(ws, 'UV_WS_PEER_OFFLINE');
    }
  }

  _forwardMsg(ws, frame, meta) {
    if (!meta.uvAddress) return this._sendError(ws, 'UV_WS_NOT_IDENTIFIED');
    const { recipientAddr } = frame.payload || {};
    if (!recipientAddr) return this._sendError(ws, 'UV_WS_MSG_NO_RECIPIENT');

    // Cover traffic: server does nothing, drops the frame
    if (frame.msgType === MSG.MSG_COVER) return;

    this._sendToAddress(recipientAddr, frame.msgType, frame.sessionId, meta.seqNum++, frame.payload);
  }

  // ── Delivery helpers ──────────────────────────────────────────────────────
  _sendToAddress(uvAddress, msgType, sessionId, seqNum, payload) {
    const sockets = this.sessions.get(uvAddress);
    if (!sockets || sockets.size === 0) return false;
    const frame = encodeFrame(msgType, sessionId, seqNum, payload);
    for (const sock of sockets) {
      if (sock.readyState === WebSocket.OPEN) sock.send(frame);
    }
    return true;
  }

  _sendError(ws, code) {
    const meta = this.connMeta.get(ws);
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(encodeFrame(MSG.CTRL_ERROR, null, meta?.seqNum || 0, { error: code }));
    }
  }

  /** Called by REST message route to deliver to connected session */
  deliverToSession(recipientAddr, dbMessage) {
    return this._sendToAddress(recipientAddr, MSG.CTRL_DELIVER, null, 0, {
      id:             dbMessage._id,
      sealedEnvelope: dbMessage.sealedEnvelope.toString('base64'),
      msgType:        dbMessage.msgType,
      deliveryToken:  dbMessage.deliveryToken,
      createdAt:      dbMessage.createdAt,
    });
  }

  get connectedCount() {
    let n = 0;
    for (const s of this.sessions.values()) n += s.size;
    return n;
  }
}

module.exports = { UVRelay, MSG, encodeFrame, decodeFrame };
