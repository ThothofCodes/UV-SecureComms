'use strict';
// Shared wire protocol helpers (mirrors server wsRelay.js)

const MSG = {
  CIC_HELLO:0x01,CIC_HELLO_ACK:0x02,CIC_KBP:0x03,CIC_CF:0x04,
  CIC_KEY_AGR:0x05,CIC_KEY_AGR_ACK:0x06,CIC_REPLAY:0x07,CIC_CAT:0x08,CIC_ABORT:0x09,
  MSG_TEXT:0x10,MSG_MEDIA:0x11,MSG_CALL_INIT:0x12,MSG_CALL_ANSWER:0x13,
  MSG_CALL_ICE:0x14,MSG_CALL_END:0x15,MSG_RECEIPT:0x20,MSG_TYPING:0x21,MSG_COVER:0xFF,
  CTRL_PING:0xA0,CTRL_PONG:0xA1,CTRL_IDENTIFY:0xA2,CTRL_IDENTIFIED:0xA3,
  CTRL_DELIVER:0xA4,CTRL_ERROR:0xA5,
};

function encodeFrame(msgType, sessionId, seqNum, payload) {
  const sid = Buffer.alloc(16);
  if (sessionId) Buffer.from(sessionId.toString('hex').slice(0,32), 'hex').copy(sid);
  const header = Buffer.alloc(32);
  header.writeUInt16BE(0x5556, 0);
  header.writeUInt8(0x01, 2);
  header.writeUInt8(msgType, 3);
  sid.copy(header, 4);
  header.writeUInt32BE(seqNum || 0, 20);
  header.writeBigInt64BE(BigInt(Date.now()), 24);
  const payloadBuf = payload ? Buffer.from(JSON.stringify(payload)) : Buffer.alloc(0);
  return Buffer.concat([header, payloadBuf]);
}

function decodeFrame(buf) {
  if (!buf || buf.length < 32) return null;
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  if (b.readUInt16BE(0) !== 0x5556) return null;
  return {
    version:   b.readUInt8(2),
    msgType:   b.readUInt8(3),
    sessionId: b.slice(4,20).toString('hex'),
    seqNum:    b.readUInt32BE(20),
    ts:        Number(b.readBigInt64BE(24)),
    payload:   b.length > 32 ? JSON.parse(b.slice(32).toString()) : null,
  };
}

module.exports = { MSG, encodeFrame, decodeFrame };
