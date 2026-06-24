'use strict';
/**
 * UV API Client
 * Handles all communication with the UV server:
 *  - REST API (accounts, keys, messages)
 *  - WebSocket relay (real-time sealed delivery + CIC signaling)
 */

const { encodeFrame, decodeFrame, MSG } = require('./wsProtocol');

const DEFAULT_BASE = process.env.UV_SERVER_URL || 'http://localhost:4000';
const DEFAULT_WS   = process.env.UV_WS_URL     || 'ws://localhost:4000/relay';

class UVApiClient {
  constructor(baseUrl = DEFAULT_BASE, wsUrl = DEFAULT_WS) {
    this.baseUrl  = baseUrl;
    this.wsUrl    = wsUrl;
    this._token   = null;
    this._ws      = null;
    this._seqNum  = 0;
    this._handlers = new Map();   // msgType → [handler]
    this._pendingCIC = new Map(); // sessionId → { resolve, reject }
    this._reconnectTimer = null;
    this._reconnectDelay = 1000;
  }

  // ── Auth ───────────────────────────────────────────────────────────────────
  setToken(token) { this._token = token; }
  get isAuthenticated() { return this._token !== null; }

  // ── REST helpers ──────────────────────────────────────────────────────────
  async _request(method, path, body) {
    const headers = { 'Content-Type': 'application/json' };
    if (this._token) headers['Authorization'] = 'Bearer ' + this._token;

    const res = await fetch(this.baseUrl + path, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined,
    });

    const data = await res.json();
    if (!res.ok) throw Object.assign(new Error(data.error || 'UV_API_ERROR'), { status: res.status, data });
    return data;
  }

  _get  = (path)       => this._request('GET',    path);
  _post = (path, body) => this._request('POST',   path, body);
  _put  = (path, body) => this._request('PUT',    path, body);
  _del  = (path)       => this._request('DELETE', path);

  // ── Account ───────────────────────────────────────────────────────────────
  async register({ uvAddress, deviceUUID, identityKey, identityDHKey, signedPreKey, oneTimePreKeys, kyberPreKey }) {
    const res = await this._post('/v1/accounts/register', {
      uvAddress, deviceUUID, identityKey, identityDHKey,
      signedPreKey, oneTimePreKeys, kyberPreKey,
    });
    this.setToken(res.token);
    return res;
  }

  async getChallenge()  { return this._get('/v1/accounts/challenge'); }
  async getMe()         { return this._get('/v1/accounts/me'); }
  async deleteAccount() { return this._del('/v1/accounts'); }

  async auth({ uvAddress, deviceUUID, challenge, challengeSig }) {
    const res = await this._post('/v1/accounts/auth', { uvAddress, deviceUUID, challenge, challengeSig });
    this.setToken(res.token);
    return res;
  }

  async updateProfile(encryptedProfile) {
    return this._put('/v1/accounts/profile', { encryptedProfile });
  }

  async updatePushToken(pushToken, pushPlatform) {
    return this._put('/v1/accounts/push-token', { pushToken, pushPlatform });
  }

  // ── Keys ──────────────────────────────────────────────────────────────────
  async getKeyBundle(uvAddress) { return this._get(`/v1/keys/${uvAddress}`); }

  async replenishOneTimeKeys(oneTimePreKeys) {
    return this._put('/v1/keys/prekeys', { oneTimePreKeys });
  }

  async rotateSignedPreKey(signedPreKey) {
    return this._post('/v1/keys/signed-prekey', { signedPreKey });
  }

  async getPreKeyCount() { return this._get('/v1/keys/prekey-count'); }

  async getProfile(uvAddress) { return this._get(`/v1/keys/profile/${uvAddress}`); }

  // ── Messages ──────────────────────────────────────────────────────────────
  async sendSealedMessage({ recipientAddr, deliveryToken, sealedEnvelope, msgType }) {
    return this._post('/v1/messages/send', { recipientAddr, deliveryToken, sealedEnvelope, msgType });
  }

  async getPendingMessages() { return this._get('/v1/messages/pending'); }

  async ackMessages(messageIds) {
    return this._post('/v1/messages/ack', { messageIds });
  }

  // ── Health ────────────────────────────────────────────────────────────────
  async health() { return this._get('/health'); }

  // ── WebSocket ─────────────────────────────────────────────────────────────
  connect() {
    if (this._ws && this._ws.readyState < 2) return; // already connected/connecting

    const ws = typeof WebSocket !== 'undefined'
      ? new WebSocket(this.wsUrl)
      : new (require('ws'))(this.wsUrl);

    this._ws = ws;
    ws.binaryType = 'arraybuffer';

    ws.onopen = () => {
      this._reconnectDelay = 1000;
      this._identify();
      this._emit('connected');
    };

    ws.onmessage = (event) => {
      const buf   = Buffer.isBuffer(event.data) ? event.data : Buffer.from(event.data);
      const frame = decodeFrame(buf);
      if (!frame) return;
      this._handleFrame(frame);
    };

    ws.onclose = (event) => {
      this._emit('disconnected', { code: event.code, reason: event.reason });
      this._scheduleReconnect();
    };

    ws.onerror = (err) => {
      this._emit('error', { err });
    };
  }

  disconnect() {
    if (this._reconnectTimer) { clearTimeout(this._reconnectTimer); this._reconnectTimer = null; }
    if (this._ws) { this._ws.close(1000, 'UV_CLIENT_DISCONNECT'); this._ws = null; }
  }

  _identify() {
    if (!this._token) return;
    this._sendFrame(MSG.CTRL_IDENTIFY, null, { token: this._token });
  }

  _scheduleReconnect() {
    if (this._reconnectTimer) return;
    this._reconnectTimer = setTimeout(() => {
      this._reconnectTimer = null;
      this._reconnectDelay = Math.min(this._reconnectDelay * 2, 30000);
      if (this._token) this.connect();
    }, this._reconnectDelay);
  }

  // ── Frame handling ────────────────────────────────────────────────────────
  _handleFrame(frame) {
    switch (frame.msgType) {
      case MSG.CTRL_IDENTIFIED:
        this._emit('identified', frame.payload);
        break;
      case MSG.CTRL_PING:
        this._sendFrame(MSG.CTRL_PONG, frame.sessionId, { ts: Date.now() });
        break;
      case MSG.CTRL_DELIVER:
        this._emit('message', frame.payload);
        break;
      case MSG.CTRL_ERROR:
        this._emit('relay_error', frame.payload);
        break;

      // CIC handshake frames
      case MSG.CIC_HELLO:
      case MSG.CIC_HELLO_ACK:
      case MSG.CIC_KBP:
      case MSG.CIC_CF:
      case MSG.CIC_KEY_AGR:
      case MSG.CIC_KEY_AGR_ACK:
      case MSG.CIC_CAT:
      case MSG.CIC_ABORT:
        this._emit('cic_frame', { msgType: frame.msgType, ...frame.payload });
        break;

      // App messages
      default:
        this._emit('app_frame', frame);
    }
  }

  // ── CIC signaling ─────────────────────────────────────────────────────────
  sendCICFrame(msgType, sessionId, targetAddr, payload) {
    this._sendFrame(msgType, sessionId, { targetAddr, ...payload });
  }

  // ── App messaging ─────────────────────────────────────────────────────────
  sendAppFrame(msgType, sessionId, payload) {
    this._sendFrame(msgType, sessionId, payload);
  }

  // ── Cover traffic ─────────────────────────────────────────────────────────
  sendCoverTraffic() {
    const junk = Buffer.alloc(256 + Math.floor(Math.random() * 768));
    this._sendFrame(MSG.MSG_COVER, null, { data: junk.toString('base64') });
  }

  // ── Event emitter ─────────────────────────────────────────────────────────
  on(event, handler) {
    if (!this._handlers.has(event)) this._handlers.set(event, []);
    this._handlers.get(event).push(handler);
    return () => this.off(event, handler);
  }

  off(event, handler) {
    const arr = this._handlers.get(event) || [];
    this._handlers.set(event, arr.filter(h => h !== handler));
  }

  _emit(event, data) {
    for (const h of (this._handlers.get(event) || [])) {
      try { h(data); } catch(e) { /* swallow handler errors */ }
    }
  }

  // ── Internal send ─────────────────────────────────────────────────────────
  _sendFrame(msgType, sessionId, payload) {
    if (!this._ws || this._ws.readyState !== 1) {
      throw new Error('UV_WS_NOT_CONNECTED');
    }
    this._ws.send(encodeFrame(msgType, sessionId, this._seqNum++, payload));
  }

  get isConnected() {
    return this._ws?.readyState === 1;
  }
}

module.exports = { UVApiClient };
