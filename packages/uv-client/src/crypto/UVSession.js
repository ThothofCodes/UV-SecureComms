'use strict';
/**
 * UV Client Crypto Bridge
 * Wraps @uv/crypto for use in the client application.
 * In React Native / Electron this imports directly.
 * In browser PWA, WebCrypto fallbacks are used.
 */

// In the full client, these come from @uv/crypto
// Here we define the client-side session manager that the UI layers use

class UVSession {
  constructor() {
    this._identity     = null;
    this._preKeyStore  = null;
    this._sessions     = new Map();  // Map<uvAddress, ratchetState>
    this._preKeyBundle = null;
  }

  /** Generate and store a new identity */
  async generateIdentity() {
    // Dynamic import for environment compatibility
    const { identity, x3dh } = await import('./cryptoModule.js').catch(() =>
      require('../../uv-crypto/src/index'));
    this._identity     = identity.generateIdentityKeypair();
    const bundle       = identity.generatePreKeyBundle(this._identity, 20);
    this._preKeyBundle = bundle;
    this._preKeyStore  = bundle.local;
    return {
      uvAddress:    this._identity.uvAddress,
      uploadBundle: bundle.upload,
    };
  }

  get uvAddress()  { return this._identity?.uvAddress || null; }
  get isReady()    { return this._identity !== null; }
  get uploadBundle() { return this._preKeyBundle?.upload || null; }

  /** Initiate a session with a peer (X3DH + CIC prep) */
  async initiateSession(peerUVAddress, peerBundle) {
    const { x3dh, ratchet } = await import('./cryptoModule.js').catch(() =>
      require('../../uv-crypto/src/index'));

    const sendResult = x3dh.x3dhSend(this._identity, peerBundle);
    const initMsg    = x3dh.buildX3DHInitMessage(
      this._identity,
      sendResult.ephemeralPublicDer,
      sendResult.usedOneTimeKeyId,
      sendResult.spkId,
      sendResult.kyberCiphertext,
    );

    const bobSPKpub = Buffer.from(peerBundle.signedPreKey.publicKey, 'base64');
    const state     = ratchet.initSender(sendResult.sharedSecret, bobSPKpub);

    this._sessions.set(peerUVAddress, { state, sharedSecret: sendResult.sharedSecret });

    return { initMsg, sessionReady: true };
  }

  /** Accept an incoming session (X3DH receive) */
  async acceptSession(peerUVAddress, x3dhInitMsg) {
    const { x3dh, ratchet, identity: id } = await import('./cryptoModule.js').catch(() =>
      require('../../uv-crypto/src/index'));

    const parsed = x3dh.parseX3DHInitMessage(x3dhInitMsg);
    const result = x3dh.x3dhReceive(this._identity, this._preKeyStore, parsed);

    const myDHKP    = id.generateX25519Keypair();
    const state     = ratchet.initReceiver(result.sharedSecret, myDHKP);

    this._sessions.set(peerUVAddress, { state, sharedSecret: result.sharedSecret });
    return { sessionReady: true };
  }

  /** Encrypt a message for a peer */
  async encryptMessage(peerUVAddress, plaintext) {
    const { ratchet } = await import('./cryptoModule.js').catch(() =>
      require('../../uv-crypto/src/index'));
    const session = this._sessions.get(peerUVAddress);
    if (!session) throw new Error('UV_NO_SESSION: ' + peerUVAddress);
    const wire = ratchet.ratchetEncrypt(session.state, Buffer.from(plaintext, 'utf8'));
    return wire.toString('base64');
  }

  /** Decrypt a received message */
  async decryptMessage(peerUVAddress, wireBase64) {
    const { ratchet } = await import('./cryptoModule.js').catch(() =>
      require('../../uv-crypto/src/index'));
    const session = this._sessions.get(peerUVAddress);
    if (!session) throw new Error('UV_NO_SESSION: ' + peerUVAddress);
    const plain = ratchet.ratchetDecrypt(session.state, Buffer.from(wireBase64, 'base64'));
    return plain.toString('utf8');
  }

  hasSession(peerUVAddress) { return this._sessions.has(peerUVAddress); }

  exportSession(peerUVAddress) {
    const { ratchet } = require('../../uv-crypto/src/index');
    const session = this._sessions.get(peerUVAddress);
    if (!session) return null;
    return JSON.stringify(ratchet.exportState(session.state));
  }
}

module.exports = { UVSession };
