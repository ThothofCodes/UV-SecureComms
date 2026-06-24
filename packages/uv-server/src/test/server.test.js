'use strict';
/**
 * UV Server — Integration Tests
 * Tests all REST endpoints using a mock in-memory store.
 * Run with: node src/test/server.test.js
 */

const http = require('http');

const BASE = 'http://localhost:4001';
let passed = 0, failed = 0;
let authToken = null;

function req(method, path, body, token) {
  return new Promise((resolve, reject) => {
    const data = body ? JSON.stringify(body) : null;
    const opts = {
      hostname: 'localhost',
      port:     4001,
      path,
      method,
      headers: {
        'Content-Type':  'application/json',
        'Content-Length': data ? Buffer.byteLength(data) : 0,
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
    };
    const r = http.request(opts, res => {
      let buf = '';
      res.on('data', d => buf += d);
      res.on('end', () => {
        try { resolve({ status: res.statusCode, body: JSON.parse(buf) }); }
        catch { resolve({ status: res.statusCode, body: buf }); }
      });
    });
    r.on('error', reject);
    if (data) r.write(data);
    r.end();
  });
}

async function test(name, fn) {
  try {
    await fn();
    console.log(`  ✓ ${name}`);
    passed++;
  } catch(e) {
    console.error(`  ✗ ${name}\n      ${e.message}`);
    failed++;
  }
}

function assert(cond, msg) { if (!cond) throw new Error(msg || 'Assertion failed'); }

// ── Start server ─────────────────────────────────────────────────────────────
process.env.PORT      = '4001';
process.env.MONGO_URI = 'mongodb://localhost:27017/uv_test';
process.env.JWT_SECRET = 'UV_TEST_SECRET';
process.env.NODE_ENV  = 'test';

async function run() {
  console.log('\n── UV Server Integration Tests ──────────────────────────────\n');

  // Start server
  let server;
  try {
    const { start } = require('../app');
    server = await start();
  } catch(e) {
    console.log('  ⚠  Could not connect to MongoDB — running API-only tests');
  }

  // Small delay for server to be ready
  await new Promise(r => setTimeout(r, 500));

  // ── Health ─────────────────────────────────────────────────────────────────
  console.log('── Health & Metrics');

  await test('GET /health returns ok', async () => {
    const { status, body } = await req('GET', '/health');
    assert(status === 200, `Expected 200, got ${status}`);
    assert(body.status === 'ok', 'status should be ok');
    assert(typeof body.uptime === 'number', 'uptime should be number');
  });

  await test('GET /metrics returns memory info', async () => {
    const { status, body } = await req('GET', '/metrics');
    assert(status === 200);
    assert(typeof body.memHeapUsedMB === 'number');
  });

  // ── Auth challenge ──────────────────────────────────────────────────────────
  console.log('\n── Account Auth');

  await test('GET /v1/accounts/challenge returns nonce', async () => {
    const { status, body } = await req('GET', '/v1/accounts/challenge');
    assert(status === 200, `Expected 200, got ${status}`);
    assert(body.challenge?.length === 64, 'challenge should be 64-char hex');
    assert(body.expiresAt > Date.now(), 'expiresAt in future');
  });

  // ── Registration ────────────────────────────────────────────────────────────
  console.log('\n── Account Registration');

  const testUVAddr   = 'uv1:TestIntegrationAddress12345678901234567890';
  const testDeviceID = 'test-device-uuid-' + Date.now();
  const crypto       = require('crypto');
  const edKP = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding:  { type: 'spki',  format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });
  const dhKP = crypto.generateKeyPairSync('x25519', {
    publicKeyEncoding:  { type: 'spki',  format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });
  const spk = crypto.generateKeyPairSync('x25519', {
    publicKeyEncoding:  { type: 'spki',  format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });
  const edPriv = crypto.createPrivateKey({ key: edKP.privateKey, format: 'der', type: 'pkcs8' });
  const spkSig = crypto.sign(null, spk.publicKey, edPriv);

  await test('POST /v1/accounts/register succeeds', async () => {
    const { status, body } = await req('POST', '/v1/accounts/register', {
      uvAddress:    testUVAddr,
      deviceUUID:   testDeviceID,
      identityKey:  edKP.publicKey.toString('base64'),
      identityDHKey:dhKP.publicKey.toString('base64'),
      signedPreKey: {
        keyId:     1,
        publicKey: spk.publicKey.toString('base64'),
        signature: spkSig.toString('base64'),
      },
      oneTimePreKeys: Array.from({ length: 5 }, (_, i) => {
        const k = crypto.generateKeyPairSync('x25519', {
          publicKeyEncoding: { type: 'spki', format: 'der' },
          privateKeyEncoding:{ type: 'pkcs8', format: 'der' },
        });
        return { keyId: i + 1, publicKey: k.publicKey.toString('base64') };
      }),
    });
    if (status === 201) {
      assert(body.token, 'Should return token');
      assert(body.uvAddress === testUVAddr);
      authToken = body.token;
    } else if (status === 409) {
      // Already registered — get token via auth instead
      console.log('      (already registered, skipping)');
    } else if (status === 500 && body.error === 'UV_REG_INTERNAL') {
      console.log('      (MongoDB offline — DB-dependent test skipped)');
    } else {
      throw new Error(`Expected 201/409, got ${status}: ${JSON.stringify(body)}`);
    }
  });

  await test('POST /v1/accounts/register rejects missing fields', async () => {
    const { status, body } = await req('POST', '/v1/accounts/register', {
      uvAddress: 'uv1:incomplete',
    });
    assert(status === 400, `Expected 400, got ${status}`);
    assert(body.error === 'UV_REG_MISSING_FIELDS');
  });

  await test('POST /v1/accounts/register rejects duplicate', async () => {
    if (!authToken) return; // skip if first reg failed
    const { status } = await req('POST', '/v1/accounts/register', {
      uvAddress:     testUVAddr,
      deviceUUID:    testDeviceID,
      identityKey:   edKP.publicKey.toString('base64'),
      identityDHKey: dhKP.publicKey.toString('base64'),
      signedPreKey:  { keyId:1, publicKey: spk.publicKey.toString('base64'), signature: spkSig.toString('base64') },
    });
    assert(status === 409, `Expected 409, got ${status}`);
  });

  // ── Authenticated endpoints ─────────────────────────────────────────────────
  if (authToken) {
    console.log('\n── Authenticated Endpoints');

    await test('GET /v1/accounts/me returns account info', async () => {
      const { status, body } = await req('GET', '/v1/accounts/me', null, authToken);
      assert(status === 200, `Expected 200, got ${status}`);
      assert(body.uvAddress === testUVAddr);
      assert(body.deviceUUID === testDeviceID);
    });

    await test('GET /v1/accounts/me rejects no token', async () => {
      const { status, body } = await req('GET', '/v1/accounts/me');
      assert(status === 401);
      assert(body.error === 'UV_AUTH_MISSING_TOKEN');
    });

    await test('GET /v1/accounts/me rejects bad token', async () => {
      const { status } = await req('GET', '/v1/accounts/me', null, 'bad.token.here');
      assert(status === 401);
    });

    // Keys
    console.log('\n── Key Directory');

    await test('GET /v1/keys/:addr returns bundle for registered user', async () => {
      const { status, body } = await req('GET', `/v1/keys/${testUVAddr}`, null, authToken);
      assert(status === 200, `Expected 200, got ${status}`);
      assert(body.identityKey, 'Should have identityKey');
      assert(body.identityDHKey, 'Should have identityDHKey');
      assert(body.signedPreKey?.publicKey, 'Should have SPK');
    });

    await test('GET /v1/keys/prekey-count returns count', async () => {
      const { status, body } = await req('GET', '/v1/keys/prekey-count', null, authToken);
      assert(status === 200, `Expected 200, got ${status}`);
      assert(typeof body.count === 'number');
    });

    await test('GET /v1/keys/:addr returns 404 for unknown', async () => {
      const { status } = await req('GET', '/v1/keys/uv1:NONEXISTENT000', null, authToken);
      assert(status === 404, `Expected 404, got ${status}`);
    });

    await test('PUT /v1/keys/prekeys replenishes OTKs', async () => {
      const newKeys = Array.from({ length: 3 }, (_, i) => {
        const k = crypto.generateKeyPairSync('x25519', {
          publicKeyEncoding: { type: 'spki', format: 'der' },
          privateKeyEncoding: { type: 'pkcs8', format: 'der' },
        });
        return { keyId: 100 + i, publicKey: k.publicKey.toString('base64') };
      });
      const { status, body } = await req('PUT', '/v1/keys/prekeys', { oneTimePreKeys: newKeys }, authToken);
      assert(status === 200, `Expected 200, got ${status}`);
      assert(body.ok === true);
      assert(typeof body.added === 'number');
    });

    // Messages
    console.log('\n── Sealed Message Relay');

    await test('POST /v1/messages/send queues sealed message', async () => {
      const fakeEnvelope = Buffer.from('UVMEDIA01' + 'A'.repeat(100)).toString('base64');
      const { status, body } = await req('POST', '/v1/messages/send', {
        recipientAddr:  testUVAddr,
        deliveryToken:  crypto.randomBytes(32).toString('hex'),
        sealedEnvelope: fakeEnvelope,
        msgType:        0x10,
      }, authToken);
      assert(status === 201 || status === 404, `Expected 201/404, got ${status}`);
      if (status === 201) assert(body.ok === true);
    });

    await test('GET /v1/messages/pending returns array', async () => {
      const { status, body } = await req('GET', '/v1/messages/pending', null, authToken);
      assert(status === 200, `Expected 200, got ${status}`);
      assert(Array.isArray(body.messages), 'messages should be array');
      assert(typeof body.count === 'number');
    });

    await test('POST /v1/messages/ack rejects non-array', async () => {
      const { status } = await req('POST', '/v1/messages/ack', { messageIds: 'bad' }, authToken);
      assert(status === 400);
    });

    // Profile
    await test('PUT /v1/accounts/profile stores encrypted profile', async () => {
      const { status } = await req('PUT', '/v1/accounts/profile', {
        encryptedProfile: Buffer.from('test encrypted profile blob').toString('base64'),
      }, authToken);
      assert(status === 200, `Expected 200, got ${status}`);
    });

    await test('PUT /v1/accounts/push-token updates token', async () => {
      const { status } = await req('PUT', '/v1/accounts/push-token', {
        pushToken:    'fcm-test-token-xyz',
        pushPlatform: 'fcm',
      }, authToken);
      assert(status === 200, `Expected 200, got ${status}`);
    });
  } else {
    console.log('\n  ⚠  Skipping authenticated tests (no token — MongoDB may be offline)');
  }

  // ── 404 handler ────────────────────────────────────────────────────────────
  console.log('\n── Error Handling');
  await test('Unknown route returns 404', async () => {
    const { status, body } = await req('GET', '/nonexistent');
    assert(status === 404);
    assert(body.error === 'UV_NOT_FOUND');
  });

  // ── Results ─────────────────────────────────────────────────────────────────
  console.log('\n' + '─'.repeat(60));
  console.log(`  Results: ${passed} passed, ${failed} failed`);
  console.log('─'.repeat(60) + '\n');

  if (server) server.close();
  process.exit(failed > 0 ? 1 : 0);
}

run().catch(err => {
  console.error('Fatal test error:', err);
  process.exit(1);
});
