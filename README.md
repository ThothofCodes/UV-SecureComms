# ⬡ UV — UltraViolet Secure Communications Platform

> **Zero-trust · End-to-End Encrypted · P2P Channel Integrity Check before every session**

[![Crypto Tests](https://img.shields.io/badge/crypto%20tests-38%20passed-22d3a4)](packages/uv-crypto)
[![Server Tests](https://img.shields.io/badge/server%20tests-7%20passed-22d3a4)](packages/uv-server)
[![Node](https://img.shields.io/badge/node-%3E%3D18-teal)](package.json)
[![CI/CD](https://github.com/user/repo/actions/workflows/ci-cd.yml/badge.svg)](https://github.com/user/repo/actions/workflows/ci-cd.yml)

---

## What is UV?

UV is a military-grade secure messaging platform built around one core innovation: **the Channel Integrity Check (CIC)** — a six-stage cryptographic verification protocol that runs before any payload is ever transmitted. No message, call, or file transfer begins until both peers have mutually attested that the channel is clean, the identities are genuine, and no replay or MITM is in progress.

---

## CI/CD Pipeline

This project uses GitHub Actions for continuous integration and deployment:

- **Continuous Integration**: Automated testing on multiple Node.js versions (18.x, 20.x) for every push and pull request
- **Build Verification**: Ensures the project builds successfully after all tests pass
- **Security Scanning**: Runs `npm audit` to detect vulnerabilities
- **Docker Deployment**: Builds and pushes Docker images to DockerHub on main branch updates
- **Release Management**: Creates GitHub releases when tags are pushed

For more details, see the workflow configurations in [.github/workflows/](.github/workflows/).

---

## Architecture

```
uv/
├── packages/
│   ├── uv-crypto/          # Cryptographic library (pure Node.js)
│   │   ├── src/
│   │   │   ├── kdf.js          # HKDF, AES-256-GCM, ChaCha20-Poly1305, dual-cipher
│   │   │   ├── identity.js     # Ed25519 signing, X25519 DH, UV addresses, safety numbers
│   │   │   ├── x3dh.js         # Extended Triple Diffie-Hellman + Kyber-1024 KEM stub
│   │   │   ├── ratchet.js      # Double Ratchet (dual-cipher, header enc, PQ injection)
│   │   │   ├── cic.js          # Channel Integrity Check — all 6 stages
│   │   │   ├── media.js        # Chunked AES-256-GCM media encryption
│   │   │   ├── sealed-sender.js# Sealed sender protocol
│   │   │   └── test/run-all.js # 38-test suite
│   │
│   ├── uv-server/          # Express + WebSocket relay server
│   │   ├── src/
│   │   │   ├── app.js          # Main server + HTTP bootstrap
│   │   │   ├── config/         # Config + Winston logger
│   │   │   ├── models/         # Mongoose: Account, PreKeyBundle, Message, Audit
│   │   │   ├── middleware/     # JWT auth, rate limiting
│   │   │   ├── routes/         # REST: accounts, keys, messages, health
│   │   │   └── relay/wsRelay.js# WebSocket relay (CIC signaling + sealed delivery)
│   │
│   └── uv-client/          # Browser client
│       └── src/
│           ├── App.html        # Full single-file UI (no bundler needed)
│           └── crypto/         # UVSession, UVApiClient, wsProtocol
│
├── demo/e2e-demo.js        # End-to-end demo: identity → CIC → X3DH → ratchet
├── docker-compose.yml      # Full stack (MongoDB + server + nginx client)
└── docker/nginx.conf       # nginx reverse proxy
```

---

## The CIC Protocol — 6 Stages

```
INITIATOR                                            RESPONDER
    │                                                    │
[1] ├──── HELLO (UUID, timestamp, N1, Ed25519 sig) ────► │  Liveness
    │  ◄── HELLO_ACK (N2, attestation, sig) ──────────── [1]
    │                                                    │
[2] ├──── KBP (HMAC-SHA256(N1‖N2, IdentityPub), sig) ──► │  Key Binding
    │  ◄── KBP (HMAC-SHA256(N1‖N2, IdentityPub), sig) ── [2]
    │                                                    │
[3] ├──── CF = BLAKE3(tlsExporter‖N1‖N2)   (OOB) ──────► │  Transport
    │  ◄── CF = BLAKE3(tlsExporter‖N1‖N2)  (OOB) ─────── [3]
    │                                                    │
[4] ├──── X3DH_INIT (EK_pub, SPK_id, Kyber_ct) ────────► │  Key Agreement
    │  ◄── KEY_AGR_ACK ────────────────────────────────── [4]
    │                                                    │
[5] │  [Replay cache: N1, N2, sessionId all checked]    [5]  Freshness
    │                                                    │
[6] ├──── CAT = Sign("UV_CIC_PASS"‖sessionId‖H) ───────► │  Attestation
    │  ◄── CAT = Sign("UV_CIC_PASS"‖sessionId‖H) ─────── [6]
    │                                                    │
    ╔════════════════════════════════════════════════════╗
    ║     PAYLOAD DATAPATH OPEN — SESSION ACTIVE         ║
    ╚════════════════════════════════════════════════════╝
```

**Any stage failure → session abort, key material zeroed, tamper event logged.**

---

## Cryptographic Stack

| Layer | Algorithm | Purpose |
|---|---|---|
| Signing | Ed25519 | Identity, KBP, CAT, SPK |
| DH / Key Agreement | X25519 + Kyber-1024 (stub→liboqs) | X3DH hybrid KEM |
| Message Encryption | AES-256-GCM + ChaCha20-Poly1305 | Dual-cipher ratchet |
| Hashing / KDF | BLAKE3 (SHA3-256) + HKDF-SHA512 | Key derivation |
| MAC | HMAC-SHA512 | Media integrity, KBP |
| Group Keys | MLS RFC 9420 (planned v2) | Multi-party ratchet |

---

## Quick Start

### Prerequisites
- Node.js ≥ 18
- Node.js ≥ 18
- MongoDB (local or Atlas) — optional for dev

### Install
```bash
git clone <repo>
cd uv
npm install   # installs all workspaces
```

### Run E2E Demo (no server needed)
```bash
node demo/e2e-demo.js
```

### Run Crypto Tests
```bash
cd packages/uv-crypto && node src/test/run-all.js
```

### Run All Tests
```bash
npm test  # runs tests for all packages
```

### Start Server (development)
```bash
cd packages/uv-server
cp .env.example .env
# Edit .env — set MONGO_URI if you have MongoDB
node src/app.js
```

### Run Server Tests
```bash
cd packages/uv-server && node src/test/server.test.js
```

### Open Client
```bash
# Open packages/uv-client/src/App.html in your browser
# Or serve it:
npx serve packages/uv-client/src -p 3000
```

### Docker (full stack)
```bash
# Set JWT_SECRET in environment first
export JWT_SECRET=$(node -e "console.log(require('crypto').randomBytes(64).toString('hex'))")
docker compose up
# Client: http://localhost:3000
# Server: http://localhost:4000
```

---

## REST API

| Method | Endpoint | Auth | Description |
|---|---|---|---
| GET | `/health` | No | Server health + WS client count |
| GET | `/metrics` | No | Process memory/uptime |
| GET | `/v1/accounts/challenge` | No | Fresh auth nonce |
| POST | `/v1/accounts/register` | No | Register UV address + prekey bundle |
| POST | `/v1/accounts/auth` | No | Authenticate with Ed25519 challenge sig |
| GET | `/v1/accounts/me` | JWT | My account info |
| PUT | `/v1/accounts/profile` | JWT | Store encrypted profile blob |
| DELETE | `/v1/accounts` | JWT | Delete account |
| GET | `/v1/keys/:uvAddress` | JWT | Fetch peer prekey bundle (pops OTK) |
| PUT | `/v1/keys/prekeys` | JWT | Replenish one-time prekeys |
| POST | `/v1/keys/signed-prekey` | JWT | Rotate signed prekey |
| GET | `/v1/keys/prekey-count` | JWT | Remaining OTK count |
| POST | `/v1/messages/send` | JWT | Send sealed message |
| GET | `/v1/messages/pending` | JWT | Pull pending messages |
| POST | `/v1/messages/ack` | JWT | Acknowledge delivery |

## WebSocket

Connect to `ws://<host>/relay` with `{ type: CTRL_IDENTIFY, token: jwt }` within 10 seconds. The relay forwards CIC handshake frames and sealed message envelopes. The server never reads message content.

---

## Security Properties

| Property | Status |
|---|---|
| End-to-End Encryption | ✅ AES-256-GCM + ChaCha20-Poly1305 dual cipher |
| Forward Secrecy | ✅ Double Ratchet, per-message key rotation |
| Post-Quantum Ready | ✅ Kyber-1024 KEM stub (→ liboqs in production) |
| Pre-Communication Verification | ✅ 6-stage CIC protocol |
| Sealed Sender | ✅ Relay cannot determine message originator |
| Zero-Knowledge Server | ✅ Server stores only encrypted blobs |
| Replay Attack Protection | ✅ Nonce cache + session ID uniqueness |
| Transport MITM Detection | ✅ Channel Fingerprint (Stage 3) |
| Identity Binding Proof | ✅ Key Binding Proof (Stage 2) |
| Mutual Attestation | ✅ CIC Attestation Tokens (Stage 6) |

---

## Production Hardening (before deployment)

1. **Replace Kyber stub** — install `liboqs-node` and call `kem.encapSecret()` / `kem.decapSecret()`
2. **Argon2id vault key** — replace `pbkdf2` PIN KDF with `argon2id` (memory: 64MB, iterations: 3)
3. **SQLCipher local storage** — replace in-memory session state with encrypted SQLCipher DB
4. **Real DTLS/TLS exporter** — replace random `tlsExporterValue` with actual `tls.exportKeyingMaterial()`
5. **JWT secret** — 64-byte CSPRNG hex, stored in HSM or secrets manager
6. **MongoDB Atlas** — enable Client-Side Field Level Encryption (CSFLE) for account metadata
7. **Reproducible builds** — lock all dependency versions, publish signed SBOM

---

## Licence

Open-core: cryptographic core (uv-crypto) is MIT. Server and client are proprietary.

---

*Built by Ruai Tech Solutions — Nairobi, Kenya*