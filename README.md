<p align="center">
  <img src="./assets/banner.png" alt="RealSafe Protocol" width="760" />
</p>

<h1 align="center">@realsafe/sdk</h1>

<p align="center">
  <strong>Zero-dependency TypeScript WebRTC mesh, chunked P2P streaming, and client-side WebCrypto E2EE SDK.</strong>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@realsafe/sdk"><img src="https://img.shields.io/npm/v/%40realsafe%2Fsdk?color=cb3837&label=npm" alt="npm version" /></a>
  <a href="https://github.com/ghorhh-coder/realsafe-sdk/actions/workflows/ci.yml"><img src="https://github.com/ghorhh-coder/realsafe-sdk/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-2563eb.svg" alt="License: Apache 2.0" /></a>
  <img src="https://img.shields.io/badge/dependencies-0-16a34a.svg" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/TypeScript-5.7-3178c6.svg" alt="TypeScript" />
  <a href="https://realsafe-web.vercel.app/lab"><img src="https://img.shields.io/badge/Live_Demo-2--Way_Lab-0891b2.svg" alt="Live 2-Way Lab" /></a>
</p>

---

## Overview

Conventional real-time platforms proxy chat, file uploads, and audio/video streams through centralized origin servers—driving up bandwidth costs and exposing plaintext payloads at relay boundaries.

**`@realsafe/sdk`** shifts transport and encryption directly to client endpoints using standard WebRTC (`DTLS-SRTP` / `SCTP`) and W3C WebCrypto (`crypto.subtle`), with **zero third-party runtime dependencies**.

- **Live Interactive 2-Way Lab:** [https://realsafe-web.vercel.app/lab](https://realsafe-web.vercel.app/lab)
- **Platform & Cloud Console:** [https://realsafe-web.vercel.app](https://realsafe-web.vercel.app)

---

## Architecture

```mermaid
flowchart LR
  A["Peer A (Browser / Node)"] -->|"1. Polite/Impolite SDP + ICE"| S["Your Signaling Channel (WSS / HTTPS / MQTT)"]
  S -->|"Glare-Free Negotiation"| B["Peer B (Browser / Node)"]
  A <-->|"2. Direct P2P DTLS-SRTP + SCTP (Zero Origin Storage)"| B
  A -.->|"Fallback on Symmetric NAT"| T["STUN / TURNS TLS 443"]
  T -.-> B
```

### Security & Transport Properties

| Layer | Mechanism | Purpose |
| :--- | :--- | :--- |
| **Key Agreement** | Ephemeral `ECDH P-256` (`crypto.subtle`) | Client-side shared key derivation without server visibility |
| **Payload Encryption** | `AES-256-GCM` + 96-bit random IV + 128-bit tag | Authenticated encryption for chat payloads and binary files |
| **MITM Verification** | SHA-256 60-digit Safety Number (`computeSafetyNumber`) | Out-of-band fingerprint verification across sorted public keys |
| **File Streaming** | `32 KB` SCTP chunks + `128 KB` `bufferedAmountLowThreshold` | Prevents DataChannel buffer overflow; verifies `SHA-256` end-to-end |
| **Negotiation** | Deterministic `isPolite = !(peerId < targetPeerId)` + queued ICE | Eliminates simultaneous-offer SDP glare races |
| **Media Scaling** | `RealSafeHybridRouter` (3-layer spatial simulcast + VAD culling) | Direct P2P mesh for 2–4 peers; seamless promotion to SFU at 5+ peers |
| **Hardening** | Sliding-window anti-replay + `__proto__`/`constructor` JSON guard | Drops stale/replayed envelopes and blocks prototype pollution |
| **Binary Framing** | Embedded WebAssembly CRC-32 (`wasmCore`) + JS fallback | Fast IEEE 802.3 CRC-32 frame validation inside linear WASM memory |

---

## Installation

```bash
npm install @realsafe/sdk
```

## Quick Start (Plug-and-Play with RealSafe Cloud API Key)

Get an API key (`rs_live_...`) from [realsafe-web.vercel.app/#api-terminal](https://realsafe-web.vercel.app/#api-terminal), then connect two peers in 10 lines:

```typescript
import { RealSafe, RealSafeCrypto } from "@realsafe/sdk";

// 1. Initialize RealSafe Cloud client with your API key
const realsafe = new RealSafe({ apiKey: "rs_live_chat_core_..." });

// 2. (Optional) Generate client-side ECDH P-256 keys for E2EE
const myKeys = await RealSafeCrypto.generateKeyPair();
const peerPublicKey = await RealSafeCrypto.importPublicKey(peerKeyBase64);

// 3. Connect directly over RealSafe Cloud signaling — zero backend setup
const mesh = realsafe.mesh({
  room: "alpha-room-1",
  peerId: "peer-alice",
  targetPeerId: "peer-bob",
  encryptionKeys: { privateKey: myKeys.privateKey, peerPublicKey },
  onMessage: (data, meta) => {
    console.log("P2P message:", data, "encrypted:", meta.isEncrypted);
  },
  onConnectionChange: (state, channelType) => {
    console.log(`Connection: ${state} via ${channelType}`);
  },
});

await mesh.connect();
mesh.send({ text: "Hello over direct P2P WebRTC!" });
```

### Option B: Bring Your Own Signaling (`signalDispatcher`)

```typescript
import { RealSafeMesh } from "@realsafe/sdk";

const mesh = new RealSafeMesh({
  peerId: "peer-alice",
  targetPeerId: "peer-bob",
  signalDispatcher: async (targetId, type, payload) => {
    await fetch("/api/your-signal", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ to: targetId, type, payload }),
    });
  },
  onMessage: (data) => console.log("P2P message:", data),
});
```

### Option C: Node.js Runtime (`config.rtc`)

Node.js has built-in `fetch` and `crypto.subtle` (v20+), so you only pass a WebRTC implementation via `rtc` (no `window` or `globalThis` mutation required):

```typescript
import { RealSafe } from "@realsafe/sdk";
import * as wrtc from "node-datachannel/polyfill"; // or werift / @roamresearch/wrtc

const realsafe = new RealSafe({ apiKey: "rs_live_chat_core_..." });
const mesh = realsafe.mesh({
  room: "node-room-1",
  peerId: "node-alice",
  targetPeerId: "node-bob",
  rtc: wrtc,
  onError: (err) => console.error("RealSafe error:", err),
  onMessage: (data) => console.log("P2P message:", data),
});
await mesh.connect();
```

---

## Public API Surface

- **`RealSafe`** — Top-level plug-and-play Cloud client (`new RealSafe({ apiKey })` -> `realsafe.mesh({ room, peerId, targetPeerId, ... })`).
- **`RealSafeCloudSignal`** — Standalone zero-dependency RealSafe Cloud `/api/signal` transport (`send`, `start`, `stop`, `pollOnce`).
- **`RealSafeMesh`** — Peer connection lifecycle, `handleIncomingSignal`, `send`, `sendFile`, `addStream`, `removeStream`, `addTrack`, `replaceVideoTrack`, `startNegotiation`, `isDataChannelOpen`, `disconnect`.
- **`RealSafeCrypto`** — `generateKeyPair`, `exportPublicKey`, `importPublicKey`, `computeSafetyNumber`, `encrypt`, `decrypt`, `encryptBytes`, `decryptBytes`, `zeroize`.
- **`RealSafeHybridRouter`** — `evaluateTopology`, `setLocalMedia`, `startAudioVadLoop`, `registerParticipant`, `getMode`, `getDominantSpeaker`.
- **`wasmCore`** — `getRealSafeWasmCore`, `framePacketWasm`, `deframePacketWasm`.
- **Errors** — `RealSafePermissionError`, `SecurityError`.

---

## Open-Core Architecture

| Surface | Availability | License |
| :--- | :--- | :--- |
| Client SDK (`RealSafeMesh`, `RealSafeCrypto`, `RealSafeHybridRouter`, `wasmCore`) | **Open Source (This Repository)** | Apache 2.0 |
| Control Plane, API Key Signing, Developer Console, Managed TURN/TLS-443 Clusters | [RealSafe Cloud](https://realsafe-web.vercel.app) | Commercial |

---

## Verification & Local Testing

Run strict TypeScript compilation and the 19-suite cryptographic/protocol verification harness (55 assertions):

```bash
npm install
npm run build
npm test
```

---

## Security & Contributing

### Security Model & Current Limitations

**What `@realsafe/sdk` protects against:**
- **Relay / Server Eavesdropping:** Messages and P2P files are encrypted client-side with `ECDH P-256` + `AES-256-GCM` (`128-bit` auth tag) on top of WebRTC `DTLS-SRTP`.
- **Tampering & Replay:** Bit-flip modifications fail AES-GCM tag / WASM CRC-32 / SHA-256 verification; duplicate or stale envelopes are dropped by sliding-window sequence checks; `__proto__` / `constructor` keys are rejected during JSON parsing.

**Current honest limitations:**
- **Independent Audit:** Not yet audited by an external third-party cryptography firm.
- **Key Exchange Trust:** Initial `ECDH` public key exchange relies on your signaling channel unless both peers verify their 60-digit Safety Number (`RealSafeCrypto.computeSafetyNumber`) out-of-band to rule out signaling-layer MITM.
- **Public STUN/TURN Metadata:** Default public STUN/OpenRelay ICE servers in `DEFAULT_ICE_SERVERS` expose connection IP/timing metadata to those relay operators unless overridden via `config.iceServers`.

- Security design and vulnerability disclosure: [SECURITY.md](./SECURITY.md)
- Contribution guidelines: [CONTRIBUTING.md](./CONTRIBUTING.md)
- License: [Apache License 2.0](./LICENSE)
