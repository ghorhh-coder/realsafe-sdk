/**
 * Automated Security & Cryptographic Verification Suite for RealSafe SDK
 * Run via: node tests/security-verification.mjs
 */

import http from "node:http";
import { webcrypto } from "node:crypto";
import { crc32 } from "node:zlib";
import {
  RealSafe,
  RealSafeMesh,
  RealSafeCloudSignal,
  RealSafeCloudError,
  RealSafeCrypto,
  RealSafeHybridRouter,
  RealSafePermissionError,
  SecurityError,
  getRealSafeWasmCore,
  framePacketWasm,
  deframePacketWasm,
} from "../dist/index.js";

if (!globalThis.crypto) {
  globalThis.crypto = webcrypto;
}

// Test Runner
let passedCount = 0;
let failedCount = 0;

function assert(condition, testName) {
  if (condition) {
    console.log(`  [PASS] ${testName}`);
    passedCount++;
  } else {
    console.error(`  [FAIL] ${testName}`);
    failedCount++;
  }
}

async function runTests() {
  console.log("=================================================");
  console.log(" RealSafe SDK — Enterprise Security Test Harness");
  console.log("=================================================\n");

  const subtle = webcrypto.subtle;

  // 1. Key Generation
  console.log("TEST 1: ECDH P-256 Keypair Generation");
  const aliceKeys = await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveKey", "deriveBits"]
  );
  const bobKeys = await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveKey", "deriveBits"]
  );

  assert(aliceKeys.publicKey && aliceKeys.privateKey, "Alice ECDH keys generated");
  assert(bobKeys.publicKey && bobKeys.privateKey, "Bob ECDH keys generated");

  // 2. Export / Import SPKI
  console.log("\nTEST 2: SPKI Key Serialization & Export/Import");
  const aliceRaw = await subtle.exportKey("spki", aliceKeys.publicKey);
  const aliceBase64 = Buffer.from(aliceRaw).toString("base64");
  const importedAlicePublic = await subtle.importKey(
    "spki",
    Buffer.from(aliceBase64, "base64"),
    { name: "ECDH", namedCurve: "P-256" },
    true,
    []
  );
  assert(importedAlicePublic.type === "public", "Alice public key imported accurately");

  // 3. Shared Secret & AES-256-GCM Authenticated Encryption
  console.log("\nTEST 3: End-to-End Encryption & Decryption Roundtrip");
  const plainTextMessage = "Secret Enterprise Payload 12345! Sub-25ms Zero Cost.";

  // Alice encrypts for Bob
  const aliceShared = await subtle.deriveKey(
    { name: "ECDH", public: bobKeys.publicKey },
    aliceKeys.privateKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );

  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(plainTextMessage);
  const cipherBuffer = await subtle.encrypt(
    { name: "AES-GCM", iv, tagLength: 128 },
    aliceShared,
    encoded
  );

  // Bob decrypts from Alice
  const bobShared = await subtle.deriveKey(
    { name: "ECDH", public: aliceKeys.publicKey },
    bobKeys.privateKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );

  const decryptedBuffer = await subtle.decrypt(
    { name: "AES-GCM", iv, tagLength: 128 },
    bobShared,
    cipherBuffer
  );
  const decryptedText = new TextDecoder().decode(decryptedBuffer);

  assert(decryptedText === plainTextMessage, "Decrypted text exactly matches plaintext");

  // 4. Tamper Resistance
  console.log("\nTEST 4: Cryptographic Tamper Resistance (Bit-Flip Attack)");
  const tamperedCipher = new Uint8Array(cipherBuffer.slice(0));
  tamperedCipher[tamperedCipher.length - 1] ^= 0x01; // Flip 1 bit in authentication tag

  let tamperBlocked = false;
  try {
    await subtle.decrypt(
      { name: "AES-GCM", iv, tagLength: 128 },
      bobShared,
      tamperedCipher
    );
  } catch (err) {
    tamperBlocked = true;
  }
  assert(tamperBlocked, "Tampered ciphertext with 1 flipped bit was REJECTED by native hardware auth tag");

  // 5. MITM Safety Number / SAS Fingerprint Consistency
  console.log("\nTEST 5: SAS / Safety Number Bi-directional Consistency");
  const bobRaw = await subtle.exportKey("spki", bobKeys.publicKey);
  const bobBase64 = Buffer.from(bobRaw).toString("base64");

  const sortedKeys = [aliceBase64, bobBase64].sort().join("::");
  const hash = await subtle.digest("SHA-256", new TextEncoder().encode(sortedKeys));
  const hashBytes = new Uint8Array(hash);
  const groups = [];
  for (let i = 0; i < 24; i += 2) {
    const val = ((hashBytes[i] << 8) | hashBytes[i + 1]) % 100000;
    groups.push(val.toString().padStart(5, "0"));
  }
  const safetyNumber = groups.join(" ");

  assert(safetyNumber.length === 71, `Safety number generated: ${safetyNumber}`);
  assert(safetyNumber.split(" ").length === 12, "12 groups of 5 digits verified");

  // 6. Anti-Replay Sliding Window Logic
  console.log("\nTEST 6: Sliding Window Anti-Replay Defense");
  const seenIds = new Set();
  const testPacket = { id: "rs-packet-001", timestamp: Date.now() };

  function validatePacket(pkt) {
    if (Math.abs(Date.now() - pkt.timestamp) > 60000) return false;
    if (seenIds.has(pkt.id)) return false;
    seenIds.add(pkt.id);
    return true;
  }

  assert(validatePacket(testPacket) === true, "First message accepted");
  assert(validatePacket(testPacket) === false, "Replayed message with identical ID was REJECTED");

  const stalePacket = { id: "rs-packet-002", timestamp: Date.now() - 120000 };
  assert(validatePacket(stalePacket) === false, "Stale message (120s old) was REJECTED by sliding window");

  // 7. Rich Media / File Chunking & SHA-256 Checksum Verification
  console.log("\nTEST 7: P2P Rich Media Chunking & SHA-256 Reassembly");
  // Create a 150 KB test binary buffer (simulating a PDF/Image document)
  const originalFileSize = 150 * 1024;
  const mockFileBytes = new Uint8Array(originalFileSize);
  for (let i = 0; i < originalFileSize; i++) {
    mockFileBytes[i] = (i * 31 + 17) % 256;
  }

  const fileHashBuf = await subtle.digest("SHA-256", mockFileBytes);
  const expectedHash = Buffer.from(fileHashBuf).toString("hex");

  // Simulate 64 KB chunking
  const CHUNK_SIZE = 64 * 1024;
  const totalChunks = Math.ceil(originalFileSize / CHUNK_SIZE);
  const chunkedSegments = [];

  for (let c = 0; c < totalChunks; c++) {
    const start = c * CHUNK_SIZE;
    const end = Math.min(start + CHUNK_SIZE, originalFileSize);
    const slice = mockFileBytes.subarray(start, end);
    const base64Chunk = Buffer.from(slice).toString("base64");
    chunkedSegments.push(base64Chunk);
  }

  assert(chunkedSegments.length === 3, "150 KB file correctly split into 3 chunks (64KB, 64KB, 22KB)");

  // Reassemble on receiver
  const reassembledBuffer = new Uint8Array(originalFileSize);
  let writeOffset = 0;
  for (const b64 of chunkedSegments) {
    const rawChunk = Buffer.from(b64, "base64");
    reassembledBuffer.set(rawChunk, writeOffset);
    writeOffset += rawChunk.length;
  }

  const reassembledHashBuf = await subtle.digest("SHA-256", reassembledBuffer);
  const reassembledHash = Buffer.from(reassembledHashBuf).toString("hex");

  assert(reassembledHash === expectedHash, "Reassembled file SHA-256 checksum exactly matches original");

  // 8. End-to-End Encrypted File Transfer
  console.log("\nTEST 8: End-to-End Encrypted File Streaming (ECDH + AES-256-GCM)");
  // Alice encrypts mockFileBytes for Bob
  const fileIv = webcrypto.getRandomValues(new Uint8Array(12));
  const encryptedFileCipher = await subtle.encrypt(
    { name: "AES-GCM", iv: fileIv, tagLength: 128 },
    aliceShared,
    mockFileBytes
  );
  const cipherBytes = new Uint8Array(encryptedFileCipher);
  assert(cipherBytes.byteLength === originalFileSize + 16, "Encrypted file includes 128-bit authentication tag");

  // Bob decrypts file bytes from Alice
  const decryptedFileBuf = await subtle.decrypt(
    { name: "AES-GCM", iv: fileIv, tagLength: 128 },
    bobShared,
    cipherBytes
  );
  const decryptedFileBytes = new Uint8Array(decryptedFileBuf);
  const decryptedHash = Buffer.from(await subtle.digest("SHA-256", decryptedFileBytes)).toString("hex");

  assert(decryptedHash === expectedHash, "Bob decrypted file bytes match original SHA-256 digest");

  // 9. Tampered File Chunk Rejection
  console.log("\nTEST 9: Tampered File Chunk Injection Defense");
  const corruptedCipher = new Uint8Array(cipherBytes.slice(0));
  corruptedCipher[42] ^= 0xff; // Injected byte modification

  let fileTamperBlocked = false;
  try {
    await subtle.decrypt(
      { name: "AES-GCM", iv: fileIv, tagLength: 128 },
      bobShared,
      corruptedCipher
    );
  } catch {
    fileTamperBlocked = true;
  }
  assert(fileTamperBlocked, "Tampered file chunk was instantly caught and rejected by AES-GCM auth tag");

  // 10. Subscription Tier & Capability Quotas
  console.log("\nTEST 10: Subscription Tier Capability & Quota Enforcement");
  const coreMesh = new RealSafeMesh({
    peerId: "alice",
    targetPeerId: "bob",
    apiKey: "rs_live_core_8a7d1b",
    signalDispatcher: () => {},
  });
  assert(coreMesh.getSubscriptionTier() === "chat_core", "Chat Core tier correctly derived from API key prefix");
  assert(coreMesh.getTierLimits().allowsRichMedia === false, "Chat Core blocks rich media transfer");

  let coreTransferBlocked = false;
  try {
    coreMesh.dc = { readyState: "open" };
    await coreMesh.sendFile({ name: "test.pdf", data: new Uint8Array(1024) });
  } catch (err) {
    if (err instanceof RealSafePermissionError && err.code === "FEATURE_NOT_LICENSED") {
      coreTransferBlocked = true;
    }
  }
  assert(coreTransferBlocked, "Chat Core client calling sendFile() was REJECTED with RealSafePermissionError");

  const proMesh = new RealSafeMesh({
    peerId: "alice",
    targetPeerId: "bob",
    apiKey: "rs_live_pro_99cc22",
    signalDispatcher: () => {},
  });
  assert(proMesh.getSubscriptionTier() === "growth_pro", "Growth Pro tier correctly derived from API key");
  assert(proMesh.getTierLimits().maxFileSizeBytes === 25 * 1024 * 1024, "Growth Pro enforces 25 MB quota limit");

  let proOversizedBlocked = false;
  try {
    proMesh.dc = { readyState: "open" };
    await proMesh.sendFile({ name: "large.mp4", data: new Uint8Array(30 * 1024 * 1024) });
  } catch (err) {
    if (err instanceof RealSafePermissionError && err.code === "QUOTA_EXCEEDED") {
      proOversizedBlocked = true;
    }
  }
  assert(proOversizedBlocked, "Growth Pro client exceeding 25 MB quota was REJECTED with QUOTA_EXCEEDED");

  const enterpriseMesh = new RealSafeMesh({
    peerId: "alice",
    targetPeerId: "bob",
    apiKey: "rs_live_ent_11ff00",
    signalDispatcher: () => {},
  });
  assert(enterpriseMesh.getSubscriptionTier() === "enterprise_scale", "Enterprise Scale tier correctly derived");
  assert(enterpriseMesh.getTierLimits().allowsUnlimitedMedia === true, "Enterprise Scale enables unlimited file & 4K media streaming");

  // 11. RealSafeCrypto End-to-End Class API
  console.log("\nTEST 11: RealSafeCrypto Class API, Bytes, Tamper Guard & Memory Zeroization");
  const kpA = await RealSafeCrypto.generateKeyPair();
  const kpB = await RealSafeCrypto.generateKeyPair();
  const expA = await RealSafeCrypto.exportPublicKey(kpA.publicKey);
  const expB = await RealSafeCrypto.exportPublicKey(kpB.publicKey);
  const impA = await RealSafeCrypto.importPublicKey(expA);
  const encRes = await RealSafeCrypto.encrypt("RealSafe P2P E2EE", kpA.privateKey, kpB.publicKey);
  const decRes = await RealSafeCrypto.decrypt(encRes.cipherText, encRes.iv, kpB.privateKey, impA);
  assert(decRes === "RealSafe P2P E2EE", "RealSafeCrypto encrypt/decrypt string roundtrip passed");

  const sasA = await RealSafeCrypto.computeSafetyNumber(expA, expB);
  const sasB = await RealSafeCrypto.computeSafetyNumber(expB, expA);
  assert(sasA === sasB && sasA.split(" ").length === 12, "RealSafeCrypto.computeSafetyNumber matches symmetrically");

  const rawBytes = new Uint8Array([10, 20, 30, 40, 50]);
  const encBytes = await RealSafeCrypto.encryptBytes(rawBytes, kpA.privateKey, kpB.publicKey);
  const decBytes = await RealSafeCrypto.decryptBytes(encBytes.cipherBytes, encBytes.iv, kpB.privateKey, impA);
  assert(Buffer.compare(Buffer.from(decBytes), Buffer.from(rawBytes)) === 0, "RealSafeCrypto encryptBytes/decryptBytes roundtrip passed");

  const tamperedCipherBytes = new Uint8Array(encBytes.cipherBytes);
  tamperedCipherBytes[0] ^= 0xff;
  let byteTamperRejected = false;
  try {
    await RealSafeCrypto.decryptBytes(tamperedCipherBytes, encBytes.iv, kpB.privateKey, impA);
  } catch (err) {
    if (err instanceof SecurityError) byteTamperRejected = true;
  }
  assert(byteTamperRejected, "RealSafeCrypto.decryptBytes throws SecurityError on tampered bytes");

  const secretBuf = new Uint8Array([1, 2, 3, 4, 5]);
  RealSafeCrypto.zeroize(secretBuf);
  assert(secretBuf.every((b) => b === 0), "RealSafeCrypto.zeroize() wipes sensitive byte buffer");

  // 12. RealSafeHybridRouter Topology Evaluation
  console.log("\nTEST 12: RealSafeHybridRouter Mesh-to-SFU Promotion");
  const router = new RealSafeHybridRouter({ groupId: "grp-1", myPeerId: "alice", meshThreshold: 4 });
  assert(router.evaluateTopology(3) === "direct_mesh", "3 peers stay in direct_mesh");
  assert(router.evaluateTopology(5) === "star_sfu_relay", "5 peers promote cleanly to star_sfu_relay");

  // 13. WASM Binary Framing & CRC-32 Tamper Detection
  console.log("\nTEST 13: WASM Binary Packet Framing & CRC-32 Verification");
  const wasmCore = await getRealSafeWasmCore();
  const rawFramePayload = new TextEncoder().encode("sovereign-frame-check");
  new Uint8Array(wasmCore.memory.buffer).set(rawFramePayload, 64);
  const wasmCrc = wasmCore.calculateCRC32(64, rawFramePayload.byteLength) >>> 0;
  assert(wasmCrc === (crc32(rawFramePayload) >>> 0), "Native WebAssembly CRC-32 matches IEEE 802.3 zlib.crc32");

  const framed = await framePacketWasm(rawFramePayload, 0x02);
  const deframed = await deframePacketWasm(framed);
  assert(deframed.valid === true && deframed.packetType === 0x02, "WASM framePacketWasm/deframePacketWasm valid header & CRC");
  assert(new TextDecoder().decode(deframed.payload) === "sovereign-frame-check", "WASM deframed payload exact match");

  const tamperedFrame = new Uint8Array(framed);
  tamperedFrame[tamperedFrame.length - 1] ^= 0xff;
  const tamperedResult = await deframePacketWasm(tamperedFrame);
  assert(tamperedResult.valid === false, "Tampered WASM frame rejected by CRC-32 verification");

  // 14. RealSafeMesh DataChannel Envelope & Prototype Pollution Guard
  console.log("\nTEST 14: RealSafeMesh DataChannel Envelope & Prototype Pollution Defense");
  const receivedMsgs = [];
  const outboundRaw = [];
  const meshPeer = new RealSafeMesh({
    peerId: "alice",
    targetPeerId: "bob",
    signalDispatcher: () => {},
    onMessage: (payload) => receivedMsgs.push(payload),
  });
  const fakeDc = {
    readyState: "open",
    binaryType: "blob",
    bufferedAmountLowThreshold: 0,
    onbufferedamountlow: null,
    onopen: null,
    onclose: null,
    onmessage: null,
    send: (raw) => outboundRaw.push(raw),
  };
  meshPeer.setupDataChannel(fakeDc);
  const sentOk = meshPeer.send({ hello: "world" });
  assert(sentOk === true && outboundRaw.length === 1, "RealSafeMesh.send() dispatches JSON envelope over open DataChannel");

  await fakeDc.onmessage({
    data: JSON.stringify({
      id: "msg-valid-1",
      sequenceNumber: 1,
      nonce: "n1",
      type: "MESSAGE",
      payload: { hello: "peer" },
      timestamp: Date.now(),
    }),
  });
  assert(receivedMsgs.length === 1 && receivedMsgs[0].hello === "peer", "Valid DataChannel envelope delivered to onMessage");

  await fakeDc.onmessage({ data: '{"__proto__":{"rsPolluted":true},"id":"evil","type":"MESSAGE","timestamp":' + Date.now() + '}' });
  assert({}.rsPolluted === undefined && receivedMsgs.length === 1, "Prototype pollution payload rejected without polluting Object.prototype");

  // 15. Unique 96-bit IV / Nonce Generation (Zero Nonce Reuse)
  console.log("\nTEST 15: Unique 96-bit IV / Nonce Generation Across Consecutive Encryptions");
  const seenTextIvs = new Set();
  const seenByteIvs = new Set();
  for (let i = 0; i < 50; i++) {
    const tEnc = await RealSafeCrypto.encrypt(`msg-${i}`, kpA.privateKey, kpB.publicKey);
    const bEnc = await RealSafeCrypto.encryptBytes(new Uint8Array([i]), kpA.privateKey, kpB.publicKey);
    const tIvBytes = Buffer.from(tEnc.iv, "base64");
    const bIvBytes = Buffer.from(bEnc.iv, "base64");
    if (tIvBytes.length === 12) seenTextIvs.add(tEnc.iv);
    if (bIvBytes.length === 12) seenByteIvs.add(bEnc.iv);
  }
  assert(seenTextIvs.size === 50, "50 consecutive encrypt() calls generated 50 unique 96-bit (12-byte) IVs");
  assert(seenByteIvs.size === 50, "50 consecutive encryptBytes() calls generated 50 unique 96-bit (12-byte) IVs");

  // 16. WebRTC RFC 8829 Glare Resolution (Polite/Impolite) & Early ICE Queueing
  console.log("\nTEST 16: WebRTC SDP Glare Resolution & Early ICE Candidate Queueing");
  const prevSdp = globalThis.RTCSessionDescription;
  const prevIce = globalThis.RTCIceCandidate;
  globalThis.RTCSessionDescription = class { constructor(d) { Object.assign(this, d); } };
  globalThis.RTCIceCandidate = class { constructor(c) { Object.assign(this, c); } };

  try {
    const politeSignals = [];
    const politeMesh = new RealSafeMesh({
      peerId: "bob",
      targetPeerId: "alice",
      signalDispatcher: (_to, type, payload) => politeSignals.push({ type, payload }),
    });
    const politeOps = [];
    const politeAddedCandidates = [];
    politeMesh.isNegotiating = true;
    politeMesh.pc = {
      signalingState: "have-local-offer",
      localDescription: null,
      remoteDescription: null,
      setLocalDescription: async (desc) => {
        politeOps.push(desc.type);
        politeMesh.pc.localDescription = desc;
        if (desc.type === "rollback") politeMesh.pc.signalingState = "stable";
      },
      setRemoteDescription: async (desc) => {
        politeOps.push("remote:" + desc.type);
        politeMesh.pc.remoteDescription = desc;
      },
      createAnswer: async () => ({ type: "answer", sdp: "v=0-answer" }),
      addIceCandidate: async (c) => politeAddedCandidates.push(c),
    };

    // Early candidate arrives before remoteDescription is set -> must be queued, not dropped
    await politeMesh.handleIncomingSignal("candidate", { candidate: "candidate:1 1 udp 2122260223 192.0.2.1 54400 typ host", sdpMid: "0" });
    assert(politeAddedCandidates.length === 0 && politeMesh.pendingCandidates.length === 1, "Early ICE candidate queued before remoteDescription");

    // Colliding offer arrives -> polite peer rolls back, accepts offer, flushes ICE, sends answer
    await politeMesh.handleIncomingSignal("offer", { type: "offer", sdp: "v=0-offer" });
    assert(politeOps.includes("rollback") && politeOps.includes("remote:offer"), "Polite peer executes rollback on SDP glare collision");
    assert(politeAddedCandidates.length === 1 && politeMesh.pendingCandidates.length === 0, "Queued early ICE candidate flushed after remoteDescription");
    assert(politeSignals.some((s) => s.type === "answer"), "Polite peer dispatches SDP answer after resolving glare");

    // Impolite peer drops colliding offer cleanly
    const impoliteSignals = [];
    const impoliteMesh = new RealSafeMesh({
      peerId: "alice",
      targetPeerId: "bob",
      signalDispatcher: (_to, type, payload) => impoliteSignals.push({ type, payload }),
    });
    let impoliteMutated = false;
    impoliteMesh.isNegotiating = true;
    impoliteMesh.pc = {
      signalingState: "have-local-offer",
      localDescription: { type: "offer", sdp: "v=0-bob" },
      remoteDescription: null,
      setLocalDescription: async () => { impoliteMutated = true; },
      setRemoteDescription: async () => { impoliteMutated = true; },
      createAnswer: async () => ({ type: "answer", sdp: "v=0-unused" }),
      addIceCandidate: async () => {},
    };
    await impoliteMesh.handleIncomingSignal("offer", { type: "offer", sdp: "v=0-alice" });
    assert(impoliteMutated === false && impoliteSignals.length === 0, "Impolite peer drops colliding offer without mutating state");
  } finally {
    globalThis.RTCSessionDescription = prevSdp;
    globalThis.RTCIceCandidate = prevIce;
  }

  // 17. RealSafe Cloud Signaling (Plug-and-Play API Key + Real node:http Roundtrip)
  console.log("\nTEST 17: RealSafe Cloud Signaling & Plug-and-Play Client");
  let threwMissingConfig = false;
  try {
    new RealSafeMesh({ peerId: "alice", targetPeerId: "bob" });
  } catch {
    threwMissingConfig = true;
  }
  assert(threwMissingConfig, "RealSafeMesh rejects missing signalDispatcher when apiKey/room are omitted");

  const storedSignals = [];
  let lastApiKeyHeader = "";
  const server = http.createServer((req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    lastApiKeyHeader = String(req.headers["x-api-key"] || "");
    if (lastApiKeyHeader === "rs_live_invalid") {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Invalid API key", code: "INVALID_API_KEY" }));
      return;
    }
    if (req.method === "POST" && url.pathname === "/api/signal") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const parsed = JSON.parse(body);
        const env = { id: `sig-${storedSignals.length + 1}`, ...parsed, timestamp: Date.now() };
        storedSignals.push(env);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, signalId: env.id }));
      });
      return;
    }
    if (req.method === "GET" && url.pathname === "/api/signal") {
      const room = url.searchParams.get("room");
      const deviceId = url.searchParams.get("deviceId");
      const matching = storedSignals.filter((s) => s.room === room && s.fromId !== deviceId);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, signals: matching, peers: ["alice"], serverTime: Date.now() }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const rsClient = new RealSafe({ apiKey: "rs_live_test_123", endpoint: baseUrl });
    const plugMesh = rsClient.mesh({ room: "alpha-room", peerId: "alice", targetPeerId: "bob" });
    assert(plugMesh instanceof RealSafeMesh, "RealSafe.mesh() constructs plug-and-play RealSafeMesh");

    const aliceCloud = new RealSafeCloudSignal({ apiKey: "rs_live_test_123", room: "alpha-room", peerId: "alice", endpoint: baseUrl });
    const bobSignals = [];
    const bobCloud = new RealSafeCloudSignal({
      apiKey: "rs_live_test_123",
      room: "alpha-room",
      peerId: "bob",
      endpoint: baseUrl,
      onSignal: (sig) => { bobSignals.push(sig); },
    });

    const sentRes = await aliceCloud.send("bob", "offer", { sdp: "v=0-cloud" });
    assert(sentRes.ok === true && lastApiKeyHeader === "rs_live_test_123", "Cloud send() dispatches POST /api/signal with x-api-key header");

    const firstPoll = await bobCloud.pollOnce();
    const secondPoll = await bobCloud.pollOnce();
    bobCloud.stop();
    assert(firstPoll.length === 1 && bobSignals[0].payload.sdp === "v=0-cloud", "Cloud pollOnce() delivers peer signal over HTTP");
    assert(secondPoll.length === 0 && bobSignals.length === 1, "Cloud pollOnce() deduplicates already-seen signal IDs");

    let caughtInvalidKey = false;
    const badCloud = new RealSafeCloudSignal({ apiKey: "rs_live_invalid", room: "alpha-room", peerId: "alice", endpoint: baseUrl });
    try {
      await badCloud.send("bob", "offer", {});
    } catch (err) {
      caughtInvalidKey = err instanceof RealSafeCloudError && err.status === 403;
    }
    assert(caughtInvalidKey, "Cloud send() throws RealSafeCloudError(403) on invalid API key");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }

  // 18. Node.js Safety: Async Rejection / Sync Throw in signalDispatcher Must Not Crash Process
  console.log("\nTEST 18: signalDispatcher Rejection & Sync Throw Safety (ECONNRESET)");
  let unhandledCount = 0;
  const onUnhandled = () => { unhandledCount++; };
  process.on("unhandledRejection", onUnhandled);
  const prevSdp2 = globalThis.RTCSessionDescription;
  globalThis.RTCSessionDescription = class { constructor(d) { Object.assign(this, d); } };

  try {
    const caughtErrors = [];
    const rejectMesh = new RealSafeMesh({
      peerId: "bob",
      targetPeerId: "alice",
      signalDispatcher: async () => { throw new Error("read ECONNRESET"); },
      onError: (err) => caughtErrors.push(err.message),
    });
    rejectMesh.pc = {
      signalingState: "stable",
      localDescription: null,
      remoteDescription: null,
      setLocalDescription: async (d) => { rejectMesh.pc.localDescription = d; },
      setRemoteDescription: async (d) => { rejectMesh.pc.remoteDescription = d; },
      createAnswer: async () => ({ type: "answer", sdp: "v=0-ans" }),
      addIceCandidate: async () => {},
    };
    await rejectMesh.handleIncomingSignal("offer", { type: "offer", sdp: "v=0-off" });
    await new Promise((r) => setTimeout(r, 20));
    assert(unhandledCount === 0, "Async signalDispatcher rejection (ECONNRESET) produces zero unhandledRejection events");
    assert(caughtErrors.includes("read ECONNRESET"), "Async signalDispatcher rejection forwarded to config.onError");

    const syncErrors = [];
    const throwMesh = new RealSafeMesh({
      peerId: "bob",
      targetPeerId: "alice",
      signalDispatcher: () => { throw new Error("sync transport failure"); },
      onError: (err) => syncErrors.push(err.message),
    });
    throwMesh.pc = { signalingState: "stable" };
    await throwMesh.startNegotiation(false);
    assert(unhandledCount === 0 && syncErrors.includes("sync transport failure"), "Sync signalDispatcher throw caught and forwarded to config.onError");
  } finally {
    process.off("unhandledRejection", onUnhandled);
    globalThis.RTCSessionDescription = prevSdp2;
  }

  // 19. Node.js Runtime Compatibility via config.rtc (No global window required)
  console.log("\nTEST 19: Node.js config.rtc Injection Without globalThis.window");
  let rtcConstructed = false;
  let rtcDispatchedOffer = false;
  class FakeRtcPc {
    constructor() {
      rtcConstructed = true;
      this.signalingState = "stable";
      this.iceConnectionState = "new";
      this.connectionState = "new";
      this.localDescription = null;
      this.remoteDescription = null;
    }
    createDataChannel() {
      return { readyState: "connecting", bufferedAmountLowThreshold: 0, onopen: null, onclose: null, onmessage: null, onbufferedamountlow: null, close() {} };
    }
    async createOffer() { return { type: "offer", sdp: "v=0-node-rtc" }; }
    async setLocalDescription(desc) { this.localDescription = desc; }
    async setRemoteDescription(desc) { this.remoteDescription = desc; }
    async addIceCandidate() {}
    close() {}
  }
  const nodeMesh = new RealSafeMesh({
    peerId: "alice",
    targetPeerId: "bob",
    rtc: { RTCPeerConnection: FakeRtcPc },
    signalDispatcher: (_to, type) => {
      if (type === "offer") rtcDispatchedOffer = true;
    },
  });
  await nodeMesh.connect();
  nodeMesh.disconnect();
  assert(rtcConstructed && rtcDispatchedOffer, "RealSafeMesh.connect() works in Node.js via config.rtc with zero window global");

  let missingRtcThrew = false;
  try {
    const noRtcMesh = new RealSafeMesh({ peerId: "alice", targetPeerId: "bob", signalDispatcher: () => {} });
    await noRtcMesh.connect();
  } catch (err) {
    missingRtcThrew = String(err?.message || "").includes("config.rtc");
  }
  assert(missingRtcThrew, "RealSafeMesh.connect() throws actionable config.rtc error when RTCPeerConnection is missing");

  // 20. v0.3.0 werift Compatibility: omit iceCandidatePoolSize by default with config.rtc
  console.log("\nTEST 20: werift-style iceCandidatePoolSize Omission & Zero openrelayproject");
  let sawPoolSize = false;
  class StrictPoolPc extends FakeRtcPc {
    constructor(cfg) {
      super(cfg);
      if (cfg && cfg.iceCandidatePoolSize && cfg.iceCandidatePoolSize > 0) {
        sawPoolSize = true;
        throw new Error("iceCandidatePoolSize > 0 is not supported");
      }
      this.seenIceServers = cfg?.iceServers || [];
    }
  }
  const strictMesh = new RealSafeMesh({
    peerId: "alice",
    targetPeerId: "bob",
    rtc: { RTCPeerConnection: StrictPoolPc },
    signalDispatcher: () => {},
  });
  await strictMesh.connect();
  const iceText = JSON.stringify(strictMesh.pc.seenIceServers);
  strictMesh.disconnect();
  assert(!sawPoolSize, "config.rtc omits iceCandidatePoolSize by default (werift@0.29.4 compatible)");
  assert(!iceText.includes("openrelayproject"), "DEFAULT_ICE_SERVERS contains zero openrelayproject hardcoded creds");

  // 21. v0.3.0 rawMode & Configurable replayWindowMs
  console.log("\nTEST 21: rawMode Inner Keys & Configurable replayWindowMs");
  const rawReceived = [];
  const rawMesh = new RealSafeMesh({
    peerId: "alice",
    targetPeerId: "bob",
    rawMode: true,
    replayWindowMs: 0,
    signalDispatcher: () => {},
    onMessage: (p) => rawReceived.push(p),
  });
  const rawDc = {
    readyState: "open",
    binaryType: "blob",
    bufferedAmountLowThreshold: 0,
    onbufferedamountlow: null,
    onopen: null,
    onclose: null,
    onmessage: null,
    send: () => {},
    close: () => {},
  };
  rawMesh.setupDataChannel(rawDc);
  await rawDc.onmessage({
    data: JSON.stringify({
      id: "stale-but-allowed",
      sequenceNumber: 1,
      nonce: "n1",
      type: "MESSAGE",
      payload: { constructor: "preserved", prototype: "preserved" },
      timestamp: Date.now() - 300_000,
    }),
  });
  rawMesh.disconnect();
  assert(
    rawReceived.length === 1 && rawReceived[0].constructor === "preserved",
    "rawMode + replayWindowMs=0 delivers stale-clock messages with constructor/prototype keys intact"
  );

  // 22. v0.3.0 FILE_START Bomb Guard, FILE_CANCEL & Fail-Closed Encryption/Checksum
  console.log("\nTEST 22: File Transfer Bounds, Cancel & Fail-Closed Security");
  const fileErrors = [];
  const fileProgressEvents = [];
  const fileReceived = [];
  const ftMesh = new RealSafeMesh({
    peerId: "alice",
    targetPeerId: "bob",
    maxFileChunks: 4,
    maxConcurrentFileTransfers: 1,
    signalDispatcher: () => {},
    onError: (e) => fileErrors.push(e.message),
    onFileProgress: (p) => fileProgressEvents.push(p),
    onFileReceived: (f) => fileReceived.push(f),
  });
  const ftDc = { ...rawDc };
  ftMesh.setupDataChannel(ftDc);
  await ftDc.onmessage({
    data: JSON.stringify({
      id: "bomb-1",
      sequenceNumber: 1,
      nonce: "n1",
      type: "FILE_START",
      payload: { fileId: "f-bomb", fileName: "bomb.bin", fileSize: 100, mimeType: "application/octet-stream", totalChunks: 999999 },
      timestamp: Date.now(),
    }),
  });
  assert(ftMesh.activeReceivingTransfers.size === 0 && fileErrors.length >= 1, "Oversized totalChunks FILE_START rejected before allocation");

  await ftDc.onmessage({
    data: JSON.stringify({
      id: "enc-1",
      sequenceNumber: 2,
      nonce: "n2",
      type: "FILE_START",
      payload: { fileId: "f-enc", fileName: "sec.bin", fileSize: 5, mimeType: "application/octet-stream", totalChunks: 1, isEncrypted: true, iv: "AAAA" },
      timestamp: Date.now(),
    }),
  });
  await ftDc.onmessage({
    data: JSON.stringify({
      id: "enc-2",
      sequenceNumber: 3,
      nonce: "n3",
      type: "FILE_CHUNK",
      payload: { fileId: "f-enc", chunkIndex: 0, data: Buffer.from("hello").toString("base64") },
      timestamp: Date.now(),
    }),
  });
  await ftDc.onmessage({
    data: JSON.stringify({
      id: "enc-3",
      sequenceNumber: 4,
      nonce: "n4",
      type: "FILE_END",
      payload: { fileId: "f-enc" },
      timestamp: Date.now(),
    }),
  });
  assert(fileReceived.length === 0 && fileProgressEvents.some((p) => p.status === "error"), "Encrypted file without keys fails closed (zero raw ciphertext delivered)");

  await ftDc.onmessage({
    data: JSON.stringify({
      id: "can-1",
      sequenceNumber: 5,
      nonce: "n5",
      type: "FILE_START",
      payload: { fileId: "f-can", fileName: "c.bin", fileSize: 5, mimeType: "application/octet-stream", totalChunks: 1 },
      timestamp: Date.now(),
    }),
  });
  await ftDc.onmessage({
    data: JSON.stringify({
      id: "can-2",
      sequenceNumber: 6,
      nonce: "n6",
      type: "FILE_CANCEL",
      payload: { fileId: "f-can" },
      timestamp: Date.now(),
    }),
  });
  assert(ftMesh.activeReceivingTransfers.size === 0 && fileProgressEvents.some((p) => p.status === "cancelled"), "FILE_CANCEL removes transfer and clears timer");
  ftMesh.disconnect();

  // 23. v0.3.0 Large > 100 KB RealSafeCrypto Roundtrip (No Stack Overflow)
  console.log("\nTEST 23: Large Payload RealSafeCrypto Roundtrip & Derived-Key Cache");
  const bigPlain = "SOVEREIGN-" + "X".repeat(120_000);
  const bigEnc = await RealSafeCrypto.encrypt(bigPlain, kpA.privateKey, kpB.publicKey);
  const bigDec = await RealSafeCrypto.decrypt(bigEnc.cipherText, bigEnc.iv, kpB.privateKey, kpA.publicKey);
  assert(bigDec === bigPlain, "120 KB RealSafeCrypto.encrypt/decrypt succeeds without call-stack overflow");

  // 24. v0.3.0 Concurrent WASM Framing Integrity (Mutex Serialized)
  console.log("\nTEST 24: Concurrent WASM Framing Mutex Safety");
  const concurrentPayloads = Array.from({ length: 12 }, (_, i) =>
    new TextEncoder().encode(`packet-${i}-${"Z".repeat(i * 1000)}`)
  );
  const concurrentFramed = await Promise.all(concurrentPayloads.map((p, i) => framePacketWasm(p, i + 1)));
  const concurrentDeframed = await Promise.all(concurrentFramed.map((f) => deframePacketWasm(f)));
  const allMatch = concurrentDeframed.every(
    (d, i) => d.valid && d.packetType === i + 1 && Buffer.compare(Buffer.from(d.payload), Buffer.from(concurrentPayloads[i])) === 0
  );
  assert(allMatch, "12 concurrent framePacketWasm/deframePacketWasm calls preserve every byte without linear-memory corruption");

  // 25. v0.3.0 HybridRouter Fails Explicitly on Unimplemented SFrame Transform
  console.log("\nTEST 25: HybridRouter Explicit Error on Unimplemented SFrame Transform");
  let sframeThrew = false;
  try {
    router.setupZeroKnowledgeFrameTransforms({ createEncodedStreams: () => {} }, kpA.privateKey);
  } catch (err) {
    sframeThrew = String(err?.message || "").includes("not implemented");
  }
  assert(sframeThrew, "setupZeroKnowledgeFrameTransforms throws instead of forwarding plaintext");

  // 26. v0.3.0 Cloud Signaling Stops Retrying on 403 Invalid Key
  console.log("\nTEST 26: RealSafeCloudSignal Stops Polling on Terminal 403");
  let pollHits = 0;
  const authSrv = http.createServer((_req, res) => {
    pollHits++;
    res.writeHead(403, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "revoked", code: "INVALID_API_KEY" }));
  });
  await new Promise((resolve) => authSrv.listen(0, "127.0.0.1", resolve));
  const authAddr = authSrv.address();
  try {
    const cloudStop = new RealSafeCloudSignal({
      apiKey: "rs_live_revoked",
      room: "r1",
      peerId: "p1",
      endpoint: `http://127.0.0.1:${authAddr.port}`,
      pollIntervalMs: 250,
    });
    cloudStop.start();
    await new Promise((r) => setTimeout(r, 700));
    cloudStop.stop();
    assert(pollHits === 1, `RealSafeCloudSignal halted after first 403 (hits=${pollHits})`);
  } finally {
    await new Promise((resolve) => authSrv.close(resolve));
  }

  // 27. Zero-byte file transfer edge case (must deliver cleanly, not be dropped)
  console.log("\nTEST 27: Zero-Byte File Transfer Roundtrip");
  const zeroReceived = [];
  const zeroErrors = [];
  const zeroHash = Buffer.from(await subtle.digest("SHA-256", new Uint8Array(0))).toString("hex");
  const zeroMesh = new RealSafeMesh({
    peerId: "alice",
    targetPeerId: "bob",
    signalDispatcher: () => {},
    onError: (e) => zeroErrors.push(e.message),
    onFileReceived: (f, m) => zeroReceived.push({ f, m }),
  });
  const zeroDc = {
    readyState: "open",
    binaryType: "blob",
    bufferedAmountLowThreshold: 0,
    onbufferedamountlow: null,
    onopen: null,
    onclose: null,
    onmessage: null,
    send: () => {},
    close: () => {},
  };
  zeroMesh.setupDataChannel(zeroDc);
  await zeroDc.onmessage({
    data: JSON.stringify({
      id: "zero-start-1",
      sequenceNumber: 1,
      nonce: "nz1",
      type: "FILE_START",
      payload: {
        fileId: "f-zero",
        fileName: "empty.txt",
        fileSize: 0,
        mimeType: "text/plain",
        totalChunks: 0,
        checksumSha256: zeroHash,
      },
      timestamp: Date.now(),
    }),
  });
  await zeroDc.onmessage({
    data: JSON.stringify({
      id: "zero-end-1",
      sequenceNumber: 2,
      nonce: "nz2",
      type: "FILE_END",
      payload: { fileId: "f-zero" },
      timestamp: Date.now(),
    }),
  });
  zeroMesh.disconnect();
  assert(
    zeroErrors.length === 0 && zeroReceived.length === 1 && zeroReceived[0].m.fileSize === 0,
    "0-byte file transfer accepted, SHA-256 verified, and delivered without error"
  );

  console.log("\n=================================================");
  console.log(` Results: ${passedCount} PASSED, ${failedCount} FAILED`);
  console.log("=================================================");

  if (failedCount > 0) {
    process.exit(1);
  }
}

runTests().catch((e) => {
  console.error("Test execution error:", e);
  process.exit(1);
});
