# Security Policy

## Cryptographic Design Summary

The open-source `@realsafe/sdk` client protocol relies strictly on browser-standard W3C WebCrypto (`crypto.subtle`) and DTLS-SRTP:

- **Key Agreement:** Ephemeral `ECDH P-256` (`deriveKey` / `deriveBits`)
- **Authenticated Encryption:** `AES-256-GCM` with 96-bit random IVs (`crypto.getRandomValues`) and 128-bit authentication tags
- **Safety Number / SAS Verification:** Out-of-band SHA-256 fingerprint across canonically sorted peer public keys
- **Replay & Tamper Defenses:** Sliding-window timestamp + duplicate packet ID tracking, prototype-pollution-safe JSON parsing (`__proto__`, `constructor`, `prototype` rejection), and SHA-256 verification on reassembled chunked P2P file transfers
- **Transport Encryption:** WebRTC `DTLS-SRTP` media & SCTP DataChannels

## Reporting a Vulnerability

Please do **not** open public GitHub issues for security vulnerabilities.

Instead, report security findings responsibly via GitHub Security Advisories (`Security -> Advisories -> Report a vulnerability`) or contact `ghorhh473@gmail.com` with:

1. Affected component (`RealSafeCrypto`, `RealSafeMesh`, `RealSafeHybridRouter`, or `wasmCore`)
2. Minimal reproduction steps or test vector
3. Expected vs. observed behavior
