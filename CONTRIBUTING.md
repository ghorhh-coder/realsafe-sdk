# Contributing to RealSafe SDK

Thank you for contributing to `@realsafe/sdk`!

## Scope

This repository contains the **Apache-2.0 client-side SDK**:
- `src/index.ts` — `RealSafeMesh`, `RealSafeCrypto`, `RealSafePermissionError`, `SecurityError`
- `src/hybridMediaRouter.ts` — `RealSafeHybridRouter` (Mesh-to-SFU adaptive simulcast & dominant-speaker culling)
- `src/wasmCore.ts` — Zero-dependency WebAssembly binary packet framer & CRC32 verifier (with JS fallback)
- `tests/security-verification.mjs` — Automated cryptographic, chunking, WASM, and quota verification harness

## Local Development

```bash
npm install
npm run build
npm test
```

## Guidelines

1. Keep **zero runtime npm dependencies** (`"dependencies": {}`).
2. Never add server credentials, API tokens, or proprietary control-plane logic to this client repository.
3. All PRs must pass TypeScript strict compilation (`npm run build`) and `npm test` with zero skipped or relaxed assertions.
