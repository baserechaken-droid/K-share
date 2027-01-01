# K-SHARE Security & Privacy Architecture

## 1. Cryptographic Primitives & Interoperability

- **Device Identity (ECDSA P-256)**: Generated locally (`Web Crypto API` in browser, `Node crypto` in `~/.kshare/identity-keys.json`, and `AndroidKeyStore` on Android). Fingerprint is the hex SHA-256 of the SPKI public key, and `deviceId` binds to that fingerprint prefix (`ks-`, `ks-desk-`, `ks-and-`).
- **Session Key Exchange (ECDH P-256 -> AES-256-GCM)**: Dedicated ECDH keypair separate from the ECDSA signing keypair (`AndroidKeyStore PURPOSE_AGREE_KEY` on Android 12+, KeyStore AES-wrapped sealed storage on API 26–30; Web Crypto `ECDH`; Node `crypto.diffieHellman`). Shared 32-byte secret is used directly with 12-byte random IVs and 16-byte GCM authentication tags.
- **Full Payload & Header Authentication**: Every protocol envelope signs `buildCanonicalSigningObject(envelope)` (including `payload`). Both signaling servers (`server.ts`, Desktop LAN coordinator) and peers (Web, Desktop, Android) verify signatures against pinned trusted keys or verified descriptors before processing messages.
- **Mutual SAS Pairing**: 6-digit Short Authentication String computed deterministically via `SHA-256(sorted(fpA, fpB) + "|" + sorted(nonceA, nonceB))`.
- **End-to-End SHA-256 Integrity Gate**: Every chunk carries `chunkSha256`; completed files are only promoted out of staging (`.kshare.part` / IndexedDB chunks) after validating a 64-character hex digest against `fileDigests` / manifest digest and exact byte length. Files with corrupted digests or `'streaming'` placeholders are never marked complete.

## 2. Abuse, Replay & Traversal Defenses

- **Replay Protection**: `ReplayProtectionWindow` validates monotonic per-sender `seq` numbers, deduplicates `messageId`s across sessions, and enforces a ±5-minute timestamp drift window.
- **Relay Rate & Frame Limits**: `server.ts` enforces per-connection frame budgets (`4,000 frames / 10s`) and `4 MiB` max WebSocket payload, and binds `envelope.senderDeviceId === registeredDeviceId`.
- **Untrusted Transfer Gating**: Web, Desktop, and Android never auto-accept untrusted incoming `transfer:offer` messages. In non-interactive headless Desktop mode, untrusted offers are explicitly rejected unless `onIncomingOffer` approves them or an explicitly trusted peer matches `auto-trusted` + `autoAccept` with zero filename conflicts.
- **Path Traversal Confinement**: All clients sanitize `relativePath` values via `sanitizeRelativePath()`. Desktop and Android additionally verify `canonicalPath` remains strictly inside `receiveDir + path.sep` / `exportRoot + File.separator`.
- **Clipboard & Camera Privacy**: `inspectClipboardSensitivity()` warns before syncing OTPs, API keys, private key blocks, or credential assignments. Gesture tracking executes locally via MediaPipe WASM/WebGL or CameraX; zero camera frames leave the device.
