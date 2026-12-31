# K-SHARE Security & Privacy Architecture

## 1. Cryptographic Primitives

- **Device Identity**: ECDSA P-256 keypair generated locally (`Web Crypto API` in browser, `AndroidKeyStore` on Android). Device fingerprint is the hex SHA-256 of the SPKI public key.
- **Session Key Exchange**: ECDH P-256 ephemeral/device key agreement deriving AES-256-GCM session keys.
- **Pairing Verification**: 6-digit Short Authentication String (SAS) computed deterministically from `SHA-256(sorted(fingerprintA, fingerprintB) + sorted(nonceA, nonceB))`.
- **Integrity**: Every chunk carries `chunkSha256` and every file carries full `sha256`. Files are only marked `completed` after full-file verification succeeds.

## 2. Replay & Abuse Mitigations

- **Replay Protection**: `ReplayProtectionWindow` validates monotonic per-sender `seq` numbers, deduplicates `messageId`s, and enforces a ±5-minute timestamp skew bound.
- **Rate Limiting**: Relay enforces per-connection frame budgets (`600 frames / 10s`) and `4 MiB` max WebSocket payload.
- **Path Traversal Confinement**: Desktop agent (`desktop/kshare-agent.ts`) resolves incoming `relativePath` values against `receiveDir` and rejects any path escaping `baseDir + path.sep`.
- **Trust Model**: New devices are never auto-trusted. Two explicit acceptance modes exist (`always-ask` vs `auto-trusted` with duplicate-filename conflict override protection).
- **Clipboard Guard**: `inspectClipboardSensitivity()` scans locally for OTPs (6–8 digits), API tokens (`sk-`, `ghp_`, `AIza`), private key blocks, and credential assignments, requiring explicit user confirmation before transmission.
- **Camera Privacy**: Hand tracking executes locally via MediaPipe WASM/WebGL or CameraX; zero camera frames are transmitted or stored.
