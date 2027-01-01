# K-SHARE Testing & Quality Assurance

## 1. Automated Tests Executed & Passing in Workspace

Run via `npm test` (`vitest run` on `/tests/kshare.test.ts` — 13/13 tests passing):
- **Protocol & Security Guards**:
  - `negotiateProtocolVersion()` backward-compatibility & rejection.
  - `ReplayProtectionWindow` monotonic sequences, `messageId` deduplication, and timestamp skew bounds.
  - `sanitizeRelativePath()` traversal neutralization and `isValidDeviceIdForFingerprint()` cross-platform ID binding.
- **Cryptography & Web ↔ Node Interoperability**:
  - Web Crypto ECDSA/ECDH generation, tamper detection, and deterministic 6-digit SAS derivation.
  - Cross-platform bidirectional canonical IEEE P1363 ECDSA signing/verification and payload-tamper rejection between `cryptoEngine.ts` (Web Crypto) and `desktop/kshare-agent.ts` (Node `crypto`).
  - Bidirectional ECDH P-256 → AES-256-GCM chunk encryption/decryption round-trips (`12B IV + ciphertext || 16B tag`).
  - `StreamingSha256` chunk-boundary parity with Web Crypto `SHA-256`.
  - `inspectClipboardSensitivity()` secret/OTP detection.
- **End-to-End Desktop Offline Coordinator & Direct TCP PoCs**:
  - Untrusted incoming `transfer:offer` rejection when no user consent or trusted `autoAccept` rule exists.
  - Approved E2EE folder transfer (`ProjectBundle/nested/spec.txt`) over offline `--coordinator`, verifying hierarchy preservation and SHA-256 match.
  - Direct framed Local TCP transfer (`startLocalTcpServer` + `connectTcpPeer`) with zero WebSocket server.
  - Coordinator rejection (`INVALID_SIGNATURE`) of spoofed registration envelopes and non-promotion of `.kshare.part` files when whole-file SHA-256 mismatches.
- **Gesture Engine**:
  - Pose classification (`open-palm`, `pinch`, `grab-fist`), single-frame noise rejection, sustained latch debouncing, and throw velocity trigger.

## 2. Typecheck, Production Build & Runtime Smoke Checks

- `npm run lint` (`tsc --noEmit`): passes with 0 errors.
- `npm run build` (`vite build` + PWA `generateSW`): builds cleanly to `dist/`.
- `npx tsx desktop/kshare-agent.ts --coordinator --port 0`: boots offline LAN coordinator + TCP listener + UDP discovery beacon.
- `curl http://127.0.0.1:3000/api/health`, `/api/protocol/spec`, `/manifest.webmanifest`: verified `200 OK` against live Express server.

## 3. Tests Requiring External Toolchains / Physical Hardware (Not Executed Here)

- **Android Gradle Unit Tests (`/android/app/src/test/java/com/kshare/app/ProtocolAndTransferTest.kt`)**: Covers `ProtocolVersionNegotiator`, `HandGestureStateMachine`, `ProtocolCanonicalizer.canonicalize`, `EccSignatureCodec` DER↔P1363 roundtrip, `sanitizeRelativePath`, and SAS symmetry. Requires JDK 17 + Android SDK 35 (`./gradlew testDebugUnitTest`).
- **Physical Device Radio & Camera Hardware**: Android BLE advertising/scanning, Wi-Fi Direct group negotiation (`WifiP2pManager`), live phone CameraX `PreviewView` MediaPipe tracking, and multi-device cross-network LAN transfers between physical phones/PCs must be executed on real devices.
