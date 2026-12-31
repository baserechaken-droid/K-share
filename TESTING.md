# K-SHARE Testing & Quality Assurance

## 1. Automated Unit & Integration Tests (Executed in This Workspace)

Run via `npm test` (`vitest run` on `/tests/kshare.test.ts`):
- **Protocol Negotiation**: Verifies backward-compatible version selection and rejection of incompatible version ranges.
- **Replay Protection**: Validates monotonic sequence numbers, duplicate `messageId` rejection, and timestamp skew bounds.
- **Cryptography & Pairing**: Verifies ECDSA P-256 key generation, payload signing/tamper detection, deterministic 6-digit SAS code agreement, and ECDH + AES-256-GCM chunk round-trip with SHA-256 verification.
- **Sensitive Clipboard Guard**: Verifies detection of 6-digit OTPs, API tokens, and private key blocks vs safe URLs.
- **Gesture Engine**: Verifies open-palm, pinch, and grab-fist landmark classification, single-frame noise rejection, sustained latch debouncing, and directional throw velocity triggering.

## 2. Android Reference Unit Tests

Located at `/android/app/src/test/java/com/kshare/app/ProtocolAndTransferTest.kt` (JUnit4):
- Covers Kotlin `ProtocolVersionNegotiator` and `HandGestureStateMachine` false-positive rejection. Requires local Android Gradle/JDK toolchain to execute.

## 3. End-to-End Physical Verification Checklist

- Multi-tab / multi-device browser test via QR pairing (`/?room=...&pair=...`).
- Drag-and-drop file transfer & folder hierarchy transfer with ZIP export.
- Pause, resume, and cancel mid-transfer; verify SHA-256 status on recipient.
- Camera-based MediaPipe hand gesture grab & release in `Send -> Gesture Mode`.
