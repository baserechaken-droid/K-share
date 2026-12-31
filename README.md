# K-SHARE — Universal Gesture-Controlled Wireless File Transfer Ecosystem

K-SHARE is a local-first, cross-platform wireless file sharing ecosystem designed for Android, iOS/iPadOS, Windows, macOS, Linux, and modern Web browsers. It combines automatic peer discovery, streaming chunked transfers with SHA-256 verification, end-to-end cryptographic pairing, universal clipboard synchronization, and local-only hand gesture control.

## Implemented Components in This Repository

1. **Live Full-Stack Web & Relay Runtime (`/server.ts`, `/src/`)**:
   - Express + WebSocket (`/ws/kshare`) discovery & signaling server with zero server-side file storage.
   - Real WebRTC DataChannel peer-to-peer transport with encrypted WebSocket relay fallback.
   - Streaming 64 KiB chunk transfer engine with SHA-256 checksums, pause/resume/cancel, persistent IndexedDB chunk recovery, multi-device broadcasting, folder structure preservation, and ZIP bundling.
   - Local-only MediaPipe `HandLandmarker` gesture engine (`@mediapipe/tasks-vision`) with 21-point hand overlay, grab/pinch/throw detection, and accessible Tap-to-Send & Drag-and-Drop fallbacks.
   - QR code pairing (`/api/pairing/token`) and 6-digit SAS verification.
   - Universal Clipboard Sync with local sensitive-content guard (blocks accidental OTP/key leaks).
2. **Shared Wire Protocol (`/shared/protocol/kshareProtocol.ts`)**:
   - Versioned K-SHARE v1.0 message envelopes, capability negotiation, and monotonic replay protection.
3. **Android Reference Application (`/android/`)**:
   - Complete Kotlin + Jetpack Compose modular reference implementation (`KShareProtocol.kt`, `CryptoIdentityManager.kt`, `NearbyDiscoveryCoordinator.kt` with NSD/BLE/Wi-Fi Direct, `AdaptiveTransferEngine.kt`, `HandGestureAnalyzer.kt`, `KShareMainScreen.kt`, and JUnit4 tests).
4. **Cross-Platform Desktop Agent (`/desktop/kshare-agent.ts`)**:
   - Node.js desktop daemon for Windows, macOS, and Linux supporting path-confined disk reception and SHA-256 verification.

## Quick Start (Web & Relay Server)

```bash
npm install
npm run dev
```

Open `http://localhost:3000` in two browser tabs—or scan the QR pairing code from a phone on the same network—to discover peers, verify SAS keys, and transfer files or folders in real time.

## Automated Tests

```bash
npm test
```
