# K-SHARE — Universal Gesture-Controlled Wireless File Transfer Ecosystem

K-SHARE is a local-first, cross-platform wireless file-transfer ecosystem for Web/PWA, Windows/macOS/Linux desktop nodes, and Android, with a documented wire specification for iOS/iPadOS. It combines peer discovery, chunked E2EE streaming with strict SHA-256 verification, cryptographic pairing, universal clipboard synchronization, offline LAN coordination, and on-device hand gesture control.

## Implemented & Verified Components

1. **Live Web / PWA Client & Signaling Coordinator (`/server.ts`, `/src/`)**:
   - Express + WebSocket (`/ws/kshare`) relay & signaling coordinator enforcing ECDSA P-256 payload signatures, `deviceId`/fingerprint binding, rate limiting (`4,000 frames / 10s`), and replay protection — with zero server-side file storage.
   - Real WebRTC `RTCDataChannel` peer-to-peer streaming (with automatic encrypted WebSocket relay fallback) AND serverless offline Direct P2P WebRTC offer/answer exchange (`Offline Direct P2P` in the pairing modal).
   - Configurable **Custom LAN / Desktop Coordinator URL** (`?coordinator=ws://...` or Settings) for offline browser transfers paired with a local desktop coordinator.
   - Pipelined 256 KiB chunk transfers (configurable 64 KiB – 1 MiB) with incremental `StreamingSha256`, pause/resume/cancel, persistent IndexedDB resume offers & chunks, multi-recipient broadcast, folder hierarchy preservation with path sanitization, and `fflate` ZIP bundling.
   - Local-only MediaPipe `HandLandmarker` gesture engine (`@mediapipe/tasks-vision`) with 21-point hand overlay, grab/pinch/throw detection, plus drag-and-drop and tap-to-send controls.
   - Installable PWA with Web Share Target (`manifest.webmanifest`) and Universal Clipboard Sync with local sensitive-content warnings.
2. **Authoritative Wire Protocol (`/shared/protocol/kshareProtocol.ts`)**:
   - Deterministic canonical JSON (`canonicalJsonStringify`), full envelope+payload ECDSA signing object (`buildCanonicalSigningObject`), fingerprint-bound `deviceId` validation, `sanitizeRelativePath()`, capability negotiation, and `ReplayProtectionWindow`.
3. **Cross-Platform Desktop Agent (`/desktop/kshare-agent.ts`)**:
   - Runs on Node.js 20+ (Windows / macOS / Linux) with persisted separate ECDSA P-256 and ECDH P-256 keys (`~/.kshare`), IEEE P1363 signatures, 6-digit SAS pairing, and strict untrusted transfer consent gating.
   - Sends and receives files and recursive folders preserving hierarchy, encrypts/decrypts AES-256-GCM chunks interoperably with Web & Android, recovers interrupted `.kshare.part` transfers via `.resume.json`, and promotes files only after whole-file SHA-256 verification.
   - Built-in `--coordinator` offline LAN WebSocket server, UDP LAN beacon discovery (port `41234`), and framed Direct Local TCP transport.
4. **Android Native Reference App (`/android/`)**:
   - Kotlin + Jetpack Compose implementation using Android KeyStore ECDSA signing + IEEE P1363 verification (`EccSignatureCodec`) and separate ECDH P-256 keys (hardware KeyStore `PURPOSE_AGREE_KEY` on API 31+, KeyStore AES-wrapped fallback on API 26–30).
   - SAF multi-file (`OpenMultipleDocuments`) & folder tree (`OpenDocumentTree`), OS Share Sheet intents (`ACTION_SEND`, `ACTION_SEND_MULTIPLE`), CameraX + MediaPipe `HandLandmarker` (`hand_landmarker.task` bundled in `assets/`), runtime permission requests, NSD service registration/discovery, BLE scan/advertise lifecycle cleanup, Wi-Fi Direct negotiation, and Local TCP / WebSocket coordinator transports.

## Quick Start

```bash
npm install
npm run dev      # Web client + signaling server on http://localhost:3000
npm test         # Run protocol, crypto interop, offline LAN, TCP, and gesture tests
```

Offline LAN Desktop Agent + Coordinator:
```bash
npx tsx desktop/kshare-agent.ts --coordinator --port 3737 --room studio-lan
```
