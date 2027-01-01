# K-SHARE System Architecture

## 1. Design Principles

- **Local-First & Zero Server Storage**: Peer discovery, pairing, file chunk streaming, clipboard sync, and transfer history operate without user accounts or cloud storage. Both `server.ts` and Desktop `--coordinator` route signed JSON envelopes in memory only.
- **Memory-Bounded Pipelined Streaming**: Files are read in slices (`256 KiB` default, `64 KiB`–`1 MiB` configurable) via `File.slice()` (Web), `ContentResolver.openInputStream()` (Android), and `fs.readSync()` (Desktop) with `StreamingSha256` / incremental digests so RAM stays bounded on large transfers.
- **Zero-Trust Identity Verification**: Every `ProtocolEnvelope` binds sender identity (`deviceId` prefix + SHA-256 SPKI fingerprint + IEEE P1363 ECDSA signature over sorted header+payload).

## 2. Layered Module Architecture

```
+-------------------------------------------------------------------+
|  UI & Interaction Layer                                           |
|  - React Workspace (Web/PWA) · Jetpack Compose (Android) · CLI    |
|  - Nearby Radar · Drag-and-Drop · OS Share Sheet · Gesture Stage  |
+-------------------------------------------------------------------+
|  Gesture Engine (100% On-Device CV)                               |
|  - MediaPipe HandLandmarker (21 landmarks, local asset / WASM)    |
|  - GestureInteractionStateMachine (Grab Latch + Throw Debounce)   |
+-------------------------------------------------------------------+
|  Security & Integrity Layer                                       |
|  - Separated ECDSA P-256 Signing & ECDH P-256 Session Agreement   |
|  - AES-256-GCM (12B IV + 16B Tag) · 6-Digit SAS · Whole SHA-256   |
+-------------------------------------------------------------------+
|  Adaptive Offline & Relay Transport Layer                         |
|  - Offline: Wi-Fi Direct / Framed Local TCP / LAN Coordinator WS  |
|  - Browser Offline: BroadcastChannel & Serverless Direct WebRTC   |
|  - Resumable Staging: IndexedDB Chunks · .kshare.part/.resume.json|
+-------------------------------------------------------------------+
```

## 3. Protocol Interoperability Matrix

- **Signatures**: 64-byte IEEE P1363 (`r || s`) Base64 over UTF-8 canonical sorted JSON of header fields + `payload`.
- **Encryption**: Raw 32-byte ECDH P-256 shared secret used directly as AES-256-GCM key; random 12-byte IV (`ivBase64`); Base64 ciphertext with 16-byte authentication tag appended (`ciphertext || tag16`).
- **Framing over Local TCP**: `[4-byte uint32BE length][UTF-8 ProtocolEnvelope JSON]` shared identically by Desktop (`desktop/kshare-agent.ts`) and Android (`AdaptiveTransferEngine.kt`).
