# K-SHARE System Architecture

## 1. Design Principles

- **Local-First Independence**: Discovery, pairing, local file streaming, clipboard sync, and transfer history operate without cloud storage or mandatory user accounts.
- **Zero Server File Persistence**: The signaling & relay server (`server.ts`) routes encrypted envelopes in memory only and never writes transferred files or camera frames to disk or database.
- **Memory-Bounded Streaming**: Large files are sliced into 64 KiB–512 KiB chunks on read (`File.slice()` in Web, `InputStream.read()` in Android, `fs.read()` in Desktop) so RAM usage remains constant regardless of file size.

## 2. Layered Module Architecture

```
+-------------------------------------------------------------------+
|  UI & Interaction Layer                                           |
|  - React Workspace (Web) / Jetpack Compose (Android) / SwiftUI    |
|  - Nearby Device Radar · Drag-and-Drop · Gesture Stage            |
+-------------------------------------------------------------------+
|  Gesture Engine (100% Local CV)                                   |
|  - MediaPipe HandLandmarker (21 landmarks)                        |
|  - GestureInteractionStateMachine (Debounce + Hysteresis)         |
+-------------------------------------------------------------------+
|  Security & Identity Layer                                        |
|  - ECDSA P-256 Signing · ECDH P-256 Session Key Agreement         |
|  - AES-256-GCM Chunk Encryption · 6-Digit SAS · SHA-256 Verify    |
+-------------------------------------------------------------------+
|  Adaptive Transfer & Discovery Coordinator                        |
|  - Priority: Wi-Fi Direct -> LAN QUIC/TCP -> WebRTC -> WS Relay   |
|  - Persistent Chunk Manifests (IndexedDB / Room)                  |
+-------------------------------------------------------------------+
```

## 3. Native Platform Boundaries

- **Web / Node Runtime**: Executes WebRTC DataChannels, WebSocket relay, Web Crypto API, IndexedDB, and MediaPipe WASM/WebGL natively in this workspace.
- **Android (`/android`)**: Uses Android KeyStore, CameraX + MediaPipe Tasks Vision, NSD (`_kshare._tcp.`), BLE advertisements, and `WifiP2pManager`. Must be compiled externally with Android Studio / Gradle SDK 35.
- **iOS/iPadOS & macOS/Windows/Linux**: Documented in `PLATFORM_COMPATIBILITY.md` and `BUILD_INSTRUCTIONS.md`; `/desktop/kshare-agent.ts` provides a runnable cross-platform desktop Node client.
