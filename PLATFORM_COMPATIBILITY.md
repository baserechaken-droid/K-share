# K-SHARE Platform Compatibility Matrix

| Capability | Web / PWA (Active Runtime) | Android Reference (`/android`) | Desktop Node Agent (`/desktop`) | iOS / iPadOS (Swift Spec) |
| :--- | :--- | :--- | :--- | :--- |
| **Discovery** | WebSocket Room + QR Token | NSD (`_kshare._tcp.`), BLE, Wi-Fi Direct | WebSocket Room + LAN (`_kshare._tcp.`) | Bonjour (`NWBrowser`), CoreBluetooth |
| **Direct P2P** | WebRTC `RTCDataChannel` | Wi-Fi Direct + Local TCP/QUIC | Local TCP + WS Relay | `NWConnection` (QUIC/TLS 1.3) |
| **Remote Relay** | WSS Encrypted Relay (`AES-256-GCM`) | OkHttp WSS + TLS 1.3 | `ws` WSS Relay | `URLSessionWebSocketTask` |
| **Gesture Engine** | `@mediapipe/tasks-vision` (WebGL/WASM) | CameraX + MediaPipe Tasks Vision | Optional webcam / Tap & Drag fallback | AVFoundation + Apple Vision Hand Pose |
| **Folder Transfer** | `webkitdirectory` + `fflate` ZIP | DocumentFile tree + Relative paths | Native `fs` recursive tree | `UIDocumentPickerViewController` + FileManager |
| **Persistence** | IndexedDB (Keys, Chunks, Vault) | AndroidKeyStore + Room + WorkManager | Local filesystem + JSON state | Keychain / Secure Enclave + SQLite |

## Platform Notes & Honest Limitations

- **Web Browser Sandbox**: Browsers cannot emit raw BLE advertisements or create Wi-Fi Direct P2P groups without Web Bluetooth / native wrappers. Web uses WebRTC DataChannels, WebSocket Relay, and QR pairing.
- **BLE RSSI Distance**: RSSI alone is affected by multipath interference and walls; K-SHARE never claims exact physical distance from BLE signal strength alone.
- **iOS / macOS Swift Client**: Specified via `PROTOCOL_SPEC.md` using Apple `Network.framework`, `Vision` (`VNDetectHumanHandPoseRequest`), `AVFoundation`, and `CryptoKit` (`P256.Signing` / `P256.KeyAgreement`). Requires Xcode on macOS to compile.
