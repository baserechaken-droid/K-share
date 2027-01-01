# K-SHARE Platform Compatibility Matrix

| Capability | Web / PWA (Active Runtime) | Desktop Agent (`/desktop/kshare-agent.ts`) | Android Native (`/android`) | iOS / iPadOS (Swift Spec) |
| :--- | :--- | :--- | :--- | :--- |
| **Discovery** | WS Room, BroadcastChannel, QR, Custom LAN URL | WS Room, Embedded `--coordinator`, UDP Beacon (`41234`), mDNS/TCP | NSD (`_kshare._tcp.`), BLE Scan/Advertise, Wi-Fi Direct P2P, WS Coordinator | Bonjour (`NWBrowser`), CoreBluetooth |
| **Direct P2P / Offline** | WebRTC `RTCDataChannel`, Offline Direct P2P QR/Token, Custom LAN Coordinator | Framed Local TCP (`[uint32][json]`), Offline LAN Coordinator (`--coordinator`) | Framed Local TCP (`ServerSocket`), Wi-Fi Direct Group Owner IP, WS LAN | `NWConnection` (QUIC/TLS 1.3) |
| **Remote Relay** | WSS Encrypted Relay (`AES-256-GCM`) | `ws` / `wss` Coordinator Relay | OkHttp WSS + TLS 1.3 | `URLSessionWebSocketTask` |
| **Gesture Engine** | `@mediapipe/tasks-vision` (WebGL/WASM) | Keyboard/CLI & Desktop Integration | CameraX + MediaPipe `HandLandmarker` (`hand_landmarker.task`) | AVFoundation + Apple Vision Hand Pose |
| **Folder Transfer** | `webkitdirectory` + Drag Tree + `fflate` ZIP | Recursive `fs` tree + safe relative paths | SAF `OpenDocumentTree` (`DocumentFile`) tree | `UIDocumentPickerViewController` + FileManager |
| **Identity & Storage** | IndexedDB + Web Crypto P-256 | `~/.kshare` PEM keys + `.kshare.part` / `.resume.json` | AndroidKeyStore P-256 + `SharedPreferences` + cache parts -> `Downloads/K-SHARE` | Keychain / Secure Enclave + SQLite |

## Platform Notes & Honest Limitations

- **Container Verification Scope**: Web (`npm run lint`, `npm test`, `vite build`) and Node Desktop Agent (`tsx` CLI + automated WebSocket LAN & Local TCP tests) were executed and verified in this Linux environment.
- **Android Hardware & Toolchain**: `/android` includes the complete Kotlin source, Gradle 8.11.1 wrapper (`gradlew`, `gradle-wrapper.jar`), and `hand_landmarker.task` asset, but JDK/Android SDK are not installed in this Linux container so Android compilation (`./gradlew assembleDebug` / `testDebugUnitTest`) and physical BLE/Wi-Fi Direct hardware tests remain unverified until built on an Android Studio / SDK 35 host.
- **Web Browser Sandbox**: Browsers cannot emit raw BLE advertisements or form Wi-Fi Direct groups natively; offline browser transfers use same-device `BroadcastChannel`, Serverless Direct P2P WebRTC token exchange, or a local Desktop `--coordinator` URL (`ws://<lan-ip>:3737/ws/kshare`).
- **iOS / macOS Swift Client**: Defined via `PROTOCOL_SPEC.md` using Apple `Network.framework`, `Vision`, `AVFoundation`, and `CryptoKit` (`P256`). Requires Xcode on macOS to implement and compile.
