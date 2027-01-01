# K-SHARE Roadmap

## Phase 1 (Completed & Audited in Current Workspace)
- Authoritative v1.0 wire protocol (`shared/protocol/kshareProtocol.ts`) with full header+payload canonical ECDSA P-256 signing, fingerprint-bound `deviceId` verification, path sanitization, and replay protection.
- Express + WebSocket signaling relay (`server.ts`) authenticating every device registration and forwarded frame.
- Browser / PWA client (`src/`) with WebRTC `RTCDataChannel`, serverless Offline Direct P2P token exchange, custom LAN Coordinator URL support, pipelined `256 KiB` chunks, IndexedDB resume recovery, strict SHA-256 completion gates, folder preservation, ZIP export, QR + SAS pairing, clipboard guard, Web Share Target, and MediaPipe `HandLandmarker` gesture control.
- Cross-platform Desktop Agent (`desktop/kshare-agent.ts`) with separated ECDSA/ECDH keys, E2EE AES-256-GCM streaming, recursive folder transfer, `.kshare.part`/`.resume.json` recovery, strict trust gating, embedded offline `--coordinator`, UDP LAN beacons, and framed Direct Local TCP transport.
- Complete Android Kotlin + Jetpack Compose reference codebase (`/android`) with KeyStore ECDSA/ECDH keys, IEEE P1363 DER codec, SAF file/folder pickers, OS Share Sheet dispatch, CameraX + MediaPipe `HandLandmarker` (`hand_landmarker.task` included), NSD/BLE/Wi-Fi Direct lifecycle management, Local TCP transport, and Gradle 8.11.1 wrapper.

## Phase 2 (External Build, Native Packaging & Hardware Validation)
- Compile and run Android instrumented/unit suites on Android SDK 35 and verify physical BLE + Wi-Fi Direct + CameraX gesture transfers across Android 13–15 devices.
- Native Swift / SwiftUI iOS & macOS client implementing `PROTOCOL_SPEC.md` over `Network.framework` (QUIC/TLS 1.3), `CryptoKit` (`P256`), and Apple `Vision`.
- Desktop tray / Explorer / Finder / Nautilus shell integrations wrapping `desktop/kshare-agent.ts`.
