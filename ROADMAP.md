# K-SHARE Roadmap

## Phase 1 (Implemented in Current Workspace)
- Versioned K-SHARE v1.0 wire protocol (`shared/protocol/kshareProtocol.ts`).
- Full-stack Express + WebSocket discovery & encrypted relay (`server.ts`).
- Browser client with WebRTC DataChannel, 64 KiB streaming chunks, SHA-256 verification, IndexedDB chunk resume, folder preservation, ZIP export, QR + SAS pairing, universal clipboard guard, and local MediaPipe `HandLandmarker` gesture control.
- Android Kotlin + Jetpack Compose reference codebase (`/android`) and Node.js desktop agent (`/desktop/kshare-agent.ts`).

## Phase 2 (Native Desktop & Mobile Packaging)
- Native Swift / SwiftUI iOS & macOS client implementing `PROTOCOL_SPEC.md` over `Network.framework` (QUIC/TLS 1.3) and Apple `Vision` hand pose.
- Tauri/Electron wrapper around `/desktop/kshare-agent.ts` for Windows Explorer, macOS Finder, and GNOME/KDE file manager context-menu extensions + system tray.
- Hardware physical device lab validation across Android 13–15 BLE/Wi-Fi Direct chipsets.
