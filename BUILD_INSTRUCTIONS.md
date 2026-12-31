# K-SHARE Build & Deployment Instructions

## 1. Web Client & Signaling/Relay Server (Node.js 20+)

```bash
npm install
npm run dev      # Development server on http://localhost:3000
npm run lint     # TypeScript typecheck
npm run test     # Vitest automated suite
npm run build    # Production Vite bundle -> dist/
npm run start    # Production Express + WebSocket server
```

## 2. Cross-Platform Desktop Agent (Windows / macOS / Linux)

```bash
npx tsx desktop/kshare-agent.ts
```

Incoming files are written safely to `~/Downloads/K-SHARE` with path traversal confinement and SHA-256 integrity verification.

## 3. Android Reference App (`/android`)

Requires Android Studio Ladybug+ / JDK 17 / Android SDK 35:
1. Open the `/android` directory in Android Studio.
2. Allow Gradle Sync to download Jetpack Compose, CameraX, MediaPipe Tasks Vision, OkHttp, and Room dependencies.
3. Add MediaPipe `hand_landmarker.task` to `android/app/src/main/assets/`.
4. Build & install on a physical Android 8.0+ (API 26+) device (`./gradlew assembleDebug`). Physical devices are required to test CameraX gestures, BLE, and Wi-Fi Direct.
