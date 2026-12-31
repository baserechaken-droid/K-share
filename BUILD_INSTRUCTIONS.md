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

## 3. Android Reference App & Google Play Store Release (`/android`)

Requires Android Studio Ladybug+ / JDK 17 / Android SDK 35 and a Google Play Developer account:
1. Open the `/android` directory in Android Studio.
2. Allow Gradle Sync to download Jetpack Compose, CameraX, MediaPipe Tasks Vision, OkHttp, and Room dependencies.
3. Add MediaPipe `hand_landmarker.task` to `android/app/src/main/assets/`.
4. Test locally on a physical Android 8.0+ (API 26+) device (`./gradlew assembleDebug`).
5. Generate a signed App Bundle for Google Play Console via **Build → Generate Signed Bundle / APK → Android App Bundle** (`./gradlew bundleRelease`) and upload the `.aab` to your Google Play Console Internal Testing / Production track.

### Optional: Publishing the PWA to Google Play via Trusted Web Activity (TWA)
If you want the live web/PWA build in your Google Play Store Library, deploy the web server to a public HTTPS URL and wrap the manifest with Bubblewrap:
```bash
npx @bubblewrap/cli init --manifest https://<your-deployed-domain>/manifest.webmanifest
npx @bubblewrap/cli build
```
Then upload the generated `.aab` and Digital Asset Links (`/.well-known/assetlinks.json`) to Google Play Console.
