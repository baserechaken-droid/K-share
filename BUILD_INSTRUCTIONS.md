# K-SHARE Build & Deployment Instructions

## 1. Web Client & Signaling/Relay Server (Node.js 20+)

```bash
npm install
npm run dev      # Development server on http://localhost:3000
npm run lint     # TypeScript check (tsc --noEmit)
npm run test     # Vitest automated suite (13 tests)
npm run build    # Production Vite + PWA bundle -> dist/
npm run start    # Production Express + WebSocket server
```

## 2. Cross-Platform Desktop Agent (Windows / macOS / Linux)

Connect to a local or remote coordinator:
```bash
npx tsx desktop/kshare-agent.ts --url ws://127.0.0.1:3000/ws/kshare --room kshare-local-mesh
```

Run offline with an embedded LAN coordinator + UDP LAN beacon discovery (`41234`) + framed Direct Local TCP:
```bash
npx tsx desktop/kshare-agent.ts --coordinator --port 3737 --room studio-lan --dir ~/Downloads/K-SHARE
```

Incoming files stage to `.kshare.part` with `.resume.json` metadata and promote atomically to `--dir` (`~/Downloads/K-SHARE` by default) only after whole-file SHA-256 verification succeeds. Persisted ECDSA/ECDH identities and trusted peer records are stored under `~/.kshare` (`0600`).

## 3. Android Native App (`/android`)

Prerequisites: Android Studio Ladybug+ / JDK 17 / Android SDK 35 (`compileSdk = 35`, `minSdk = 26`).
Both the Gradle 8.11.1 wrapper (`gradlew`, `gradlew.bat`, `gradle/wrapper/gradle-wrapper.jar`) and MediaPipe asset (`app/src/main/assets/hand_landmarker.task`) are already included in `/android`.

```bash
cd android
./gradlew testDebugUnitTest   # Run JVM unit tests (Protocol, DER<->P1363 codec, SAS, Sanitization, Gesture)
./gradlew assembleDebug       # Build debug APK
./gradlew bundleRelease       # Build signed .aab for Google Play Console
```

Note: This workspace Linux container does not include JDK 17 or Android SDK 35, so Android Gradle commands must be executed on a local workstation or CI runner with Android SDK installed.

### Publishing the PWA to Google Play (TWA)
Deploy the Web build over HTTPS and wrap `manifest.webmanifest` via Bubblewrap:
```bash
npx @bubblewrap/cli init --manifest https://<your-deployed-domain>/manifest.webmanifest
npx @bubblewrap/cli build
```
