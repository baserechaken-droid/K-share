# K-SHARE API & WebSocket Documentation

## 1. REST Endpoints (`server.ts`)

### `GET /api/health`
Returns server liveness, protocol version bounds, connected device count, active room count, and `appUrl`.

### `GET /api/protocol/spec`
Returns machine-readable supported transports, default chunk size (`262144` bytes / 256 KiB), and cryptographic primitives (`ECDSA-P256`, `ECDH-P256`, `AES-256-GCM`, `SHA-256`, `monotonic-seq-and-skew-window`).

### `POST /api/pairing/token`
Generates a short-lived (5-minute TTL) pairing token for QR code generation.
- **Request JSON**: `{ deviceId, deviceName, fingerprint, roomId }`
- **Response JSON**: `{ token, deviceId, deviceName, fingerprint, roomId, createdAt, expiresAt }`

### `GET /api/pairing/token/:token`
Validates a scanned QR pairing token and returns `{ deviceId, deviceName, fingerprint, roomId, createdAt, expiresAt }`. Returns `404` if missing or expired.

### `POST /share-target`
Accepts Web Share Target multi-file/link submissions (cached by the Service Worker) and redirects (`303`) to `/?shared=1`.

## 2. WebSocket Coordinator (`/ws/kshare`)

Available both in `server.ts` (`/ws/kshare`) and in the offline Desktop LAN coordinator (`desktop/kshare-agent.ts --coordinator`).
- Accepts signed JSON `ProtocolEnvelope` frames up to `4 MiB` per message.
- On connect, clients send signed `device:register` with a fingerprint-bound `DeviceIdentityDescriptor` (`deviceId` verified against `SHA-256(publicKeySpki)`).
- Every subsequent frame must pass `ReplayProtectionWindow`, `senderDeviceId === registeredDeviceId`, and ECDSA P-256 IEEE P1363 verification over `buildCanonicalSigningObject(envelope)`.
- Coordinator broadcasts room peers via `device:list` (`{ devices }`) and `device:departed` (`{ deviceId }`), routing all `transfer:*`, `pair:*`, `webrtc:signal`, and `clipboard:sync` frames in memory with zero disk storage.
