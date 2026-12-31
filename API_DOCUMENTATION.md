# K-SHARE API & WebSocket Documentation

## 1. REST Endpoints (`server.ts`)

### `GET /api/health`
Returns server liveness, protocol version bounds, connected device count, and active room count.

### `GET /api/protocol/spec`
Returns machine-readable supported transports, default chunk size (`65536`), and cryptographic primitives.

### `POST /api/pairing/token`
Generates a short-lived (5-minute TTL) pairing token for QR code generation.
- **Request JSON**: `{ deviceId, deviceName, fingerprint, roomId }`
- **Response JSON**: `{ token, deviceId, deviceName, fingerprint, roomId, createdAt, expiresAt }`

### `GET /api/pairing/token/:token`
Validates a scanned QR pairing token and returns the host `deviceId` and `roomId`. Returns `404` if expired.

## 2. WebSocket Endpoint (`/ws/kshare`)

Accepts JSON `ProtocolEnvelope` frames up to `4 MiB` per message.
- On connect, clients send `device:register` with their `DeviceIdentityDescriptor`.
- Server broadcasts room peers via `device:list` (respecting `visibility !== 'hidden'`).
- All `transfer:*`, `pair:*`, `webrtc:signal`, and `clipboard:sync` frames are routed peer-to-peer in memory without server storage.
