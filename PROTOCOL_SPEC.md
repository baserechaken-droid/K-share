# K-SHARE Wire Protocol Specification (v1.0.0)

Authoritative implementations:
- TypeScript / Node: `shared/protocol/kshareProtocol.ts`
- Android Kotlin: `android/app/src/main/java/com/kshare/app/protocol/KShareProtocol.kt`

## 1. Envelope Format & Canonical Signing

Every control and data message uses a versioned JSON envelope:

```json
{
  "protocolVersion": "1.0.0",
  "messageId": "uuid-v4",
  "seq": 42,
  "timestamp": 1735660000000,
  "senderDeviceId": "ks-a1b2c3d4e5f6",
  "targetDeviceId": "ks-998877665544",
  "type": "transfer:offer",
  "payload": {},
  "signature": "base64-ieee-p1363-ecdsa-p256-signature"
}
```

- **Canonical Signing Object**: `buildCanonicalSigningObject()` serializes sorted object keys (omitting `signature` and `undefined` fields) over `{ protocolVersion, messageId, seq, timestamp, senderDeviceId, targetDeviceId?, type, payload }`. Both header metadata and payload are cryptographically bound.
- **Signature Encoding**: Raw 64-byte IEEE P1363 (`r || s`) ECDSA P-256 over SHA-256, Base64-encoded. Web Crypto emits P1363 natively; Node.js uses `dsaEncoding: 'ieee-p1363'`; Android converts JCA ASN.1 DER ↔ P1363 via `EccSignatureCodec`.
- **ECDH Session Encryption**: Raw 32-byte ECDH P-256 shared secret mapped directly to AES-256-GCM with random 12-byte IV (`ivBase64`) and 16-byte authentication tag appended to ciphertext (`ciphertext || tag16`).

## 2. Version, Identity & Chunk Negotiation

- Both endpoints advertise `protocolVersion` and `minProtocolVersion`.
- `negotiateProtocolVersion()` selects `min(localMax, remoteMax)` provided it is `>= max(localMin, remoteMin)`.
- `deviceId` binds cryptographically to SHA-256(`publicKeySpki`):
  - Web/Primary: `ks-<12hex>` (or `ks-<12hex>-<tab>` for multi-tab testing)
  - Desktop: `ks-desk-<12hex>` (or `10hex`)
  - Android: `ks-and-<12hex>` (or `10hex`)
- Chunk sizes: `DEFAULT_CHUNK_SIZE_BYTES = 262144` (256 KiB), `MAX_CHUNK_SIZE_BYTES = 1048576` (1 MiB).
- Relative paths are normalized with `sanitizeRelativePath()` before folder creation or storage.

## 3. Message Types

| Message Type | Purpose |
| :--- | :--- |
| `device:register` / `device:heartbeat` / `device:list` / `device:departed` | Peer registration, liveness, and visibility-filtered room directory |
| `capability:negotiate` / `capability:ack` | Version, chunk size, and transport agreement |
| `pair:request` / `pair:challenge` / `pair:confirm` / `pair:reject` | Mutual 6-digit SAS pairing (`SHA-256(sortedFps \| sortedNonces)`) |
| `webrtc:signal` | SDP offer/answer & ICE candidate exchange |
| `transfer:offer` / `transfer:accept` / `transfer:reject` | File/folder manifest offer, conflict policy, and `resumeFromChunks` map |
| `transfer:chunk` / `transfer:ack` | Base64 chunk (`byteLength`), per-chunk `chunkSha256`, optional `ivBase64`, ACK (`ok`, `checksum-mismatch`, `decrypt-error`, `storage-full`) |
| `transfer:resume-request` / `transfer:resume-response` | Recovery of interrupted partial transfers |
| `transfer:pause` / `transfer:cancel` / `transfer:complete` (`fileDigests`) / `transfer:verified` | Flow control and final whole-file SHA-256 confirmation |
| `clipboard:sync` | E2EE clipboard payload with expiry & sensitive-guard metadata |
| `error` | Structured error codes (`AUTH_FAILED`, `REPLAY_DETECTED`, `RATE_LIMITED`, etc.) |
