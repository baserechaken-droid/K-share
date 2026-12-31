# K-SHARE Wire Protocol Specification (v1.0.0)

Reference implementation: `shared/protocol/kshareProtocol.ts` and `android/app/src/main/java/com/kshare/app/protocol/KShareProtocol.kt`.

## 1. Envelope Format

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
  "signature": "base64-ecdsa-p256-signature"
}
```

## 2. Version & Capability Negotiation

- Both endpoints advertise `protocolVersion` and `minProtocolVersion`.
- `negotiateProtocolVersion()` selects `min(localMax, remoteMax)` provided it is `>= max(localMin, remoteMin)`.
- Incompatible peers receive `UNSUPPORTED_VERSION` and disconnect cleanly.
- Peers negotiate chunk size (`64 KiB` default, `512 KiB` max) and active transport (`webrtc-datachannel`, `wifi-p2p-direct`, `local-wifi-quic`, `local-wifi-tcp`, `websocket-relay`).

## 3. Message Types

| Message Type | Purpose |
| :--- | :--- |
| `device:register` / `device:heartbeat` / `device:list` | Peer registration, liveness, and visibility-filtered discovery |
| `capability:negotiate` / `capability:ack` | Version, chunk size, and transport agreement |
| `pair:request` / `pair:challenge` / `pair:confirm` / `pair:reject` | ECDH + nonce 6-digit SAS pairing handshake |
| `webrtc:signal` | SDP offer/answer & ICE candidate exchange |
| `transfer:offer` / `transfer:accept` / `transfer:reject` | File/folder manifest offer, conflict policy, and resume chunk map |
| `transfer:chunk` / `transfer:ack` | Base64 chunk with per-chunk SHA-256 & optional AES-GCM IV |
| `transfer:pause` / `transfer:cancel` / `transfer:complete` / `transfer:verified` | Flow control and final whole-file SHA-256 confirmation |
| `clipboard:sync` | E2EE clipboard payload with expiry & sensitive-guard metadata |
| `error` | Structured protocol error codes (`REPLAY_DETECTED`, `RATE_LIMITED`, etc.) |
