# Security Summary

Following an audit of the K-SHARE protocol, server coordinator, Web client, Desktop agent, and Android reference codebase, several cryptographic, trust-boundary, and integrity flaws were resolved:

- **Full Canonical Message Authentication**: Replaced metadata-only signatures with `canonicalJsonStringify(buildCanonicalSigningObject(envelope))`, binding ECDSA P-256 IEEE P1363 signatures across both header fields and complete `payload` objects (`src/lib/transferEngine.ts`, `server.ts`, `desktop/kshare-agent.ts`, `android/.../KShareProtocol.kt`).
- **Separated ECDSA & ECDH Identities with Fingerprint Binding**: Separated Desktop ECDSA signing keys from ECDH key-exchange keys and persisted both in `stateDir` (`~/.kshare`). Implemented Android ECDH P-256 key generation using hardware `AndroidKeyStore` `PURPOSE_AGREE_KEY` on API 31+ with KeyStore AES-GCM key wrapping on API 26–30, alongside ASN.1 DER ↔ IEEE P1363 conversion (`EccSignatureCodec`). Enforced `isValidDeviceIdForFingerprint()` across server and clients.
- **Zero-Trust Signaling & Peer Verification**: Added ECDSA + descriptor verification in `server.ts`, Web `transferEngine.ts` (including WebRTC DataChannel and `BroadcastChannel`), Desktop agent, and Android coordinator, plus strict `envelope.senderDeviceId === registeredDeviceId` session binding on signaling servers.
- **Untrusted Transfer Consent Gating**: Eliminated automatic acceptance of untrusted incoming `transfer:offer` messages on Desktop (`desktop/kshare-agent.ts`) and Android (`AdaptiveTransferEngine.kt`). Headless untrusted offers without explicit approval or an authenticated `autoAccept` trust rule are actively rejected.
- **Strict SHA-256 Completion Gate & Path Confinement**: Required a valid 64-character hex digest (rejecting the `'streaming'` sentinel), full chunk coverage, and exact byte length before marking transfers complete on Web or promoting `.kshare.part` files on Desktop/Android. Sanitized all folder `relativePath` segments via `sanitizeRelativePath()` plus canonical root-directory confinement checks.

## PoC Verification

All checks were executed directly against the workspace codebase via `npm run lint`, `npm test` (`tests/kshare.test.ts`, 13/13 passing), `npm run build`, and live Node execution:

1. **Web Crypto ↔ Node Cross-Platform Cryptographic & Tamper Proof**: Verified bidirectional ECDSA P1363 signature generation/verification and ECDH P-256 → AES-256-GCM encryption/decryption between browser Web Crypto helpers and `desktop/kshare-agent.ts`; confirmed payload mutation invalidates signatures immediately.
2. **Coordinator Spoofing Block**: Connected raw WebSocket client to a live `KShareDesktopAgent` LAN coordinator sending a spoofed `ks-spoofed000000` registration with invalid signature -> verified `INVALID_SIGNATURE` protocol error rejection.
3. **Untrusted Transfer Rejection**: Dispatched an offer to an unattended headless `KShareDesktopAgent` without approval callback or prior trust -> verified `transfer:reject` response (`rejectedCount === 1`).
4. **Corrupted Digest Non-Promotion**: Streamed a valid chunk followed by `transfer:complete` carrying a mismatched SHA-256 (`'f'.repeat(64)`) -> confirmed `onFileVerified` did not fire, `tampered.bin` was NOT created in `receiveDir`, and `.kshare.part` remained unpromoted.
5. **Approved Offline E2EE Folder & Direct TCP Transfers**: Verified approved E2EE folder transfer (`ProjectBundle/nested/spec.txt`) over offline LAN coordinator and direct framed TCP transfer (`startLocalTcpServer` + `connectTcpPeer` with zero WebSocket) both completed with matching SHA-256 digests and intact directory hierarchy.
