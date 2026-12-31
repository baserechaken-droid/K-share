/**
 * K-SHARE Shared Protocol Specification (v1.0)
 * Platform-independent wire format & capability negotiation types
 * shared across Web, Node Desktop Agent, Android (Kotlin), iOS (Swift), and Linux/Windows/macOS.
 */

export const KSHARE_PROTOCOL_VERSION = '1.0.0' as const;
export const KSHARE_MIN_SUPPORTED_VERSION = '1.0.0' as const;
export const DEFAULT_CHUNK_SIZE_BYTES = 256 * 1024; // 256 KiB
export const MAX_CHUNK_SIZE_BYTES = 1024 * 1024; // 1 MiB
export const SESSION_TTL_MS = 1000 * 60 * 60 * 12; // 12 hours

export type DevicePlatform =
  | 'android'
  | 'ios'
  | 'ipados'
  | 'windows'
  | 'macos'
  | 'linux'
  | 'web';

export type TransportType =
  | 'wifi-p2p-direct'
  | 'local-wifi-quic'
  | 'local-wifi-tcp'
  | 'webrtc-datachannel'
  | 'websocket-relay'
  | 'ble-discovery';

export type DeviceCapability =
  | 'file-transfer'
  | 'folder-transfer'
  | 'chunk-resume'
  | 'webrtc-p2p'
  | 'ws-relay'
  | 'e2ee-aes-gcm'
  | 'gesture-mediapipe'
  | 'clipboard-sync'
  | 'broadcast-multi';

export type VisibilityMode = 'everyone' | 'trusted-only' | 'hidden';
export type AcceptanceMode = 'always-ask' | 'auto-trusted';

export interface DeviceIdentityDescriptor {
  deviceId: string;
  deviceName: string;
  platform: DevicePlatform;
  osVersion: string;
  protocolVersion: string;
  minProtocolVersion: string;
  publicKeySpki: string; // Base64 SPKI ECDSA P-256 or Ed25519
  ecdhPublicKeySpki: string; // Base64 SPKI ECDH P-256 for session key exchange
  fingerprint: string; // Hex SHA-256 of publicKeySpki
  capabilities: DeviceCapability[];
  transports: TransportType[];
  visibility: VisibilityMode;
  roomId: string;
  lastSeenAt: number;
}

export interface FileEntryManifest {
  fileId: string;
  name: string;
  relativePath: string; // Preserves folder hierarchy, e.g., "Project/src/main.kt"
  size: number;
  mimeType: string;
  sha256: string;
  chunkSize: number;
  totalChunks: number;
  lastModified: number;
}

export type TransferState =
  | 'awaiting-acceptance'
  | 'connecting'
  | 'transferring'
  | 'paused'
  | 'verifying'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | 'rejected';

export interface ProtocolEnvelope<T extends KShareMessageType = KShareMessageType, P = unknown> {
  protocolVersion: string;
  messageId: string;
  seq: number; // Monotonic sequence number for replay protection
  timestamp: number;
  senderDeviceId: string;
  targetDeviceId?: string;
  type: T;
  payload: P;
  signature?: string; // Base64 ECDSA signature over canonical payload
}

export type KShareMessageType =
  | 'device:register'
  | 'device:heartbeat'
  | 'device:list'
  | 'device:departed'
  | 'capability:negotiate'
  | 'capability:ack'
  | 'pair:request'
  | 'pair:challenge'
  | 'pair:confirm'
  | 'pair:reject'
  | 'webrtc:signal'
  | 'transfer:offer'
  | 'transfer:accept'
  | 'transfer:reject'
  | 'transfer:chunk'
  | 'transfer:ack'
  | 'transfer:resume-request'
  | 'transfer:resume-response'
  | 'transfer:pause'
  | 'transfer:cancel'
  | 'transfer:complete'
  | 'transfer:verified'
  | 'clipboard:sync'
  | 'broadcast:group-init'
  | 'error';

export interface CapabilityNegotiationPayload {
  supportedVersions: string[];
  preferredChunkSize: number;
  requestedCapabilities: DeviceCapability[];
  preferredTransport: TransportType;
}

export interface CapabilityAckPayload {
  negotiatedVersion: string;
  negotiatedChunkSize: number;
  agreedCapabilities: DeviceCapability[];
  selectedTransport: TransportType;
}

export interface PairRequestPayload {
  requester: DeviceIdentityDescriptor;
  pairingCode?: string;
  nonce: string;
}

export interface PairChallengePayload {
  responder: DeviceIdentityDescriptor;
  sasCode: string; // 6-digit Short Authentication String derived from ECDH + nonces
  nonce: string;
}

export interface PairConfirmPayload {
  deviceId: string;
  fingerprint: string;
  sasVerified: boolean;
  sessionExpiresAt: number;
}

export interface WebRtcSignalPayload {
  transferId?: string;
  kind: 'offer' | 'answer' | 'ice-candidate';
  sdp?: string;
  candidate?: unknown;
}

export interface TransferOfferPayload {
  transferId: string;
  broadcastGroupId?: string;
  senderName: string;
  senderFingerprint: string;
  files: FileEntryManifest[];
  totalBytes: number;
  isFolderBundle: boolean;
  folderName?: string;
  encryptedWithSessionKey: boolean;
  initiatedByGesture: boolean;
  expiresAt: number;
}

export interface TransferAcceptPayload {
  transferId: string;
  accepted: boolean;
  conflictPolicy: 'ask' | 'replace' | 'rename' | 'skip';
  preferredTransport: TransportType;
  resumeFromChunks?: Record<string, number[]>; // fileId -> already verified chunk indices
}

export interface TransferChunkPayload {
  transferId: string;
  fileId: string;
  chunkIndex: number;
  totalChunks: number;
  byteOffset: number;
  byteLength: number;
  chunkSha256: string;
  ivBase64?: string; // Present when E2EE AES-GCM encrypted
  dataBase64: string;
}

export interface TransferAckPayload {
  transferId: string;
  fileId: string;
  chunkIndex: number;
  status: 'ok' | 'checksum-mismatch' | 'storage-full';
}

export interface TransferResumeRequestPayload {
  transferId: string;
  fileId: string;
  receivedChunkIndices: number[];
}

export interface TransferResumeResponsePayload {
  transferId: string;
  fileId: string;
  missingChunkIndices: number[];
  canResume: boolean;
}

export interface TransferVerifiedPayload {
  transferId: string;
  fileId: string;
  verifiedSha256: string;
  integrityValid: boolean;
  bytesReceived: number;
}

export interface ClipboardSyncPayload {
  clipId: string;
  contentType: 'text/plain' | 'text/uri-list' | 'image/png';
  text?: string;
  imageBase64?: string;
  ivBase64?: string;
  encrypted: boolean;
  sensitiveAuthorized: boolean;
  expiresAt: number;
  createdAt: number;
}

export interface ProtocolErrorPayload {
  code:
    | 'UNSUPPORTED_VERSION'
    | 'AUTH_FAILED'
    | 'REPLAY_DETECTED'
    | 'DEVICE_NOT_TRUSTED'
    | 'TRANSFER_EXPIRED'
    | 'CHECKSUM_FAILED'
    | 'STORAGE_LOW'
    | 'RATE_LIMITED'
    | 'TARGET_OFFLINE';
  message: string;
  recoverable: boolean;
  transferId?: string;
}

/**
 * Negotiate compatible protocol version between two K-SHARE endpoints.
 * Ensures future clients remain backward-compatible with older supported versions.
 */
export function negotiateProtocolVersion(
  localVersion: string,
  localMinVersion: string,
  remoteVersion: string,
  remoteMinVersion: string
): { compatible: boolean; negotiatedVersion: string | null; reason?: string } {
  const parse = (v: string) => v.split('.').map((n) => parseInt(n, 10) || 0);
  const cmp = (a: number[], b: number[]) => {
    for (let i = 0; i < 3; i++) {
      if ((a[i] || 0) !== (b[i] || 0)) return (a[i] || 0) - (b[i] || 0);
    }
    return 0;
  };

  const lMax = parse(localVersion);
  const lMin = parse(localMinVersion);
  const rMax = parse(remoteVersion);
  const rMin = parse(remoteMinVersion);

  const highestCommon = cmp(lMax, rMax) <= 0 ? lMax : rMax;
  const lowestRequired = cmp(lMin, rMin) >= 0 ? lMin : rMin;

  if (cmp(highestCommon, lowestRequired) < 0) {
    return {
      compatible: false,
      negotiatedVersion: null,
      reason: `Incompatible protocol range: local [${localMinVersion}..${localVersion}] vs remote [${remoteMinVersion}..${remoteVersion}]`,
    };
  }

  return {
    compatible: true,
    negotiatedVersion: highestCommon.join('.'),
  };
}

/**
 * Replay protection window validator using monotonic sequence numbers and timestamp drift bounds.
 */
export class ReplayProtectionWindow {
  private lastSeqByDevice = new Map<string, number>();
  private seenMessageIds = new Set<string>();
  private readonly maxSkewMs: number;

  constructor(maxSkewMs = 5 * 60 * 1000) {
    this.maxSkewMs = maxSkewMs;
  }

  validate(
    envelope: Pick<ProtocolEnvelope, 'senderDeviceId' | 'messageId' | 'seq' | 'timestamp'>,
    now = Date.now(),
    sessionScopeKey?: string
  ): {
    valid: boolean;
    reason?: string;
  } {
    if (Math.abs(now - envelope.timestamp) > this.maxSkewMs) {
      return { valid: false, reason: 'Timestamp outside acceptable clock skew window' };
    }
    if (this.seenMessageIds.has(envelope.messageId)) {
      return { valid: false, reason: 'Duplicate messageId detected' };
    }
    const seqKey = sessionScopeKey ? `${envelope.senderDeviceId}:${sessionScopeKey}` : envelope.senderDeviceId;
    const prevSeq = this.lastSeqByDevice.get(seqKey) ?? -1;
    if (envelope.seq <= prevSeq) {
      return { valid: false, reason: `Non-monotonic sequence number (${envelope.seq} <= ${prevSeq})` };
    }
    this.lastSeqByDevice.set(seqKey, envelope.seq);
    this.seenMessageIds.add(envelope.messageId);
    if (this.seenMessageIds.size > 5000) {
      const oldest = this.seenMessageIds.values().next().value;
      if (oldest) this.seenMessageIds.delete(oldest);
    }
    return { valid: true };
  }

  clearScope(senderDeviceId: string, sessionScopeKey: string): void {
    this.lastSeqByDevice.delete(`${senderDeviceId}:${sessionScopeKey}`);
  }
}
