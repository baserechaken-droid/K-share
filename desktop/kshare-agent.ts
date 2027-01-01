/**
 * K-SHARE Cross-Platform Desktop Agent (Windows / macOS / Linux)
 * - Separate persisted ECDSA P-256 signing identity & ECDH P-256 key-exchange identity
 * - Protocol v1.1 HKDF-SHA256 session subkeys (AES-256-GCM + HMAC-SHA256) with v1.0 fallback
 * - Signed coordinator frames (coordinator:welcome, device:list, device:departed, capability:ack, error)
 * - Signed UDP LAN Broadcast + Multicast discovery (port 41234) with TTL stale-peer eviction
 * - Automatic direct Local TCP negotiation ([uint32BE len][JSON]) for zero-internet transfers
 * - 6-step transfer:verified completion handshake with automatic corrupt/missing-chunk retry
 * - Native OS clipboard bridge (execFile, no shell injection) with TTL history & sensitivity filter
 * - Optional lightweight loopback GUI (--gui) hosted on 127.0.0.1 with Bearer token protection
 *
 * Usage:
 *   npx tsx desktop/kshare-agent.ts --url ws://127.0.0.1:3000/ws/kshare --room kshare-local-mesh
 *   npx tsx desktop/kshare-agent.ts --coordinator --port 3737 --room studio-lan --gui
 */

import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { WebSocket, WebSocketServer } from 'ws';
import {
  buildCanonicalBeaconObject,
  buildCanonicalSigningObject,
  buildChunkAadString,
  buildClipboardAadString,
  buildHkdfSessionInfoString,
  canonicalJsonStringify,
  DEFAULT_CHUNK_SIZE_BYTES,
  isValidDeviceIdForFingerprint,
  KSHARE_MIN_SUPPORTED_VERSION,
  KSHARE_PROTOCOL_VERSION,
  negotiateProtocolVersion,
  ReplayProtectionWindow,
  sanitizeRelativePath,
  selectKeyAgreementScheme,
  UDP_DISCOVERY_PORT,
  UDP_MULTICAST_GROUP,
  type AcceptanceMode,
  type CapabilityAckPayload,
  type CapabilityNegotiationPayload,
  type ClipboardSyncPayload,
  type CoordinatorWelcomePayload,
  type DeviceIdentityDescriptor,
  type DevicePlatform,
  type FileEntryManifest,
  type IdentityRotatePayload,
  type KeyAgreementScheme,
  type LanDiscoveryBeacon,
  type PairChallengePayload,
  type PairConfirmPayload,
  type PairRequestPayload,
  type ProtocolEnvelope,
  type TransferAcceptPayload,
  type TransferAckPayload,
  type TransferChunkPayload,
  type TransferCompletePayload,
  type TransferOfferPayload,
  type TransferResumeRequestPayload,
  type TransferState,
  type TransferVerifiedPayload,
  type TransportType,
  type TrustRevokePayload,
  type VisibilityMode,
} from '../shared/protocol/kshareProtocol.ts';

const PEER_STALE_TTL_MS = 12_000;

export interface DesktopTrustedDevice {
  deviceId: string;
  deviceName: string;
  platform: DevicePlatform;
  fingerprint: string;
  publicKeySpki: string;
  ecdhPublicKeySpki: string;
  pairedAt: number;
  autoAccept: boolean;
  revoked: boolean;
}

export interface DesktopClipboardEntry {
  clipId: string;
  contentType: 'text/plain' | 'text/uri-list' | 'image/png';
  text?: string;
  imageBase64?: string;
  senderDeviceId: string;
  senderDeviceName: string;
  direction: 'local' | 'remote';
  createdAt: number;
  expiresAt: number;
}

export interface DesktopTransferSnapshot {
  transferId: string;
  direction: 'send' | 'receive';
  peerDeviceId: string;
  peerDeviceName: string;
  files: FileEntryManifest[];
  totalBytes: number;
  transferredBytes: number;
  state: TransferState;
  transport: TransportType;
  encrypted: boolean;
  verifiedSha256: boolean;
  createdAt: number;
  updatedAt: number;
  errorMessage?: string;
}

export interface DesktopSettingsSnapshot {
  deviceName: string;
  roomId: string;
  visibility: VisibilityMode;
  acceptanceMode: AcceptanceMode;
  receiveDir: string;
  clipboardSyncEnabled: boolean;
  autoDeleteClipboardMinutes: number;
  chunkSizeBytes: number;
  encryptByDefault: boolean;
}

export interface DesktopIncomingOfferEvent {
  senderDeviceId: string;
  senderName: string;
  isTrusted: boolean;
  offer: TransferOfferPayload;
  conflictingFiles: string[];
  accept: (conflictPolicy?: 'replace' | 'rename' | 'skip') => void;
  reject: (reason?: string) => void;
}

export interface DesktopPairingPromptEvent {
  peer: DeviceIdentityDescriptor;
  sasCode: string;
  confirm: (matched: boolean) => void;
}

export interface DesktopVerifiedFileEvent {
  transferId: string;
  fileId: string;
  path: string;
  relativePath: string;
  bytesReceived: number;
  sha256: string;
}

export interface DesktopDerivedSessionKeys {
  encryptionKey: Buffer;
  authKey: Buffer;
}

interface PersistedDesktopKeys {
  deviceId: string;
  fingerprint: string;
  signingPublicKeySpki: string;
  signingPrivateKeyPem: string;
  ecdhPublicKeySpki: string;
  ecdhPrivateKeyPem: string;
  createdAt: number;
  keyEpoch: number;
}

interface ResumeManifestFile {
  transferId: string;
  fileId: string;
  relativePath: string;
  finalPath: string;
  partPath: string;
  expectedSize: number;
  expectedSha256: string;
  chunkSize: number;
  totalChunks: number;
  receivedChunks: number[];
}

interface IncomingFileTracker {
  transferId: string;
  fileId: string;
  senderDeviceId: string;
  relativePath: string;
  finalPath: string;
  partPath: string;
  resumeMetaPath: string;
  expectedSize: number;
  expectedSha256: string;
  chunkSize: number;
  totalChunks: number;
  encrypted: boolean;
  keyScheme: KeyAgreementScheme;
  sessionId?: string;
  sessionSaltBase64?: string;
  receivedChunks: Set<number>;
  aesKey: Buffer | null;
  hkdfKeys: DesktopDerivedSessionKeys | null;
}

interface OutgoingSendContext {
  targetId: string;
  offer: TransferOfferPayload;
  keyScheme: KeyAgreementScheme;
  sessionId: string;
  sessionSaltBase64: string;
  nonceCounter: number;
  aesKey: Buffer | null;
  hkdfKeys: DesktopDerivedSessionKeys | null;
  fileDigests: Record<string, string>;
  verifiedFiles: Map<string, TransferVerifiedPayload>;
  retryAttempted: boolean;
}

export function detectDesktopPlatform(): DevicePlatform {
  switch (process.platform) {
    case 'win32':
      return 'windows';
    case 'darwin':
      return 'macos';
    default:
      return 'linux';
  }
}

export function getLocalLanAddresses(): string[] {
  const result: string[] = [];
  const ifaces = os.networkInterfaces();
  for (const entries of Object.values(ifaces)) {
    if (!entries) continue;
    for (const info of entries) {
      if (info.family === 'IPv4' && !info.internal) {
        result.push(info.address);
      }
    }
  }
  return result.length > 0 ? result : ['127.0.0.1'];
}

export function sha256HexBuffer(data: Buffer | string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function inspectDesktopClipboardSensitivity(text: string): { isSensitive: boolean; reasons: string[] } {
  const reasons: string[] = [];
  const trimmed = text.trim();
  if (/^\d{6,8}$/.test(trimmed)) reasons.push('Possible one-time verification code (6-8 digits)');
  if (/(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})/.test(trimmed)) {
    reasons.push('Detected API key or access token pattern');
  }
  if (/-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/.test(trimmed)) {
    reasons.push('Detected private cryptographic key block');
  }
  if (/(password|passwd|secret|bearer|token)\s*[:=]\s*\S{4,}/i.test(trimmed)) {
    reasons.push('Detected credential assignment key-value');
  }
  return { isSensitive: reasons.length > 0, reasons };
}

export function deriveDesktopSasCode(
  localFingerprint: string,
  remoteFingerprint: string,
  nonceA: string,
  nonceB: string
): string {
  const orderedFingerprints = [localFingerprint, remoteFingerprint].sort().join(':');
  const orderedNonces = [nonceA, nonceB].sort().join(':');
  const hex = sha256HexBuffer(`${orderedFingerprints}|${orderedNonces}`);
  const numeric = parseInt(hex.slice(0, 8), 16) % 1_000_000;
  return numeric.toString().padStart(6, '0');
}

export function verifyDesktopDescriptorIdentity(desc: DeviceIdentityDescriptor): boolean {
  try {
    if (!desc.deviceId || !desc.publicKeySpki || !desc.ecdhPublicKeySpki || !desc.fingerprint) {
      return false;
    }
    const spkiDer = Buffer.from(desc.publicKeySpki, 'base64');
    const actualFp = sha256HexBuffer(spkiDer);
    if (actualFp.toLowerCase() !== desc.fingerprint.toLowerCase()) {
      return false;
    }
    return isValidDeviceIdForFingerprint(desc.deviceId, actualFp);
  } catch {
    return false;
  }
}

export function signCanonicalJson(payload: unknown, signingPrivateKey: crypto.KeyObject): string {
  const canonical = canonicalJsonStringify(payload);
  return crypto
    .sign('sha256', Buffer.from(canonical, 'utf8'), {
      key: signingPrivateKey,
      dsaEncoding: 'ieee-p1363',
    })
    .toString('base64');
}

export function verifyCanonicalJsonSignature(
  payload: unknown,
  signatureBase64: string,
  publicKeySpkiBase64: string
): boolean {
  try {
    if (!signatureBase64 || !publicKeySpkiBase64) return false;
    const pubKey = crypto.createPublicKey({
      key: Buffer.from(publicKeySpkiBase64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    const canonical = canonicalJsonStringify(payload);
    return crypto.verify(
      'sha256',
      Buffer.from(canonical, 'utf8'),
      { key: pubKey, dsaEncoding: 'ieee-p1363' },
      Buffer.from(signatureBase64, 'base64')
    );
  } catch {
    return false;
  }
}

export function signDesktopEnvelope(
  envelope: ProtocolEnvelope,
  signingPrivateKey: crypto.KeyObject
): string {
  return signCanonicalJson(buildCanonicalSigningObject(envelope), signingPrivateKey);
}

export function verifyDesktopEnvelopeSignature(
  envelope: ProtocolEnvelope,
  publicKeySpkiBase64: string
): boolean {
  if (!envelope.signature) return false;
  return verifyCanonicalJsonSignature(
    buildCanonicalSigningObject(envelope),
    envelope.signature,
    publicKeySpkiBase64
  );
}

export function deriveDesktopSharedAesKey(
  localEcdhPrivateKey: crypto.KeyObject,
  remoteEcdhPublicSpkiBase64: string
): Buffer {
  const remotePub = crypto.createPublicKey({
    key: Buffer.from(remoteEcdhPublicSpkiBase64, 'base64'),
    format: 'der',
    type: 'spki',
  });
  return crypto.diffieHellman({
    privateKey: localEcdhPrivateKey,
    publicKey: remotePub,
  });
}

export function deriveDesktopHkdfSessionKeys(
  localEcdhPrivateKey: crypto.KeyObject,
  remoteEcdhPublicSpkiBase64: string,
  params: {
    sessionId: string;
    saltBase64: string;
    localDeviceId: string;
    remoteDeviceId: string;
  }
): DesktopDerivedSessionKeys {
  const rawSecret = deriveDesktopSharedAesKey(localEcdhPrivateKey, remoteEcdhPublicSpkiBase64);
  const salt = Buffer.from(params.saltBase64, 'base64');
  const encInfo = Buffer.from(
    buildHkdfSessionInfoString(params.sessionId, params.localDeviceId, params.remoteDeviceId, 'enc-aes-256-gcm'),
    'utf8'
  );
  const authInfo = Buffer.from(
    buildHkdfSessionInfoString(params.sessionId, params.localDeviceId, params.remoteDeviceId, 'auth-hmac-sha256'),
    'utf8'
  );
  return {
    encryptionKey: Buffer.from(crypto.hkdfSync('sha256', rawSecret, salt, encInfo, 32)),
    authKey: Buffer.from(crypto.hkdfSync('sha256', rawSecret, salt, authInfo, 32)),
  };
}

export function generateDesktopSessionIv(nonceCounter?: number): Buffer {
  if (typeof nonceCounter === 'number' && Number.isFinite(nonceCounter)) {
    const iv = Buffer.alloc(12);
    iv.writeUInt32BE(nonceCounter >>> 0, 0);
    crypto.randomBytes(8).copy(iv, 4);
    return iv;
  }
  return crypto.randomBytes(12);
}

export function encryptDesktopAesGcm(
  aesKeyBytes: Buffer,
  plaintext: Buffer,
  options?: { aadBytes?: Buffer; nonceCounter?: number; ivOverride?: Buffer }
): { ivBase64: string; ciphertextBase64: string } {
  const iv = options?.ivOverride || generateDesktopSessionIv(options?.nonceCounter);
  const cipher = crypto.createCipheriv('aes-256-gcm', aesKeyBytes, iv);
  if (options?.aadBytes) {
    cipher.setAAD(options.aadBytes);
  }
  const enc = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ivBase64: iv.toString('base64'),
    ciphertextBase64: Buffer.concat([enc, tag]).toString('base64'),
  };
}

export function decryptDesktopAesGcm(
  aesKeyBytes: Buffer,
  ivBase64: string,
  ciphertextWithTagBase64: string,
  options?: { aadBytes?: Buffer }
): Buffer {
  const iv = Buffer.from(ivBase64, 'base64');
  const combined = Buffer.from(ciphertextWithTagBase64, 'base64');
  if (combined.length < 16) {
    throw new Error('Ciphertext shorter than 16-byte GCM authentication tag');
  }
  const ciphertext = combined.subarray(0, combined.length - 16);
  const authTag = combined.subarray(combined.length - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', aesKeyBytes, iv);
  if (options?.aadBytes) {
    decipher.setAAD(options.aadBytes);
  }
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export function computeDesktopHmacBase64(authKey: Buffer, data: Buffer): string {
  return crypto.createHmac('sha256', authKey).update(data).digest('base64');
}

export function verifyDesktopHmacBase64(authKey: Buffer, data: Buffer, tagBase64: string): boolean {
  try {
    const expected = crypto.createHmac('sha256', authKey).update(data).digest();
    const provided = Buffer.from(tagBase64, 'base64');
    if (expected.length !== provided.length) return false;
    return crypto.timingSafeEqual(expected, provided);
  } catch {
    return false;
  }
}

function runExecFile(cmd: string, args: string[], input?: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = execFile(cmd, args, { maxBuffer: 4 * 1024 * 1024, timeout: 4000 }, (err, stdout) => {
      if (err) reject(err);
      else resolve(stdout);
    });
    if (typeof input === 'string' && child.stdin) {
      child.stdin.write(input);
      child.stdin.end();
    }
  });
}

export async function getSystemClipboardText(): Promise<string | null> {
  try {
    if (process.platform === 'darwin') {
      return await runExecFile('pbpaste', []);
    }
    if (process.platform === 'win32') {
      return await runExecFile('powershell.exe', ['-NoProfile', '-Command', 'Get-Clipboard -Raw']);
    }
    for (const [cmd, args] of [
      ['wl-paste', ['--no-newline']],
      ['xclip', ['-selection', 'clipboard', '-o']],
      ['xsel', ['--clipboard', '--output']],
    ] as Array<[string, string[]]>) {
      try {
        return await runExecFile(cmd, args);
      } catch {
        // Try next clipboard binary
      }
    }
  } catch {
    // Headless environment without clipboard service
  }
  return null;
}

export async function setSystemClipboardText(text: string): Promise<boolean> {
  try {
    if (process.platform === 'darwin') {
      await runExecFile('pbcopy', [], text);
      return true;
    }
    if (process.platform === 'win32') {
      await runExecFile('powershell.exe', [
        '-NoProfile',
        '-Command',
        '[Console]::In.ReadToEnd() | Set-Clipboard',
      ], text);
      return true;
    }
    for (const [cmd, args] of [
      ['wl-copy', []],
      ['xclip', ['-selection', 'clipboard']],
      ['xsel', ['--clipboard', '--input']],
    ] as Array<[string, string[]]>) {
      try {
        await runExecFile(cmd, args, text);
        return true;
      } catch {
        // Try next binary
      }
    }
  } catch {
    // Headless environment
  }
  return false;
}

export function getUniqueDestPath(desiredPath: string): string {
  if (!fs.existsSync(desiredPath)) return desiredPath;
  const parsed = path.parse(desiredPath);
  let counter = 1;
  while (counter < 10000) {
    const candidate = path.join(parsed.dir, `${parsed.name} (${counter})${parsed.ext}`);
    if (!fs.existsSync(candidate)) return candidate;
    counter += 1;
  }
  return path.join(parsed.dir, `${parsed.name}-${Date.now()}${parsed.ext}`);
}

export function hasSufficientDesktopDiskSpace(
  targetDir: string,
  requiredBytes: number,
  safetyMarginBytes = 16 * 1024 * 1024
): boolean {
  if (requiredBytes < 0 || safetyMarginBytes < 0) return false;
  try {
    const stats = fs.statfsSync(targetDir);
    const available = stats.bavail * stats.bsize;
    return available >= requiredBytes + safetyMarginBytes;
  } catch {
    // Environments or virtual filesystems without statfs support proceed gracefully.
    return true;
  }
}

export class KShareDesktopAgent {
  private ws: WebSocket | null = null;
  private localCoordinatorHttp: http.Server | null = null;
  private localCoordinatorWss: WebSocketServer | null = null;
  private tcpServer: net.Server | null = null;
  private localTcpPort = 0;
  private coordinatorWsUrl?: string;
  private tcpPeers = new Map<string, net.Socket>();
  private udpSocket: dgram.Socket | null = null;
  private udpBeaconTimer: NodeJS.Timeout | null = null;
  private stalePeerTimer: NodeJS.Timeout | null = null;

  private seq = Date.now() * 100;
  private readonly stateDir: string;
  private receiveDir: string;
  private keys: PersistedDesktopKeys;
  private signingPrivateKey: crypto.KeyObject;
  private ecdhPrivateKey: crypto.KeyObject;

  deviceId: string;
  fingerprint: string;
  private deviceName: string;
  private roomId: string;
  private visibility: VisibilityMode = 'everyone';
  private serverUrl: string;
  private acceptanceMode: AcceptanceMode;
  private clipboardSyncEnabled = true;
  private autoDeleteClipboardMinutes = 30;
  private chunkSizeBytes = DEFAULT_CHUNK_SIZE_BYTES;
  private encryptByDefault = true;
  private descriptor: DeviceIdentityDescriptor;

  private peersMap = new Map<string, DeviceIdentityDescriptor>();
  private peerLastSeen = new Map<string, number>();
  private peerTcpEndpoints = new Map<string, { host: string; port: number }>();
  private trustedDevices = new Map<string, DesktopTrustedDevice>();
  private coordinatorKeys = new Map<string, string>();
  private replayGuard = new ReplayProtectionWindow(5 * 60 * 1000);

  private pendingPairingNonces = new Map<string, string>();
  private pendingPairingPrompts = new Map<string, { peer: DeviceIdentityDescriptor; sasCode: string; respond: (matched: boolean) => void }>();
  private pendingOffers = new Map<string, { senderDeviceId: string; senderName: string; isTrusted: boolean; offer: TransferOfferPayload; conflictingFiles: string[]; accept: (policy?: 'replace' | 'rename' | 'skip') => void; reject: (reason?: string) => void }>();
  private incomingFiles = new Map<string, IncomingFileTracker>();
  private outgoingSources = new Map<string, { filePath: string; manifest: FileEntryManifest }>();
  private outgoingContexts = new Map<string, OutgoingSendContext>();
  private transfers = new Map<string, DesktopTransferSnapshot>();
  private transferHistory: DesktopTransferSnapshot[] = [];
  private clipboardHistory: DesktopClipboardEntry[] = [];
  private pausedTransfers = new Set<string>();
  private cancelledTransfers = new Set<string>();
  private ackWaiters = new Map<string, (ack: TransferAckPayload) => void>();

  private onIncomingOffer?: (ev: DesktopIncomingOfferEvent) => void;
  private onPairingPrompt?: (ev: DesktopPairingPromptEvent) => void;
  private onFileVerified?: (ev: DesktopVerifiedFileEvent) => void;
  private onTransferCompleted?: (ev: { transferId: string; direction: 'send' | 'receive'; verifiedSha256: boolean }) => void;
  private onOfferRejected?: (info: { transferId: string; reason: string }) => void;
  private onPeersChanged?: (peers: DeviceIdentityDescriptor[]) => void;
  private onClipboardReceived?: (item: DesktopClipboardEntry) => void;
  private onTrustRevoked?: (deviceId: string) => void;
  private onStateChanged?: () => void;

  constructor(options?: {
    serverUrl?: string;
    roomId?: string;
    deviceName?: string;
    receiveDir?: string;
    stateDir?: string;
    acceptanceMode?: AcceptanceMode;
    onIncomingOffer?: (ev: DesktopIncomingOfferEvent) => void;
    onPairingPrompt?: (ev: DesktopPairingPromptEvent) => void;
    onFileVerified?: (ev: DesktopVerifiedFileEvent) => void;
    onTransferCompleted?: (ev: { transferId: string; direction: 'send' | 'receive'; verifiedSha256: boolean }) => void;
    onOfferRejected?: (info: { transferId: string; reason: string }) => void;
    onPeersChanged?: (peers: DeviceIdentityDescriptor[]) => void;
    onClipboardReceived?: (item: DesktopClipboardEntry) => void;
    onTrustRevoked?: (deviceId: string) => void;
    onStateChanged?: () => void;
  }) {
    this.serverUrl = options?.serverUrl || 'ws://127.0.0.1:3000/ws/kshare';
    this.roomId = options?.roomId || 'kshare-local-mesh';
    this.deviceName = options?.deviceName || `${os.hostname()} (${detectDesktopPlatform()})`;
    this.receiveDir = path.resolve(options?.receiveDir || path.join(os.homedir(), 'Downloads', 'K-SHARE'));
    this.stateDir = path.resolve(options?.stateDir || path.join(os.homedir(), '.kshare'));
    this.acceptanceMode = options?.acceptanceMode || 'always-ask';

    this.onIncomingOffer = options?.onIncomingOffer;
    this.onPairingPrompt = options?.onPairingPrompt;
    this.onFileVerified = options?.onFileVerified;
    this.onTransferCompleted = options?.onTransferCompleted;
    this.onOfferRejected = options?.onOfferRejected;
    this.onPeersChanged = options?.onPeersChanged;
    this.onClipboardReceived = options?.onClipboardReceived;
    this.onTrustRevoked = options?.onTrustRevoked;
    this.onStateChanged = options?.onStateChanged;

    fs.mkdirSync(this.stateDir, { recursive: true });
    fs.mkdirSync(this.receiveDir, { recursive: true });

    this.keys = this.loadOrCreateIdentityKeys();
    this.signingPrivateKey = crypto.createPrivateKey(this.keys.signingPrivateKeyPem);
    this.ecdhPrivateKey = crypto.createPrivateKey(this.keys.ecdhPrivateKeyPem);
    this.deviceId = this.keys.deviceId;
    this.fingerprint = this.keys.fingerprint;
    this.loadTrustedDevices();
    this.loadClipboardHistory();
    this.loadHistory();

    this.descriptor = this.buildDescriptor();
  }

  private buildDescriptor(): DeviceIdentityDescriptor {
    const host = getLocalLanAddresses()[0];
    return {
      deviceId: this.deviceId,
      deviceName: this.deviceName,
      platform: detectDesktopPlatform(),
      osVersion: `${os.type()} ${os.release()}`,
      protocolVersion: KSHARE_PROTOCOL_VERSION,
      minProtocolVersion: KSHARE_MIN_SUPPORTED_VERSION,
      publicKeySpki: this.keys.signingPublicKeySpki,
      ecdhPublicKeySpki: this.keys.ecdhPublicKeySpki,
      fingerprint: this.fingerprint,
      keyEpoch: this.keys.keyEpoch || 1,
      capabilities: [
        'file-transfer',
        'folder-transfer',
        'chunk-resume',
        'e2ee-aes-gcm',
        'hkdf-sha256',
        'ws-relay',
        'local-tcp',
        'udp-lan-discovery',
        'clipboard-sync',
        'broadcast-multi',
      ],
      transports: ['local-wifi-tcp', 'websocket-relay'],
      visibility: this.visibility,
      roomId: this.roomId,
      lastSeenAt: Date.now(),
      tcpEndpoint: this.localTcpPort > 0 ? { host, port: this.localTcpPort } : undefined,
      wsCoordinatorUrl: this.coordinatorWsUrl,
    };
  }

  private loadOrCreateIdentityKeys(): PersistedDesktopKeys {
    const keyFile = path.join(this.stateDir, 'identity-keys.json');
    if (fs.existsSync(keyFile)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(keyFile, 'utf8')) as PersistedDesktopKeys;
        if (
          parsed.deviceId &&
          parsed.signingPrivateKeyPem &&
          parsed.ecdhPrivateKeyPem &&
          parsed.signingPublicKeySpki &&
          parsed.ecdhPublicKeySpki &&
          isValidDeviceIdForFingerprint(parsed.deviceId, parsed.fingerprint)
        ) {
          return { ...parsed, keyEpoch: parsed.keyEpoch || 1 };
        }
      } catch {
        // Regenerate if corrupt
      }
    }
    return this.createAndPersistKeys(1);
  }

  private createAndPersistKeys(keyEpoch: number): PersistedDesktopKeys {
    const keyFile = path.join(this.stateDir, 'identity-keys.json');
    const signing = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ecdh = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const signingSpkiDer = signing.publicKey.export({ type: 'spki', format: 'der' });
    const ecdhSpkiDer = ecdh.publicKey.export({ type: 'spki', format: 'der' });
    const fingerprint = sha256HexBuffer(signingSpkiDer);
    const created: PersistedDesktopKeys = {
      deviceId: `ks-desk-${fingerprint.slice(0, 12)}`,
      fingerprint,
      signingPublicKeySpki: signingSpkiDer.toString('base64'),
      signingPrivateKeyPem: signing.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
      ecdhPublicKeySpki: ecdhSpkiDer.toString('base64'),
      ecdhPrivateKeyPem: ecdh.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
      createdAt: Date.now(),
      keyEpoch,
    };
    fs.writeFileSync(keyFile, JSON.stringify(created, null, 2), { mode: 0o600 });
    return created;
  }

  private loadTrustedDevices(): void {
    const file = path.join(this.stateDir, 'trusted-devices.json');
    if (!fs.existsSync(file)) return;
    try {
      const list = JSON.parse(fs.readFileSync(file, 'utf8')) as DesktopTrustedDevice[];
      this.trustedDevices.clear();
      for (const td of list) {
        if (!td.revoked) this.trustedDevices.set(td.deviceId, td);
      }
    } catch {
      // Ignore corrupt trust store
    }
  }

  private saveTrustedDevices(): void {
    const file = path.join(this.stateDir, 'trusted-devices.json');
    fs.writeFileSync(file, JSON.stringify(Array.from(this.trustedDevices.values()), null, 2), { mode: 0o600 });
  }

  private loadClipboardHistory(): void {
    const file = path.join(this.stateDir, 'clipboard-history.json');
    if (!fs.existsSync(file)) return;
    try {
      const list = JSON.parse(fs.readFileSync(file, 'utf8')) as DesktopClipboardEntry[];
      const now = Date.now();
      this.clipboardHistory = list.filter((i) => i.expiresAt > now);
    } catch {
      this.clipboardHistory = [];
    }
  }

  private saveClipboardHistory(): void {
    const now = Date.now();
    this.clipboardHistory = this.clipboardHistory.filter((i) => i.expiresAt > now).slice(0, 100);
    const file = path.join(this.stateDir, 'clipboard-history.json');
    fs.writeFileSync(file, JSON.stringify(this.clipboardHistory, null, 2), { mode: 0o600 });
  }

  private loadHistory(): void {
    const file = path.join(this.stateDir, 'transfer-history.json');
    if (!fs.existsSync(file)) return;
    try {
      this.transferHistory = JSON.parse(fs.readFileSync(file, 'utf8')) as DesktopTransferSnapshot[];
    } catch {
      this.transferHistory = [];
    }
  }

  private recordHistory(snapshot: DesktopTransferSnapshot): void {
    const copy = { ...snapshot, updatedAt: Date.now() };
    this.transferHistory = [copy, ...this.transferHistory.filter((h) => h.transferId !== copy.transferId)].slice(0, 200);
    const file = path.join(this.stateDir, 'transfer-history.json');
    fs.writeFileSync(file, JSON.stringify(this.transferHistory, null, 2), { mode: 0o600 });
  }

  getDescriptor(): DeviceIdentityDescriptor {
    this.descriptor = this.buildDescriptor();
    return this.descriptor;
  }

  getPeers(): DeviceIdentityDescriptor[] {
    return Array.from(this.peersMap.values());
  }

  getPeerTcpEndpoint(deviceId: string): { host: string; port: number } | undefined {
    return this.peerTcpEndpoints.get(deviceId) || this.peersMap.get(deviceId)?.tcpEndpoint;
  }

  getTrustedDevices(): DesktopTrustedDevice[] {
    return Array.from(this.trustedDevices.values());
  }

  getTransfers(): DesktopTransferSnapshot[] {
    return Array.from(this.transfers.values()).sort((a, b) => b.createdAt - a.createdAt);
  }

  getHistory(): DesktopTransferSnapshot[] {
    return this.transferHistory;
  }

  getClipboardHistory(): DesktopClipboardEntry[] {
    const now = Date.now();
    this.clipboardHistory = this.clipboardHistory.filter((i) => i.expiresAt > now);
    return this.clipboardHistory;
  }

  getPendingOffers(): Array<Omit<DesktopIncomingOfferEvent, 'accept' | 'reject'>> {
    return Array.from(this.pendingOffers.values()).map(({ accept: _a, reject: _r, ...rest }) => rest);
  }

  getPendingPairings(): Array<{ peer: DeviceIdentityDescriptor; sasCode: string }> {
    return Array.from(this.pendingPairingPrompts.values()).map(({ peer, sasCode }) => ({ peer, sasCode }));
  }

  getSettings(): DesktopSettingsSnapshot {
    return {
      deviceName: this.deviceName,
      roomId: this.roomId,
      visibility: this.visibility,
      acceptanceMode: this.acceptanceMode,
      receiveDir: this.receiveDir,
      clipboardSyncEnabled: this.clipboardSyncEnabled,
      autoDeleteClipboardMinutes: this.autoDeleteClipboardMinutes,
      chunkSizeBytes: this.chunkSizeBytes,
      encryptByDefault: this.encryptByDefault,
    };
  }

  updateSettings(patch: Partial<DesktopSettingsSnapshot>): DesktopSettingsSnapshot {
    if (patch.deviceName?.trim()) this.deviceName = patch.deviceName.trim();
    if (patch.roomId?.trim()) this.roomId = patch.roomId.trim();
    if (patch.visibility) this.visibility = patch.visibility;
    if (patch.acceptanceMode) this.acceptanceMode = patch.acceptanceMode;
    if (patch.receiveDir?.trim()) {
      this.receiveDir = path.resolve(patch.receiveDir.trim());
      fs.mkdirSync(this.receiveDir, { recursive: true });
    }
    if (typeof patch.clipboardSyncEnabled === 'boolean') this.clipboardSyncEnabled = patch.clipboardSyncEnabled;
    if (typeof patch.autoDeleteClipboardMinutes === 'number' && patch.autoDeleteClipboardMinutes > 0) {
      this.autoDeleteClipboardMinutes = Math.min(1440, patch.autoDeleteClipboardMinutes);
    }
    if (typeof patch.chunkSizeBytes === 'number' && patch.chunkSizeBytes >= 16384) {
      this.chunkSizeBytes = Math.min(1024 * 1024, patch.chunkSizeBytes);
    }
    if (typeof patch.encryptByDefault === 'boolean') this.encryptByDefault = patch.encryptByDefault;
    this.descriptor = this.buildDescriptor();
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.send('device:register', this.descriptor);
    }
    this.onStateChanged?.();
    return this.getSettings();
  }

  confirmPendingPairing(deviceId: string, matched: boolean): boolean {
    const prompt = this.pendingPairingPrompts.get(deviceId);
    if (!prompt) return false;
    this.pendingPairingPrompts.delete(deviceId);
    prompt.respond(matched);
    this.onStateChanged?.();
    return true;
  }

  clearClipboardHistory(): void {
    this.clipboardHistory = [];
    this.saveClipboardHistory();
    this.onStateChanged?.();
  }

  trustPeer(peer: DeviceIdentityDescriptor, autoAccept = false): DesktopTrustedDevice {
    if (!verifyDesktopDescriptorIdentity(peer)) {
      throw new Error('Cannot trust peer with unverified cryptographic identity');
    }
    const rec: DesktopTrustedDevice = {
      deviceId: peer.deviceId,
      deviceName: peer.deviceName,
      platform: peer.platform,
      fingerprint: peer.fingerprint,
      publicKeySpki: peer.publicKeySpki,
      ecdhPublicKeySpki: peer.ecdhPublicKeySpki,
      pairedAt: Date.now(),
      autoAccept,
      revoked: false,
    };
    this.trustedDevices.set(rec.deviceId, rec);
    this.saveTrustedDevices();
    this.onStateChanged?.();
    return rec;
  }

  revokeTrustedDevice(deviceId: string, reason = 'Revoked by desktop user'): void {
    const existing = this.trustedDevices.get(deviceId);
    if (!existing) return;
    this.send(
      'trust:revoke',
      {
        deviceId: this.deviceId,
        fingerprint: this.fingerprint,
        reason,
        revokedAt: Date.now(),
      } satisfies TrustRevokePayload,
      deviceId
    );
    this.trustedDevices.delete(deviceId);
    this.saveTrustedDevices();
    this.onTrustRevoked?.(deviceId);
    this.onStateChanged?.();
  }

  rotateIdentityKeys(): PersistedDesktopKeys {
    const prevFingerprint = this.fingerprint;
    const nextKeys = this.createAndPersistKeys((this.keys.keyEpoch || 1) + 1);
    const nextPrivate = crypto.createPrivateKey(nextKeys.signingPrivateKeyPem);
    const nextEcdhPrivate = crypto.createPrivateKey(nextKeys.ecdhPrivateKeyPem);

    const nextDescriptor: DeviceIdentityDescriptor = {
      ...this.buildDescriptor(),
      deviceId: nextKeys.deviceId,
      fingerprint: nextKeys.fingerprint,
      publicKeySpki: nextKeys.signingPublicKeySpki,
      ecdhPublicKeySpki: nextKeys.ecdhPublicKeySpki,
      keyEpoch: nextKeys.keyEpoch,
      lastSeenAt: Date.now(),
    };

    // Sign rotation notice with old key before switching keys
    this.send('identity:rotate', {
      descriptor: nextDescriptor,
      previousFingerprint: prevFingerprint,
      rotatedAt: Date.now(),
    } satisfies IdentityRotatePayload);

    this.keys = nextKeys;
    this.signingPrivateKey = nextPrivate;
    this.ecdhPrivateKey = nextEcdhPrivate;
    this.deviceId = nextKeys.deviceId;
    this.fingerprint = nextKeys.fingerprint;
    this.descriptor = nextDescriptor;
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.send('device:register', this.descriptor);
    }
    this.onStateChanged?.();
    return nextKeys;
  }

  pauseTransfer(transferId: string): void {
    this.pausedTransfers.add(transferId);
    const t = this.transfers.get(transferId);
    if (t && t.state === 'transferring') {
      t.state = 'paused';
      t.updatedAt = Date.now();
      this.send('transfer:pause', { transferId }, t.peerDeviceId);
      this.onStateChanged?.();
    }
  }

  cancelTransfer(transferId: string): void {
    this.cancelledTransfers.add(transferId);
    this.pausedTransfers.delete(transferId);
    const t = this.transfers.get(transferId);
    if (t) {
      t.state = 'cancelled';
      t.updatedAt = Date.now();
      this.send('transfer:cancel', { transferId }, t.peerDeviceId);
      this.recordHistory(t);
      this.onStateChanged?.();
    }
  }

  /**
   * Starts a local zero-internet coordinator (HTTP health + ECDSA-signed WS /ws/kshare).
   */
  async startLanCoordinator(port = 3737): Promise<{ port: number; wsUrl: string }> {
    const coordKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const coordSpkiDer = coordKeys.publicKey.export({ type: 'spki', format: 'der' });
    const coordPublicKeySpki = coordSpkiDer.toString('base64');
    const coordFingerprint = sha256HexBuffer(coordSpkiDer);
    let coordSeq = Date.now() * 100;

    const buildCoordEnvelope = <T extends ProtocolEnvelope['type'], P>(
      type: T,
      payload: P,
      targetDeviceId?: string
    ): ProtocolEnvelope<T, P> => {
      const env: ProtocolEnvelope<T, P> = {
        protocolVersion: KSHARE_PROTOCOL_VERSION,
        messageId: crypto.randomUUID(),
        seq: coordSeq++,
        timestamp: Date.now(),
        senderDeviceId: 'kshare-lan-coordinator',
        targetDeviceId,
        type,
        payload,
      };
      env.signature = signDesktopEnvelope(env, coordKeys.privateKey);
      return env;
    };

    const rooms = new Map<string, Map<string, { socket: WebSocket; descriptor: DeviceIdentityDescriptor }>>();
    const verifier = new ReplayProtectionWindow(5 * 60 * 1000);

    const server = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: true,
          mode: 'kshare-lan-coordinator',
          protocolVersion: KSHARE_PROTOCOL_VERSION,
          coordinatorFingerprint: coordFingerprint,
          room: this.roomId,
        })
      );
    });
    const wss = new WebSocketServer({ server, path: '/ws/kshare' });

    wss.on('connection', (socket) => {
      const connId = crypto.randomUUID();
      let registeredDeviceId: string | null = null;
      let registeredRoomId = this.roomId;
      let registeredPublicKey = '';

      const sendRaw = (env: ProtocolEnvelope) => {
        if (socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify(env));
      };

      const broadcastRoom = (roomId: string, env: ProtocolEnvelope, excludeId?: string) => {
        const room = rooms.get(roomId);
        if (!room) return;
        const raw = JSON.stringify(env);
        for (const [id, peer] of room.entries()) {
          if (id !== excludeId && peer.socket.readyState === WebSocket.OPEN) {
            peer.socket.send(raw);
          }
        }
      };

      socket.on('message', (data) => {
        let env: ProtocolEnvelope;
        try {
          env = JSON.parse(data.toString('utf8')) as ProtocolEnvelope;
        } catch {
          return;
        }
        const check = verifier.validate(env, Date.now(), connId);
        if (!check.valid) {
          sendRaw(
            buildCoordEnvelope(
              'error',
              { code: 'REPLAY_DETECTED', message: check.reason || 'Replay blocked', recoverable: true },
              env.senderDeviceId
            )
          );
          return;
        }

        if (env.type === 'device:register') {
          const desc = env.payload as DeviceIdentityDescriptor;
          if (
            desc.deviceId !== env.senderDeviceId ||
            !verifyDesktopDescriptorIdentity(desc) ||
            !verifyDesktopEnvelopeSignature(env, desc.publicKeySpki)
          ) {
            sendRaw(
              buildCoordEnvelope(
                'error',
                { code: 'AUTH_FAILED', message: 'Signature or identity binding failed', recoverable: false },
                env.senderDeviceId
              )
            );
            return;
          }

          const compat = negotiateProtocolVersion(
            KSHARE_PROTOCOL_VERSION,
            KSHARE_MIN_SUPPORTED_VERSION,
            desc.protocolVersion || env.protocolVersion,
            desc.minProtocolVersion || KSHARE_MIN_SUPPORTED_VERSION
          );
          if (!compat.compatible) {
            sendRaw(
              buildCoordEnvelope(
                'error',
                { code: 'UNSUPPORTED_VERSION', message: compat.reason || 'Incompatible version', recoverable: false },
                desc.deviceId
              )
            );
            return;
          }

          registeredDeviceId = desc.deviceId;
          registeredRoomId = desc.roomId || this.roomId;
          registeredPublicKey = desc.publicKeySpki;

          if (!rooms.has(registeredRoomId)) rooms.set(registeredRoomId, new Map());
          const room = rooms.get(registeredRoomId)!;
          room.set(registeredDeviceId, { socket, descriptor: { ...desc, lastSeenAt: Date.now() } });

          sendRaw(
            buildCoordEnvelope(
              'coordinator:welcome',
              {
                coordinatorId: 'kshare-lan-coordinator',
                protocolVersion: KSHARE_PROTOCOL_VERSION,
                publicKeySpki: coordPublicKeySpki,
                fingerprint: coordFingerprint,
                roomId: registeredRoomId,
              } satisfies CoordinatorWelcomePayload,
              desc.deviceId
            )
          );

          const allPeers = Array.from(room.values())
            .filter((p) => p.descriptor.visibility !== 'hidden')
            .map((p) => p.descriptor);
          for (const [id, peer] of room.entries()) {
            if (peer.socket.readyState === WebSocket.OPEN) {
              peer.socket.send(
                JSON.stringify(
                  buildCoordEnvelope('device:list', { devices: allPeers.filter((d) => d.deviceId !== id) }, id)
                )
              );
            }
          }
          return;
        }

        if (!registeredDeviceId || env.senderDeviceId !== registeredDeviceId) return;
        if (!verifyDesktopEnvelopeSignature(env, registeredPublicKey)) return;

        if (env.type === 'capability:negotiate') {
          const req = env.payload as CapabilityNegotiationPayload;
          const ack: CapabilityAckPayload = {
            negotiatedVersion: KSHARE_PROTOCOL_VERSION,
            negotiatedChunkSize: Math.min(req?.preferredChunkSize || DEFAULT_CHUNK_SIZE_BYTES, 512 * 1024),
            agreedCapabilities: req?.requestedCapabilities || ['file-transfer', 'hkdf-sha256'],
            selectedTransport: req?.preferredTransport || 'local-wifi-tcp',
            selectedKeyScheme: selectKeyAgreementScheme(env.protocolVersion, req?.requestedCapabilities),
            sessionId: req?.sessionContext?.sessionId,
          };
          sendRaw(buildCoordEnvelope('capability:ack', ack, registeredDeviceId));
          return;
        }

        const room = rooms.get(registeredRoomId);
        if (!room) return;
        if (env.targetDeviceId) {
          const target = room.get(env.targetDeviceId);
          if (target && target.socket.readyState === WebSocket.OPEN) {
            target.socket.send(JSON.stringify(env));
          }
        } else {
          broadcastRoom(registeredRoomId, env, registeredDeviceId);
        }
      });

      socket.on('close', () => {
        if (!registeredDeviceId) return;
        verifier.clearScope(registeredDeviceId, connId);
        const room = rooms.get(registeredRoomId);
        if (room) {
          room.delete(registeredDeviceId);
          broadcastRoom(
            registeredRoomId,
            buildCoordEnvelope('device:departed', { deviceId: registeredDeviceId })
          );
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(port, '0.0.0.0', resolve));
    const addr = server.address();
    const actualPort = typeof addr === 'object' && addr ? addr.port : port;
    this.localCoordinatorHttp = server;
    this.localCoordinatorWss = wss;
    this.serverUrl = `ws://127.0.0.1:${actualPort}/ws/kshare`;
    this.coordinatorWsUrl = `ws://${getLocalLanAddresses()[0]}:${actualPort}/ws/kshare`;
    this.descriptor = this.buildDescriptor();
    return { port: actualPort, wsUrl: this.serverUrl };
  }

  /**
   * Direct length-prefixed Local TCP transport server ([uint32BE len][utf8 ProtocolEnvelope])
   * for zero-internet LAN / Wi-Fi Direct transfers between Desktop and Android nodes.
   */
  async startLocalTcpServer(port = 0): Promise<number> {
    const server = net.createServer((sock) => {
      let buffer = Buffer.alloc(0);
      sock.on('data', (chunk) => {
        buffer = Buffer.concat([buffer, chunk]);
        while (buffer.length >= 4) {
          const frameLen = buffer.readUInt32BE(0);
          if (frameLen > 8 * 1024 * 1024) {
            sock.destroy();
            return;
          }
          if (buffer.length < 4 + frameLen) break;
          const payloadBuf = buffer.subarray(4, 4 + frameLen);
          buffer = buffer.subarray(4 + frameLen);
          try {
            const raw = payloadBuf.toString('utf8');
            const env = JSON.parse(raw) as ProtocolEnvelope;
            if (env.senderDeviceId) {
              this.tcpPeers.set(env.senderDeviceId, sock);
            }
            this.handleIncomingRaw(raw, 'tcp');
          } catch {
            // Ignore malformed frame
          }
        }
      });
      sock.on('close', () => {
        for (const [id, s] of this.tcpPeers.entries()) {
          if (s === sock) this.tcpPeers.delete(id);
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(port, '0.0.0.0', resolve));
    this.tcpServer = server;
    const addr = server.address();
    this.localTcpPort = typeof addr === 'object' && addr ? addr.port : port;
    this.descriptor = this.buildDescriptor();
    return this.localTcpPort;
  }

  /**
   * Broadcasts & listens for ECDSA-signed K-SHARE UDP LAN beacons (`kshare-discovery-v2`)
   * over broadcast + multicast (`239.255.77.88:41234`) with deduplication and TTL expiry.
   */
  startUdpLanDiscovery(localTcpPort: number, portOverride?: number): void {
    this.localTcpPort = localTcpPort;
    this.descriptor = this.buildDescriptor();
    const listenPort = portOverride ?? UDP_DISCOVERY_PORT;

    try {
      const udp = dgram.createSocket({ type: 'udp4', reuseAddr: true });
      this.udpSocket = udp;

      udp.on('message', (msg, rinfo) => {
        this.processIncomingUdpBeacon(msg.toString('utf8'), rinfo.address);
      });

      udp.bind(listenPort, () => {
        try {
          udp.setBroadcast(true);
          udp.addMembership(UDP_MULTICAST_GROUP);
        } catch {
          // Optional in restricted sandbox interfaces
        }

        const sendBeacon = () => {
          const beacon = this.buildSignedBeacon(localTcpPort);
          const packet = Buffer.from(JSON.stringify(beacon));
          try {
            udp.send(packet, 0, packet.length, listenPort, '255.255.255.255');
          } catch {
            // Ignore when broadcast unavailable
          }
          try {
            udp.send(packet, 0, packet.length, listenPort, UDP_MULTICAST_GROUP);
          } catch {
            // Ignore when multicast unavailable
          }
        };
        sendBeacon();
        this.udpBeaconTimer = setInterval(sendBeacon, 3000);
      });

      this.stalePeerTimer = setInterval(() => this.sweepStalePeers(), 4000);
    } catch {
      // UDP optional if port busy
    }
  }

  buildSignedBeacon(tcpPort = this.localTcpPort): LanDiscoveryBeacon {
    const unsigned = {
      kind: 'kshare-discovery-v2' as const,
      descriptor: {
        ...this.buildDescriptor(),
        lastSeenAt: Date.now(),
      },
      tcpPort,
      wsCoordinatorUrl: this.coordinatorWsUrl,
      issuedAt: Date.now(),
      nonce: crypto.randomBytes(12).toString('base64'),
    };
    const signature = signCanonicalJson(buildCanonicalBeaconObject(unsigned), this.signingPrivateKey);
    return { ...unsigned, signature };
  }

  processIncomingUdpBeacon(rawJson: string, sourceAddress: string): boolean {
    try {
      const pkt = JSON.parse(rawJson) as Partial<LanDiscoveryBeacon> & { kind?: string };
      if (pkt.kind === 'kshare-discovery-v2' && pkt.descriptor && pkt.signature && pkt.issuedAt && pkt.nonce) {
        if (pkt.descriptor.deviceId === this.deviceId) return false;
        if (pkt.descriptor.roomId !== this.roomId) return false;
        if (Math.abs(Date.now() - pkt.issuedAt) > 60_000) return false;
        if (!verifyDesktopDescriptorIdentity(pkt.descriptor)) return false;

        const unsigned = {
          kind: 'kshare-discovery-v2' as const,
          descriptor: pkt.descriptor,
          tcpPort: pkt.tcpPort || 0,
          wsCoordinatorUrl: pkt.wsCoordinatorUrl,
          issuedAt: pkt.issuedAt,
          nonce: pkt.nonce,
        };
        if (!verifyCanonicalJsonSignature(buildCanonicalBeaconObject(unsigned), pkt.signature, pkt.descriptor.publicKeySpki)) {
          return false;
        }

        const resolvedHost = sourceAddress && sourceAddress !== '0.0.0.0'
          ? sourceAddress
          : pkt.descriptor.tcpEndpoint?.host || '';
        const mergedDesc: DeviceIdentityDescriptor = {
          ...pkt.descriptor,
          lastSeenAt: Date.now(),
          tcpEndpoint: pkt.tcpPort && resolvedHost ? { host: resolvedHost, port: pkt.tcpPort } : pkt.descriptor.tcpEndpoint,
          wsCoordinatorUrl: pkt.wsCoordinatorUrl || pkt.descriptor.wsCoordinatorUrl,
        };
        this.peersMap.set(mergedDesc.deviceId, mergedDesc);
        this.peerLastSeen.set(mergedDesc.deviceId, Date.now());
        if (mergedDesc.tcpEndpoint) {
          this.peerTcpEndpoints.set(mergedDesc.deviceId, mergedDesc.tcpEndpoint);
        }
        this.onPeersChanged?.(this.getPeers());
        this.onStateChanged?.();
        return true;
      }

      // Backward-compatible legacy unsigned v1.0 beacon parser (marks descriptor verified by fingerprint only)
      const legacyKind = (pkt as { kind?: string }).kind;
      if (
        legacyKind === 'kshare-lan-beacon' &&
        pkt.descriptor &&
        pkt.descriptor.deviceId !== this.deviceId &&
        pkt.descriptor.roomId === this.roomId &&
        verifyDesktopDescriptorIdentity(pkt.descriptor)
      ) {
        const merged: DeviceIdentityDescriptor = {
          ...pkt.descriptor,
          lastSeenAt: Date.now(),
          tcpEndpoint: pkt.tcpPort ? { host: sourceAddress, port: pkt.tcpPort } : pkt.descriptor.tcpEndpoint,
        };
        this.peersMap.set(merged.deviceId, merged);
        this.peerLastSeen.set(merged.deviceId, Date.now());
        if (merged.tcpEndpoint) this.peerTcpEndpoints.set(merged.deviceId, merged.tcpEndpoint);
        this.onPeersChanged?.(this.getPeers());
        this.onStateChanged?.();
        return true;
      }
    } catch {
      // Ignore malformed UDP packets
    }
    return false;
  }

  sweepStalePeers(now = Date.now()): string[] {
    const evicted: string[] = [];
    for (const [deviceId, lastSeen] of this.peerLastSeen.entries()) {
      if (now - lastSeen > PEER_STALE_TTL_MS && !this.tcpPeers.has(deviceId)) {
        this.peerLastSeen.delete(deviceId);
        this.peersMap.delete(deviceId);
        this.peerTcpEndpoints.delete(deviceId);
        evicted.push(deviceId);
      }
    }
    if (evicted.length > 0) {
      this.onPeersChanged?.(this.getPeers());
      this.onStateChanged?.();
    }
    return evicted;
  }

  async connectTcpPeer(deviceId: string, host: string, port: number): Promise<void> {
    const existing = this.tcpPeers.get(deviceId);
    if (existing && !existing.destroyed) return;
    const sock = await new Promise<net.Socket>((resolve, reject) => {
      const client = net.createConnection({ host, port }, () => resolve(client));
      client.once('error', reject);
    });
    let buffer = Buffer.alloc(0);
    sock.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      while (buffer.length >= 4) {
        const frameLen = buffer.readUInt32BE(0);
        if (frameLen > 8 * 1024 * 1024) {
          sock.destroy();
          return;
        }
        if (buffer.length < 4 + frameLen) break;
        const payloadBuf = buffer.subarray(4, 4 + frameLen);
        buffer = buffer.subarray(4 + frameLen);
        this.handleIncomingRaw(payloadBuf.toString('utf8'), 'tcp');
      }
    });
    sock.on('close', () => {
      if (this.tcpPeers.get(deviceId) === sock) this.tcpPeers.delete(deviceId);
    });
    this.tcpPeers.set(deviceId, sock);
    this.send('device:register', this.getDescriptor(), deviceId);
  }

  async start(): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      const socket = new WebSocket(this.serverUrl);
      this.ws = socket;

      socket.once('open', () => {
        this.send('device:register', this.getDescriptor());
        resolve();
      });

      socket.once('error', (err) => {
        if (socket.readyState !== WebSocket.OPEN) reject(err);
      });

      socket.on('message', (raw) => {
        this.handleIncomingRaw(raw.toString('utf8'), 'ws');
      });
    });
  }

  stop(): void {
    if (this.udpBeaconTimer) clearInterval(this.udpBeaconTimer);
    if (this.stalePeerTimer) clearInterval(this.stalePeerTimer);
    try {
      this.udpSocket?.close();
    } catch {
      // Ignore
    }
    for (const sock of this.tcpPeers.values()) {
      sock.destroy();
    }
    this.tcpPeers.clear();
    this.tcpServer?.close();
    this.ws?.close();
    this.localCoordinatorWss?.close();
    this.localCoordinatorHttp?.close();
  }

  private verifyIncomingEnvelope(env: ProtocolEnvelope, sourceChannel: 'ws' | 'tcp'): boolean {
    if (
      (env.senderDeviceId === 'kshare-relay-coordinator' ||
        env.senderDeviceId === 'kshare-lan-coordinator') &&
      sourceChannel === 'ws'
    ) {
      if (env.type === 'coordinator:welcome') {
        const welcome = env.payload as CoordinatorWelcomePayload;
        if (!welcome?.publicKeySpki || !welcome?.fingerprint || !env.signature) return false;
        if (sha256HexBuffer(Buffer.from(welcome.publicKeySpki, 'base64')).toLowerCase() !== welcome.fingerprint.toLowerCase()) {
          return false;
        }
        const ok = verifyDesktopEnvelopeSignature(env, welcome.publicKeySpki);
        if (ok) {
          this.coordinatorKeys.set(env.senderDeviceId, welcome.publicKeySpki);
          this.coordinatorKeys.set(welcome.coordinatorId, welcome.publicKeySpki);
        }
        return ok;
      }

      if (
        env.type === 'device:list' ||
        env.type === 'device:departed' ||
        env.type === 'capability:ack' ||
        env.type === 'error'
      ) {
        const pinnedKey = this.coordinatorKeys.get(env.senderDeviceId);
        if (pinnedKey) {
          return verifyDesktopEnvelopeSignature(env, pinnedKey);
        }
        return env.protocolVersion === '1.0.0' && !env.signature;
      }
    }

    if (!env.senderDeviceId) return false;
    const replayCheck = this.replayGuard.validate(env, Date.now(), sourceChannel);
    if (!replayCheck.valid) return false;

    if (env.type === 'device:register') {
      const desc = env.payload as DeviceIdentityDescriptor;
      if (!desc || desc.deviceId !== env.senderDeviceId || !verifyDesktopDescriptorIdentity(desc)) {
        return false;
      }
      return verifyDesktopEnvelopeSignature(env, desc.publicKeySpki);
    }

    if (env.type === 'pair:request') {
      const req = env.payload as PairRequestPayload;
      if (!req?.requester || req.requester.deviceId !== env.senderDeviceId || !verifyDesktopDescriptorIdentity(req.requester)) {
        return false;
      }
      return verifyDesktopEnvelopeSignature(env, req.requester.publicKeySpki);
    }

    if (env.type === 'pair:challenge') {
      const ch = env.payload as PairChallengePayload;
      if (!ch?.responder || ch.responder.deviceId !== env.senderDeviceId || !verifyDesktopDescriptorIdentity(ch.responder)) {
        return false;
      }
      return verifyDesktopEnvelopeSignature(env, ch.responder.publicKeySpki);
    }

    const trusted = this.trustedDevices.get(env.senderDeviceId);
    const peer = this.peersMap.get(env.senderDeviceId);
    const keySpki = trusted && !trusted.revoked ? trusted.publicKeySpki : peer?.publicKeySpki;
    if (!keySpki) return false;
    if (peer && !trusted && !verifyDesktopDescriptorIdentity(peer)) return false;
    return verifyDesktopEnvelopeSignature(env, keySpki);
  }

  private handleIncomingRaw(rawText: string, sourceChannel: 'ws' | 'tcp' = 'ws'): void {
    let env: ProtocolEnvelope;
    try {
      env = JSON.parse(rawText) as ProtocolEnvelope;
    } catch {
      return;
    }

    if (!this.verifyIncomingEnvelope(env, sourceChannel)) {
      return;
    }

    switch (env.type) {
      case 'coordinator:welcome':
        break;

      case 'device:register': {
        const peer = env.payload as DeviceIdentityDescriptor;
        if (peer.deviceId !== this.deviceId && verifyDesktopDescriptorIdentity(peer)) {
          this.peersMap.set(peer.deviceId, peer);
          this.peerLastSeen.set(peer.deviceId, Date.now());
          if (peer.tcpEndpoint) this.peerTcpEndpoints.set(peer.deviceId, peer.tcpEndpoint);
          this.onPeersChanged?.(this.getPeers());
          this.onStateChanged?.();
          this.send('device:list', { devices: [this.getDescriptor()] }, peer.deviceId);
        }
        break;
      }

      case 'device:list': {
        const data = env.payload as { devices?: DeviceIdentityDescriptor[] };
        for (const p of data.devices || []) {
          if (p.deviceId !== this.deviceId && verifyDesktopDescriptorIdentity(p)) {
            this.peersMap.set(p.deviceId, p);
            this.peerLastSeen.set(p.deviceId, Date.now());
            if (p.tcpEndpoint) this.peerTcpEndpoints.set(p.deviceId, p.tcpEndpoint);
          }
        }
        this.onPeersChanged?.(this.getPeers());
        this.onStateChanged?.();
        break;
      }

      case 'device:departed': {
        const { deviceId } = env.payload as { deviceId: string };
        this.peersMap.delete(deviceId);
        this.peerLastSeen.delete(deviceId);
        this.peerTcpEndpoints.delete(deviceId);
        this.onPeersChanged?.(this.getPeers());
        this.onStateChanged?.();
        break;
      }

      case 'identity:rotate': {
        const rot = env.payload as IdentityRotatePayload;
        const prevTrusted = this.trustedDevices.get(env.senderDeviceId);
        if (
          rot?.descriptor &&
          verifyDesktopDescriptorIdentity(rot.descriptor) &&
          (!prevTrusted || prevTrusted.fingerprint === rot.previousFingerprint)
        ) {
          this.peersMap.delete(env.senderDeviceId);
          this.peersMap.set(rot.descriptor.deviceId, rot.descriptor);
          this.peerLastSeen.set(rot.descriptor.deviceId, Date.now());
          if (prevTrusted) {
            this.trustedDevices.delete(env.senderDeviceId);
            this.trustedDevices.set(rot.descriptor.deviceId, {
              ...prevTrusted,
              deviceId: rot.descriptor.deviceId,
              deviceName: rot.descriptor.deviceName,
              fingerprint: rot.descriptor.fingerprint,
              publicKeySpki: rot.descriptor.publicKeySpki,
              ecdhPublicKeySpki: rot.descriptor.ecdhPublicKeySpki,
            });
            this.saveTrustedDevices();
          }
          this.onPeersChanged?.(this.getPeers());
          this.onStateChanged?.();
        }
        break;
      }

      case 'trust:revoke': {
        const rev = env.payload as TrustRevokePayload;
        const existing = this.trustedDevices.get(env.senderDeviceId);
        if (existing && (!rev?.fingerprint || existing.fingerprint === rev.fingerprint)) {
          this.trustedDevices.delete(env.senderDeviceId);
          this.saveTrustedDevices();
          this.onTrustRevoked?.(env.senderDeviceId);
          this.onStateChanged?.();
        }
        break;
      }

      case 'pair:request': {
        const req = env.payload as PairRequestPayload;
        this.peersMap.set(req.requester.deviceId, req.requester);
        this.peerLastSeen.set(req.requester.deviceId, Date.now());
        const localNonce = crypto.randomBytes(16).toString('base64');
        const sasCode = deriveDesktopSasCode(this.fingerprint, req.requester.fingerprint, req.nonce, localNonce);
        this.send(
          'pair:challenge',
          { responder: this.getDescriptor(), nonce: localNonce, sasCode } satisfies PairChallengePayload,
          req.requester.deviceId
        );
        this.promptSasVerification(req.requester, sasCode);
        break;
      }

      case 'pair:challenge': {
        const ch = env.payload as PairChallengePayload;
        this.peersMap.set(ch.responder.deviceId, ch.responder);
        this.peerLastSeen.set(ch.responder.deviceId, Date.now());
        const localNonce = this.pendingPairingNonces.get(ch.responder.deviceId);
        if (!localNonce) return;
        const expectedSas = deriveDesktopSasCode(this.fingerprint, ch.responder.fingerprint, localNonce, ch.nonce);
        if (expectedSas !== ch.sasCode) {
          this.send('pair:reject', { deviceId: this.deviceId }, ch.responder.deviceId);
          return;
        }
        this.promptSasVerification(ch.responder, expectedSas);
        break;
      }

      case 'pair:confirm': {
        const confirm = env.payload as PairConfirmPayload;
        const peer = this.peersMap.get(env.senderDeviceId);
        if (peer && confirm.sasVerified && confirm.fingerprint === peer.fingerprint) {
          this.trustPeer(peer, false);
        }
        break;
      }

      case 'transfer:offer': {
        this.handleOffer(env.senderDeviceId, env.payload as TransferOfferPayload);
        break;
      }

      case 'transfer:accept': {
        void this.handleTransferAccepted(env.senderDeviceId, env.payload as TransferAcceptPayload);
        break;
      }

      case 'transfer:reject': {
        const rej = env.payload as { transferId: string; reason?: string };
        const t = this.transfers.get(rej.transferId);
        if (t) {
          t.state = 'rejected';
          t.errorMessage = rej.reason || 'Declined by recipient';
          t.updatedAt = Date.now();
          this.recordHistory(t);
        }
        this.onOfferRejected?.({ transferId: rej.transferId, reason: rej.reason || 'Declined by recipient' });
        this.onStateChanged?.();
        break;
      }

      case 'transfer:chunk': {
        this.handleChunk(env.senderDeviceId, env.payload as TransferChunkPayload);
        break;
      }

      case 'transfer:ack': {
        const ack = env.payload as TransferAckPayload;
        const resolver = this.ackWaiters.get(`${ack.transferId}:${ack.fileId}:${ack.chunkIndex}`);
        if (resolver) {
          this.ackWaiters.delete(`${ack.transferId}:${ack.fileId}:${ack.chunkIndex}`);
          resolver(ack);
        }
        break;
      }

      case 'transfer:pause': {
        const { transferId } = env.payload as { transferId: string };
        this.pausedTransfers.add(transferId);
        const t = this.transfers.get(transferId);
        if (t) {
          t.state = 'paused';
          t.updatedAt = Date.now();
          this.onStateChanged?.();
        }
        break;
      }

      case 'transfer:cancel': {
        const { transferId } = env.payload as { transferId: string };
        this.cancelledTransfers.add(transferId);
        const t = this.transfers.get(transferId);
        if (t) {
          t.state = 'cancelled';
          t.updatedAt = Date.now();
          this.recordHistory(t);
          this.onStateChanged?.();
        }
        break;
      }

      case 'transfer:resume-request': {
        const req = env.payload as TransferResumeRequestPayload;
        void this.handleResumeRequest(env.senderDeviceId, req);
        break;
      }

      case 'transfer:complete': {
        this.handleComplete(env.senderDeviceId, env.payload as TransferCompletePayload);
        break;
      }

      case 'transfer:verified': {
        this.handleVerifiedAck(env.senderDeviceId, env.payload as TransferVerifiedPayload);
        break;
      }

      case 'clipboard:sync': {
        void this.handleIncomingClipboard(env.senderDeviceId, env.payload as ClipboardSyncPayload);
        break;
      }
    }
  }

  private async handleIncomingClipboard(senderId: string, clip: ClipboardSyncPayload): Promise<void> {
    const trusted = this.trustedDevices.get(senderId);
    if (!trusted || trusted.revoked) return;
    if (Date.now() > clip.expiresAt) return;

    let text = clip.text;
    let imageBase64 = clip.imageBase64;
    if (clip.encrypted && clip.ivBase64) {
      try {
        let encKey: Buffer;
        let aadBytes: Buffer | undefined;
        if (clip.keyScheme === 'ecdh-hkdf-sha256-v1' && clip.sessionSaltBase64) {
          encKey = deriveDesktopHkdfSessionKeys(this.ecdhPrivateKey, trusted.ecdhPublicKeySpki, {
            sessionId: clip.clipId,
            saltBase64: clip.sessionSaltBase64,
            localDeviceId: this.deviceId,
            remoteDeviceId: senderId,
          }).encryptionKey;
          aadBytes = Buffer.from(buildClipboardAadString(clip.clipId, senderId), 'utf8');
        } else {
          encKey = deriveDesktopSharedAesKey(this.ecdhPrivateKey, trusted.ecdhPublicKeySpki);
        }

        if (clip.contentType === 'image/png' && clip.imageBase64) {
          imageBase64 = decryptDesktopAesGcm(encKey, clip.ivBase64, clip.imageBase64, { aadBytes }).toString('base64');
        } else if (clip.text) {
          text = decryptDesktopAesGcm(encKey, clip.ivBase64, clip.text, { aadBytes }).toString('utf8');
        }
      } catch {
        return;
      }
    }

    const entry: DesktopClipboardEntry = {
      clipId: clip.clipId,
      contentType: clip.contentType,
      text,
      imageBase64,
      senderDeviceId: senderId,
      senderDeviceName: trusted.deviceName,
      direction: 'remote',
      createdAt: clip.createdAt,
      expiresAt: clip.expiresAt,
    };
    this.clipboardHistory = [entry, ...this.clipboardHistory];
    this.saveClipboardHistory();
    if (text && this.clipboardSyncEnabled) {
      void setSystemClipboardText(text);
    }
    this.onClipboardReceived?.(entry);
    this.onStateChanged?.();
  }

  private promptSasVerification(peer: DeviceIdentityDescriptor, sasCode: string): void {
    const respond = (matched: boolean) => {
      this.pendingPairingPrompts.delete(peer.deviceId);
      if (matched) {
        this.send(
          'pair:confirm',
          {
            deviceId: this.deviceId,
            fingerprint: this.fingerprint,
            sasVerified: true,
            sessionExpiresAt: Date.now() + 1000 * 60 * 60 * 24 * 30,
          } satisfies PairConfirmPayload,
          peer.deviceId
        );
        this.trustPeer(peer, false);
      } else {
        this.send('pair:reject', { deviceId: this.deviceId }, peer.deviceId);
      }
      this.onStateChanged?.();
    };

    this.pendingPairingPrompts.set(peer.deviceId, { peer, sasCode, respond });
    this.onStateChanged?.();

    if (this.onPairingPrompt) {
      this.onPairingPrompt({ peer, sasCode, confirm: respond });
      return;
    }

    if (process.stdin.isTTY) {
      const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      rl.question(
        `\n[K-SHARE Pairing] Confirm SAS code ${sasCode} from "${peer.deviceName}" (${peer.fingerprint.slice(0, 12)}) [y/N]: `,
        (ans) => {
          rl.close();
          respond(ans.trim().toLowerCase() === 'y');
        }
      );
    }
  }

  initiatePairing(targetDeviceId: string): void {
    const nonce = crypto.randomBytes(16).toString('base64');
    this.pendingPairingNonces.set(targetDeviceId, nonce);
    this.send(
      'pair:request',
      { requester: this.getDescriptor(), nonce } satisfies PairRequestPayload,
      targetDeviceId
    );
  }

  private handleOffer(senderId: string, offer: TransferOfferPayload): void {
    const sender = this.peersMap.get(senderId);
    const trusted = this.trustedDevices.get(senderId);
    const isTrusted = Boolean(trusted && !trusted.revoked);

    const conflictingFiles: string[] = [];
    for (const f of offer.files) {
      const safeRel = sanitizeRelativePath(f.relativePath || f.name);
      const candidate = path.resolve(this.receiveDir, safeRel);
      if (candidate.startsWith(this.receiveDir + path.sep) && fs.existsSync(candidate)) {
        conflictingFiles.push(safeRel);
      }
    }

    const reqObj: DesktopIncomingOfferEvent = {
      senderDeviceId: senderId,
      senderName: sender?.deviceName || offer.senderName,
      isTrusted,
      offer,
      conflictingFiles,
      accept: (policy = 'rename') => this.acceptIncomingOffer(offer.transferId, policy),
      reject: (reason = 'Declined by recipient') => this.rejectIncomingOffer(offer.transferId, reason),
    };
    this.pendingOffers.set(offer.transferId, reqObj);
    this.onStateChanged?.();

    if (
      isTrusted &&
      trusted?.autoAccept &&
      this.acceptanceMode === 'auto-trusted' &&
      conflictingFiles.length === 0
    ) {
      this.acceptIncomingOffer(offer.transferId, 'rename');
      return;
    }

    if (this.onIncomingOffer) {
      this.onIncomingOffer(reqObj);
      return;
    }

    if (process.stdin.isTTY) {
      const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      rl.question(
        `\n[K-SHARE] Incoming transfer from "${reqObj.senderName}" (${offer.files.length} items, ${offer.totalBytes} bytes, trusted=${isTrusted}). Accept? [y/N]: `,
        (ans) => {
          rl.close();
          if (ans.trim().toLowerCase() === 'y') {
            this.acceptIncomingOffer(offer.transferId, conflictingFiles.length > 0 ? 'rename' : 'replace');
          } else {
            this.rejectIncomingOffer(offer.transferId, 'Declined in desktop prompt');
          }
        }
      );
      return;
    }

    if (!this.onStateChanged) {
      this.rejectIncomingOffer(offer.transferId, 'Untrusted offer blocked (no interactive approval handler)');
    }
  }

  acceptIncomingOffer(
    transferId: string,
    conflictPolicy: 'replace' | 'rename' | 'skip' = 'rename'
  ): void {
    const entry = this.pendingOffers.get(transferId);
    if (!entry) return;
    this.pendingOffers.delete(transferId);

    const { senderDeviceId, offer, senderName } = entry;
    fs.mkdirSync(this.receiveDir, { recursive: true });
    if (!hasSufficientDesktopDiskSpace(this.receiveDir, offer.totalBytes)) {
      this.rejectIncomingOffer(transferId, 'storage-full: insufficient disk space in destination folder');
      return;
    }
    const sender = this.peersMap.get(senderDeviceId);
    const trusted = this.trustedDevices.get(senderDeviceId);
    const remoteEcdhSpki = trusted?.ecdhPublicKeySpki || sender?.ecdhPublicKeySpki || '';

    const keyScheme: KeyAgreementScheme =
      offer.keyScheme === 'ecdh-hkdf-sha256-v1' && offer.sessionId && offer.sessionSaltBase64
        ? 'ecdh-hkdf-sha256-v1'
        : 'ecdh-raw-v1';

    let aesKey: Buffer | null = null;
    let hkdfKeys: DesktopDerivedSessionKeys | null = null;

    if (offer.encryptedWithSessionKey) {
      if (!remoteEcdhSpki) {
        this.rejectIncomingOffer(transferId, 'Missing sender ECDH public key for E2EE session');
        return;
      }
      if (keyScheme === 'ecdh-hkdf-sha256-v1' && offer.sessionId && offer.sessionSaltBase64) {
        hkdfKeys = deriveDesktopHkdfSessionKeys(this.ecdhPrivateKey, remoteEcdhSpki, {
          sessionId: offer.sessionId,
          saltBase64: offer.sessionSaltBase64,
          localDeviceId: this.deviceId,
          remoteDeviceId: senderDeviceId,
        });
      } else {
        aesKey = deriveDesktopSharedAesKey(this.ecdhPrivateKey, remoteEcdhSpki);
      }
    }

    const resumeFromChunks: Record<string, number[]> = {};
    let alreadyReceivedBytes = 0;

    for (const f of offer.files) {
      const safeRel = sanitizeRelativePath(f.relativePath || f.name);
      const rawDest = path.resolve(this.receiveDir, safeRel);
      if (!rawDest.startsWith(this.receiveDir + path.sep)) continue;
      if (conflictPolicy === 'skip' && fs.existsSync(rawDest)) continue;

      const finalPath = conflictPolicy === 'rename' ? getUniqueDestPath(rawDest) : rawDest;
      fs.mkdirSync(path.dirname(finalPath), { recursive: true });

      const partPath = `${finalPath}.kshare.part`;
      const resumeMetaPath = `${finalPath}.resume.json`;
      const receivedChunks = new Set<number>();

      if (fs.existsSync(partPath) && fs.existsSync(resumeMetaPath)) {
        try {
          const meta = JSON.parse(fs.readFileSync(resumeMetaPath, 'utf8')) as ResumeManifestFile;
          if (meta.expectedSize === f.size && meta.chunkSize === f.chunkSize) {
            for (const idx of meta.receivedChunks) {
              receivedChunks.add(idx);
              alreadyReceivedBytes += Math.min(f.chunkSize, Math.max(0, f.size - idx * f.chunkSize));
            }
          }
        } catch {
          // Fresh resume state
        }
      }
      if (receivedChunks.size > 0) {
        resumeFromChunks[f.fileId] = Array.from(receivedChunks);
      }

      this.incomingFiles.set(`${offer.transferId}:${f.fileId}`, {
        transferId: offer.transferId,
        fileId: f.fileId,
        senderDeviceId,
        relativePath: safeRel,
        finalPath,
        partPath,
        resumeMetaPath,
        expectedSize: f.size,
        expectedSha256: f.sha256,
        chunkSize: f.chunkSize,
        totalChunks: f.totalChunks,
        encrypted: offer.encryptedWithSessionKey,
        keyScheme,
        sessionId: offer.sessionId,
        sessionSaltBase64: offer.sessionSaltBase64,
        receivedChunks,
        aesKey,
        hkdfKeys,
      });
    }

    const transport: TransportType = this.tcpPeers.has(senderDeviceId) ? 'local-wifi-tcp' : 'websocket-relay';
    this.transfers.set(offer.transferId, {
      transferId: offer.transferId,
      direction: 'receive',
      peerDeviceId: senderDeviceId,
      peerDeviceName: senderName,
      files: offer.files,
      totalBytes: offer.totalBytes,
      transferredBytes: alreadyReceivedBytes,
      state: 'transferring',
      transport,
      encrypted: offer.encryptedWithSessionKey,
      verifiedSha256: false,
      createdAt: Date.now(),
      updatedAt: Date.now(),
    });
    this.onStateChanged?.();

    this.send(
      'transfer:accept',
      {
        transferId: offer.transferId,
        accepted: true,
        conflictPolicy,
        preferredTransport: transport,
        resumeFromChunks,
        selectedKeyScheme: keyScheme,
        receiverTcpEndpoint: this.localTcpPort > 0 ? { host: getLocalLanAddresses()[0], port: this.localTcpPort } : undefined,
      } satisfies TransferAcceptPayload,
      senderDeviceId
    );
  }

  rejectIncomingOffer(transferId: string, reason = 'Declined by user'): void {
    const entry = this.pendingOffers.get(transferId);
    if (!entry) return;
    this.pendingOffers.delete(transferId);
    this.send('transfer:reject', { transferId, reason }, entry.senderDeviceId);
    this.onStateChanged?.();
  }

  private handleChunk(senderId: string, chunk: TransferChunkPayload): void {
    const tracker = this.incomingFiles.get(`${chunk.transferId}:${chunk.fileId}`);
    if (!tracker || tracker.senderDeviceId !== senderId) return;

    let rawBytes: Buffer;
    try {
      if (tracker.encrypted) {
        if (!chunk.ivBase64) throw new Error('Missing IV for encrypted chunk');
        if (tracker.hkdfKeys) {
          if (chunk.authTagBase64) {
            const tagOk = verifyDesktopHmacBase64(
              tracker.hkdfKeys.authKey,
              Buffer.from(`${chunk.ivBase64}|${chunk.chunkSha256}`, 'utf8'),
              chunk.authTagBase64
            );
            if (!tagOk) throw new Error('HMAC authentication tag mismatch');
          }
          const aadBytes = Buffer.from(
            buildChunkAadString(chunk.transferId, chunk.fileId, chunk.chunkIndex, chunk.byteLength),
            'utf8'
          );
          rawBytes = decryptDesktopAesGcm(tracker.hkdfKeys.encryptionKey, chunk.ivBase64, chunk.dataBase64, {
            aadBytes,
          });
        } else if (tracker.aesKey) {
          rawBytes = decryptDesktopAesGcm(tracker.aesKey, chunk.ivBase64, chunk.dataBase64);
        } else {
          throw new Error('Missing decryption key');
        }
      } else {
        rawBytes = Buffer.from(chunk.dataBase64, 'base64');
      }
    } catch {
      this.send(
        'transfer:ack',
        { transferId: chunk.transferId, fileId: chunk.fileId, chunkIndex: chunk.chunkIndex, status: 'decrypt-error' },
        senderId
      );
      return;
    }

    const actualHash = sha256HexBuffer(rawBytes);
    if (actualHash !== chunk.chunkSha256) {
      this.send(
        'transfer:ack',
        { transferId: chunk.transferId, fileId: chunk.fileId, chunkIndex: chunk.chunkIndex, status: 'checksum-mismatch' },
        senderId
      );
      return;
    }

    const fd = fs.openSync(tracker.partPath, fs.existsSync(tracker.partPath) ? 'r+' : 'w+');
    try {
      fs.writeSync(fd, rawBytes, 0, rawBytes.length, chunk.byteOffset);
    } finally {
      fs.closeSync(fd);
    }

    if (!tracker.receivedChunks.has(chunk.chunkIndex)) {
      tracker.receivedChunks.add(chunk.chunkIndex);
      const t = this.transfers.get(chunk.transferId);
      if (t) {
        t.transferredBytes = Math.min(t.totalBytes, t.transferredBytes + rawBytes.length);
        t.updatedAt = Date.now();
      }
    }

    const meta: ResumeManifestFile = {
      transferId: tracker.transferId,
      fileId: tracker.fileId,
      relativePath: tracker.relativePath,
      finalPath: tracker.finalPath,
      partPath: tracker.partPath,
      expectedSize: tracker.expectedSize,
      expectedSha256: tracker.expectedSha256,
      chunkSize: tracker.chunkSize,
      totalChunks: tracker.totalChunks,
      receivedChunks: Array.from(tracker.receivedChunks),
    };
    fs.writeFileSync(tracker.resumeMetaPath, JSON.stringify(meta));

    this.send(
      'transfer:ack',
      { transferId: chunk.transferId, fileId: chunk.fileId, chunkIndex: chunk.chunkIndex, status: 'ok' },
      senderId
    );
  }

  private handleComplete(senderId: string, complete: TransferCompletePayload): void {
    const fileDigests = complete.fileDigests || {};
    const snapshot = this.transfers.get(complete.transferId);
    if (snapshot) {
      snapshot.state = 'verifying';
      snapshot.updatedAt = Date.now();
    }

    let allValid = true;
    let sawAny = false;

    for (const [key, tracker] of Array.from(this.incomingFiles.entries())) {
      if (!key.startsWith(`${complete.transferId}:`)) continue;
      if (tracker.senderDeviceId !== senderId) continue;
      sawAny = true;

      const candidateSha = (fileDigests[tracker.fileId] || tracker.expectedSha256 || '').toLowerCase();
      const hasValidDigest = /^[a-f0-9]{64}$/.test(candidateSha);
      const missingChunkIndices: number[] = [];
      for (let i = 0; i < tracker.totalChunks; i++) {
        if (!tracker.receivedChunks.has(i)) missingChunkIndices.push(i);
      }

      if (!hasValidDigest || missingChunkIndices.length > 0 || !fs.existsSync(tracker.partPath)) {
        allValid = false;
        this.send(
          'transfer:verified',
          {
            transferId: complete.transferId,
            fileId: tracker.fileId,
            verifiedSha256: '',
            integrityValid: false,
            bytesReceived: fs.existsSync(tracker.partPath) ? fs.statSync(tracker.partPath).size : 0,
            missingChunkIndices,
            retryRequested: true,
          } satisfies TransferVerifiedPayload,
          senderId
        );
        continue;
      }

      const stat = fs.statSync(tracker.partPath);
      const hash = crypto.createHash('sha256');
      const streamFd = fs.openSync(tracker.partPath, 'r');
      const buf = Buffer.alloc(Math.min(262144, Math.max(1, stat.size)));
      let pos = 0;
      try {
        while (pos < stat.size) {
          const n = fs.readSync(streamFd, buf, 0, Math.min(buf.length, stat.size - pos), pos);
          if (n <= 0) break;
          hash.update(buf.subarray(0, n));
          pos += n;
        }
      } finally {
        fs.closeSync(streamFd);
      }

      const actualSha = hash.digest('hex');
      const valid = stat.size === tracker.expectedSize && actualSha === candidateSha;
      if (!valid) allValid = false;

      if (valid) {
        fs.renameSync(tracker.partPath, tracker.finalPath);
        if (fs.existsSync(tracker.resumeMetaPath)) fs.unlinkSync(tracker.resumeMetaPath);
        this.incomingFiles.delete(key);
        this.onFileVerified?.({
          transferId: complete.transferId,
          fileId: tracker.fileId,
          path: tracker.finalPath,
          relativePath: tracker.relativePath,
          bytesReceived: stat.size,
          sha256: actualSha,
        });
      }

      this.send(
        'transfer:verified',
        {
          transferId: complete.transferId,
          fileId: tracker.fileId,
          verifiedSha256: actualSha,
          integrityValid: valid,
          bytesReceived: stat.size,
          retryRequested: !valid,
        } satisfies TransferVerifiedPayload,
        senderId
      );
    }

    if (snapshot && sawAny) {
      snapshot.state = allValid ? 'completed' : 'failed';
      snapshot.verifiedSha256 = allValid;
      snapshot.errorMessage = allValid ? undefined : 'Whole-file SHA-256 verification failed';
      snapshot.updatedAt = Date.now();
      this.recordHistory(snapshot);
      this.onTransferCompleted?.({
        transferId: complete.transferId,
        direction: 'receive',
        verifiedSha256: allValid,
      });
      this.onStateChanged?.();
    }
  }

  private handleVerifiedAck(_senderId: string, ver: TransferVerifiedPayload): void {
    const ctx = this.outgoingContexts.get(ver.transferId);
    const snapshot = this.transfers.get(ver.transferId);
    if (!ctx || !snapshot) return;

    ctx.verifiedFiles.set(ver.fileId, ver);

    if (!ver.integrityValid) {
      if (!ctx.retryAttempted) {
        ctx.retryAttempted = true;
        ctx.verifiedFiles.delete(ver.fileId);
        const resumeMap: Record<string, number[]> = {};
        for (const f of ctx.offer.files) {
          if (f.fileId !== ver.fileId) {
            resumeMap[f.fileId] = Array.from({ length: f.totalChunks }, (_, idx) => idx);
          } else if (ver.missingChunkIndices && ver.missingChunkIndices.length > 0) {
            const missingSet = new Set(ver.missingChunkIndices);
            resumeMap[f.fileId] = Array.from({ length: f.totalChunks }, (_, idx) => idx).filter(
              (idx) => !missingSet.has(idx)
            );
          }
        }
        snapshot.state = 'transferring';
        snapshot.errorMessage = 'Retrying unverified file chunks';
        snapshot.updatedAt = Date.now();
        this.onStateChanged?.();
        void this.streamOfferFiles(ctx, resumeMap);
        return;
      }

      snapshot.state = 'failed';
      snapshot.verifiedSha256 = false;
      snapshot.errorMessage = 'Recipient SHA-256 verification failed after retry';
      snapshot.updatedAt = Date.now();
      this.recordHistory(snapshot);
      this.onTransferCompleted?.({ transferId: ver.transferId, direction: 'send', verifiedSha256: false });
      this.onStateChanged?.();
      return;
    }

    const allVerified =
      ctx.offer.files.length > 0 &&
      ctx.offer.files.every((f) => ctx.verifiedFiles.get(f.fileId)?.integrityValid === true);
    if (allVerified) {
      snapshot.state = 'completed';
      snapshot.verifiedSha256 = true;
      snapshot.errorMessage = undefined;
      snapshot.updatedAt = Date.now();
      this.recordHistory(snapshot);
      this.onTransferCompleted?.({ transferId: ver.transferId, direction: 'send', verifiedSha256: true });
      this.onStateChanged?.();
    }
  }

  /**
   * Sends local files and recursive folders to one or more connected peers.
   * Automatically negotiates Local TCP when a peer advertises a tcpEndpoint.
   */
  async sendPaths(
    inputPaths: string[],
    targetDeviceIds: string[],
    options?: {
      encryptE2EE?: boolean;
      chunkSize?: number;
      folderName?: string;
    }
  ): Promise<string[]> {
    const chunkSize = options?.chunkSize || this.chunkSizeBytes;
    const encryptE2EE = options?.encryptE2EE ?? this.encryptByDefault;
    const collected: Array<{ filePath: string; relativePath: string; size: number; mtimeMs: number }> = [];

    const walk = (absPath: string, relPrefix: string) => {
      const stat = fs.statSync(absPath);
      if (stat.isFile()) {
        collected.push({
          filePath: absPath,
          relativePath: sanitizeRelativePath(relPrefix || path.basename(absPath)),
          size: stat.size,
          mtimeMs: stat.mtimeMs,
        });
      } else if (stat.isDirectory()) {
        const dirName = path.basename(absPath);
        const nextPrefix = relPrefix || dirName;
        for (const entry of fs.readdirSync(absPath)) {
          walk(path.join(absPath, entry), `${nextPrefix}/${entry}`);
        }
      }
    };

    for (const p of inputPaths) {
      const resolved = path.resolve(p);
      walk(resolved, path.basename(resolved));
    }
    if (collected.length === 0) throw new Error('No files found in specified paths');

    const manifests: FileEntryManifest[] = collected.map((item) => ({
      fileId: crypto.randomUUID(),
      name: path.basename(item.filePath),
      relativePath: item.relativePath,
      size: item.size,
      mimeType: 'application/octet-stream',
      sha256: 'streaming',
      chunkSize,
      totalChunks: Math.max(1, Math.ceil(item.size / chunkSize)),
      lastModified: Math.round(item.mtimeMs),
    }));
    const totalBytes = manifests.reduce((s, m) => s + m.size, 0);
    const isFolderBundle = Boolean(options?.folderName || manifests.some((m) => m.relativePath.includes('/')));
    const transferIds: string[] = [];

    for (const targetId of targetDeviceIds) {
      const peer = this.peersMap.get(targetId);
      const tcpEndpoint = this.getPeerTcpEndpoint(targetId);
      if (tcpEndpoint && !this.tcpPeers.has(targetId)) {
        try {
          await this.connectTcpPeer(targetId, tcpEndpoint.host, tcpEndpoint.port);
        } catch {
          // Gracefully continue over WebSocket relay if direct TCP blocked
        }
      }

      const transferId = crypto.randomUUID();
      transferIds.push(transferId);
      manifests.forEach((m, idx) => {
        this.outgoingSources.set(`${transferId}:${m.fileId}`, {
          filePath: collected[idx].filePath,
          manifest: m,
        });
      });

      const keyScheme = selectKeyAgreementScheme(peer?.protocolVersion, peer?.capabilities);
      const sessionId = crypto.randomUUID();
      const sessionSaltBase64 = crypto.randomBytes(16).toString('base64');

      const offer: TransferOfferPayload = {
        transferId,
        broadcastGroupId: targetDeviceIds.length > 1 ? crypto.randomUUID() : undefined,
        senderName: this.deviceName,
        senderFingerprint: this.fingerprint,
        files: manifests,
        totalBytes,
        isFolderBundle,
        folderName: options?.folderName,
        encryptedWithSessionKey: encryptE2EE,
        initiatedByGesture: false,
        expiresAt: Date.now() + 1000 * 60 * 10,
        sessionId,
        sessionSaltBase64,
        keyScheme,
        keyVersion: this.keys.keyEpoch || 1,
        senderTcpEndpoint: this.localTcpPort > 0 ? { host: getLocalLanAddresses()[0], port: this.localTcpPort } : undefined,
      };

      this.outgoingContexts.set(transferId, {
        targetId,
        offer,
        keyScheme,
        sessionId,
        sessionSaltBase64,
        nonceCounter: 0,
        aesKey: null,
        hkdfKeys: null,
        fileDigests: {},
        verifiedFiles: new Map(),
        retryAttempted: false,
      });

      this.transfers.set(transferId, {
        transferId,
        direction: 'send',
        peerDeviceId: targetId,
        peerDeviceName: peer?.deviceName || targetId,
        files: manifests,
        totalBytes,
        transferredBytes: 0,
        state: 'awaiting-acceptance',
        transport: this.tcpPeers.has(targetId) ? 'local-wifi-tcp' : 'websocket-relay',
        encrypted: encryptE2EE,
        verifiedSha256: false,
        createdAt: Date.now(),
        updatedAt: Date.now(),
      });
      this.onStateChanged?.();

      this.send('transfer:offer', offer, targetId);
    }

    return transferIds;
  }

  private async handleTransferAccepted(targetId: string, acc: TransferAcceptPayload): Promise<void> {
    const ctx = this.outgoingContexts.get(acc.transferId);
    if (!ctx) return;
    if (acc.selectedKeyScheme) {
      ctx.keyScheme = acc.selectedKeyScheme;
    }
    const peer = this.peersMap.get(targetId);
    const trusted = this.trustedDevices.get(targetId);
    const remoteEcdhSpki = trusted?.ecdhPublicKeySpki || peer?.ecdhPublicKeySpki || '';

    if (ctx.offer.encryptedWithSessionKey && remoteEcdhSpki) {
      if (ctx.keyScheme === 'ecdh-hkdf-sha256-v1') {
        ctx.hkdfKeys = deriveDesktopHkdfSessionKeys(this.ecdhPrivateKey, remoteEcdhSpki, {
          sessionId: ctx.sessionId,
          saltBase64: ctx.sessionSaltBase64,
          localDeviceId: this.deviceId,
          remoteDeviceId: targetId,
        });
      } else {
        ctx.aesKey = deriveDesktopSharedAesKey(this.ecdhPrivateKey, remoteEcdhSpki);
      }
    }

    const t = this.transfers.get(acc.transferId);
    if (t) {
      t.state = 'transferring';
      t.transport = this.tcpPeers.has(targetId) ? 'local-wifi-tcp' : 'websocket-relay';
      t.updatedAt = Date.now();
      this.onStateChanged?.();
    }

    await this.streamOfferFiles(ctx, acc.resumeFromChunks || {});
  }

  private async handleResumeRequest(senderId: string, req: TransferResumeRequestPayload): Promise<void> {
    const ctx = this.outgoingContexts.get(req.transferId);
    if (!ctx || ctx.targetId !== senderId) return;
    await this.streamOfferFiles(ctx, { [req.fileId]: req.receivedChunkIndices });
  }

  private async streamOfferFiles(
    ctx: OutgoingSendContext,
    resumeMap: Record<string, number[]>
  ): Promise<void> {
    const snapshot = this.transfers.get(ctx.offer.transferId);
    let bytesSent = 0;

    try {
      for (const m of ctx.offer.files) {
        const src = this.outgoingSources.get(`${ctx.offer.transferId}:${m.fileId}`);
        if (!src) continue;
        const skipped = new Set(resumeMap[m.fileId] || []);
        const fileHash = crypto.createHash('sha256');
        const fd = fs.openSync(src.filePath, 'r');

        try {
          for (let idx = 0; idx < m.totalChunks; idx++) {
            if (this.cancelledTransfers.has(ctx.offer.transferId)) return;
            while (this.pausedTransfers.has(ctx.offer.transferId)) {
              await new Promise((r) => setTimeout(r, 150));
              if (this.cancelledTransfers.has(ctx.offer.transferId)) return;
            }

            const offset = idx * m.chunkSize;
            const len = Math.min(m.chunkSize, Math.max(0, m.size - offset));
            const rawBuf = Buffer.alloc(len);
            if (len > 0) fs.readSync(fd, rawBuf, 0, len, offset);
            fileHash.update(rawBuf);

            if (skipped.has(idx)) {
              bytesSent += rawBuf.length;
              continue;
            }

            const chunkSha256 = sha256HexBuffer(rawBuf);
            let dataBase64: string;
            let ivBase64: string | undefined;
            let nonceCounter: number | undefined;
            let authTagBase64: string | undefined;

            if (ctx.hkdfKeys) {
              nonceCounter = ++ctx.nonceCounter;
              const aadBytes = Buffer.from(
                buildChunkAadString(ctx.offer.transferId, m.fileId, idx, rawBuf.length),
                'utf8'
              );
              const enc = encryptDesktopAesGcm(ctx.hkdfKeys.encryptionKey, rawBuf, {
                aadBytes,
                nonceCounter,
              });
              dataBase64 = enc.ciphertextBase64;
              ivBase64 = enc.ivBase64;
              authTagBase64 = computeDesktopHmacBase64(
                ctx.hkdfKeys.authKey,
                Buffer.from(`${ivBase64}|${chunkSha256}`, 'utf8')
              );
            } else if (ctx.aesKey) {
              const enc = encryptDesktopAesGcm(ctx.aesKey, rawBuf);
              dataBase64 = enc.ciphertextBase64;
              ivBase64 = enc.ivBase64;
            } else {
              dataBase64 = rawBuf.toString('base64');
            }

            await this.sendChunkAndAwaitAck(ctx.targetId, {
              transferId: ctx.offer.transferId,
              fileId: m.fileId,
              chunkIndex: idx,
              totalChunks: m.totalChunks,
              byteOffset: offset,
              byteLength: rawBuf.length,
              dataBase64,
              ivBase64,
              nonceCounter,
              authTagBase64,
              chunkSha256,
            });
            bytesSent += rawBuf.length;
            if (snapshot) {
              snapshot.transferredBytes = Math.min(snapshot.totalBytes, bytesSent);
              snapshot.updatedAt = Date.now();
            }
          }
        } finally {
          fs.closeSync(fd);
        }
        ctx.fileDigests[m.fileId] = fileHash.digest('hex');
      }

      if (snapshot) {
        snapshot.state = 'verifying';
        snapshot.updatedAt = Date.now();
        this.onStateChanged?.();
      }

      this.send(
        'transfer:complete',
        {
          transferId: ctx.offer.transferId,
          fileDigests: ctx.fileDigests,
          allChunksTransmitted: true,
        } satisfies TransferCompletePayload,
        ctx.targetId
      );
    } catch (err) {
      if (snapshot) {
        snapshot.state = 'failed';
        snapshot.errorMessage = err instanceof Error ? err.message : 'Transfer failed';
        snapshot.updatedAt = Date.now();
        this.recordHistory(snapshot);
        this.onStateChanged?.();
      }
    }
  }

  private sendChunkAndAwaitAck(targetId: string, chunk: TransferChunkPayload): Promise<void> {
    const key = `${chunk.transferId}:${chunk.fileId}:${chunk.chunkIndex}`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.ackWaiters.delete(key);
        reject(new Error(`Timeout waiting for chunk ${chunk.chunkIndex} ACK`));
      }, 15000);
      this.ackWaiters.set(key, (ack) => {
        clearTimeout(timer);
        if (ack.status === 'ok') resolve();
        else reject(new Error(`Chunk ${chunk.chunkIndex} failed: ${ack.status}`));
      });
      this.send('transfer:chunk', chunk, targetId);
    });
  }

  sendClipboardToTrustedDevices(
    text: string,
    expiryMinutes = this.autoDeleteClipboardMinutes,
    options?: { sensitiveAuthorized?: boolean; imageBase64?: string }
  ): number {
    if (!options?.imageBase64) {
      const sens = inspectDesktopClipboardSensitivity(text);
      if (sens.isSensitive && !options?.sensitiveAuthorized) {
        throw new Error(`Sensitive clipboard content blocked: ${sens.reasons.join('; ')}`);
      }
    }

    let sent = 0;
    const now = Date.now();
    const expiresAt = now + expiryMinutes * 60 * 1000;
    const isImage = Boolean(options?.imageBase64);
    const contentType: ClipboardSyncPayload['contentType'] = isImage
      ? 'image/png'
      : /^https?:\/\//i.test(text.trim())
        ? 'text/uri-list'
        : 'text/plain';

    for (const peer of this.peersMap.values()) {
      const trusted = this.trustedDevices.get(peer.deviceId);
      if (!trusted || trusted.revoked) continue;

      const clipId = crypto.randomUUID();
      const keyScheme = selectKeyAgreementScheme(peer.protocolVersion, peer.capabilities);
      let encKey: Buffer;
      let sessionSaltBase64: string | undefined;
      let aadBytes: Buffer | undefined;

      if (keyScheme === 'ecdh-hkdf-sha256-v1') {
        sessionSaltBase64 = crypto.randomBytes(16).toString('base64');
        encKey = deriveDesktopHkdfSessionKeys(this.ecdhPrivateKey, trusted.ecdhPublicKeySpki, {
          sessionId: clipId,
          saltBase64: sessionSaltBase64,
          localDeviceId: this.deviceId,
          remoteDeviceId: peer.deviceId,
        }).encryptionKey;
        aadBytes = Buffer.from(buildClipboardAadString(clipId, this.deviceId), 'utf8');
      } else {
        encKey = deriveDesktopSharedAesKey(this.ecdhPrivateKey, trusted.ecdhPublicKeySpki);
      }

      if (isImage && options?.imageBase64) {
        const enc = encryptDesktopAesGcm(encKey, Buffer.from(options.imageBase64, 'base64'), { aadBytes });
        this.send(
          'clipboard:sync',
          {
            clipId,
            contentType,
            text: text.trim() || undefined,
            imageBase64: enc.ciphertextBase64,
            ivBase64: enc.ivBase64,
            sessionSaltBase64,
            keyScheme,
            encrypted: true,
            sensitiveAuthorized: Boolean(options.sensitiveAuthorized),
            expiresAt,
            createdAt: now,
          } satisfies ClipboardSyncPayload,
          peer.deviceId
        );
      } else {
        const enc = encryptDesktopAesGcm(encKey, Buffer.from(text, 'utf8'), { aadBytes });
        this.send(
          'clipboard:sync',
          {
            clipId,
            contentType,
            text: enc.ciphertextBase64,
            ivBase64: enc.ivBase64,
            sessionSaltBase64,
            keyScheme,
            encrypted: true,
            sensitiveAuthorized: Boolean(options?.sensitiveAuthorized),
            expiresAt,
            createdAt: now,
          } satisfies ClipboardSyncPayload,
          peer.deviceId
        );
      }
      sent += 1;
    }

    const localEntry: DesktopClipboardEntry = {
      clipId: crypto.randomUUID(),
      contentType,
      text: text.trim() || undefined,
      imageBase64: options?.imageBase64,
      senderDeviceId: this.deviceId,
      senderDeviceName: this.deviceName,
      direction: 'local',
      createdAt: now,
      expiresAt,
    };
    this.clipboardHistory = [localEntry, ...this.clipboardHistory];
    this.saveClipboardHistory();
    this.onStateChanged?.();
    return sent;
  }

  private send<P>(type: ProtocolEnvelope['type'], payload: P, targetDeviceId?: string): void {
    const env: ProtocolEnvelope = {
      protocolVersion: KSHARE_PROTOCOL_VERSION,
      messageId: crypto.randomUUID(),
      seq: this.seq++,
      timestamp: Date.now(),
      senderDeviceId: this.deviceId,
      targetDeviceId,
      type,
      payload,
    };
    env.signature = signDesktopEnvelope(env, this.signingPrivateKey);

    if (targetDeviceId && this.tcpPeers.has(targetDeviceId)) {
      const sock = this.tcpPeers.get(targetDeviceId)!;
      if (!sock.destroyed) {
        const body = Buffer.from(JSON.stringify(env), 'utf8');
        const frame = Buffer.alloc(4 + body.length);
        frame.writeUInt32BE(body.length, 0);
        body.copy(frame, 4);
        sock.write(frame);
        return;
      }
    }

    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(env));
    }
  }
}

async function runCli(): Promise<void> {
  const args = process.argv.slice(2);
  const getArg = (flag: string, fallback?: string): string | undefined => {
    const idx = args.indexOf(flag);
    return idx >= 0 && args[idx + 1] ? args[idx + 1] : fallback;
  };
  const hasFlag = (flag: string) => args.includes(flag);

  const isCoordinator = hasFlag('--coordinator');
  const openGui = hasFlag('--gui');
  const port = Number(getArg('--port', '3737'));
  const guiPort = Number(getArg('--gui-port', '0'));
  const room = getArg('--room', 'kshare-local-mesh') || 'kshare-local-mesh';
  const url = getArg('--url', 'ws://127.0.0.1:3000/ws/kshare') || 'ws://127.0.0.1:3000/ws/kshare';
  const receiveDir = getArg('--dir');
  const acceptMode = (getArg('--accept', 'always-ask') as AcceptanceMode) || 'always-ask';

  const agent = new KShareDesktopAgent({
    serverUrl: url,
    roomId: room,
    receiveDir,
    acceptanceMode: acceptMode,
    onFileVerified: (ev) => {
      console.log(`[K-SHARE Verified] Saved ${ev.relativePath} (${ev.bytesReceived} B, SHA-256 ${ev.sha256.slice(0, 12)}) -> ${ev.path}`);
    },
    onOfferRejected: (info) => {
      console.log(`[K-SHARE Rejected] Transfer ${info.transferId}: ${info.reason}`);
    },
  });

  if (isCoordinator) {
    const coord = await agent.startLanCoordinator(port);
    console.log(`[K-SHARE LAN Coordinator] Offline WS signaling ready at ${coord.wsUrl}`);
  }

  const tcpPort = await agent.startLocalTcpServer(0);
  agent.startUdpLanDiscovery(tcpPort);

  try {
    await agent.start();
  } catch (err) {
    if (!openGui) throw err;
    console.warn(`[K-SHARE Desktop] Relay unreachable (${err instanceof Error ? err.message : 'offline'}); running in offline LAN mode.`);
  }

  console.log(`[K-SHARE Desktop Agent] Device ${agent.deviceId} active in room "${room}" (TCP :${tcpPort})`);

  if (openGui) {
    const { startDesktopGuiServer } = await import('./gui.ts');
    const gui = await startDesktopGuiServer(agent, { port: guiPort, openWindow: !hasFlag('--no-open') });
    console.log(`[K-SHARE Desktop GUI] Local interface ready at ${gui.url}`);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  void runCli();
}
