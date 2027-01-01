/**
 * K-SHARE Cross-Platform Desktop Agent (Windows / macOS / Linux)
 * - Separate persisted ECDSA P-256 signing identity & ECDH P-256 key-exchange identity
 * - Full canonical IEEE P1363 ECDSA signatures over envelope headers + payload
 * - Replay protection window and pinned trusted-device verification
 * - Interactive / policy-gated incoming transfer approval (never auto-accepts untrusted peers)
 * - Encrypted ECDH -> AES-256-GCM chunking + incremental SHA-256 verification before file promotion
 * - Resumable `.kshare.part` + `.resume.json` interrupted-transfer recovery
 * - Optional Offline LAN Coordinator (--coordinator) + UDP LAN discovery + Direct Local TCP transport
 *
 * Usage:
 *   npx tsx desktop/kshare-agent.ts --url ws://127.0.0.1:3000/ws/kshare --room kshare-local-mesh
 *   npx tsx desktop/kshare-agent.ts --coordinator --port 3737 --room studio-lan
 */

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
  buildCanonicalSigningObject,
  canonicalJsonStringify,
  DEFAULT_CHUNK_SIZE_BYTES,
  isValidDeviceIdForFingerprint,
  KSHARE_MIN_SUPPORTED_VERSION,
  KSHARE_PROTOCOL_VERSION,
  ReplayProtectionWindow,
  sanitizeRelativePath,
  type AcceptanceMode,
  type ClipboardSyncPayload,
  type DeviceIdentityDescriptor,
  type DevicePlatform,
  type FileEntryManifest,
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
  type TransferVerifiedPayload,
} from '../shared/protocol/kshareProtocol.ts';

const UDP_DISCOVERY_PORT = 41234;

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

interface PersistedDesktopKeys {
  deviceId: string;
  fingerprint: string;
  signingPublicKeySpki: string;
  signingPrivateKeyPem: string;
  ecdhPublicKeySpki: string;
  ecdhPrivateKeyPem: string;
  createdAt: number;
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
  receivedChunks: Set<number>;
  aesKey: Buffer | null;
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

export function sha256HexBuffer(data: Buffer | string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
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

export function signDesktopEnvelope(
  envelope: ProtocolEnvelope,
  signingPrivateKey: crypto.KeyObject
): string {
  const canonical = canonicalJsonStringify(buildCanonicalSigningObject(envelope));
  const sig = crypto.sign('sha256', Buffer.from(canonical, 'utf8'), {
    key: signingPrivateKey,
    dsaEncoding: 'ieee-p1363',
  });
  return sig.toString('base64');
}

export function verifyDesktopEnvelopeSignature(
  envelope: ProtocolEnvelope,
  publicKeySpkiBase64: string
): boolean {
  try {
    if (!envelope.signature || !publicKeySpkiBase64) return false;
    const pubKey = crypto.createPublicKey({
      key: Buffer.from(publicKeySpkiBase64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    const canonical = canonicalJsonStringify(buildCanonicalSigningObject(envelope));
    return crypto.verify(
      'sha256',
      Buffer.from(canonical, 'utf8'),
      { key: pubKey, dsaEncoding: 'ieee-p1363' },
      Buffer.from(envelope.signature, 'base64')
    );
  } catch {
    return false;
  }
}

/**
 * Interoperable with Web Crypto subtle.deriveKey('ECDH', 'AES-GCM', 256)
 * and Android KeyAgreement.getInstance("ECDH") raw 32-byte P-256 secret.
 */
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

/**
 * AES-256-GCM output format matching Web Crypto & Android JCA:
 * 12-byte random IV + ciphertext concatenated with 16-byte authentication tag.
 */
export function encryptDesktopAesGcm(
  aesKeyBytes: Buffer,
  plaintext: Buffer
): { ivBase64: string; ciphertextBase64: string } {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', aesKeyBytes, iv);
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
  ciphertextWithTagBase64: string
): Buffer {
  const iv = Buffer.from(ivBase64, 'base64');
  const combined = Buffer.from(ciphertextWithTagBase64, 'base64');
  if (combined.length < 16) {
    throw new Error('Ciphertext shorter than 16-byte GCM authentication tag');
  }
  const ciphertext = combined.subarray(0, combined.length - 16);
  const authTag = combined.subarray(combined.length - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', aesKeyBytes, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function getUniqueDestPath(desiredPath: string): string {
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

export class KShareDesktopAgent {
  private ws: WebSocket | null = null;
  private localCoordinatorHttp: http.Server | null = null;
  private localCoordinatorWss: WebSocketServer | null = null;
  private tcpServer: net.Server | null = null;
  private tcpPeers = new Map<string, net.Socket>();
  private udpSocket: dgram.Socket | null = null;
  private udpBeaconTimer: NodeJS.Timeout | null = null;

  private seq = Date.now() * 100;
  private readonly stateDir: string;
  private readonly receiveDir: string;
  private readonly keys: PersistedDesktopKeys;
  private readonly signingPrivateKey: crypto.KeyObject;
  private readonly ecdhPrivateKey: crypto.KeyObject;

  readonly deviceId: string;
  readonly fingerprint: string;
  private readonly deviceName: string;
  private readonly roomId: string;
  private serverUrl: string;
  private acceptanceMode: AcceptanceMode;
  private readonly descriptor: DeviceIdentityDescriptor;

  private peersMap = new Map<string, DeviceIdentityDescriptor>();
  private peerTcpEndpoints = new Map<string, { host: string; port: number }>();
  private trustedDevices = new Map<string, DesktopTrustedDevice>();
  private replayGuard = new ReplayProtectionWindow(5 * 60 * 1000);

  private pendingPairingNonces = new Map<string, string>();
  private pendingOffers = new Map<string, { senderDeviceId: string; offer: TransferOfferPayload }>();
  private incomingFiles = new Map<string, IncomingFileTracker>();
  private outgoingSources = new Map<string, { filePath: string; manifest: FileEntryManifest }>();
  private outgoingOffers = new Map<string, TransferOfferPayload>();
  private ackWaiters = new Map<string, (ack: TransferAckPayload) => void>();

  private onIncomingOffer?: (ev: DesktopIncomingOfferEvent) => void;
  private onPairingPrompt?: (ev: DesktopPairingPromptEvent) => void;
  private onFileVerified?: (ev: DesktopVerifiedFileEvent) => void;
  private onOfferRejected?: (info: { transferId: string; reason: string }) => void;
  private onPeersChanged?: (peers: DeviceIdentityDescriptor[]) => void;
  private onClipboardReceived?: (item: { senderDeviceId: string; text: string; createdAt: number }) => void;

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
    onOfferRejected?: (info: { transferId: string; reason: string }) => void;
    onPeersChanged?: (peers: DeviceIdentityDescriptor[]) => void;
    onClipboardReceived?: (item: { senderDeviceId: string; text: string; createdAt: number }) => void;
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
    this.onOfferRejected = options?.onOfferRejected;
    this.onPeersChanged = options?.onPeersChanged;
    this.onClipboardReceived = options?.onClipboardReceived;

    fs.mkdirSync(this.stateDir, { recursive: true });
    fs.mkdirSync(this.receiveDir, { recursive: true });

    this.keys = this.loadOrCreateIdentityKeys();
    this.signingPrivateKey = crypto.createPrivateKey(this.keys.signingPrivateKeyPem);
    this.ecdhPrivateKey = crypto.createPrivateKey(this.keys.ecdhPrivateKeyPem);
    this.deviceId = this.keys.deviceId;
    this.fingerprint = this.keys.fingerprint;
    this.loadTrustedDevices();

    this.descriptor = {
      deviceId: this.deviceId,
      deviceName: this.deviceName,
      platform: detectDesktopPlatform(),
      osVersion: `${os.type()} ${os.release()}`,
      protocolVersion: KSHARE_PROTOCOL_VERSION,
      minProtocolVersion: KSHARE_MIN_SUPPORTED_VERSION,
      publicKeySpki: this.keys.signingPublicKeySpki,
      ecdhPublicKeySpki: this.keys.ecdhPublicKeySpki,
      fingerprint: this.fingerprint,
      capabilities: ['file-transfer', 'folder-transfer', 'chunk-resume', 'e2ee-aes-gcm', 'ws-relay', 'clipboard-sync', 'broadcast-multi'],
      transports: ['websocket-relay', 'local-wifi-tcp'],
      visibility: 'everyone',
      roomId: this.roomId,
      lastSeenAt: Date.now(),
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
          return parsed;
        }
      } catch {
        // Regenerate if corrupt
      }
    }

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
    fs.writeFileSync(file, JSON.stringify(Array.from(this.trustedDevices.values()), null, 2), {
      mode: 0o600,
    });
  }

  getDescriptor(): DeviceIdentityDescriptor {
    return this.descriptor;
  }

  getPeers(): DeviceIdentityDescriptor[] {
    return Array.from(this.peersMap.values());
  }

  getTrustedDevices(): DesktopTrustedDevice[] {
    return Array.from(this.trustedDevices.values());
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
    return rec;
  }

  /**
   * Starts a local zero-internet coordinator (HTTP health + WS /ws/kshare) right on this desktop
   * so browsers, phones, and other desktop agents on the same LAN/hotspot work offline.
   */
  async startLanCoordinator(port = 3737): Promise<{ port: number; wsUrl: string }> {
    const rooms = new Map<string, Map<string, { socket: WebSocket; descriptor: DeviceIdentityDescriptor }>>();
    const verifier = new ReplayProtectionWindow(5 * 60 * 1000);

    const server = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, mode: 'kshare-lan-coordinator', room: this.roomId }));
    });
    const wss = new WebSocketServer({ server, path: '/ws/kshare' });

    wss.on('connection', (socket) => {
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
        const check = verifier.validate(env, Date.now());
        if (!check.valid) {
          sendRaw({
            protocolVersion: KSHARE_PROTOCOL_VERSION,
            messageId: crypto.randomUUID(),
            seq: 1,
            timestamp: Date.now(),
            senderDeviceId: 'kshare-lan-coordinator',
            targetDeviceId: env.senderDeviceId,
            type: 'error',
            payload: { code: 'REPLAY_DETECTED', message: check.reason || 'Replay blocked', recoverable: true },
          });
          return;
        }

        if (env.type === 'device:register') {
          const desc = env.payload as DeviceIdentityDescriptor;
          if (
            desc.deviceId !== env.senderDeviceId ||
            !verifyDesktopDescriptorIdentity(desc) ||
            !verifyDesktopEnvelopeSignature(env, desc.publicKeySpki)
          ) {
            sendRaw({
              protocolVersion: KSHARE_PROTOCOL_VERSION,
              messageId: crypto.randomUUID(),
              seq: 1,
              timestamp: Date.now(),
              senderDeviceId: 'kshare-lan-coordinator',
              targetDeviceId: env.senderDeviceId,
              type: 'error',
              payload: { code: 'INVALID_SIGNATURE', message: 'Signature or identity binding failed', recoverable: false },
            });
            return;
          }

          registeredDeviceId = desc.deviceId;
          registeredRoomId = desc.roomId || this.roomId;
          registeredPublicKey = desc.publicKeySpki;

          if (!rooms.has(registeredRoomId)) rooms.set(registeredRoomId, new Map());
          const room = rooms.get(registeredRoomId)!;
          room.set(registeredDeviceId, { socket, descriptor: { ...desc, lastSeenAt: Date.now() } });

          const sendRoomList = () => {
            const allPeers = Array.from(room.values())
              .filter((p) => p.descriptor.visibility !== 'hidden')
              .map((p) => p.descriptor);
            for (const [id, peer] of room.entries()) {
              if (peer.socket.readyState === WebSocket.OPEN) {
                peer.socket.send(
                  JSON.stringify({
                    protocolVersion: KSHARE_PROTOCOL_VERSION,
                    messageId: crypto.randomUUID(),
                    seq: Date.now(),
                    timestamp: Date.now(),
                    senderDeviceId: 'kshare-lan-coordinator',
                    targetDeviceId: id,
                    type: 'device:list',
                    payload: { devices: allPeers.filter((d) => d.deviceId !== id) },
                  } satisfies ProtocolEnvelope)
                );
              }
            }
          };
          sendRoomList();
          return;
        }

        if (!registeredDeviceId || env.senderDeviceId !== registeredDeviceId) return;
        if (!verifyDesktopEnvelopeSignature(env, registeredPublicKey)) return;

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
        const room = rooms.get(registeredRoomId);
        if (room) {
          room.delete(registeredDeviceId);
          broadcastRoom(registeredRoomId, {
            protocolVersion: KSHARE_PROTOCOL_VERSION,
            messageId: crypto.randomUUID(),
            seq: Date.now(),
            timestamp: Date.now(),
            senderDeviceId: 'kshare-lan-coordinator',
            type: 'device:departed',
            payload: { deviceId: registeredDeviceId },
          });
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(port, '0.0.0.0', resolve));
    const addr = server.address();
    const actualPort = typeof addr === 'object' && addr ? addr.port : port;
    this.localCoordinatorHttp = server;
    this.localCoordinatorWss = wss;
    this.serverUrl = `ws://127.0.0.1:${actualPort}/ws/kshare`;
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
            const env = JSON.parse(payloadBuf.toString('utf8')) as ProtocolEnvelope;
            if (env.senderDeviceId) {
              this.tcpPeers.set(env.senderDeviceId, sock);
            }
            this.handleIncomingRaw(payloadBuf.toString('utf8'));
          } catch {
            // Ignore malformed frame
          }
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(port, '0.0.0.0', resolve));
    this.tcpServer = server;
    const addr = server.address();
    return typeof addr === 'object' && addr ? addr.port : port;
  }

  /**
   * Broadcasts & listens for K-SHARE peer presence via UDP LAN beacons (offline zero-config).
   */
  startUdpLanDiscovery(localTcpPort: number): void {
    try {
      const udp = dgram.createSocket({ type: 'udp4', reuseAddr: true });
      this.udpSocket = udp;
      udp.on('message', (msg, rinfo) => {
        try {
          const pkt = JSON.parse(msg.toString('utf8')) as {
            kind: string;
            descriptor: DeviceIdentityDescriptor;
            tcpPort?: number;
          };
          if (
            pkt.kind === 'kshare-lan-beacon' &&
            pkt.descriptor &&
            pkt.descriptor.deviceId !== this.deviceId &&
            pkt.descriptor.roomId === this.roomId &&
            verifyDesktopDescriptorIdentity(pkt.descriptor)
          ) {
            this.peersMap.set(pkt.descriptor.deviceId, pkt.descriptor);
            if (pkt.tcpPort) {
              this.peerTcpEndpoints.set(pkt.descriptor.deviceId, { host: rinfo.address, port: pkt.tcpPort });
            }
            this.onPeersChanged?.(this.getPeers());
          }
        } catch {
          // Ignore unrelated UDP packets
        }
      });
      udp.bind(UDP_DISCOVERY_PORT, () => {
        try {
          udp.setBroadcast(true);
        } catch {
          // Ignore if broadcast disallowed in restricted sandbox
        }
        const sendBeacon = () => {
          const packet = Buffer.from(
            JSON.stringify({
              kind: 'kshare-lan-beacon',
              descriptor: this.descriptor,
              tcpPort: localTcpPort,
            })
          );
          try {
            udp.send(packet, 0, packet.length, UDP_DISCOVERY_PORT, '255.255.255.255');
          } catch {
            // Ignore in offline/no-broadcast sandbox
          }
        };
        sendBeacon();
        this.udpBeaconTimer = setInterval(sendBeacon, 3000);
      });
    } catch {
      // UDP optional if port busy
    }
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
        this.handleIncomingRaw(payloadBuf.toString('utf8'));
      }
    });
    sock.on('close', () => {
      if (this.tcpPeers.get(deviceId) === sock) this.tcpPeers.delete(deviceId);
    });
    this.tcpPeers.set(deviceId, sock);
  }

  async start(): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      const socket = new WebSocket(this.serverUrl);
      this.ws = socket;

      socket.once('open', () => {
        this.send('device:register', this.descriptor);
        resolve();
      });

      socket.once('error', (err) => {
        if (socket.readyState !== WebSocket.OPEN) reject(err);
      });

      socket.on('message', (raw) => {
        this.handleIncomingRaw(raw.toString('utf8'));
      });
    });
  }

  stop(): void {
    if (this.udpBeaconTimer) clearInterval(this.udpBeaconTimer);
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

  private verifyIncomingEnvelope(env: ProtocolEnvelope): boolean {
    if (
      !env.senderDeviceId ||
      env.senderDeviceId === 'kshare-relay-coordinator' ||
      env.senderDeviceId === 'kshare-lan-coordinator'
    ) {
      return env.type === 'device:list' || env.type === 'device:departed' || env.type === 'error';
    }

    const replayCheck = this.replayGuard.validate(env, Date.now());
    if (!replayCheck.valid) {
      return false;
    }

    if (env.type === 'device:register') {
      const desc = env.payload as DeviceIdentityDescriptor;
      if (
        !desc ||
        desc.deviceId !== env.senderDeviceId ||
        !verifyDesktopDescriptorIdentity(desc)
      ) {
        return false;
      }
      return verifyDesktopEnvelopeSignature(env, desc.publicKeySpki);
    }

    if (env.type === 'pair:request') {
      const req = env.payload as PairRequestPayload;
      if (
        !req?.requester ||
        req.requester.deviceId !== env.senderDeviceId ||
        !verifyDesktopDescriptorIdentity(req.requester)
      ) {
        return false;
      }
      return verifyDesktopEnvelopeSignature(env, req.requester.publicKeySpki);
    }

    if (env.type === 'pair:challenge') {
      const ch = env.payload as PairChallengePayload;
      if (
        !ch?.responder ||
        ch.responder.deviceId !== env.senderDeviceId ||
        !verifyDesktopDescriptorIdentity(ch.responder)
      ) {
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

  private handleIncomingRaw(rawText: string): void {
    let env: ProtocolEnvelope;
    try {
      env = JSON.parse(rawText) as ProtocolEnvelope;
    } catch {
      return;
    }

    if (!this.verifyIncomingEnvelope(env)) {
      return;
    }

    switch (env.type) {
      case 'device:register': {
        const peer = env.payload as DeviceIdentityDescriptor;
        if (peer.deviceId !== this.deviceId && verifyDesktopDescriptorIdentity(peer)) {
          this.peersMap.set(peer.deviceId, peer);
          this.onPeersChanged?.(this.getPeers());
          this.send('device:list', { devices: [this.descriptor] }, peer.deviceId);
        }
        break;
      }

      case 'device:list': {
        const data = env.payload as { devices?: DeviceIdentityDescriptor[] };
        for (const p of data.devices || []) {
          if (p.deviceId !== this.deviceId && verifyDesktopDescriptorIdentity(p)) {
            this.peersMap.set(p.deviceId, p);
          }
        }
        this.onPeersChanged?.(this.getPeers());
        break;
      }

      case 'device:departed': {
        const { deviceId } = env.payload as { deviceId: string };
        this.peersMap.delete(deviceId);
        this.onPeersChanged?.(this.getPeers());
        break;
      }

      case 'pair:request': {
        const req = env.payload as PairRequestPayload;
        this.peersMap.set(req.requester.deviceId, req.requester);
        const localNonce = crypto.randomBytes(16).toString('base64');
        const sasCode = deriveDesktopSasCode(
          this.fingerprint,
          req.requester.fingerprint,
          req.nonce,
          localNonce
        );
        this.send(
          'pair:challenge',
          { responder: this.descriptor, nonce: localNonce, sasCode } satisfies PairChallengePayload,
          req.requester.deviceId
        );
        this.promptSasVerification(req.requester, sasCode);
        break;
      }

      case 'pair:challenge': {
        const ch = env.payload as PairChallengePayload;
        this.peersMap.set(ch.responder.deviceId, ch.responder);
        const localNonce = this.pendingPairingNonces.get(ch.responder.deviceId);
        if (!localNonce) return;
        const expectedSas = deriveDesktopSasCode(
          this.fingerprint,
          ch.responder.fingerprint,
          localNonce,
          ch.nonce
        );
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
        this.onOfferRejected?.({ transferId: rej.transferId, reason: rej.reason || 'Declined by recipient' });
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

      case 'transfer:resume-request': {
        const req = env.payload as TransferResumeRequestPayload;
        void this.handleResumeRequest(env.senderDeviceId, req);
        break;
      }

      case 'transfer:complete': {
        this.handleComplete(env.senderDeviceId, env.payload as TransferCompletePayload);
        break;
      }

      case 'clipboard:sync': {
        const clip = env.payload as ClipboardSyncPayload;
        const trusted = this.trustedDevices.get(env.senderDeviceId);
        if (!trusted || trusted.revoked) return;
        if (Date.now() > clip.expiresAt) return;
        let text = clip.text || '';
        if (clip.encrypted && clip.ivBase64 && clip.text) {
          try {
            const aesKey = deriveDesktopSharedAesKey(this.ecdhPrivateKey, trusted.ecdhPublicKeySpki);
            text = decryptDesktopAesGcm(aesKey, clip.ivBase64, clip.text).toString('utf8');
          } catch {
            return;
          }
        }
        this.onClipboardReceived?.({
          senderDeviceId: env.senderDeviceId,
          text,
          createdAt: clip.createdAt,
        });
        break;
      }
    }
  }

  private promptSasVerification(peer: DeviceIdentityDescriptor, sasCode: string): void {
    const respond = (matched: boolean) => {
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
    };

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
    } else {
      respond(false);
    }
  }

  initiatePairing(targetDeviceId: string): void {
    const nonce = crypto.randomBytes(16).toString('base64');
    this.pendingPairingNonces.set(targetDeviceId, nonce);
    this.send(
      'pair:request',
      { requester: this.descriptor, nonce } satisfies PairRequestPayload,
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

    this.pendingOffers.set(offer.transferId, { senderDeviceId: senderId, offer });

    // Strict security gate: NEVER auto-accept untrusted offers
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
      this.onIncomingOffer({
        senderDeviceId: senderId,
        senderName: sender?.deviceName || offer.senderName,
        isTrusted,
        offer,
        conflictingFiles,
        accept: (policy = 'rename') => this.acceptIncomingOffer(offer.transferId, policy),
        reject: (reason = 'Declined by recipient') => this.rejectIncomingOffer(offer.transferId, reason),
      });
      return;
    }

    if (process.stdin.isTTY) {
      const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      rl.question(
        `\n[K-SHARE] Incoming transfer from "${sender?.deviceName || offer.senderName}" (${offer.files.length} items, ${offer.totalBytes} bytes, trusted=${isTrusted}). Accept? [y/N]: `,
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

    // Non-interactive untrusted offer without approval callback -> explicitly reject
    this.rejectIncomingOffer(offer.transferId, 'Untrusted or unapproved incoming transfer blocked');
  }

  acceptIncomingOffer(
    transferId: string,
    conflictPolicy: 'replace' | 'rename' | 'skip' = 'rename'
  ): void {
    const entry = this.pendingOffers.get(transferId);
    if (!entry) return;
    this.pendingOffers.delete(transferId);

    const { senderDeviceId, offer } = entry;
    const sender = this.peersMap.get(senderDeviceId);
    const trusted = this.trustedDevices.get(senderDeviceId);
    const remoteEcdhSpki = trusted?.ecdhPublicKeySpki || sender?.ecdhPublicKeySpki || '';

    let aesKey: Buffer | null = null;
    if (offer.encryptedWithSessionKey) {
      if (!remoteEcdhSpki) {
        this.rejectIncomingOffer(transferId, 'Missing sender ECDH public key for E2EE session');
        return;
      }
      aesKey = deriveDesktopSharedAesKey(this.ecdhPrivateKey, remoteEcdhSpki);
    }

    const resumeFromChunks: Record<string, number[]> = {};

    for (const f of offer.files) {
      const safeRel = sanitizeRelativePath(f.relativePath || f.name);
      const rawDest = path.resolve(this.receiveDir, safeRel);
      if (!rawDest.startsWith(this.receiveDir + path.sep)) {
        continue;
      }

      if (conflictPolicy === 'skip' && fs.existsSync(rawDest)) {
        continue;
      }

      const finalPath = conflictPolicy === 'rename' ? getUniqueDestPath(rawDest) : rawDest;
      fs.mkdirSync(path.dirname(finalPath), { recursive: true });

      const partPath = `${finalPath}.kshare.part`;
      const resumeMetaPath = `${finalPath}.resume.json`;
      const receivedChunks = new Set<number>();

      if (fs.existsSync(partPath) && fs.existsSync(resumeMetaPath)) {
        try {
          const meta = JSON.parse(fs.readFileSync(resumeMetaPath, 'utf8')) as ResumeManifestFile;
          if (meta.expectedSize === f.size && meta.chunkSize === f.chunkSize) {
            for (const idx of meta.receivedChunks) receivedChunks.add(idx);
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
        receivedChunks,
        aesKey,
      });
    }

    this.send(
      'transfer:accept',
      {
        transferId: offer.transferId,
        accepted: true,
        conflictPolicy,
        preferredTransport: this.tcpPeers.has(senderDeviceId) ? 'local-wifi-tcp' : 'websocket-relay',
        resumeFromChunks,
      } satisfies TransferAcceptPayload,
      senderDeviceId
    );
  }

  rejectIncomingOffer(transferId: string, reason = 'Declined by user'): void {
    const entry = this.pendingOffers.get(transferId);
    if (!entry) return;
    this.pendingOffers.delete(transferId);
    this.send('transfer:reject', { transferId, reason }, entry.senderDeviceId);
  }

  private handleChunk(senderId: string, chunk: TransferChunkPayload): void {
    const tracker = this.incomingFiles.get(`${chunk.transferId}:${chunk.fileId}`);
    if (!tracker || tracker.senderDeviceId !== senderId) return;

    let rawBytes: Buffer;
    try {
      if (tracker.encrypted) {
        if (!tracker.aesKey || !chunk.ivBase64) {
          throw new Error('Missing AES key or IV for encrypted chunk');
        }
        rawBytes = decryptDesktopAesGcm(tracker.aesKey, chunk.ivBase64, chunk.dataBase64);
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

    tracker.receivedChunks.add(chunk.chunkIndex);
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

    for (const [key, tracker] of Array.from(this.incomingFiles.entries())) {
      if (!key.startsWith(`${complete.transferId}:`)) continue;
      if (tracker.senderDeviceId !== senderId) continue;

      const candidateSha = (fileDigests[tracker.fileId] || tracker.expectedSha256 || '').toLowerCase();
      const hasValidDigest = /^[a-f0-9]{64}$/.test(candidateSha);
      const hasAllChunks = tracker.receivedChunks.size === tracker.totalChunks;

      if (!hasValidDigest || !hasAllChunks || !fs.existsSync(tracker.partPath)) {
        this.send(
          'transfer:verified',
          {
            transferId: complete.transferId,
            fileId: tracker.fileId,
            verifiedSha256: '',
            integrityValid: false,
            bytesReceived: fs.existsSync(tracker.partPath) ? fs.statSync(tracker.partPath).size : 0,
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
        } satisfies TransferVerifiedPayload,
        senderId
      );
    }
  }

  /**
   * Sends local files and recursive folders to one or more connected peers
   * with optional ECDH + AES-256-GCM chunk encryption and whole-file SHA-256 digests.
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
    const chunkSize = options?.chunkSize || DEFAULT_CHUNK_SIZE_BYTES;
    const encryptE2EE = options?.encryptE2EE ?? true;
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
      const transferId = crypto.randomUUID();
      transferIds.push(transferId);
      manifests.forEach((m, idx) => {
        this.outgoingSources.set(`${transferId}:${m.fileId}`, {
          filePath: collected[idx].filePath,
          manifest: m,
        });
      });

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
      };
      this.outgoingOffers.set(transferId, offer);
      this.send('transfer:offer', offer, targetId);
    }

    return transferIds;
  }

  private async handleTransferAccepted(targetId: string, acc: TransferAcceptPayload): Promise<void> {
    const offer = this.outgoingOffers.get(acc.transferId);
    if (!offer) return;
    await this.streamOfferFiles(targetId, offer, acc.resumeFromChunks || {});
  }

  private async handleResumeRequest(senderId: string, req: TransferResumeRequestPayload): Promise<void> {
    const offer = this.outgoingOffers.get(req.transferId);
    if (!offer) return;
    await this.streamOfferFiles(senderId, offer, { [req.fileId]: req.receivedChunkIndices });
  }

  private async streamOfferFiles(
    targetId: string,
    offer: TransferOfferPayload,
    resumeMap: Record<string, number[]>
  ): Promise<void> {
    const peer = this.peersMap.get(targetId);
    const trusted = this.trustedDevices.get(targetId);
    const remoteEcdhSpki = trusted?.ecdhPublicKeySpki || peer?.ecdhPublicKeySpki || '';
    const aesKey =
      offer.encryptedWithSessionKey && remoteEcdhSpki
        ? deriveDesktopSharedAesKey(this.ecdhPrivateKey, remoteEcdhSpki)
        : null;

    const fileDigests: Record<string, string> = {};

    for (const m of offer.files) {
      const src = this.outgoingSources.get(`${offer.transferId}:${m.fileId}`);
      if (!src) continue;
      const skipped = new Set(resumeMap[m.fileId] || []);
      const fileHash = crypto.createHash('sha256');
      const fd = fs.openSync(src.filePath, 'r');

      try {
        for (let idx = 0; idx < m.totalChunks; idx++) {
          const offset = idx * m.chunkSize;
          const len = Math.min(m.chunkSize, Math.max(0, m.size - offset));
          const rawBuf = Buffer.alloc(len);
          if (len > 0) fs.readSync(fd, rawBuf, 0, len, offset);
          fileHash.update(rawBuf);

          if (skipped.has(idx)) continue;

          const chunkSha256 = sha256HexBuffer(rawBuf);
          let dataBase64: string;
          let ivBase64: string | undefined;
          if (aesKey) {
            const enc = encryptDesktopAesGcm(aesKey, rawBuf);
            dataBase64 = enc.ciphertextBase64;
            ivBase64 = enc.ivBase64;
          } else {
            dataBase64 = rawBuf.toString('base64');
          }

          await this.sendChunkAndAwaitAck(targetId, {
            transferId: offer.transferId,
            fileId: m.fileId,
            chunkIndex: idx,
            totalChunks: m.totalChunks,
            byteOffset: offset,
            byteLength: rawBuf.length,
            dataBase64,
            ivBase64,
            chunkSha256,
          });
        }
      } finally {
        fs.closeSync(fd);
      }

      fileDigests[m.fileId] = fileHash.digest('hex');
    }

    this.send(
      'transfer:complete',
      {
        transferId: offer.transferId,
        fileDigests,
      } satisfies TransferCompletePayload,
      targetId
    );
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

  sendClipboardToTrustedDevices(text: string, expiryMinutes = 30): number {
    let sent = 0;
    const now = Date.now();
    for (const peer of this.peersMap.values()) {
      const trusted = this.trustedDevices.get(peer.deviceId);
      if (!trusted || trusted.revoked) continue;
      const aesKey = deriveDesktopSharedAesKey(this.ecdhPrivateKey, trusted.ecdhPublicKeySpki);
      const enc = encryptDesktopAesGcm(aesKey, Buffer.from(text, 'utf8'));
      this.send(
        'clipboard:sync',
        {
          clipId: crypto.randomUUID(),
          contentType: /^https?:\/\//i.test(text.trim()) ? 'text/uri-list' : 'text/plain',
          text: enc.ciphertextBase64,
          ivBase64: enc.ivBase64,
          encrypted: true,
          sensitiveAuthorized: true,
          expiresAt: now + expiryMinutes * 60 * 1000,
          createdAt: now,
        } satisfies ClipboardSyncPayload,
        peer.deviceId
      );
      sent += 1;
    }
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
  const port = Number(getArg('--port', '3737'));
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
  await agent.start();
  console.log(`[K-SHARE Desktop Agent] Device ${agent.deviceId} active in room "${room}" (TCP :${tcpPort})`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  void runCli();
}
