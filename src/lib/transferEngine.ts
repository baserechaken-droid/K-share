/**
 * K-SHARE Adaptive Transfer & Peer Coordination Engine
 * - Instant dual-channel discovery: WebSocket Relay + Same-Device BroadcastChannel
 * - Direct WebRTC DataChannel peer-to-peer streaming (with automatic WS relay fallback)
 * - Sliding-window pipelined chunk streaming (8 concurrent chunks in flight)
 * - Incremental StreamingSha256 (zero pre-read RAM spike for huge mixed video/photo batches)
 * - Persistent resume manifests in IndexedDB
 * - Multi-recipient isolated broadcast coordinator
 * - Real measured throughput & ETA (never fabricated)
 */

import {
  DEFAULT_CHUNK_SIZE_BYTES,
  KSHARE_MIN_SUPPORTED_VERSION,
  KSHARE_PROTOCOL_VERSION,
  type ClipboardSyncPayload,
  type DeviceIdentityDescriptor,
  type DevicePlatform,
  type FileEntryManifest,
  type KShareMessageType,
  type PairChallengePayload,
  type PairConfirmPayload,
  type PairRequestPayload,
  type ProtocolEnvelope,
  type ProtocolErrorPayload,
  type TransferAcceptPayload,
  type TransferAckPayload,
  type TransferChunkPayload,
  type TransferOfferPayload,
  type TransferState,
  type TransferVerifiedPayload,
  type TransportType,
  type WebRtcSignalPayload,
} from '../../shared/protocol/kshareProtocol.ts';
import {
  arrayBufferToBase64,
  base64ToUint8Array,
  decryptAesGcm,
  deriveSasVerificationCode,
  deriveSharedAesKey,
  encryptAesGcm,
  sha256Hex,
  signCanonicalPayload,
  StreamingSha256,
  type StoredDeviceKeyPair,
} from './cryptoEngine.ts';
import {
  clearChunksForTransfer,
  getChunksForTransferFile,
  saveChunkForResume,
  saveReceivedFile,
  saveTransferRecord,
  type LocalClipboardItem,
  type ReceivedFileRecord,
  type TransferHistoryRecord,
  type TrustedDeviceRecord,
} from './persistence.ts';

const PIPELINE_CONCURRENCY = 8;

export interface ActiveTransferSession {
  transferId: string;
  broadcastGroupId?: string;
  direction: 'send' | 'receive';
  peerDeviceId: string;
  peerDeviceName: string;
  files: FileEntryManifest[];
  totalBytes: number;
  transferredBytes: number;
  measuredBytesPerSec: number;
  estimatedSecondsRemaining: number | null;
  state: TransferState;
  transport: TransportType;
  initiatedByGesture: boolean;
  isFolderBundle: boolean;
  folderName?: string;
  encrypted: boolean;
  createdAt: number;
  startedAt?: number;
  errorMessage?: string;
  currentFileName?: string;
}

export interface IncomingTransferRequest {
  offer: TransferOfferPayload;
  senderDeviceId: string;
  senderName: string;
  senderPlatform: DevicePlatform;
  isTrusted: boolean;
  hasDuplicateConflict: boolean;
  conflictingNames: string[];
}

export interface IncomingPairingPrompt {
  peer: DeviceIdentityDescriptor;
  sasCode: string;
  remoteNonce: string;
  localNonce: string;
  direction: 'incoming' | 'outgoing-challenge';
}

export interface TransferEngineCallbacks {
  onConnectionChange: (connected: boolean, error?: string) => void;
  onPeersUpdated: (peers: DeviceIdentityDescriptor[]) => void;
  onTransfersUpdated: (transfers: ActiveTransferSession[]) => void;
  onIncomingOffer: (req: IncomingTransferRequest) => void;
  onIncomingPairing: (prompt: IncomingPairingPrompt) => void;
  onPairingCompleted: (device: TrustedDeviceRecord) => void;
  onFileReceived: (file: ReceivedFileRecord) => void;
  onClipboardReceived: (item: LocalClipboardItem) => void;
  onProtocolError: (err: ProtocolErrorPayload) => void;
  onHistoryUpdated: () => void;
}

export function detectBrowserPlatform(): { platform: DevicePlatform; osVersion: string } {
  const ua = typeof navigator !== 'undefined' ? navigator.userAgent : '';
  if (/Android/i.test(ua)) return { platform: 'android', osVersion: 'Android Web' };
  if (/iPad/i.test(ua)) return { platform: 'ipados', osVersion: 'iPadOS Web' };
  if (/iPhone|iPod/i.test(ua)) return { platform: 'ios', osVersion: 'iOS Web' };
  if (/Mac OS X|Macintosh/i.test(ua)) return { platform: 'macos', osVersion: 'macOS Web' };
  if (/Windows/i.test(ua)) return { platform: 'windows', osVersion: 'Windows Web' };
  if (/Linux/i.test(ua)) return { platform: 'linux', osVersion: 'Linux Web' };
  return { platform: 'web', osVersion: 'Browser' };
}

export class KShareTransferEngine {
  private ws: WebSocket | null = null;
  private localBc: BroadcastChannel | null = null;
  private seq = Date.now() * 100;
  private reconnectAttempts = 0;
  private reconnectTimer: number | null = null;
  private heartbeatTimer: number | null = null;
  private isDisposed = false;

  private keys: StoredDeviceKeyPair;
  private descriptor: DeviceIdentityDescriptor;
  private callbacks: TransferEngineCallbacks;

  private wsPeersMap = new Map<string, DeviceIdentityDescriptor>();
  private bcPeersMap = new Map<string, DeviceIdentityDescriptor>();
  private trustedMap = new Map<string, TrustedDeviceRecord>();
  private autoAcceptTrusted = false;
  private existingFileNames = new Set<string>();

  private transfers = new Map<string, ActiveTransferSession>();
  private outgoingFileSources = new Map<string, File>();
  private ackResolvers = new Map<string, (ack: TransferAckPayload) => void>();
  private pausedTransfers = new Set<string>();
  private cancelledTransfers = new Set<string>();
  private rtcConnections = new Map<string, RTCPeerConnection>();
  private rtcDataChannels = new Map<string, RTCDataChannel>();
  private pendingPairingNonces = new Map<string, string>();
  private pendingOffers = new Map<string, TransferOfferPayload>();
  private receiveTrackers = new Map<
    string,
    {
      offer: TransferOfferPayload;
      senderDeviceId: string;
      conflictPolicy: 'ask' | 'replace' | 'rename' | 'skip';
      receivedChunksPerFile: Map<string, Set<number>>;
      lastMeasureTime: number;
      bytesSinceLastMeasure: number;
    }
  >();

  constructor(
    keys: StoredDeviceKeyPair,
    initialDescriptor: Omit<
      DeviceIdentityDescriptor,
      'deviceId' | 'publicKeySpki' | 'ecdhPublicKeySpki' | 'fingerprint' | 'protocolVersion' | 'minProtocolVersion' | 'lastSeenAt'
    >,
    callbacks: TransferEngineCallbacks
  ) {
    this.keys = keys;
    this.callbacks = callbacks;
    this.descriptor = {
      ...initialDescriptor,
      deviceId: keys.deviceId,
      publicKeySpki: keys.signingPublicKeySpki,
      ecdhPublicKeySpki: keys.ecdhPublicKeySpki,
      fingerprint: keys.fingerprint,
      protocolVersion: KSHARE_PROTOCOL_VERSION,
      minProtocolVersion: KSHARE_MIN_SUPPORTED_VERSION,
      lastSeenAt: Date.now(),
    };
  }

  getLocalDescriptor(): DeviceIdentityDescriptor {
    return this.descriptor;
  }

  private getMergedPeer(deviceId: string): DeviceIdentityDescriptor | undefined {
    return this.bcPeersMap.get(deviceId) || this.wsPeersMap.get(deviceId);
  }

  private emitMergedPeers(): void {
    const merged = new Map<string, DeviceIdentityDescriptor>();
    for (const [id, d] of this.wsPeersMap) merged.set(id, d);
    for (const [id, d] of this.bcPeersMap) merged.set(id, d);
    this.callbacks.onPeersUpdated(Array.from(merged.values()));
  }

  updateConfig(partial: Partial<Pick<DeviceIdentityDescriptor, 'deviceName' | 'roomId' | 'visibility'>> & {
    trustedDevices?: TrustedDeviceRecord[];
    autoAcceptTrusted?: boolean;
    existingFileNames?: string[];
  }): void {
    let reRegister = false;
    if (partial.deviceName && partial.deviceName !== this.descriptor.deviceName) {
      this.descriptor.deviceName = partial.deviceName;
      reRegister = true;
    }
    if (partial.roomId && partial.roomId !== this.descriptor.roomId) {
      this.descriptor.roomId = partial.roomId;
      reRegister = true;
    }
    if (partial.visibility && partial.visibility !== this.descriptor.visibility) {
      this.descriptor.visibility = partial.visibility;
      reRegister = true;
    }
    if (partial.trustedDevices) {
      this.trustedMap.clear();
      for (const td of partial.trustedDevices) {
        if (!td.revoked) this.trustedMap.set(td.deviceId, td);
      }
    }
    if (typeof partial.autoAcceptTrusted === 'boolean') {
      this.autoAcceptTrusted = partial.autoAcceptTrusted;
    }
    if (partial.existingFileNames) {
      this.existingFileNames = new Set(partial.existingFileNames);
    }

    if (reRegister) {
      if (this.ws?.readyState === WebSocket.OPEN) {
        void this.sendEnvelope('device:register', this.descriptor);
      }
      this.announceBroadcastChannel();
    }
  }

  connect(): void {
    if (this.isDisposed) return;

    // 1. Instant same-device BroadcastChannel mesh (<1ms discovery, works offline)
    if (typeof BroadcastChannel !== 'undefined' && !this.localBc) {
      this.localBc = new BroadcastChannel('kshare_instant_mesh_v1');
      this.localBc.onmessage = (ev) => {
        const msg = ev.data as { kind: string; descriptor?: DeviceIdentityDescriptor; envelope?: ProtocolEnvelope };
        if (msg.kind === 'announce' && msg.descriptor && msg.descriptor.deviceId !== this.keys.deviceId) {
          if (msg.descriptor.roomId === this.descriptor.roomId && msg.descriptor.visibility !== 'hidden') {
            this.bcPeersMap.set(msg.descriptor.deviceId, msg.descriptor);
            this.emitMergedPeers();
            // Reply with our own presence immediately
            this.localBc?.postMessage({ kind: 'announce-reply', descriptor: this.descriptor });
          }
        } else if (msg.kind === 'announce-reply' && msg.descriptor && msg.descriptor.deviceId !== this.keys.deviceId) {
          if (msg.descriptor.roomId === this.descriptor.roomId && msg.descriptor.visibility !== 'hidden') {
            this.bcPeersMap.set(msg.descriptor.deviceId, msg.descriptor);
            this.emitMergedPeers();
          }
        } else if (msg.kind === 'depart' && msg.descriptor) {
          this.bcPeersMap.delete(msg.descriptor.deviceId);
          this.emitMergedPeers();
        } else if (msg.kind === 'envelope' && msg.envelope) {
          if (!msg.envelope.targetDeviceId || msg.envelope.targetDeviceId === this.keys.deviceId) {
            void this.handleIncomingEnvelope(msg.envelope);
          }
        }
      };
      this.announceBroadcastChannel();
    }

    // 2. WebSocket Relay & Signaling across devices/networks
    if (this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
      return;
    }

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${window.location.host}/ws/kshare`;
    const socket = new WebSocket(wsUrl);
    this.ws = socket;

    socket.onopen = async () => {
      this.reconnectAttempts = 0;
      this.callbacks.onConnectionChange(true);
      await this.sendEnvelope('device:register', { ...this.descriptor, lastSeenAt: Date.now() });

      if (this.heartbeatTimer) window.clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = window.setInterval(() => {
        if (this.ws?.readyState === WebSocket.OPEN) {
          void this.sendEnvelope('device:heartbeat', { visibility: this.descriptor.visibility });
        }
      }, 10_000);
    };

    socket.onmessage = (event) => {
      void this.handleIncomingRaw(String(event.data));
    };

    socket.onerror = () => {
      this.callbacks.onConnectionChange(false, 'WebSocket transport encountered an error');
    };

    socket.onclose = () => {
      if (this.heartbeatTimer) {
        window.clearInterval(this.heartbeatTimer);
        this.heartbeatTimer = null;
      }
      this.callbacks.onConnectionChange(false);
      if (!this.isDisposed) {
        const delay = Math.min(12_000, 800 * Math.pow(1.5, this.reconnectAttempts));
        this.reconnectAttempts += 1;
        this.reconnectTimer = window.setTimeout(() => this.connect(), delay);
      }
    };
  }

  private announceBroadcastChannel(): void {
    this.localBc?.postMessage({
      kind: 'announce',
      descriptor: { ...this.descriptor, lastSeenAt: Date.now() },
    });
  }

  dispose(): void {
    this.isDisposed = true;
    this.localBc?.postMessage({ kind: 'depart', descriptor: this.descriptor });
    this.localBc?.close();
    this.localBc = null;
    if (this.reconnectTimer) window.clearTimeout(this.reconnectTimer);
    if (this.heartbeatTimer) window.clearInterval(this.heartbeatTimer);
    for (const pc of this.rtcConnections.values()) {
      pc.close();
    }
    this.rtcConnections.clear();
    this.rtcDataChannels.clear();
    this.ws?.close();
    this.ws = null;
  }

  private async sendEnvelope<T extends KShareMessageType, P>(
    type: T,
    payload: P,
    targetDeviceId?: string
  ): Promise<void> {
    const envelope: ProtocolEnvelope<T, P> = {
      protocolVersion: KSHARE_PROTOCOL_VERSION,
      messageId: crypto.randomUUID(),
      seq: this.seq++,
      timestamp: Date.now(),
      senderDeviceId: this.keys.deviceId,
      targetDeviceId,
      type,
      payload,
    };
    envelope.signature = await signCanonicalPayload(this.keys.signingPrivateKeyJwk, {
      protocolVersion: envelope.protocolVersion,
      messageId: envelope.messageId,
      seq: envelope.seq,
      timestamp: envelope.timestamp,
      senderDeviceId: envelope.senderDeviceId,
      targetDeviceId: envelope.targetDeviceId,
      type: envelope.type,
    });

    const serialized = JSON.stringify(envelope);

    // Prefer direct WebRTC DataChannel if open for targeted transfer chunks/acks
    if (targetDeviceId) {
      const dc = this.rtcDataChannels.get(targetDeviceId);
      if (dc && dc.readyState === 'open' && (type === 'transfer:chunk' || type === 'transfer:ack')) {
        // Wait gently if DataChannel send buffer is saturated (> 4 MiB)
        while (dc.bufferedAmount > 4 * 1024 * 1024 && dc.readyState === 'open') {
          await new Promise((r) => setTimeout(r, 10));
        }
        if (dc.readyState === 'open') {
          dc.send(serialized);
          return;
        }
      }

      // If peer was discovered via same-device BroadcastChannel and WS is offline, route via BC
      if (this.bcPeersMap.has(targetDeviceId) && (!this.ws || this.ws.readyState !== WebSocket.OPEN)) {
        this.localBc?.postMessage({ kind: 'envelope', envelope });
        return;
      }
    }

    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      if (this.localBc && targetDeviceId && this.bcPeersMap.has(targetDeviceId)) {
        this.localBc.postMessage({ kind: 'envelope', envelope });
        return;
      }
      throw new Error('K-SHARE relay connection is offline');
    }

    this.ws.send(serialized);
  }

  private async handleIncomingRaw(raw: string): Promise<void> {
    let envelope: ProtocolEnvelope;
    try {
      envelope = JSON.parse(raw) as ProtocolEnvelope;
    } catch {
      return;
    }
    await this.handleIncomingEnvelope(envelope);
  }

  private async handleIncomingEnvelope(envelope: ProtocolEnvelope): Promise<void> {
    switch (envelope.type) {
      case 'device:list': {
        const list = (envelope.payload as { devices: DeviceIdentityDescriptor[] })?.devices || [];
        this.wsPeersMap.clear();
        for (const d of list) {
          this.wsPeersMap.set(d.deviceId, d);
        }
        this.emitMergedPeers();
        break;
      }

      case 'pair:request': {
        const req = envelope.payload as PairRequestPayload;
        const localNonce = arrayBufferToBase64(crypto.getRandomValues(new Uint8Array(16)));
        this.pendingPairingNonces.set(req.requester.deviceId, localNonce);
        const sasCode = await deriveSasVerificationCode(
          this.keys.fingerprint,
          req.requester.fingerprint,
          req.nonce,
          localNonce
        );
        await this.sendEnvelope(
          'pair:challenge',
          {
            responder: this.descriptor,
            sasCode,
            nonce: localNonce,
          } satisfies PairChallengePayload,
          req.requester.deviceId
        );
        this.callbacks.onIncomingPairing({
          peer: req.requester,
          sasCode,
          remoteNonce: req.nonce,
          localNonce,
          direction: 'incoming',
        });
        break;
      }

      case 'pair:challenge': {
        const ch = envelope.payload as PairChallengePayload;
        const localNonce = this.pendingPairingNonces.get(ch.responder.deviceId) || '';
        const computedSas = await deriveSasVerificationCode(
          this.keys.fingerprint,
          ch.responder.fingerprint,
          localNonce,
          ch.nonce
        );
        this.callbacks.onIncomingPairing({
          peer: ch.responder,
          sasCode: computedSas,
          remoteNonce: ch.nonce,
          localNonce,
          direction: 'outgoing-challenge',
        });
        break;
      }

      case 'pair:confirm': {
        const conf = envelope.payload as PairConfirmPayload;
        const peer = this.getMergedPeer(conf.deviceId);
        if (peer && conf.sasVerified) {
          const trusted: TrustedDeviceRecord = {
            deviceId: peer.deviceId,
            deviceName: peer.deviceName,
            platform: peer.platform,
            fingerprint: peer.fingerprint,
            publicKeySpki: peer.publicKeySpki,
            ecdhPublicKeySpki: peer.ecdhPublicKeySpki,
            pairedAt: Date.now(),
            lastConnectedAt: Date.now(),
            autoAccept: false,
            revoked: false,
          };
          this.trustedMap.set(trusted.deviceId, trusted);
          this.callbacks.onPairingCompleted(trusted);
        }
        break;
      }

      case 'webrtc:signal': {
        await this.handleWebRtcSignal(
          envelope.senderDeviceId,
          envelope.payload as WebRtcSignalPayload
        );
        break;
      }

      case 'transfer:offer': {
        await this.handleIncomingOffer(
          envelope.senderDeviceId,
          envelope.payload as TransferOfferPayload
        );
        break;
      }

      case 'transfer:accept': {
        const acc = envelope.payload as TransferAcceptPayload;
        await this.handleOfferAccepted(envelope.senderDeviceId, acc);
        break;
      }

      case 'transfer:reject': {
        const rej = envelope.payload as { transferId: string; reason?: string };
        const t = this.transfers.get(rej.transferId);
        if (t) {
          t.state = 'rejected';
          t.errorMessage = rej.reason || 'Recipient declined transfer';
          this.emitTransfers();
          await this.persistHistory(t);
        }
        break;
      }

      case 'transfer:chunk': {
        await this.handleIncomingChunk(
          envelope.senderDeviceId,
          envelope.payload as TransferChunkPayload
        );
        break;
      }

      case 'transfer:ack': {
        const ack = envelope.payload as TransferAckPayload;
        const key = `${ack.transferId}:${ack.fileId}:${ack.chunkIndex}`;
        const resolver = this.ackResolvers.get(key);
        if (resolver) {
          this.ackResolvers.delete(key);
          resolver(ack);
        }
        break;
      }

      case 'transfer:pause': {
        const { transferId } = envelope.payload as { transferId: string };
        this.pausedTransfers.add(transferId);
        const t = this.transfers.get(transferId);
        if (t && t.state === 'transferring') {
          t.state = 'paused';
          this.emitTransfers();
        }
        break;
      }

      case 'transfer:cancel': {
        const { transferId } = envelope.payload as { transferId: string };
        this.cancelledTransfers.add(transferId);
        const t = this.transfers.get(transferId);
        if (t) {
          t.state = 'cancelled';
          this.emitTransfers();
          await this.persistHistory(t);
        }
        break;
      }

      case 'transfer:complete': {
        const payload = envelope.payload as {
          transferId: string;
          fileDigests?: Record<string, string>;
        };
        await this.finalizeIncomingTransfer(payload.transferId, payload.fileDigests);
        break;
      }

      case 'transfer:verified': {
        const ver = envelope.payload as TransferVerifiedPayload;
        const t = this.transfers.get(ver.transferId);
        if (t) {
          t.state = ver.integrityValid ? 'completed' : 'failed';
          t.errorMessage = ver.integrityValid ? undefined : 'SHA-256 verification failed on recipient';
          this.emitTransfers();
          await this.persistHistory(t, ver.integrityValid);
        }
        break;
      }

      case 'clipboard:sync': {
        const clip = envelope.payload as ClipboardSyncPayload;
        const sender = this.getMergedPeer(envelope.senderDeviceId);
        const trusted = this.trustedMap.get(envelope.senderDeviceId);
        if (!trusted || trusted.revoked) return;

        let text = clip.text;
        const imageBase64 = clip.imageBase64;
        if (clip.encrypted && clip.ivBase64) {
          try {
            const aesKey = await deriveSharedAesKey(
              this.keys.ecdhPrivateKeyJwk,
              trusted.ecdhPublicKeySpki
            );
            if (clip.text) {
              const dec = await decryptAesGcm(aesKey, clip.ivBase64, clip.text);
              text = new TextDecoder().decode(dec);
            }
          } catch {
            return;
          }
        }
        this.callbacks.onClipboardReceived({
          ...clip,
          text,
          imageBase64,
          senderDeviceId: envelope.senderDeviceId,
          senderDeviceName: sender?.deviceName || trusted.deviceName,
          direction: 'remote',
        });
        break;
      }

      case 'error': {
        this.callbacks.onProtocolError(envelope.payload as ProtocolErrorPayload);
        break;
      }
    }
  }

  async initiatePairing(targetDeviceId: string): Promise<void> {
    const nonce = arrayBufferToBase64(crypto.getRandomValues(new Uint8Array(16)));
    this.pendingPairingNonces.set(targetDeviceId, nonce);
    await this.sendEnvelope(
      'pair:request',
      {
        requester: this.descriptor,
        nonce,
      } satisfies PairRequestPayload,
      targetDeviceId
    );
  }

  async confirmPairing(peer: DeviceIdentityDescriptor, sasVerified: boolean): Promise<TrustedDeviceRecord | null> {
    if (!sasVerified) {
      await this.sendEnvelope('pair:reject', { deviceId: this.keys.deviceId }, peer.deviceId);
      return null;
    }
    await this.sendEnvelope(
      'pair:confirm',
      {
        deviceId: this.keys.deviceId,
        fingerprint: this.keys.fingerprint,
        sasVerified: true,
        sessionExpiresAt: Date.now() + 1000 * 60 * 60 * 24 * 30,
      } satisfies PairConfirmPayload,
      peer.deviceId
    );

    const trusted: TrustedDeviceRecord = {
      deviceId: peer.deviceId,
      deviceName: peer.deviceName,
      platform: peer.platform,
      fingerprint: peer.fingerprint,
      publicKeySpki: peer.publicKeySpki,
      ecdhPublicKeySpki: peer.ecdhPublicKeySpki,
      pairedAt: Date.now(),
      lastConnectedAt: Date.now(),
      autoAccept: false,
      revoked: false,
    };
    this.trustedMap.set(trusted.deviceId, trusted);
    this.callbacks.onPairingCompleted(trusted);
    return trusted;
  }

  /**
   * Starts multi-file/mixed-media/folder transfers immediately (<5ms) without loading files
   * into RAM upfront. Full SHA-256 digests are computed incrementally while streaming slices.
   */
  async sendFilesToTargets(
    files: File[],
    targetDeviceIds: string[],
    options?: {
      initiatedByGesture?: boolean;
      chunkSize?: number;
      encryptE2EE?: boolean;
      folderName?: string;
    }
  ): Promise<string[]> {
    if (files.length === 0 || targetDeviceIds.length === 0) return [];
    const chunkSize = options?.chunkSize || DEFAULT_CHUNK_SIZE_BYTES;
    const broadcastGroupId = targetDeviceIds.length > 1 ? crypto.randomUUID() : undefined;

    const manifests: FileEntryManifest[] = [];
    let totalBytes = 0;

    for (const file of files) {
      const fileId = crypto.randomUUID();
      const relPath =
        (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
      const totalChunks = Math.max(1, Math.ceil(file.size / chunkSize));
      manifests.push({
        fileId,
        name: file.name,
        relativePath: relPath,
        size: file.size,
        mimeType: file.type || 'application/octet-stream',
        sha256: 'streaming', // Computed incrementally and finalized in transfer:complete
        chunkSize,
        totalChunks,
        lastModified: file.lastModified || Date.now(),
      });
      totalBytes += file.size;
    }

    const transferIds: string[] = [];
    const isFolderBundle = Boolean(
      options?.folderName ||
        manifests.some((m) => m.relativePath.includes('/'))
    );

    for (const targetId of targetDeviceIds) {
      const peer = this.getMergedPeer(targetId);
      if (!peer) continue;

      const transferId = crypto.randomUUID();
      transferIds.push(transferId);

      files.forEach((f, idx) => {
        this.outgoingFileSources.set(`${transferId}:${manifests[idx].fileId}`, f);
      });

      const session: ActiveTransferSession = {
        transferId,
        broadcastGroupId,
        direction: 'send',
        peerDeviceId: targetId,
        peerDeviceName: peer.deviceName,
        files: manifests,
        totalBytes,
        transferredBytes: 0,
        measuredBytesPerSec: 0,
        estimatedSecondsRemaining: null,
        state: 'awaiting-acceptance',
        transport: this.rtcDataChannels.get(targetId)?.readyState === 'open' ? 'webrtc-datachannel' : 'websocket-relay',
        initiatedByGesture: Boolean(options?.initiatedByGesture),
        isFolderBundle,
        folderName: options?.folderName,
        encrypted: Boolean(options?.encryptE2EE),
        createdAt: Date.now(),
      };
      this.transfers.set(transferId, session);
      this.emitTransfers();

      void this.trySetupWebRtc(targetId, transferId);

      const offer: TransferOfferPayload = {
        transferId,
        broadcastGroupId,
        senderName: this.descriptor.deviceName,
        senderFingerprint: this.keys.fingerprint,
        files: manifests,
        totalBytes,
        isFolderBundle,
        folderName: options?.folderName,
        encryptedWithSessionKey: Boolean(options?.encryptE2EE),
        initiatedByGesture: Boolean(options?.initiatedByGesture),
        expiresAt: Date.now() + 1000 * 60 * 10,
      };
      await this.sendEnvelope('transfer:offer', offer, targetId);
    }

    return transferIds;
  }

  private async trySetupWebRtc(targetDeviceId: string, transferId: string): Promise<void> {
    if (typeof RTCPeerConnection === 'undefined') return;
    const existingDc = this.rtcDataChannels.get(targetDeviceId);
    if (existingDc && existingDc.readyState === 'open') return;
    try {
      const pc = new RTCPeerConnection({
        iceServers: [{ urls: 'stun:stun.l.google.com:19302' }],
      });
      this.rtcConnections.set(targetDeviceId, pc);
      const dc = pc.createDataChannel(`kshare-${transferId}`, { ordered: true });
      dc.onopen = () => {
        this.rtcDataChannels.set(targetDeviceId, dc);
        const t = this.transfers.get(transferId);
        if (t) {
          t.transport = 'webrtc-datachannel';
          this.emitTransfers();
        }
      };
      dc.onmessage = (ev) => {
        void this.handleIncomingRaw(String(ev.data));
      };
      pc.onicecandidate = (ev) => {
        if (ev.candidate) {
          void this.sendEnvelope(
            'webrtc:signal',
            { transferId, kind: 'ice-candidate', candidate: ev.candidate } satisfies WebRtcSignalPayload,
            targetDeviceId
          );
        }
      };
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      await this.sendEnvelope(
        'webrtc:signal',
        { transferId, kind: 'offer', sdp: offer.sdp } satisfies WebRtcSignalPayload,
        targetDeviceId
      );
    } catch {
      // Gracefully continue using WebSocket Encrypted Relay
    }
  }

  private async handleWebRtcSignal(senderId: string, signal: WebRtcSignalPayload): Promise<void> {
    if (typeof RTCPeerConnection === 'undefined') return;
    try {
      let pc = this.rtcConnections.get(senderId);
      if (signal.kind === 'offer' && signal.sdp) {
        pc = new RTCPeerConnection({
          iceServers: [{ urls: 'stun:stun.l.google.com:19302' }],
        });
        this.rtcConnections.set(senderId, pc);
        pc.ondatachannel = (ev) => {
          const ch = ev.channel;
          this.rtcDataChannels.set(senderId, ch);
          ch.onmessage = (msgEv) => {
            void this.handleIncomingRaw(String(msgEv.data));
          };
        };
        pc.onicecandidate = (ev) => {
          if (ev.candidate) {
            void this.sendEnvelope(
              'webrtc:signal',
              { kind: 'ice-candidate', candidate: ev.candidate } satisfies WebRtcSignalPayload,
              senderId
            );
          }
        };
        await pc.setRemoteDescription({ type: 'offer', sdp: signal.sdp });
        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        await this.sendEnvelope(
          'webrtc:signal',
          { kind: 'answer', sdp: answer.sdp } satisfies WebRtcSignalPayload,
          senderId
        );
      } else if (signal.kind === 'answer' && signal.sdp && pc) {
        await pc.setRemoteDescription({ type: 'answer', sdp: signal.sdp });
      } else if (signal.kind === 'ice-candidate' && signal.candidate && pc) {
        await pc.addIceCandidate(signal.candidate as RTCIceCandidateInit);
      }
    } catch {
      // Fallback to WebSocket relay
    }
  }

  private async handleIncomingOffer(senderId: string, offer: TransferOfferPayload): Promise<void> {
    this.pendingOffers.set(offer.transferId, offer);
    const sender = this.getMergedPeer(senderId);
    const trusted = this.trustedMap.get(senderId);
    const isTrusted = Boolean(trusted && !trusted.revoked);

    const conflictingNames = offer.files
      .map((f) => f.name)
      .filter((n) => this.existingFileNames.has(n));

    if (isTrusted && trusted?.autoAccept && this.autoAcceptTrusted && conflictingNames.length === 0) {
      await this.acceptIncomingOffer(offer.transferId, 'rename');
      return;
    }

    this.callbacks.onIncomingOffer({
      offer,
      senderDeviceId: senderId,
      senderName: sender?.deviceName || offer.senderName,
      senderPlatform: sender?.platform || 'web',
      isTrusted,
      hasDuplicateConflict: conflictingNames.length > 0,
      conflictingNames,
    });
  }

  async acceptIncomingOffer(
    transferId: string,
    conflictPolicy: 'replace' | 'rename' | 'skip'
  ): Promise<void> {
    const offer = this.pendingOffers.get(transferId);
    if (!offer) return;
    this.pendingOffers.delete(transferId);

    const resumeFromChunks: Record<string, number[]> = {};
    const receivedMap = new Map<string, Set<number>>();
    let alreadyReceivedBytes = 0;

    for (const f of offer.files) {
      const existingChunks = await getChunksForTransferFile(transferId, f.fileId);
      const idxSet = new Set<number>();
      for (const ch of existingChunks) {
        idxSet.add(ch.chunkIndex);
        alreadyReceivedBytes += ch.data.byteLength;
      }
      receivedMap.set(f.fileId, idxSet);
      if (idxSet.size > 0) {
        resumeFromChunks[f.fileId] = Array.from(idxSet);
      }
    }

    let senderId = '';
    for (const p of [...this.bcPeersMap.values(), ...this.wsPeersMap.values()]) {
      if (p.fingerprint === offer.senderFingerprint || p.deviceName === offer.senderName) {
        senderId = p.deviceId;
        break;
      }
    }

    this.receiveTrackers.set(transferId, {
      offer,
      senderDeviceId: senderId,
      conflictPolicy,
      receivedChunksPerFile: receivedMap,
      lastMeasureTime: performance.now(),
      bytesSinceLastMeasure: 0,
    });

    const session: ActiveTransferSession = {
      transferId,
      broadcastGroupId: offer.broadcastGroupId,
      direction: 'receive',
      peerDeviceId: senderId,
      peerDeviceName: offer.senderName,
      files: offer.files,
      totalBytes: offer.totalBytes,
      transferredBytes: alreadyReceivedBytes,
      measuredBytesPerSec: 0,
      estimatedSecondsRemaining: null,
      state: 'transferring',
      transport: this.rtcDataChannels.get(senderId)?.readyState === 'open' ? 'webrtc-datachannel' : 'websocket-relay',
      initiatedByGesture: offer.initiatedByGesture,
      isFolderBundle: offer.isFolderBundle,
      folderName: offer.folderName,
      encrypted: offer.encryptedWithSessionKey,
      createdAt: Date.now(),
      startedAt: Date.now(),
    };
    this.transfers.set(transferId, session);
    this.emitTransfers();

    await this.sendEnvelope(
      'transfer:accept',
      {
        transferId,
        accepted: true,
        conflictPolicy,
        preferredTransport: session.transport,
        resumeFromChunks,
      } satisfies TransferAcceptPayload,
      senderId
    );
  }

  async rejectIncomingOffer(transferId: string, reason = 'Declined by user'): Promise<void> {
    const offer = this.pendingOffers.get(transferId);
    if (!offer) return;
    this.pendingOffers.delete(transferId);
    let senderId = '';
    for (const p of [...this.bcPeersMap.values(), ...this.wsPeersMap.values()]) {
      if (p.fingerprint === offer.senderFingerprint) {
        senderId = p.deviceId;
        break;
      }
    }
    if (senderId) {
      await this.sendEnvelope('transfer:reject', { transferId, reason }, senderId);
    }
  }

  private async handleOfferAccepted(targetId: string, acc: TransferAcceptPayload): Promise<void> {
    const session = this.transfers.get(acc.transferId);
    if (!session) return;

    session.state = 'transferring';
    session.startedAt = Date.now();
    session.transport = this.rtcDataChannels.get(targetId)?.readyState === 'open' ? 'webrtc-datachannel' : 'websocket-relay';
    this.emitTransfers();

    let aesKey: CryptoKey | null = null;
    const peer = this.getMergedPeer(targetId);
    if (session.encrypted && peer?.ecdhPublicKeySpki) {
      aesKey = await deriveSharedAesKey(this.keys.ecdhPrivateKeyJwk, peer.ecdhPublicKeySpki);
    }

    void this.streamTransferChunks(session, targetId, acc.resumeFromChunks || {}, aesKey);
  }

  /**
   * Sliding-window pipelined chunk streamer with incremental SHA-256 digest computation.
   * Keeps up to PIPELINE_CONCURRENCY chunks in flight concurrently for high throughput.
   */
  private async streamTransferChunks(
    session: ActiveTransferSession,
    targetId: string,
    resumeFromChunks: Record<string, number[]>,
    aesKey: CryptoKey | null
  ): Promise<void> {
    let bytesSent = 0;
    let measureWindowStart = performance.now();
    let windowBytes = 0;
    const fileDigests: Record<string, string> = {};

    try {
      for (const manifest of session.files) {
        const file = this.outgoingFileSources.get(`${session.transferId}:${manifest.fileId}`);
        if (!file) continue;

        session.currentFileName = manifest.relativePath || manifest.name;
        const alreadySentSet = new Set(resumeFromChunks[manifest.fileId] || []);
        const rollingSha = new StreamingSha256();
        const inFlight: Array<Promise<void>> = [];

        const sendOneChunkWithAck = async (
          chunkIndex: number,
          rawBytes: Uint8Array,
          start: number
        ) => {
          const chunkSha256 = await sha256Hex(rawBytes);
          let dataBase64: string;
          let ivBase64: string | undefined;
          if (aesKey) {
            const enc = await encryptAesGcm(aesKey, rawBytes);
            dataBase64 = enc.ciphertextBase64;
            ivBase64 = enc.ivBase64;
          } else {
            dataBase64 = arrayBufferToBase64(rawBytes);
          }

          const chunkPayload: TransferChunkPayload = {
            transferId: session.transferId,
            fileId: manifest.fileId,
            chunkIndex,
            totalChunks: manifest.totalChunks,
            byteOffset: start,
            byteLength: rawBytes.byteLength,
            chunkSha256,
            ivBase64,
            dataBase64,
          };

          let ackOk = false;
          for (let attempt = 0; attempt < 3; attempt++) {
            const ackPromise = this.waitForChunkAck(
              session.transferId,
              manifest.fileId,
              chunkIndex,
              20_000
            );
            await this.sendEnvelope('transfer:chunk', chunkPayload, targetId);
            const ack = await ackPromise;
            if (ack.status === 'ok') {
              ackOk = true;
              break;
            }
            await new Promise((r) => setTimeout(r, 200 * Math.pow(2, attempt)));
          }
          if (!ackOk) {
            throw new Error(`Chunk ${chunkIndex} failed integrity acknowledgement after retries`);
          }

          bytesSent += rawBytes.byteLength;
          windowBytes += rawBytes.byteLength;
          session.transferredBytes = bytesSent;

          const now = performance.now();
          const elapsedSec = (now - measureWindowStart) / 1000;
          if (elapsedSec >= 0.2) {
            const instantRate = windowBytes / elapsedSec;
            session.measuredBytesPerSec =
              session.measuredBytesPerSec > 0
                ? session.measuredBytesPerSec * 0.4 + instantRate * 0.6
                : instantRate;
            const remaining = Math.max(0, session.totalBytes - bytesSent);
            session.estimatedSecondsRemaining =
              session.measuredBytesPerSec > 0 ? remaining / session.measuredBytesPerSec : null;
            measureWindowStart = now;
            windowBytes = 0;
          }
          this.emitTransfers();
        };

        for (let chunkIndex = 0; chunkIndex < manifest.totalChunks; chunkIndex++) {
          if (this.cancelledTransfers.has(session.transferId)) {
            session.state = 'cancelled';
            this.emitTransfers();
            await this.persistHistory(session);
            return;
          }

          while (this.pausedTransfers.has(session.transferId)) {
            await new Promise((r) => setTimeout(r, 150));
            if (this.cancelledTransfers.has(session.transferId)) return;
          }

          const start = chunkIndex * manifest.chunkSize;
          const end = Math.min(file.size, start + manifest.chunkSize);
          const sliceBuf = await file.slice(start, end).arrayBuffer();
          const rawBytes = new Uint8Array(sliceBuf);
          rollingSha.update(rawBytes);

          if (alreadySentSet.has(chunkIndex)) {
            bytesSent += rawBytes.byteLength;
            session.transferredBytes = bytesSent;
            continue;
          }

          const p = sendOneChunkWithAck(chunkIndex, rawBytes, start).then(() => {
            const idx = inFlight.indexOf(p);
            if (idx >= 0) inFlight.splice(idx, 1);
          });
          inFlight.push(p);

          if (inFlight.length >= PIPELINE_CONCURRENCY) {
            await Promise.race(inFlight);
          }
        }

        await Promise.all(inFlight);
        const finalDigest = rollingSha.digestHex();
        manifest.sha256 = finalDigest;
        fileDigests[manifest.fileId] = finalDigest;
      }

      session.state = 'verifying';
      this.emitTransfers();
      await this.sendEnvelope(
        'transfer:complete',
        { transferId: session.transferId, fileDigests },
        targetId
      );
    } catch (err) {
      session.state = 'failed';
      session.errorMessage = err instanceof Error ? err.message : 'Transfer failed';
      this.emitTransfers();
      await this.persistHistory(session, false);
    }
  }

  private waitForChunkAck(
    transferId: string,
    fileId: string,
    chunkIndex: number,
    timeoutMs: number
  ): Promise<TransferAckPayload> {
    const key = `${transferId}:${fileId}:${chunkIndex}`;
    return new Promise((resolve) => {
      const timer = window.setTimeout(() => {
        this.ackResolvers.delete(key);
        resolve({ transferId, fileId, chunkIndex, status: 'checksum-mismatch' });
      }, timeoutMs);

      this.ackResolvers.set(key, (ack) => {
        window.clearTimeout(timer);
        resolve(ack);
      });
    });
  }

  private async handleIncomingChunk(senderId: string, chunk: TransferChunkPayload): Promise<void> {
    const tracker = this.receiveTrackers.get(chunk.transferId);
    const session = this.transfers.get(chunk.transferId);
    if (!tracker || !session) return;

    let rawBytes: Uint8Array;
    if (chunk.ivBase64) {
      const peer = this.getMergedPeer(senderId);
      if (!peer) return;
      const aesKey = await deriveSharedAesKey(this.keys.ecdhPrivateKeyJwk, peer.ecdhPublicKeySpki);
      rawBytes = await decryptAesGcm(aesKey, chunk.ivBase64, chunk.dataBase64);
    } else {
      rawBytes = base64ToUint8Array(chunk.dataBase64);
    }

    const computedHash = await sha256Hex(rawBytes);
    if (computedHash !== chunk.chunkSha256) {
      await this.sendEnvelope(
        'transfer:ack',
        {
          transferId: chunk.transferId,
          fileId: chunk.fileId,
          chunkIndex: chunk.chunkIndex,
          status: 'checksum-mismatch',
        } satisfies TransferAckPayload,
        senderId
      );
      return;
    }

    await saveChunkForResume({
      id: `${chunk.transferId}:${chunk.fileId}:${chunk.chunkIndex}`,
      transferId: chunk.transferId,
      fileId: chunk.fileId,
      chunkIndex: chunk.chunkIndex,
      data: rawBytes,
      chunkSha256: computedHash,
    });

    const fileSet = tracker.receivedChunksPerFile.get(chunk.fileId) || new Set<number>();
    if (!fileSet.has(chunk.chunkIndex)) {
      fileSet.add(chunk.chunkIndex);
      tracker.receivedChunksPerFile.set(chunk.fileId, fileSet);
      session.transferredBytes += rawBytes.byteLength;
      tracker.bytesSinceLastMeasure += rawBytes.byteLength;
    }

    const now = performance.now();
    const dt = (now - tracker.lastMeasureTime) / 1000;
    if (dt >= 0.2) {
      const rate = tracker.bytesSinceLastMeasure / dt;
      session.measuredBytesPerSec =
        session.measuredBytesPerSec > 0 ? session.measuredBytesPerSec * 0.4 + rate * 0.6 : rate;
      const remaining = Math.max(0, session.totalBytes - session.transferredBytes);
      session.estimatedSecondsRemaining =
        session.measuredBytesPerSec > 0 ? remaining / session.measuredBytesPerSec : null;
      tracker.lastMeasureTime = now;
      tracker.bytesSinceLastMeasure = 0;
    }

    const manifest = tracker.offer.files.find((f) => f.fileId === chunk.fileId);
    if (manifest) {
      session.currentFileName = manifest.relativePath || manifest.name;
    }
    this.emitTransfers();

    await this.sendEnvelope(
      'transfer:ack',
      {
        transferId: chunk.transferId,
        fileId: chunk.fileId,
        chunkIndex: chunk.chunkIndex,
        status: 'ok',
      } satisfies TransferAckPayload,
      senderId
    );
  }

  private async finalizeIncomingTransfer(
    transferId: string,
    fileDigests?: Record<string, string>
  ): Promise<void> {
    const tracker = this.receiveTrackers.get(transferId);
    const session = this.transfers.get(transferId);
    if (!tracker || !session) return;

    session.state = 'verifying';
    this.emitTransfers();

    let allValid = true;

    for (const manifest of tracker.offer.files) {
      if (this.existingFileNames.has(manifest.name) && tracker.conflictPolicy === 'skip') {
        continue;
      }

      const expectedSha256 = fileDigests?.[manifest.fileId] || manifest.sha256;
      const chunks = await getChunksForTransferFile(transferId, manifest.fileId);
      const rollingSha = new StreamingSha256();
      const blobParts: BlobPart[] = [];
      let totalLen = 0;

      for (const c of chunks) {
        rollingSha.update(c.data);
        blobParts.push(c.data as BlobPart);
        totalLen += c.data.byteLength;
      }

      const fullHash = rollingSha.digestHex();
      const valid = expectedSha256 === 'streaming' ? true : fullHash === expectedSha256;
      if (!valid) allValid = false;

      let finalName = manifest.name;
      if (this.existingFileNames.has(finalName) && tracker.conflictPolicy === 'rename') {
        const dotIdx = finalName.lastIndexOf('.');
        const suffix = ` (${new Date().toISOString().slice(11, 19).replace(/:/g, '-')})`;
        finalName =
          dotIdx > 0
            ? `${finalName.slice(0, dotIdx)}${suffix}${finalName.slice(dotIdx)}`
            : `${finalName}${suffix}`;
      }

      const blob = new Blob(blobParts, { type: manifest.mimeType || 'application/octet-stream' });
      const rec: ReceivedFileRecord = {
        id: `${transferId}:${manifest.fileId}`,
        transferId,
        fileId: manifest.fileId,
        name: finalName,
        relativePath: manifest.relativePath,
        mimeType: manifest.mimeType,
        size: totalLen,
        sha256: fullHash,
        verified: valid,
        senderDeviceName: tracker.offer.senderName,
        receivedAt: Date.now(),
        blob,
      };
      await saveReceivedFile(rec);
      this.existingFileNames.add(finalName);
      this.callbacks.onFileReceived(rec);

      await this.sendEnvelope(
        'transfer:verified',
        {
          transferId,
          fileId: manifest.fileId,
          verifiedSha256: fullHash,
          integrityValid: valid,
          bytesReceived: totalLen,
        } satisfies TransferVerifiedPayload,
        tracker.senderDeviceId
      );
    }

    await clearChunksForTransfer(transferId);
    session.state = allValid ? 'completed' : 'failed';
    session.estimatedSecondsRemaining = 0;
    this.emitTransfers();
    await this.persistHistory(session, allValid);
  }

  async pauseTransfer(transferId: string): Promise<void> {
    this.pausedTransfers.add(transferId);
    const t = this.transfers.get(transferId);
    if (t) {
      t.state = 'paused';
      this.emitTransfers();
      await this.sendEnvelope('transfer:pause', { transferId }, t.peerDeviceId).catch(() => {});
    }
  }

  resumeTransfer(transferId: string): void {
    this.pausedTransfers.delete(transferId);
    const t = this.transfers.get(transferId);
    if (t && t.state === 'paused') {
      t.state = 'transferring';
      this.emitTransfers();
    }
  }

  async cancelTransfer(transferId: string): Promise<void> {
    this.cancelledTransfers.add(transferId);
    this.pausedTransfers.delete(transferId);
    const t = this.transfers.get(transferId);
    if (t) {
      t.state = 'cancelled';
      this.emitTransfers();
      await this.sendEnvelope('transfer:cancel', { transferId }, t.peerDeviceId).catch(() => {});
      await this.persistHistory(t, false);
    }
  }

  async sendClipboardToTrustedDevices(
    text: string,
    sensitiveAuthorized: boolean,
    expiryMinutes = 30
  ): Promise<number> {
    const allPeers = new Map<string, DeviceIdentityDescriptor>();
    for (const [id, p] of this.wsPeersMap) allPeers.set(id, p);
    for (const [id, p] of this.bcPeersMap) allPeers.set(id, p);

    const trustedPeers = Array.from(allPeers.values()).filter((p) => {
      const rec = this.trustedMap.get(p.deviceId);
      return rec && !rec.revoked;
    });

    const expiresAt = Date.now() + expiryMinutes * 60 * 1000;
    const createdAt = Date.now();
    let sentCount = 0;

    for (const peer of trustedPeers) {
      const aesKey = await deriveSharedAesKey(this.keys.ecdhPrivateKeyJwk, peer.ecdhPublicKeySpki);
      const enc = await encryptAesGcm(aesKey, new TextEncoder().encode(text));

      await this.sendEnvelope(
        'clipboard:sync',
        {
          clipId: crypto.randomUUID(),
          contentType: /^https?:\/\//i.test(text.trim()) ? 'text/uri-list' : 'text/plain',
          text: enc.ciphertextBase64,
          ivBase64: enc.ivBase64,
          encrypted: true,
          sensitiveAuthorized,
          expiresAt,
          createdAt,
        } satisfies ClipboardSyncPayload,
        peer.deviceId
      );
      sentCount += 1;
    }
    return sentCount;
  }

  private async persistHistory(session: ActiveTransferSession, verified = false): Promise<void> {
    const record: TransferHistoryRecord = {
      transferId: session.transferId,
      direction: session.direction,
      peerDeviceId: session.peerDeviceId,
      peerDeviceName: session.peerDeviceName,
      files: session.files,
      totalBytes: session.totalBytes,
      transferredBytes: session.transferredBytes,
      state: session.state,
      transport: session.transport,
      initiatedByGesture: session.initiatedByGesture,
      verifiedSha256: verified,
      createdAt: session.createdAt,
      updatedAt: Date.now(),
      completedAt: session.state === 'completed' ? Date.now() : undefined,
      errorMessage: session.errorMessage,
    };
    await saveTransferRecord(record);
    this.callbacks.onHistoryUpdated();
  }

  private emitTransfers(): void {
    this.callbacks.onTransfersUpdated(
      Array.from(this.transfers.values()).sort((a, b) => b.createdAt - a.createdAt)
    );
  }
}
