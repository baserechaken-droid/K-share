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
  buildCanonicalSigningObject,
  buildChunkAadString,
  buildClipboardAadString,
  DEFAULT_CHUNK_SIZE_BYTES,
  KSHARE_MIN_SUPPORTED_VERSION,
  KSHARE_PROTOCOL_VERSION,
  ReplayProtectionWindow,
  sanitizeRelativePath,
  selectKeyAgreementScheme,
  type ClipboardSyncPayload,
  type CoordinatorWelcomePayload,
  type DeviceIdentityDescriptor,
  type DevicePlatform,
  type FileEntryManifest,
  type IdentityRotatePayload,
  type KeyAgreementScheme,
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
  type TransferResumeRequestPayload,
  type TransferResumeResponsePayload,
  type TransferState,
  type TransferVerifiedPayload,
  type TransportType,
  type TrustRevokePayload,
  type WebRtcSignalPayload,
} from '../../shared/protocol/kshareProtocol.ts';
import {
  arrayBufferToBase64,
  base64ToUint8Array,
  computeHmacSha256Base64,
  decryptAesGcm,
  deriveHkdfSessionKeys,
  deriveSasVerificationCode,
  deriveSharedAesKey,
  encryptAesGcm,
  sha256Hex,
  signCanonicalPayload,
  StreamingSha256,
  verifyCanonicalPayload,
  verifyDescriptorIdentity,
  verifyHmacSha256Base64,
  type DerivedSessionKeys,
  type StoredDeviceKeyPair,
} from './cryptoEngine.ts';
import {
  clearChunksForTransfer,
  deletePendingReceiveOffer,
  getChunksForTransferFile,
  getPendingReceiveOffers,
  saveChunkForResume,
  savePendingReceiveOffer,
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
  onTrustRevoked?: (deviceId: string) => void;
  onTrustedPeerRotated?: (device: TrustedDeviceRecord) => void;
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
  private manualPeersMap = new Map<string, DeviceIdentityDescriptor>();
  private trustedMap = new Map<string, TrustedDeviceRecord>();
  private coordinatorKeys = new Map<string, string>();
  private autoAcceptTrusted = false;
  private existingFileNames = new Set<string>();
  private customCoordinatorUrl = '';
  private directReplayGuard = new ReplayProtectionWindow(5 * 60 * 1000);

  private transfers = new Map<string, ActiveTransferSession>();
  private outgoingFileSources = new Map<string, File>();
  private outgoingSendContexts = new Map<
    string,
    {
      targetId: string;
      keyScheme: KeyAgreementScheme;
      sessionId: string;
      sessionSaltBase64: string;
      nonceCounter: number;
      hkdfKeys?: DerivedSessionKeys;
      rawAesKey?: CryptoKey;
      fileDigests: Record<string, string>;
    }
  >();
  private verifiedFilesByTransfer = new Map<string, Map<string, TransferVerifiedPayload>>();
  private retryAttemptedByTransfer = new Set<string>();
  private ackResolvers = new Map<string, (ack: TransferAckPayload) => void>();
  private pausedTransfers = new Set<string>();
  private cancelledTransfers = new Set<string>();
  private rtcConnections = new Map<string, RTCPeerConnection>();
  private rtcDataChannels = new Map<string, RTCDataChannel>();
  private pendingManualOffers = new Map<string, { pc: RTCPeerConnection; dc: RTCDataChannel }>();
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
      hkdfKeys?: DerivedSessionKeys;
      rawAesKey?: CryptoKey;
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
      keyEpoch: keys.keyEpoch || 1,
      protocolVersion: KSHARE_PROTOCOL_VERSION,
      minProtocolVersion: KSHARE_MIN_SUPPORTED_VERSION,
      lastSeenAt: Date.now(),
    };
  }

  getLocalDescriptor(): DeviceIdentityDescriptor {
    return this.descriptor;
  }

  private getMergedPeer(deviceId: string): DeviceIdentityDescriptor | undefined {
    return (
      this.manualPeersMap.get(deviceId) ||
      this.bcPeersMap.get(deviceId) ||
      this.wsPeersMap.get(deviceId)
    );
  }

  private emitMergedPeers(): void {
    const merged = new Map<string, DeviceIdentityDescriptor>();
    for (const [id, d] of this.wsPeersMap) merged.set(id, d);
    for (const [id, d] of this.bcPeersMap) merged.set(id, d);
    for (const [id, d] of this.manualPeersMap) merged.set(id, d);
    this.callbacks.onPeersUpdated(Array.from(merged.values()));
  }

  updateConfig(partial: Partial<Pick<DeviceIdentityDescriptor, 'deviceName' | 'roomId' | 'visibility'>> & {
    trustedDevices?: TrustedDeviceRecord[];
    autoAcceptTrusted?: boolean;
    existingFileNames?: string[];
    customCoordinatorUrl?: string;
  }): void {
    let reRegister = false;
    let reconnectWs = false;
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
    if (
      typeof partial.customCoordinatorUrl === 'string' &&
      partial.customCoordinatorUrl.trim() !== this.customCoordinatorUrl
    ) {
      this.customCoordinatorUrl = partial.customCoordinatorUrl.trim();
      reconnectWs = true;
    }

    if (reconnectWs) {
      this.ws?.close();
      this.ws = null;
      this.connect();
      return;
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

    // Restore interrupted incoming receive manifests from IndexedDB
    void this.restoreInterruptedReceives();

    // 1. Instant same-device BroadcastChannel mesh (<1ms discovery, works offline)
    if (typeof BroadcastChannel !== 'undefined' && !this.localBc) {
      this.localBc = new BroadcastChannel('kshare_instant_mesh_v1');
      this.localBc.onmessage = (ev) => {
        const msg = ev.data as { kind: string; descriptor?: DeviceIdentityDescriptor; envelope?: ProtocolEnvelope };
        if (msg.kind === 'announce' && msg.descriptor && msg.descriptor.deviceId !== this.keys.deviceId) {
          if (msg.descriptor.roomId === this.descriptor.roomId && msg.descriptor.visibility !== 'hidden') {
            this.bcPeersMap.set(msg.descriptor.deviceId, msg.descriptor);
            this.emitMergedPeers();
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
            void this.handleIncomingEnvelope(msg.envelope, 'broadcast-channel');
          }
        }
      };
      this.announceBroadcastChannel();
    }

    // 2. WebSocket Relay & Signaling (default same-origin or custom local LAN coordinator URL)
    if (this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
      return;
    }

    const defaultProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const defaultWsUrl = `${defaultProto}//${window.location.host}/ws/kshare`;
    const wsUrl =
      this.customCoordinatorUrl && /^wss?:\/\//i.test(this.customCoordinatorUrl)
        ? this.customCoordinatorUrl
        : defaultWsUrl;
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
    envelope.signature = await signCanonicalPayload(
      this.keys.signingPrivateKeyJwk,
      buildCanonicalSigningObject(envelope)
    );

    const serialized = JSON.stringify(envelope);

    // Prefer direct WebRTC DataChannel if open for targeted peer messages
    if (targetDeviceId) {
      const dc = this.rtcDataChannels.get(targetDeviceId);
      if (dc && dc.readyState === 'open' && type !== 'webrtc:signal') {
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

  private async handleIncomingRaw(raw: string, sourceChannel = 'ws'): Promise<void> {
    let envelope: ProtocolEnvelope;
    try {
      envelope = JSON.parse(raw) as ProtocolEnvelope;
    } catch {
      return;
    }
    await this.handleIncomingEnvelope(envelope, sourceChannel);
  }

  private async verifyIncomingPeerEnvelope(
    envelope: ProtocolEnvelope,
    sourceChannel: string
  ): Promise<boolean> {
    // Coordinator welcome self-authenticates against SHA-256(publicKeySpki) === fingerprint + ECDSA signature
    if (
      (envelope.senderDeviceId === 'kshare-relay-coordinator' ||
        envelope.senderDeviceId === 'kshare-lan-coordinator') &&
      sourceChannel === 'ws'
    ) {
      if (envelope.type === 'coordinator:welcome') {
        const welcome = envelope.payload as CoordinatorWelcomePayload;
        if (!welcome?.publicKeySpki || !welcome?.fingerprint || !envelope.signature) {
          return false;
        }
        const computedFp = await sha256Hex(base64ToUint8Array(welcome.publicKeySpki));
        if (computedFp.toLowerCase() !== welcome.fingerprint.toLowerCase()) {
          return false;
        }
        const validWelcomeSig = await verifyCanonicalPayload(
          welcome.publicKeySpki,
          buildCanonicalSigningObject(envelope),
          envelope.signature
        );
        if (validWelcomeSig) {
          this.coordinatorKeys.set(envelope.senderDeviceId, welcome.publicKeySpki);
          this.coordinatorKeys.set(welcome.coordinatorId, welcome.publicKeySpki);
        }
        return validWelcomeSig;
      }

      if (
        envelope.type === 'device:list' ||
        envelope.type === 'device:departed' ||
        envelope.type === 'capability:ack' ||
        envelope.type === 'error'
      ) {
        const pinnedKey = this.coordinatorKeys.get(envelope.senderDeviceId);
        if (pinnedKey) {
          if (!envelope.signature) return false;
          return await verifyCanonicalPayload(
            pinnedKey,
            buildCanonicalSigningObject(envelope),
            envelope.signature
          );
        }
        // Backward compatibility with v1.0 unsigned coordinator control frames only when no key was pinned
        return envelope.protocolVersion === '1.0.0' && !envelope.signature;
      }
    }

    // Enforce replay protection on direct channels (WebRTC DataChannel & BroadcastChannel)
    if (sourceChannel !== 'ws') {
      const replay = this.directReplayGuard.validate(envelope, Date.now(), sourceChannel);
      if (!replay.valid) {
        this.callbacks.onProtocolError({
          code: 'REPLAY_DETECTED',
          message: replay.reason || 'Replay detected on direct channel',
          recoverable: true,
        });
        return false;
      }
    }

    if (!envelope.signature) {
      return false;
    }

    // Resolve and authenticate sender public key (prefer pinned trusted key)
    let senderPubKeySpki = '';
    const trusted = this.trustedMap.get(envelope.senderDeviceId);
    if (trusted && !trusted.revoked) {
      senderPubKeySpki = trusted.publicKeySpki;
    } else if (envelope.type === 'pair:request') {
      const req = envelope.payload as PairRequestPayload;
      if (req?.requester?.deviceId === envelope.senderDeviceId && (await verifyDescriptorIdentity(req.requester))) {
        senderPubKeySpki = req.requester.publicKeySpki;
      }
    } else if (envelope.type === 'pair:challenge') {
      const ch = envelope.payload as PairChallengePayload;
      if (ch?.responder?.deviceId === envelope.senderDeviceId && (await verifyDescriptorIdentity(ch.responder))) {
        senderPubKeySpki = ch.responder.publicKeySpki;
      }
    } else {
      const peer = this.getMergedPeer(envelope.senderDeviceId);
      if (peer && (await verifyDescriptorIdentity(peer))) {
        senderPubKeySpki = peer.publicKeySpki;
      }
    }

    if (!senderPubKeySpki) return false;

    return await verifyCanonicalPayload(
      senderPubKeySpki,
      buildCanonicalSigningObject(envelope),
      envelope.signature
    );
  }

  private async handleIncomingEnvelope(envelope: ProtocolEnvelope, sourceChannel = 'ws'): Promise<void> {
    const authentic = await this.verifyIncomingPeerEnvelope(envelope, sourceChannel);
    if (!authentic) {
      this.callbacks.onProtocolError({
        code: 'AUTH_FAILED',
        message: `Rejected unauthenticated ${envelope.type} message from ${envelope.senderDeviceId}`,
        recoverable: true,
      });
      return;
    }

    switch (envelope.type) {
      case 'coordinator:welcome': {
        break;
      }

      case 'device:list': {
        const list = (envelope.payload as { devices: DeviceIdentityDescriptor[] })?.devices || [];
        this.wsPeersMap.clear();
        for (const d of list) {
          if (await verifyDescriptorIdentity(d)) {
            this.wsPeersMap.set(d.deviceId, d);
          }
        }
        this.emitMergedPeers();
        break;
      }

      case 'device:departed': {
        const departed = envelope.payload as { deviceId?: string };
        if (departed?.deviceId) {
          this.wsPeersMap.delete(departed.deviceId);
          this.bcPeersMap.delete(departed.deviceId);
          this.emitMergedPeers();
        }
        break;
      }

      case 'identity:rotate': {
        const rot = envelope.payload as IdentityRotatePayload;
        const prevTrusted = this.trustedMap.get(envelope.senderDeviceId);
        if (
          rot?.descriptor &&
          (await verifyDescriptorIdentity(rot.descriptor)) &&
          (!prevTrusted || prevTrusted.fingerprint === rot.previousFingerprint)
        ) {
          this.wsPeersMap.delete(envelope.senderDeviceId);
          this.wsPeersMap.set(rot.descriptor.deviceId, rot.descriptor);
          if (prevTrusted && !prevTrusted.revoked) {
            const rotatedTrust: TrustedDeviceRecord = {
              ...prevTrusted,
              deviceId: rot.descriptor.deviceId,
              deviceName: rot.descriptor.deviceName,
              fingerprint: rot.descriptor.fingerprint,
              publicKeySpki: rot.descriptor.publicKeySpki,
              ecdhPublicKeySpki: rot.descriptor.ecdhPublicKeySpki,
              lastConnectedAt: Date.now(),
            };
            this.trustedMap.delete(envelope.senderDeviceId);
            this.trustedMap.set(rotatedTrust.deviceId, rotatedTrust);
            this.callbacks.onTrustedPeerRotated?.(rotatedTrust);
          }
          this.emitMergedPeers();
        }
        break;
      }

      case 'trust:revoke': {
        const rev = envelope.payload as TrustRevokePayload;
        const existing = this.trustedMap.get(envelope.senderDeviceId);
        if (existing && (!rev?.fingerprint || existing.fingerprint === rev.fingerprint)) {
          this.trustedMap.set(envelope.senderDeviceId, { ...existing, revoked: true });
          this.callbacks.onTrustRevoked?.(envelope.senderDeviceId);
        }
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

      case 'transfer:resume-request': {
        const req = envelope.payload as TransferResumeRequestPayload;
        const session = this.transfers.get(req.transferId);
        const manifest = session?.files.find((f) => f.fileId === req.fileId);
        if (session && manifest) {
          const receivedSet = new Set(req.receivedChunkIndices || []);
          const missing: number[] = [];
          for (let i = 0; i < manifest.totalChunks; i++) {
            if (!receivedSet.has(i)) missing.push(i);
          }
          const canResume = this.outgoingFileSources.has(`${req.transferId}:${req.fileId}`);
          await this.sendEnvelope(
            'transfer:resume-response',
            {
              transferId: req.transferId,
              fileId: req.fileId,
              missingChunkIndices: missing,
              canResume,
            } satisfies TransferResumeResponsePayload,
            envelope.senderDeviceId
          );
          if (canResume && missing.length > 0 && session.state === 'paused') {
            session.state = 'transferring';
            this.pausedTransfers.delete(req.transferId);
            this.emitTransfers();
          }
        }
        break;
      }

      case 'transfer:resume-response': {
        const res = envelope.payload as TransferResumeResponsePayload;
        const session = this.transfers.get(res.transferId);
        if (session && !res.canResume) {
          session.state = 'failed';
          session.errorMessage = 'Sender no longer holds the source file for resume';
          this.emitTransfers();
          await deletePendingReceiveOffer(res.transferId);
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
          let verifiedMap = this.verifiedFilesByTransfer.get(ver.transferId);
          if (!verifiedMap) {
            verifiedMap = new Map<string, TransferVerifiedPayload>();
            this.verifiedFilesByTransfer.set(ver.transferId, verifiedMap);
          }
          verifiedMap.set(ver.fileId, ver);

          if (!ver.integrityValid) {
            const sendCtx = this.outgoingSendContexts.get(ver.transferId);
            if (
              sendCtx &&
              !this.retryAttemptedByTransfer.has(ver.transferId) &&
              this.outgoingFileSources.has(`${ver.transferId}:${ver.fileId}`)
            ) {
              this.retryAttemptedByTransfer.add(ver.transferId);
              verifiedMap.delete(ver.fileId);
              t.state = 'transferring';
              t.errorMessage = 'Recipient requested integrity retry...';
              this.emitTransfers();

              const missingMap: Record<string, number[]> = {};
              for (const f of t.files) {
                if (f.fileId !== ver.fileId) {
                  missingMap[f.fileId] = Array.from({ length: f.totalChunks }, (_, idx) => idx);
                } else if (ver.missingChunkIndices && ver.missingChunkIndices.length > 0) {
                  const missingSet = new Set(ver.missingChunkIndices);
                  const alreadyHave: number[] = [];
                  for (let idx = 0; idx < f.totalChunks; idx++) {
                    if (!missingSet.has(idx)) alreadyHave.push(idx);
                  }
                  missingMap[f.fileId] = alreadyHave;
                }
              }

              void this.streamTransferChunks(
                t,
                sendCtx.targetId,
                missingMap,
                sendCtx.rawAesKey || null,
                sendCtx.hkdfKeys || null
              );
              break;
            }

            t.state = 'failed';
            t.errorMessage = 'SHA-256 verification failed on recipient';
            this.emitTransfers();
            await this.persistHistory(t, false);
            break;
          }

          const allVerified =
            t.files.length > 0 &&
            t.files.every((f) => verifiedMap!.get(f.fileId)?.integrityValid === true);
          if (allVerified) {
            t.state = 'completed';
            t.errorMessage = undefined;
            t.estimatedSecondsRemaining = 0;
            this.emitTransfers();
            await this.persistHistory(t, true);
          }
        }
        break;
      }

      case 'clipboard:sync': {
        const clip = envelope.payload as ClipboardSyncPayload;
        const sender = this.getMergedPeer(envelope.senderDeviceId);
        const trusted = this.trustedMap.get(envelope.senderDeviceId);
        if (!trusted || trusted.revoked) return;

        let text = clip.text;
        let imageBase64 = clip.imageBase64;
        if (clip.encrypted && clip.ivBase64) {
          try {
            let encKey: CryptoKey;
            let aadBytes: Uint8Array | undefined;
            if (clip.keyScheme === 'ecdh-hkdf-sha256-v1' && clip.sessionSaltBase64) {
              const hkdf = await deriveHkdfSessionKeys(
                this.keys.ecdhPrivateKeyJwk,
                trusted.ecdhPublicKeySpki,
                {
                  sessionId: clip.clipId,
                  saltBase64: clip.sessionSaltBase64,
                  localDeviceId: this.keys.deviceId,
                  remoteDeviceId: envelope.senderDeviceId,
                }
              );
              encKey = hkdf.encryptionKey;
              aadBytes = new TextEncoder().encode(
                buildClipboardAadString(clip.clipId, envelope.senderDeviceId)
              );
            } else {
              encKey = await deriveSharedAesKey(
                this.keys.ecdhPrivateKeyJwk,
                trusted.ecdhPublicKeySpki
              );
            }

            if (clip.contentType === 'image/png' && clip.imageBase64) {
              const dec = await decryptAesGcm(encKey, clip.ivBase64, clip.imageBase64, { aadBytes });
              imageBase64 = arrayBufferToBase64(dec);
            } else if (clip.text) {
              const dec = await decryptAesGcm(encKey, clip.ivBase64, clip.text, { aadBytes });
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

      const keyScheme = selectKeyAgreementScheme(peer.protocolVersion, peer.capabilities);
      const sessionId = crypto.randomUUID();
      const sessionSaltBase64 = arrayBufferToBase64(crypto.getRandomValues(new Uint8Array(16)));

      this.outgoingSendContexts.set(transferId, {
        targetId,
        keyScheme,
        sessionId,
        sessionSaltBase64,
        nonceCounter: 0,
        fileDigests: {},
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
        sessionId,
        sessionSaltBase64,
        keyScheme,
        keyVersion: this.keys.keyEpoch || 1,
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
        void this.handleIncomingRaw(String(ev.data), `rtc:${targetDeviceId}`);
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
            void this.handleIncomingRaw(String(msgEv.data), `rtc:${senderId}`);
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

    const sanitizedOffer: TransferOfferPayload = {
      ...offer,
      files: offer.files.map((f) => ({
        ...f,
        relativePath: sanitizeRelativePath(f.relativePath || f.name),
      })),
    };

    let senderId = '';
    for (const p of [...this.manualPeersMap.values(), ...this.bcPeersMap.values(), ...this.wsPeersMap.values()]) {
      if (p.fingerprint === sanitizedOffer.senderFingerprint || p.deviceName === sanitizedOffer.senderName) {
        senderId = p.deviceId;
        break;
      }
    }

    await savePendingReceiveOffer({
      transferId,
      senderDeviceId: senderId,
      conflictPolicy,
      offer: sanitizedOffer,
      updatedAt: Date.now(),
    });

    this.receiveTrackers.set(transferId, {
      offer: sanitizedOffer,
      senderDeviceId: senderId,
      conflictPolicy,
      receivedChunksPerFile: receivedMap,
      lastMeasureTime: performance.now(),
      bytesSinceLastMeasure: 0,
    });

    const session: ActiveTransferSession = {
      transferId,
      broadcastGroupId: sanitizedOffer.broadcastGroupId,
      direction: 'receive',
      peerDeviceId: senderId,
      peerDeviceName: sanitizedOffer.senderName,
      files: sanitizedOffer.files,
      totalBytes: sanitizedOffer.totalBytes,
      transferredBytes: alreadyReceivedBytes,
      measuredBytesPerSec: 0,
      estimatedSecondsRemaining: null,
      state: 'transferring',
      transport: this.rtcDataChannels.get(senderId)?.readyState === 'open' ? 'webrtc-datachannel' : 'websocket-relay',
      initiatedByGesture: sanitizedOffer.initiatedByGesture,
      isFolderBundle: sanitizedOffer.isFolderBundle,
      folderName: sanitizedOffer.folderName,
      encrypted: sanitizedOffer.encryptedWithSessionKey,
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
    let hkdfKeys: DerivedSessionKeys | null = null;
    const peer = this.getMergedPeer(targetId);
    const sendCtx = this.outgoingSendContexts.get(acc.transferId);
    const chosenScheme = acc.selectedKeyScheme || sendCtx?.keyScheme || 'ecdh-raw-v1';

    if (session.encrypted && peer?.ecdhPublicKeySpki) {
      if (chosenScheme === 'ecdh-hkdf-sha256-v1' && sendCtx?.sessionId && sendCtx?.sessionSaltBase64) {
        hkdfKeys = await deriveHkdfSessionKeys(
          this.keys.ecdhPrivateKeyJwk,
          peer.ecdhPublicKeySpki,
          {
            sessionId: sendCtx.sessionId,
            saltBase64: sendCtx.sessionSaltBase64,
            localDeviceId: this.keys.deviceId,
            remoteDeviceId: targetId,
          }
        );
        sendCtx.hkdfKeys = hkdfKeys;
        sendCtx.keyScheme = 'ecdh-hkdf-sha256-v1';
      } else {
        aesKey = await deriveSharedAesKey(this.keys.ecdhPrivateKeyJwk, peer.ecdhPublicKeySpki);
        if (sendCtx) {
          sendCtx.rawAesKey = aesKey;
          sendCtx.keyScheme = 'ecdh-raw-v1';
        }
      }
    }

    void this.streamTransferChunks(session, targetId, acc.resumeFromChunks || {}, aesKey, hkdfKeys);
  }

  /**
   * Sliding-window pipelined chunk streamer with incremental SHA-256 digest computation.
   * Keeps up to PIPELINE_CONCURRENCY chunks in flight concurrently for high throughput.
   */
  private async streamTransferChunks(
    session: ActiveTransferSession,
    targetId: string,
    resumeFromChunks: Record<string, number[]>,
    aesKey: CryptoKey | null,
    hkdfKeys: DerivedSessionKeys | null = null
  ): Promise<void> {
    let bytesSent = 0;
    let measureWindowStart = performance.now();
    let windowBytes = 0;
    const sendCtx = this.outgoingSendContexts.get(session.transferId);
    const fileDigests: Record<string, string> = sendCtx?.fileDigests || {};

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
          let nonceCounter: number | undefined;
          let authTagBase64: string | undefined;

          if (hkdfKeys) {
            nonceCounter = sendCtx ? ++sendCtx.nonceCounter : chunkIndex + 1;
            const aadBytes = new TextEncoder().encode(
              buildChunkAadString(session.transferId, manifest.fileId, chunkIndex, rawBytes.byteLength)
            );
            const enc = await encryptAesGcm(hkdfKeys.encryptionKey, rawBytes, {
              aadBytes,
              nonceCounter,
            });
            dataBase64 = enc.ciphertextBase64;
            ivBase64 = enc.ivBase64;
            authTagBase64 = await computeHmacSha256Base64(
              hkdfKeys.authKey,
              new TextEncoder().encode(`${ivBase64}|${chunkSha256}`)
            );
          } else if (aesKey) {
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
            nonceCounter,
            authTagBase64,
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
          session.transferredBytes = Math.min(session.totalBytes, bytesSent);

          const now = performance.now();
          const elapsedSec = (now - measureWindowStart) / 1000;
          if (elapsedSec >= 0.2) {
            const instantRate = windowBytes / elapsedSec;
            session.measuredBytesPerSec =
              session.measuredBytesPerSec > 0
                ? session.measuredBytesPerSec * 0.4 + instantRate * 0.6
                : instantRate;
            const remaining = Math.max(0, session.totalBytes - session.transferredBytes);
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
            session.transferredBytes = Math.min(session.totalBytes, bytesSent);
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
        { transferId: session.transferId, fileDigests, allChunksTransmitted: true },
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
      const trusted = this.trustedMap.get(senderId);
      const remoteEcdh = peer?.ecdhPublicKeySpki || trusted?.ecdhPublicKeySpki;
      if (!remoteEcdh) return;

      try {
        if (
          tracker.offer.keyScheme === 'ecdh-hkdf-sha256-v1' &&
          tracker.offer.sessionId &&
          tracker.offer.sessionSaltBase64
        ) {
          if (!tracker.hkdfKeys) {
            tracker.hkdfKeys = await deriveHkdfSessionKeys(
              this.keys.ecdhPrivateKeyJwk,
              remoteEcdh,
              {
                sessionId: tracker.offer.sessionId,
                saltBase64: tracker.offer.sessionSaltBase64,
                localDeviceId: this.keys.deviceId,
                remoteDeviceId: senderId,
              }
            );
          }
          if (chunk.authTagBase64) {
            const tagOk = await verifyHmacSha256Base64(
              tracker.hkdfKeys.authKey,
              new TextEncoder().encode(`${chunk.ivBase64}|${chunk.chunkSha256}`),
              chunk.authTagBase64
            );
            if (!tagOk) {
              await this.sendEnvelope(
                'transfer:ack',
                {
                  transferId: chunk.transferId,
                  fileId: chunk.fileId,
                  chunkIndex: chunk.chunkIndex,
                  status: 'decrypt-error',
                } satisfies TransferAckPayload,
                senderId
              );
              return;
            }
          }
          const aadBytes = new TextEncoder().encode(
            buildChunkAadString(chunk.transferId, chunk.fileId, chunk.chunkIndex, chunk.byteLength)
          );
          rawBytes = await decryptAesGcm(
            tracker.hkdfKeys.encryptionKey,
            chunk.ivBase64,
            chunk.dataBase64,
            { aadBytes }
          );
        } else {
          if (!tracker.rawAesKey) {
            tracker.rawAesKey = await deriveSharedAesKey(this.keys.ecdhPrivateKeyJwk, remoteEcdh);
          }
          rawBytes = await decryptAesGcm(tracker.rawAesKey, chunk.ivBase64, chunk.dataBase64);
        }
      } catch {
        await this.sendEnvelope(
          'transfer:ack',
          {
            transferId: chunk.transferId,
            fileId: chunk.fileId,
            chunkIndex: chunk.chunkIndex,
            status: 'decrypt-error',
          } satisfies TransferAckPayload,
          senderId
        );
        return;
      }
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
    const verifiedFiles: ReceivedFileRecord[] = [];

    for (const manifest of tracker.offer.files) {
      if (this.existingFileNames.has(manifest.name) && tracker.conflictPolicy === 'skip') {
        continue;
      }

      const expectedSha256 = fileDigests?.[manifest.fileId] || manifest.sha256;
      const hasValidExpectedDigest = /^[a-f0-9]{64}$/i.test(expectedSha256 || '');
      const chunks = await getChunksForTransferFile(transferId, manifest.fileId);
      const rollingSha = new StreamingSha256();
      const blobParts: BlobPart[] = [];
      let totalLen = 0;

      let chunkSequenceValid = chunks.length === manifest.totalChunks;
      for (let i = 0; i < chunks.length; i++) {
        const c = chunks[i];
        if (c.chunkIndex !== i) {
          chunkSequenceValid = false;
        }
        rollingSha.update(c.data);
        blobParts.push(c.data as BlobPart);
        totalLen += c.data.byteLength;
      }

      const presentIndices = new Set(chunks.map((c) => c.chunkIndex));
      const missingChunkIndices: number[] = [];
      for (let i = 0; i < manifest.totalChunks; i++) {
        if (!presentIndices.has(i)) missingChunkIndices.push(i);
      }

      const fullHash = rollingSha.digestHex();
      const valid =
        hasValidExpectedDigest &&
        chunkSequenceValid &&
        missingChunkIndices.length === 0 &&
        totalLen === manifest.size &&
        fullHash.toLowerCase() === expectedSha256.toLowerCase();

      if (!valid) {
        allValid = false;
        await this.sendEnvelope(
          'transfer:verified',
          {
            transferId,
            fileId: manifest.fileId,
            verifiedSha256: fullHash,
            integrityValid: false,
            bytesReceived: totalLen,
            missingChunkIndices,
            retryRequested: true,
          } satisfies TransferVerifiedPayload,
          tracker.senderDeviceId
        );
        continue;
      }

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
        relativePath: sanitizeRelativePath(manifest.relativePath || finalName),
        mimeType: manifest.mimeType,
        size: totalLen,
        sha256: fullHash,
        verified: true,
        senderDeviceName: tracker.offer.senderName,
        receivedAt: Date.now(),
        blob,
      };
      verifiedFiles.push(rec);

      await this.sendEnvelope(
        'transfer:verified',
        {
          transferId,
          fileId: manifest.fileId,
          verifiedSha256: fullHash,
          integrityValid: true,
          bytesReceived: totalLen,
        } satisfies TransferVerifiedPayload,
        tracker.senderDeviceId
      );
    }

    if (allValid) {
      for (const rec of verifiedFiles) {
        await saveReceivedFile(rec);
        this.existingFileNames.add(rec.name);
        this.callbacks.onFileReceived(rec);
      }
      await clearChunksForTransfer(transferId);
      await deletePendingReceiveOffer(transferId);
      session.state = 'completed';
      session.estimatedSecondsRemaining = 0;
    } else {
      session.state = 'failed';
      session.errorMessage = 'SHA-256 verification failed or chunks incomplete; resumable chunks retained.';
      this.callbacks.onProtocolError({
        code: 'CHECKSUM_FAILED',
        message: 'Incoming file failed SHA-256 verification and was not marked complete.',
        recoverable: true,
        transferId,
      });
    }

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
      if (t.direction === 'receive') {
        void this.requestResumeForReceive(transferId);
      }
    }
  }

  private async restoreInterruptedReceives(): Promise<void> {
    const pending = await getPendingReceiveOffers();
    for (const rec of pending) {
      if (this.transfers.has(rec.transferId)) continue;
      const receivedMap = new Map<string, Set<number>>();
      let bytes = 0;
      for (const f of rec.offer.files) {
        const chunks = await getChunksForTransferFile(rec.transferId, f.fileId);
        const set = new Set<number>();
        for (const c of chunks) {
          set.add(c.chunkIndex);
          bytes += c.data.byteLength;
        }
        receivedMap.set(f.fileId, set);
      }
      this.receiveTrackers.set(rec.transferId, {
        offer: rec.offer,
        senderDeviceId: rec.senderDeviceId,
        conflictPolicy: rec.conflictPolicy,
        receivedChunksPerFile: receivedMap,
        lastMeasureTime: performance.now(),
        bytesSinceLastMeasure: 0,
      });
      this.transfers.set(rec.transferId, {
        transferId: rec.transferId,
        broadcastGroupId: rec.offer.broadcastGroupId,
        direction: 'receive',
        peerDeviceId: rec.senderDeviceId,
        peerDeviceName: rec.offer.senderName,
        files: rec.offer.files,
        totalBytes: rec.offer.totalBytes,
        transferredBytes: bytes,
        measuredBytesPerSec: 0,
        estimatedSecondsRemaining: null,
        state: 'paused',
        transport: 'websocket-relay',
        initiatedByGesture: rec.offer.initiatedByGesture,
        isFolderBundle: rec.offer.isFolderBundle,
        folderName: rec.offer.folderName,
        encrypted: rec.offer.encryptedWithSessionKey,
        createdAt: rec.updatedAt,
      });
    }
    if (pending.length > 0) this.emitTransfers();
  }

  private async requestResumeForReceive(transferId: string): Promise<void> {
    const tracker = this.receiveTrackers.get(transferId);
    if (!tracker || !tracker.senderDeviceId) return;
    for (const f of tracker.offer.files) {
      const received = Array.from(tracker.receivedChunksPerFile.get(f.fileId) || []);
      await this.sendEnvelope(
        'transfer:resume-request',
        { transferId, fileId: f.fileId, receivedChunkIndices: received } satisfies TransferResumeRequestPayload,
        tracker.senderDeviceId
      ).catch(() => {});
    }
  }

  /**
   * Serverless Direct WebRTC Exchange (works 100% offline with zero signaling server via QR/copy).
   */
  async createManualDirectOffer(): Promise<{ offerId: string; token: string }> {
    if (typeof RTCPeerConnection === 'undefined') {
      throw new Error('WebRTC is unavailable in this browser');
    }
    const offerId = crypto.randomUUID();
    const pc = new RTCPeerConnection({ iceServers: [] });
    const dc = pc.createDataChannel(`kshare-direct-${offerId}`, { ordered: true });
    this.pendingManualOffers.set(offerId, { pc, dc });

    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await new Promise<void>((resolve) => {
      if (pc.iceGatheringState === 'complete') return resolve();
      const timer = window.setTimeout(resolve, 1200);
      pc.onicegatheringstatechange = () => {
        if (pc.iceGatheringState === 'complete') {
          window.clearTimeout(timer);
          resolve();
        }
      };
    });

    const bundle = {
      offerId,
      descriptor: this.descriptor,
      sdp: pc.localDescription?.sdp || offer.sdp,
    };
    return {
      offerId,
      token: btoa(JSON.stringify(bundle)),
    };
  }

  async acceptManualDirectOffer(offerToken: string): Promise<string> {
    const bundle = JSON.parse(atob(offerToken.trim())) as {
      offerId: string;
      descriptor: DeviceIdentityDescriptor;
      sdp: string;
    };
    if (!(await verifyDescriptorIdentity(bundle.descriptor))) {
      throw new Error('Remote peer identity fingerprint verification failed');
    }
    const pc = new RTCPeerConnection({ iceServers: [] });
    const peerId = bundle.descriptor.deviceId;
    this.rtcConnections.set(peerId, pc);
    this.manualPeersMap.set(peerId, bundle.descriptor);
    this.emitMergedPeers();

    pc.ondatachannel = (ev) => {
      const ch = ev.channel;
      this.rtcDataChannels.set(peerId, ch);
      ch.onmessage = (msgEv) => {
        void this.handleIncomingRaw(String(msgEv.data), `rtc:${peerId}`);
      };
    };

    await pc.setRemoteDescription({ type: 'offer', sdp: bundle.sdp });
    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    await new Promise<void>((resolve) => {
      if (pc.iceGatheringState === 'complete') return resolve();
      const timer = window.setTimeout(resolve, 1200);
      pc.onicegatheringstatechange = () => {
        if (pc.iceGatheringState === 'complete') {
          window.clearTimeout(timer);
          resolve();
        }
      };
    });

    return btoa(
      JSON.stringify({
        offerId: bundle.offerId,
        descriptor: this.descriptor,
        sdp: pc.localDescription?.sdp || answer.sdp,
      })
    );
  }

  async completeManualDirectAnswer(offerId: string, answerToken: string): Promise<void> {
    const pending = this.pendingManualOffers.get(offerId);
    if (!pending) throw new Error('Manual WebRTC offer session expired');
    const bundle = JSON.parse(atob(answerToken.trim())) as {
      offerId: string;
      descriptor: DeviceIdentityDescriptor;
      sdp: string;
    };
    if (!(await verifyDescriptorIdentity(bundle.descriptor))) {
      throw new Error('Remote peer identity fingerprint verification failed');
    }

    const peerId = bundle.descriptor.deviceId;
    this.rtcConnections.set(peerId, pending.pc);
    pending.dc.onopen = () => {
      this.rtcDataChannels.set(peerId, pending.dc);
    };
    pending.dc.onmessage = (msgEv) => {
      void this.handleIncomingRaw(String(msgEv.data), `rtc:${peerId}`);
    };
    await pending.pc.setRemoteDescription({ type: 'answer', sdp: bundle.sdp });
    this.pendingManualOffers.delete(offerId);
    this.manualPeersMap.set(peerId, bundle.descriptor);
    this.emitMergedPeers();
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

  async rotateIdentity(newKeys: StoredDeviceKeyPair): Promise<void> {
    const previousFingerprint = this.keys.fingerprint;
    const nextDescriptor: DeviceIdentityDescriptor = {
      ...this.descriptor,
      deviceId: newKeys.deviceId,
      publicKeySpki: newKeys.signingPublicKeySpki,
      ecdhPublicKeySpki: newKeys.ecdhPublicKeySpki,
      fingerprint: newKeys.fingerprint,
      keyEpoch: newKeys.keyEpoch || (this.descriptor.keyEpoch || 1) + 1,
      lastSeenAt: Date.now(),
    };

    // Sign rotation notice with the previous key so trusted peers authenticate key continuity
    const rotPayload: IdentityRotatePayload = {
      descriptor: nextDescriptor,
      previousFingerprint,
      rotatedAt: Date.now(),
    };
    await this.sendEnvelope('identity:rotate', rotPayload).catch(() => {});

    this.keys = newKeys;
    this.descriptor = nextDescriptor;
    if (this.ws?.readyState === WebSocket.OPEN) {
      await this.sendEnvelope('device:register', this.descriptor).catch(() => {});
    }
    this.announceBroadcastChannel();
  }

  async revokeTrustedDevice(deviceId: string, reason = 'Revoked by user'): Promise<void> {
    const existing = this.trustedMap.get(deviceId);
    if (!existing) return;
    this.trustedMap.set(deviceId, { ...existing, revoked: true });
    await this.sendEnvelope(
      'trust:revoke',
      {
        deviceId: this.keys.deviceId,
        fingerprint: this.keys.fingerprint,
        reason,
        revokedAt: Date.now(),
      } satisfies TrustRevokePayload,
      deviceId
    ).catch(() => {});
  }

  async sendClipboardToTrustedDevices(
    text: string,
    sensitiveAuthorized: boolean,
    expiryMinutes = 30,
    imageBase64?: string
  ): Promise<number> {
    const allPeers = new Map<string, DeviceIdentityDescriptor>();
    for (const [id, p] of this.wsPeersMap) allPeers.set(id, p);
    for (const [id, p] of this.bcPeersMap) allPeers.set(id, p);
    for (const [id, p] of this.manualPeersMap) allPeers.set(id, p);

    const trustedPeers = Array.from(allPeers.values()).filter((p) => {
      const rec = this.trustedMap.get(p.deviceId);
      return rec && !rec.revoked;
    });

    const expiresAt = Date.now() + expiryMinutes * 60 * 1000;
    const createdAt = Date.now();
    let sentCount = 0;

    for (const peer of trustedPeers) {
      const clipId = crypto.randomUUID();
      const keyScheme = selectKeyAgreementScheme(peer.protocolVersion, peer.capabilities);
      const isImage = Boolean(imageBase64 && imageBase64.length > 0);
      const contentType: ClipboardSyncPayload['contentType'] = isImage
        ? 'image/png'
        : /^https?:\/\//i.test(text.trim())
          ? 'text/uri-list'
          : 'text/plain';

      let encKey: CryptoKey;
      let sessionSaltBase64: string | undefined;
      let aadBytes: Uint8Array | undefined;

      if (keyScheme === 'ecdh-hkdf-sha256-v1') {
        sessionSaltBase64 = arrayBufferToBase64(crypto.getRandomValues(new Uint8Array(16)));
        const hkdf = await deriveHkdfSessionKeys(this.keys.ecdhPrivateKeyJwk, peer.ecdhPublicKeySpki, {
          sessionId: clipId,
          saltBase64: sessionSaltBase64,
          localDeviceId: this.keys.deviceId,
          remoteDeviceId: peer.deviceId,
        });
        encKey = hkdf.encryptionKey;
        aadBytes = new TextEncoder().encode(buildClipboardAadString(clipId, this.keys.deviceId));
      } else {
        encKey = await deriveSharedAesKey(this.keys.ecdhPrivateKeyJwk, peer.ecdhPublicKeySpki);
      }

      if (isImage && imageBase64) {
        const rawImageBytes = base64ToUint8Array(imageBase64);
        const enc = await encryptAesGcm(encKey, rawImageBytes, { aadBytes });
        await this.sendEnvelope(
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
            sensitiveAuthorized,
            expiresAt,
            createdAt,
          } satisfies ClipboardSyncPayload,
          peer.deviceId
        );
      } else {
        const enc = await encryptAesGcm(encKey, new TextEncoder().encode(text), { aadBytes });
        await this.sendEnvelope(
          'clipboard:sync',
          {
            clipId,
            contentType,
            text: enc.ciphertextBase64,
            ivBase64: enc.ivBase64,
            sessionSaltBase64,
            keyScheme,
            encrypted: true,
            sensitiveAuthorized,
            expiresAt,
            createdAt,
          } satisfies ClipboardSyncPayload,
          peer.deviceId
        );
      }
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
