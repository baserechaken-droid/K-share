import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { createServer as createViteServer } from 'vite';
import { WebSocket, WebSocketServer } from 'ws';
import {
  buildCanonicalSigningObject,
  canonicalJsonStringify,
  DEFAULT_CHUNK_SIZE_BYTES,
  isValidDeviceIdForFingerprint,
  KSHARE_MIN_SUPPORTED_VERSION,
  KSHARE_PROTOCOL_VERSION,
  negotiateProtocolVersion,
  ReplayProtectionWindow,
  selectKeyAgreementScheme,
  type CapabilityAckPayload,
  type CapabilityNegotiationPayload,
  type CoordinatorWelcomePayload,
  type DeviceIdentityDescriptor,
  type IdentityRotatePayload,
  type ProtocolEnvelope,
  type ProtocolErrorPayload,
} from './shared/protocol/kshareProtocol.ts';

function verifyNodeEcdsaSignature(
  publicKeySpkiBase64: string,
  envelope: ProtocolEnvelope
): boolean {
  if (!envelope.signature || !publicKeySpkiBase64) return false;
  try {
    const spkiDer = Buffer.from(publicKeySpkiBase64, 'base64');
    const pubKey = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
    const canonical = canonicalJsonStringify(buildCanonicalSigningObject(envelope));
    const sigBytes = Buffer.from(envelope.signature, 'base64');
    return crypto.verify(
      'sha256',
      Buffer.from(canonical, 'utf8'),
      { key: pubKey, dsaEncoding: 'ieee-p1363' },
      sigBytes
    );
  } catch {
    return false;
  }
}

function verifyNodeDescriptorIdentity(desc: DeviceIdentityDescriptor): boolean {
  if (!desc?.deviceId || !desc.publicKeySpki || !desc.ecdhPublicKeySpki || !desc.fingerprint) {
    return false;
  }
  try {
    const spkiDer = Buffer.from(desc.publicKeySpki, 'base64');
    const actualFp = crypto.createHash('sha256').update(spkiDer).digest('hex');
    if (actualFp.toLowerCase() !== desc.fingerprint.toLowerCase()) return false;
    return isValidDeviceIdForFingerprint(desc.deviceId, actualFp);
  } catch {
    return false;
  }
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);
const PEER_TTL_MS = 35_000;
const PAIRING_TOKEN_TTL_MS = 5 * 60 * 1000;

// Ephemeral per-boot coordinator ECDSA P-256 identity so all control messages are cryptographically authenticated
const coordinatorKeyPair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const coordinatorSpkiDer = coordinatorKeyPair.publicKey.export({ type: 'spki', format: 'der' });
const coordinatorPublicKeySpki = coordinatorSpkiDer.toString('base64');
const coordinatorFingerprint = crypto.createHash('sha256').update(coordinatorSpkiDer).digest('hex');
let coordinatorSeq = Date.now() * 100;

interface ConnectedPeer {
  socket: WebSocket;
  descriptor: DeviceIdentityDescriptor;
  negotiatedVersion: string;
  lastHeartbeatAt: number;
  messageCountWindow: { count: number; resetAt: number };
}

interface PairingTokenEntry {
  token: string;
  deviceId: string;
  deviceName: string;
  fingerprint: string;
  roomId: string;
  createdAt: number;
  expiresAt: number;
}

const peers = new Map<string, ConnectedPeer>();
const pairingTokens = new Map<string, PairingTokenEntry>();
const replayGuard = new ReplayProtectionWindow(5 * 60 * 1000);

function sendEnvelope(socket: WebSocket, envelope: ProtocolEnvelope): void {
  if (socket.readyState === WebSocket.OPEN) {
    socket.send(JSON.stringify(envelope));
  }
}

function buildServerEnvelope<T extends ProtocolEnvelope['type'], P>(
  type: T,
  payload: P,
  targetDeviceId?: string
): ProtocolEnvelope<T, P> {
  const env: ProtocolEnvelope<T, P> = {
    protocolVersion: KSHARE_PROTOCOL_VERSION,
    messageId: crypto.randomUUID(),
    seq: coordinatorSeq++,
    timestamp: Date.now(),
    senderDeviceId: 'kshare-relay-coordinator',
    targetDeviceId,
    type,
    payload,
  };
  const canonical = canonicalJsonStringify(buildCanonicalSigningObject(env));
  env.signature = crypto
    .sign('sha256', Buffer.from(canonical, 'utf8'), {
      key: coordinatorKeyPair.privateKey,
      dsaEncoding: 'ieee-p1363',
    })
    .toString('base64');
  return env;
}

function broadcastRoomDeviceList(roomId: string): void {
  const roomPeers: DeviceIdentityDescriptor[] = [];
  for (const peer of peers.values()) {
    if (peer.descriptor.roomId === roomId && peer.descriptor.visibility !== 'hidden') {
      roomPeers.push(peer.descriptor);
    }
  }

  for (const peer of peers.values()) {
    if (peer.descriptor.roomId === roomId) {
      const visiblePeers = roomPeers.filter((d) => d.deviceId !== peer.descriptor.deviceId);
      sendEnvelope(
        peer.socket,
        buildServerEnvelope('device:list', { devices: visiblePeers }, peer.descriptor.deviceId)
      );
    }
  }
}

function sendProtocolError(
  socket: WebSocket,
  code: ProtocolErrorPayload['code'],
  message: string,
  recoverable: boolean,
  targetDeviceId?: string,
  transferId?: string
): void {
  sendEnvelope(
    socket,
    buildServerEnvelope(
      'error',
      { code, message, recoverable, transferId } satisfies ProtocolErrorPayload,
      targetDeviceId
    )
  );
}

function checkRateLimit(peer: ConnectedPeer): boolean {
  const now = Date.now();
  if (now > peer.messageCountWindow.resetAt) {
    peer.messageCountWindow = { count: 1, resetAt: now + 10_000 };
    return true;
  }
  peer.messageCountWindow.count += 1;
  // Allow high-throughput pipelined chunk bursts (up to 4,000 frames / 10s per peer)
  return peer.messageCountWindow.count <= 4000;
}

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '256kb' }));

  // Health & protocol metadata endpoint (no sensitive user data or file payloads)
  app.get('/api/health', (_req, res) => {
    const rooms = new Set<string>();
    for (const peer of peers.values()) {
      rooms.add(peer.descriptor.roomId);
    }
    res.json({
      status: 'ok',
      protocolVersion: KSHARE_PROTOCOL_VERSION,
      minSupportedVersion: KSHARE_MIN_SUPPORTED_VERSION,
      coordinatorFingerprint,
      connectedDevices: peers.size,
      activeRooms: rooms.size,
      uptimeSeconds: Math.floor(process.uptime()),
      appUrl: process.env.APP_URL || '',
    });
  });

  app.post('/share-target', (_req, res) => {
    res.redirect(303, '/?shared=1');
  });

  app.get('/api/protocol/spec', (_req, res) => {
    res.json({
      protocolVersion: KSHARE_PROTOCOL_VERSION,
      minSupportedVersion: KSHARE_MIN_SUPPORTED_VERSION,
      defaultChunkSizeBytes: DEFAULT_CHUNK_SIZE_BYTES,
      coordinatorPublicKeySpki,
      coordinatorFingerprint,
      transports: [
        'wifi-p2p-direct',
        'local-wifi-quic',
        'local-wifi-tcp',
        'webrtc-datachannel',
        'websocket-relay',
        'ble-discovery',
      ],
      security: {
        identity: 'ECDSA-P256-P1363',
        keyExchange: 'ECDH-P256',
        keyDerivation: 'HKDF-SHA256',
        sessionCipher: 'AES-256-GCM',
        integrity: 'SHA-256',
        replayProtection: 'monotonic-seq-and-skew-window',
      },
    });
  });

  app.post('/api/pairing/token', (req, res) => {
    const { deviceId, deviceName, fingerprint, roomId } = req.body ?? {};
    if (
      typeof deviceId !== 'string' ||
      typeof deviceName !== 'string' ||
      typeof fingerprint !== 'string' ||
      typeof roomId !== 'string' ||
      deviceId.length > 64 ||
      roomId.length > 64
    ) {
      res.status(400).json({ error: 'Invalid pairing token request payload' });
      return;
    }

    const token = crypto.randomBytes(12).toString('base64url');
    const now = Date.now();
    const entry: PairingTokenEntry = {
      token,
      deviceId,
      deviceName: deviceName.slice(0, 64),
      fingerprint: fingerprint.slice(0, 128),
      roomId: roomId.slice(0, 64),
      createdAt: now,
      expiresAt: now + PAIRING_TOKEN_TTL_MS,
    };
    pairingTokens.set(token, entry);
    res.json(entry);
  });

  app.get('/api/pairing/token/:token', (req, res) => {
    const token = String(req.params.token || '');
    const entry = pairingTokens.get(token);
    if (!entry || Date.now() > entry.expiresAt) {
      if (entry) pairingTokens.delete(token);
      res.status(404).json({ error: 'Pairing token expired or invalid' });
      return;
    }
    res.json(entry);
  });

  const server = http.createServer(app);

  // K-SHARE WebSocket Signaling & Encrypted Chunk Relay (Zero server-side file persistence)
  // Use noServer + explicit upgrade routing so other WebSocket paths (e.g. Vite HMR) are never aborted with HTTP 400.
  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: 8 * 1024 * 1024, // 8 MiB ceiling per frame
  });

  server.on('upgrade', (request, socket, head) => {
    try {
      const host = request.headers.host || 'localhost';
      const url = new URL(request.url || '/', `http://${host}`);
      if (url.pathname === '/ws/kshare') {
        wss.handleUpgrade(request, socket, head, (ws) => {
          wss.emit('connection', ws, request);
        });
      }
    } catch {
      socket.destroy();
    }
  });

  wss.on('connection', (socket) => {
    const connId = crypto.randomUUID();
    let registeredDeviceId: string | null = null;

    socket.on('message', (raw) => {
      let envelope: ProtocolEnvelope;
      try {
        envelope = JSON.parse(raw.toString('utf8')) as ProtocolEnvelope;
      } catch {
        sendProtocolError(socket, 'AUTH_FAILED', 'Malformed JSON envelope', false);
        return;
      }

      if (
        !envelope ||
        typeof envelope.type !== 'string' ||
        typeof envelope.senderDeviceId !== 'string' ||
        typeof envelope.protocolVersion !== 'string'
      ) {
        sendProtocolError(socket, 'AUTH_FAILED', 'Invalid protocol envelope structure', false);
        return;
      }

      // Replay protection validation scoped to this WebSocket session + global messageId deduplication
      const replayCheck = replayGuard.validate(envelope, Date.now(), connId);
      if (!replayCheck.valid) {
        sendProtocolError(
          socket,
          'REPLAY_DETECTED',
          replayCheck.reason || 'Replay rejected',
          true,
          envelope.senderDeviceId
        );
        return;
      }

      if (envelope.type === 'device:register') {
        const desc = envelope.payload as DeviceIdentityDescriptor;
        if (!desc || !verifyNodeDescriptorIdentity(desc) || desc.deviceId !== envelope.senderDeviceId) {
          sendProtocolError(
            socket,
            'AUTH_FAILED',
            'Invalid device identity descriptor or fingerprint binding',
            false
          );
          return;
        }
        if (!verifyNodeEcdsaSignature(desc.publicKeySpki, envelope)) {
          sendProtocolError(
            socket,
            'AUTH_FAILED',
            'Invalid ECDSA signature on device registration',
            false,
            desc.deviceId
          );
          return;
        }

        const versionCheck = negotiateProtocolVersion(
          KSHARE_PROTOCOL_VERSION,
          KSHARE_MIN_SUPPORTED_VERSION,
          desc.protocolVersion || envelope.protocolVersion,
          desc.minProtocolVersion || KSHARE_MIN_SUPPORTED_VERSION
        );
        if (!versionCheck.compatible) {
          sendProtocolError(
            socket,
            'UNSUPPORTED_VERSION',
            versionCheck.reason || 'Unsupported protocol version',
            false,
            desc.deviceId
          );
          return;
        }

        registeredDeviceId = desc.deviceId;
        const previousRoom = peers.get(desc.deviceId)?.descriptor.roomId;
        peers.set(desc.deviceId, {
          socket,
          descriptor: { ...desc, lastSeenAt: Date.now() },
          negotiatedVersion: versionCheck.negotiatedVersion || KSHARE_MIN_SUPPORTED_VERSION,
          lastHeartbeatAt: Date.now(),
          messageCountWindow: { count: 0, resetAt: Date.now() + 10_000 },
        });

        sendEnvelope(
          socket,
          buildServerEnvelope(
            'coordinator:welcome',
            {
              coordinatorId: 'kshare-relay-coordinator',
              protocolVersion: KSHARE_PROTOCOL_VERSION,
              publicKeySpki: coordinatorPublicKeySpki,
              fingerprint: coordinatorFingerprint,
              roomId: desc.roomId,
            } satisfies CoordinatorWelcomePayload,
            desc.deviceId
          )
        );

        if (previousRoom && previousRoom !== desc.roomId) {
          broadcastRoomDeviceList(previousRoom);
        }
        broadcastRoomDeviceList(desc.roomId);
        return;
      }

      if (!registeredDeviceId) {
        sendProtocolError(socket, 'AUTH_FAILED', 'Device must register before sending frames', false);
        return;
      }

      if (envelope.senderDeviceId !== registeredDeviceId) {
        sendProtocolError(
          socket,
          'AUTH_FAILED',
          'Sender deviceId does not match authenticated session',
          false,
          registeredDeviceId
        );
        return;
      }

      const senderPeer = peers.get(registeredDeviceId);
      if (!senderPeer) return;

      if (!verifyNodeEcdsaSignature(senderPeer.descriptor.publicKeySpki, envelope)) {
        sendProtocolError(
          socket,
          'AUTH_FAILED',
          'Invalid ECDSA payload signature on protocol envelope',
          true,
          registeredDeviceId
        );
        return;
      }

      if (!checkRateLimit(senderPeer)) {
        sendProtocolError(
          socket,
          'RATE_LIMITED',
          'Relay frame rate limit exceeded; backing off',
          true,
          registeredDeviceId
        );
        return;
      }

      if (envelope.type === 'device:heartbeat') {
        senderPeer.lastHeartbeatAt = Date.now();
        senderPeer.descriptor.lastSeenAt = Date.now();
        const maybeDesc = envelope.payload as Partial<DeviceIdentityDescriptor> | undefined;
        if (maybeDesc?.visibility) {
          senderPeer.descriptor.visibility = maybeDesc.visibility;
          broadcastRoomDeviceList(senderPeer.descriptor.roomId);
        }
        return;
      }

      if (envelope.type === 'identity:rotate') {
        const rot = envelope.payload as IdentityRotatePayload;
        if (
          !rot?.descriptor ||
          !verifyNodeDescriptorIdentity(rot.descriptor) ||
          rot.previousFingerprint !== senderPeer.descriptor.fingerprint
        ) {
          sendProtocolError(socket, 'AUTH_FAILED', 'Invalid key rotation descriptor', false, registeredDeviceId);
          return;
        }
        const roomId = senderPeer.descriptor.roomId;
        peers.delete(registeredDeviceId);
        registeredDeviceId = rot.descriptor.deviceId;
        peers.set(registeredDeviceId, {
          socket,
          descriptor: { ...rot.descriptor, lastSeenAt: Date.now() },
          negotiatedVersion: senderPeer.negotiatedVersion,
          lastHeartbeatAt: Date.now(),
          messageCountWindow: senderPeer.messageCountWindow,
        });
        for (const peer of peers.values()) {
          if (peer.descriptor.roomId === roomId && peer.descriptor.deviceId !== registeredDeviceId) {
            sendEnvelope(peer.socket, envelope);
          }
        }
        broadcastRoomDeviceList(roomId);
        return;
      }

      if (envelope.type === 'capability:negotiate') {
        const capReq = envelope.payload as CapabilityNegotiationPayload;
        const selectedKeyScheme = selectKeyAgreementScheme(
          senderPeer.negotiatedVersion,
          capReq?.requestedCapabilities
        );
        const ack: CapabilityAckPayload = {
          negotiatedVersion: senderPeer.negotiatedVersion,
          negotiatedChunkSize: Math.min(
            capReq?.preferredChunkSize || DEFAULT_CHUNK_SIZE_BYTES,
            512 * 1024
          ),
          agreedCapabilities: capReq?.requestedCapabilities || ['file-transfer', 'chunk-resume'],
          selectedTransport: capReq?.preferredTransport || 'webrtc-datachannel',
          selectedKeyScheme,
          sessionId: capReq?.sessionContext?.sessionId,
        };
        sendEnvelope(socket, buildServerEnvelope('capability:ack', ack, registeredDeviceId));
        return;
      }

      // Direct peer-to-peer / relay forwarding
      if (envelope.targetDeviceId) {
        const targetPeer = peers.get(envelope.targetDeviceId);
        if (!targetPeer || targetPeer.socket.readyState !== WebSocket.OPEN) {
          sendProtocolError(
            socket,
            'TARGET_OFFLINE',
            `Target device ${envelope.targetDeviceId} is offline or unreachable`,
            true,
            registeredDeviceId
          );
          return;
        }
        sendEnvelope(targetPeer.socket, envelope);
        return;
      }

      // Room-wide broadcast (e.g., trusted clipboard sync)
      if (envelope.type === 'clipboard:sync') {
        for (const peer of peers.values()) {
          if (
            peer.descriptor.roomId === senderPeer.descriptor.roomId &&
            peer.descriptor.deviceId !== registeredDeviceId &&
            peer.socket.readyState === WebSocket.OPEN
          ) {
            sendEnvelope(peer.socket, envelope);
          }
        }
      }
    });

    socket.on('close', () => {
      if (!registeredDeviceId) return;
      replayGuard.clearScope(registeredDeviceId, connId);
      const existing = peers.get(registeredDeviceId);
      if (existing && existing.socket === socket) {
        const roomId = existing.descriptor.roomId;
        peers.delete(registeredDeviceId);
        for (const peer of peers.values()) {
          if (peer.descriptor.roomId === roomId) {
            sendEnvelope(
              peer.socket,
              buildServerEnvelope('device:departed', { deviceId: registeredDeviceId }, peer.descriptor.deviceId)
            );
          }
        }
        broadcastRoomDeviceList(roomId);
      }
    });
  });

  // Periodic stale peer cleanup & expired pairing token purge
  setInterval(() => {
    const now = Date.now();
    const affectedRooms = new Set<string>();
    for (const [deviceId, peer] of peers.entries()) {
      if (now - peer.lastHeartbeatAt > PEER_TTL_MS || peer.socket.readyState !== WebSocket.OPEN) {
        affectedRooms.add(peer.descriptor.roomId);
        peers.delete(deviceId);
      }
    }
    for (const roomId of affectedRooms) {
      broadcastRoomDeviceList(roomId);
    }
    for (const [token, entry] of pairingTokens.entries()) {
      if (now > entry.expiresAt) pairingTokens.delete(token);
    }
  }, 10_000);

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: process.env.DISABLE_HMR === 'true' ? false : { server },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`K-SHARE server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start K-SHARE server:', err);
  process.exit(1);
});
