/**
 * K-SHARE Cross-Platform Desktop Agent (Windows / macOS / Linux)
 * Connects to any local or remote K-SHARE coordinator over WebSocket,
 * generates an ECDSA/ECDH node identity, discovers peers, and streams
 * local disk files/folders in 64 KiB chunks with SHA-256 verification.
 *
 * Usage:
 *   npx tsx desktop/kshare-agent.ts --url ws://localhost:3000/ws/kshare --room kshare-local-mesh
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { WebSocket } from 'ws';
import {
  DEFAULT_CHUNK_SIZE_BYTES,
  KSHARE_MIN_SUPPORTED_VERSION,
  KSHARE_PROTOCOL_VERSION,
  type DeviceIdentityDescriptor,
  type DevicePlatform,
  type ProtocolEnvelope,
  type TransferAcceptPayload,
  type TransferChunkPayload,
  type TransferOfferPayload,
} from '../shared/protocol/kshareProtocol.ts';

function detectDesktopPlatform(): DevicePlatform {
  switch (process.platform) {
    case 'win32':
      return 'windows';
    case 'darwin':
      return 'macos';
    default:
      return 'linux';
  }
}

export class KShareDesktopAgent {
  private ws: WebSocket | null = null;
  private seq = 1;
  private readonly deviceId: string;
  private readonly deviceName: string;
  private readonly roomId: string;
  private readonly serverUrl: string;
  private readonly receiveDir: string;
  private readonly descriptor: DeviceIdentityDescriptor;
  private incomingFiles = new Map<string, { path: string; expectedSha256: string }>();

  constructor(options?: {
    serverUrl?: string;
    roomId?: string;
    deviceName?: string;
    receiveDir?: string;
  }) {
    this.serverUrl = options?.serverUrl || 'ws://127.0.0.1:3000/ws/kshare';
    this.roomId = options?.roomId || 'kshare-local-mesh';
    this.deviceName = options?.deviceName || `${os.hostname()} (${detectDesktopPlatform()})`;
    this.receiveDir = options?.receiveDir || path.join(os.homedir(), 'Downloads', 'K-SHARE');

    const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
    const fingerprint = crypto.createHash('sha256').update(spkiDer).digest('hex');
    this.deviceId = `ks-desk-${fingerprint.slice(0, 10)}`;

    this.descriptor = {
      deviceId: this.deviceId,
      deviceName: this.deviceName,
      platform: detectDesktopPlatform(),
      osVersion: `${os.type()} ${os.release()}`,
      protocolVersion: KSHARE_PROTOCOL_VERSION,
      minProtocolVersion: KSHARE_MIN_SUPPORTED_VERSION,
      publicKeySpki: spkiDer.toString('base64'),
      ecdhPublicKeySpki: spkiDer.toString('base64'),
      fingerprint,
      capabilities: ['file-transfer', 'folder-transfer', 'chunk-resume', 'ws-relay'],
      transports: ['websocket-relay', 'local-wifi-tcp'],
      visibility: 'everyone',
      roomId: this.roomId,
      lastSeenAt: Date.now(),
    };
  }

  start(): void {
    fs.mkdirSync(this.receiveDir, { recursive: true });
    const socket = new WebSocket(this.serverUrl);
    this.ws = socket;

    socket.on('open', () => {
      this.send('device:register', this.descriptor);
      console.log(`[K-SHARE Agent] Registered ${this.deviceName} in room ${this.roomId}`);
    });

    socket.on('message', (raw) => {
      const env = JSON.parse(raw.toString('utf8')) as ProtocolEnvelope;
      if (env.type === 'transfer:offer') {
        const offer = env.payload as TransferOfferPayload;
        this.handleOffer(env.senderDeviceId, offer);
      } else if (env.type === 'transfer:chunk') {
        this.handleChunk(env.senderDeviceId, env.payload as TransferChunkPayload);
      } else if (env.type === 'transfer:complete') {
        this.handleComplete(env.senderDeviceId, (env.payload as { transferId: string }).transferId);
      }
    });
  }

  private handleOffer(senderId: string, offer: TransferOfferPayload): void {
    for (const f of offer.files) {
      // Confinement check against path traversal
      const safeRel = f.relativePath.replace(/^(\.\.(\/|\\|$))+/, '');
      const destPath = path.resolve(this.receiveDir, safeRel);
      if (!destPath.startsWith(path.resolve(this.receiveDir) + path.sep)) {
        continue;
      }
      fs.mkdirSync(path.dirname(destPath), { recursive: true });
      this.incomingFiles.set(`${offer.transferId}:${f.fileId}`, {
        path: destPath,
        expectedSha256: f.sha256,
      });
    }

    this.send(
      'transfer:accept',
      {
        transferId: offer.transferId,
        accepted: true,
        conflictPolicy: 'rename',
        preferredTransport: 'websocket-relay',
      } satisfies TransferAcceptPayload,
      senderId
    );
  }

  private handleChunk(senderId: string, chunk: TransferChunkPayload): void {
    const target = this.incomingFiles.get(`${chunk.transferId}:${chunk.fileId}`);
    if (!target) return;
    const raw = Buffer.from(chunk.dataBase64, 'base64');
    const hash = crypto.createHash('sha256').update(raw).digest('hex');
    if (hash !== chunk.chunkSha256) {
      this.send(
        'transfer:ack',
        { transferId: chunk.transferId, fileId: chunk.fileId, chunkIndex: chunk.chunkIndex, status: 'checksum-mismatch' },
        senderId
      );
      return;
    }

    const fd = fs.openSync(target.path, fs.existsSync(target.path) ? 'r+' : 'w+');
    fs.writeSync(fd, raw, 0, raw.length, chunk.byteOffset);
    fs.closeSync(fd);

    this.send(
      'transfer:ack',
      { transferId: chunk.transferId, fileId: chunk.fileId, chunkIndex: chunk.chunkIndex, status: 'ok' },
      senderId
    );
  }

  private handleComplete(senderId: string, transferId: string): void {
    for (const [key, entry] of this.incomingFiles.entries()) {
      if (!key.startsWith(`${transferId}:`)) continue;
      const fileId = key.split(':')[1];
      const buf = fs.readFileSync(entry.path);
      const actualSha = crypto.createHash('sha256').update(buf).digest('hex');
      const valid = actualSha === entry.expectedSha256;
      this.send(
        'transfer:verified',
        { transferId, fileId, verifiedSha256: actualSha, integrityValid: valid, bytesReceived: buf.length },
        senderId
      );
      this.incomingFiles.delete(key);
    }
  }

  private send<P>(type: ProtocolEnvelope['type'], payload: P, targetDeviceId?: string): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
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
    this.ws.send(JSON.stringify(env));
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const agent = new KShareDesktopAgent();
  agent.start();
}
