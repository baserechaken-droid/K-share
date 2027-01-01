import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildCanonicalSigningObject,
  canonicalJsonStringify,
  DEFAULT_CHUNK_SIZE_BYTES,
  isValidDeviceIdForFingerprint,
  KSHARE_MIN_SUPPORTED_VERSION,
  KSHARE_PROTOCOL_VERSION,
  negotiateProtocolVersion,
  ReplayProtectionWindow,
  sanitizeRelativePath,
  type ProtocolEnvelope,
} from '../shared/protocol/kshareProtocol.ts';
import {
  decryptAesGcm,
  deriveSasVerificationCode,
  deriveSharedAesKey,
  encryptAesGcm,
  generateDeviceIdentityKeys,
  inspectClipboardSensitivity,
  sha256Hex,
  signCanonicalPayload,
  StreamingSha256,
  verifyCanonicalPayload,
} from '../src/lib/cryptoEngine.ts';
import {
  classifyHandLandmarks,
  GestureInteractionStateMachine,
  type HandLandmark,
} from '../src/lib/gestureClassifier.ts';
import {
  decryptDesktopAesGcm,
  deriveDesktopSasCode,
  deriveDesktopSharedAesKey,
  encryptDesktopAesGcm,
  KShareDesktopAgent,
  signDesktopEnvelope,
  verifyDesktopEnvelopeSignature,
} from '../desktop/kshare-agent.ts';

const tempDirs: string[] = [];
afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeOpenPalmLandmarks(offsetX = 0, offsetY = 0): HandLandmark[] {
  const pts: HandLandmark[] = Array.from({ length: 21 }, () => ({
    x: 0.5 + offsetX,
    y: 0.5 + offsetY,
    z: 0,
  }));
  pts[0] = { x: 0.5 + offsetX, y: 0.8 + offsetY, z: 0 };
  pts[4] = { x: 0.3 + offsetX, y: 0.6 + offsetY, z: 0 };
  pts[5] = { x: 0.42 + offsetX, y: 0.55 + offsetY, z: 0 };
  pts[6] = { x: 0.42 + offsetX, y: 0.42 + offsetY, z: 0 };
  pts[8] = { x: 0.42 + offsetX, y: 0.25 + offsetY, z: 0 };
  pts[9] = { x: 0.5 + offsetX, y: 0.54 + offsetY, z: 0 };
  pts[10] = { x: 0.5 + offsetX, y: 0.4 + offsetY, z: 0 };
  pts[12] = { x: 0.5 + offsetX, y: 0.22 + offsetY, z: 0 };
  pts[13] = { x: 0.58 + offsetX, y: 0.55 + offsetY, z: 0 };
  pts[14] = { x: 0.58 + offsetX, y: 0.42 + offsetY, z: 0 };
  pts[16] = { x: 0.58 + offsetX, y: 0.26 + offsetY, z: 0 };
  pts[17] = { x: 0.65 + offsetX, y: 0.58 + offsetY, z: 0 };
  pts[18] = { x: 0.65 + offsetX, y: 0.46 + offsetY, z: 0 };
  pts[20] = { x: 0.65 + offsetX, y: 0.32 + offsetY, z: 0 };
  return pts;
}

function makePinchLandmarks(offsetX = 0, offsetY = 0): HandLandmark[] {
  const pts = makeOpenPalmLandmarks(offsetX, offsetY);
  pts[4] = { x: 0.45 + offsetX, y: 0.45 + offsetY, z: 0 };
  pts[8] = { x: 0.46 + offsetX, y: 0.455 + offsetY, z: 0 };
  return pts;
}

function makeFistLandmarks(): HandLandmark[] {
  const pts = makeOpenPalmLandmarks();
  pts[4] = { x: 0.5 + 0.02, y: 0.62, z: 0 };
  pts[8] = { x: 0.46, y: 0.62, z: 0 };
  pts[12] = { x: 0.5, y: 0.62, z: 0 };
  pts[16] = { x: 0.54, y: 0.62, z: 0 };
  pts[20] = { x: 0.58, y: 0.63, z: 0 };
  return pts;
}

describe('K-SHARE Protocol & Replay Protection', () => {
  it('negotiates backward-compatible protocol versions and rejects incompatible ranges', () => {
    const ok = negotiateProtocolVersion('1.3.0', '1.0.0', KSHARE_PROTOCOL_VERSION, KSHARE_MIN_SUPPORTED_VERSION);
    expect(ok.compatible).toBe(true);
    expect(ok.negotiatedVersion).toBe('1.0.0');

    const fail = negotiateProtocolVersion('2.5.0', '2.0.0', '1.4.0', '1.0.0');
    expect(fail.compatible).toBe(false);
    expect(fail.negotiatedVersion).toBeNull();
  });

  it('enforces monotonic sequence numbers and blocks replay attacks', () => {
    const guard = new ReplayProtectionWindow(60_000);
    const now = Date.now();
    expect(
      guard.validate({ senderDeviceId: 'dev-a', messageId: 'm1', seq: 1, timestamp: now }, now).valid
    ).toBe(true);
    expect(
      guard.validate({ senderDeviceId: 'dev-a', messageId: 'm1', seq: 2, timestamp: now }, now).valid
    ).toBe(false);
    expect(
      guard.validate({ senderDeviceId: 'dev-a', messageId: 'm2', seq: 1, timestamp: now }, now).valid
    ).toBe(false);
    expect(
      guard.validate({ senderDeviceId: 'dev-a', messageId: 'm3', seq: 2, timestamp: now - 120_000 }, now).valid
    ).toBe(false);

    expect(
      guard.validate({ senderDeviceId: 'dev-a', messageId: 'm4', seq: 1, timestamp: now }, now, 'conn-1').valid
    ).toBe(true);
    expect(
      guard.validate({ senderDeviceId: 'dev-a', messageId: 'm5', seq: 2, timestamp: now }, now, 'conn-1').valid
    ).toBe(true);
    expect(
      guard.validate({ senderDeviceId: 'dev-a', messageId: 'm6', seq: 1, timestamp: now }, now, 'conn-2').valid
    ).toBe(true);
    expect(
      guard.validate({ senderDeviceId: 'dev-a', messageId: 'm5', seq: 2, timestamp: now }, now, 'conn-2').valid
    ).toBe(false);
  });

  it('sanitizes traversal paths and binds deviceIds to public key fingerprints', () => {
    expect(sanitizeRelativePath('../../etc/passwd\\..\\secret.txt')).toBe('etc/passwd/secret.txt');
    const fp = '0123456789abcdef'.repeat(4);
    expect(isValidDeviceIdForFingerprint(`ks-${fp.slice(0, 12)}`, fp)).toBe(true);
    expect(isValidDeviceIdForFingerprint(`ks-desk-${fp.slice(0, 12)}`, fp)).toBe(true);
    expect(isValidDeviceIdForFingerprint(`ks-and-${fp.slice(0, 12)}`, fp)).toBe(true);
    expect(isValidDeviceIdForFingerprint('ks-deadbeefcafe', fp)).toBe(false);
  });
});

describe('K-SHARE Cryptography, SAS Pairing & Cross-Platform Interop', () => {
  it('generates ECDSA/ECDH identities, signs payloads, and detects tampering', async () => {
    const keysA = await generateDeviceIdentityKeys();
    const keysB = await generateDeviceIdentityKeys();
    expect(keysA.deviceId).toMatch(/^ks-/);
    expect(keysA.fingerprint).toHaveLength(64);

    const payload = { transferId: 'tx-1', bytes: 1024 };
    const sig = await signCanonicalPayload(keysA.signingPrivateKeyJwk, payload);
    expect(await verifyCanonicalPayload(keysA.signingPublicKeySpki, payload, sig)).toBe(true);
    expect(await verifyCanonicalPayload(keysA.signingPublicKeySpki, { transferId: 'tx-1', bytes: 9999 }, sig)).toBe(false);

    const sasA = await deriveSasVerificationCode(keysA.fingerprint, keysB.fingerprint, 'n1', 'n2');
    const sasB = await deriveSasVerificationCode(keysB.fingerprint, keysA.fingerprint, 'n2', 'n1');
    expect(sasA).toBe(sasB);
    expect(sasA).toMatch(/^\d{6}$/);
  });

  it('interoperates ECDSA IEEE P1363 signatures and ECDH AES-256-GCM chunks between Web Crypto and Node Desktop Agent', async () => {
    const webKeys = await generateDeviceIdentityKeys();
    const nodeSigning = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const nodeEcdh = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

    const nodeSignSpki = nodeSigning.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    const nodeEcdhSpki = nodeEcdh.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

    // 1. Canonical JSON + Web signs -> Node verifies
    const env: ProtocolEnvelope = {
      protocolVersion: KSHARE_PROTOCOL_VERSION,
      messageId: 'msg-interop-1',
      seq: 10,
      timestamp: Date.now(),
      senderDeviceId: webKeys.deviceId,
      targetDeviceId: 'ks-desk-target',
      type: 'transfer:offer',
      payload: { transferId: 'tx-interop', files: [{ name: 'clip.mp4', size: 4096 }] },
    };
    const webSig = await signCanonicalPayload(webKeys.signingPrivateKeyJwk, buildCanonicalSigningObject(env));
    env.signature = webSig;
    expect(verifyDesktopEnvelopeSignature(env, webKeys.signingPublicKeySpki)).toBe(true);

    // Payload tampering MUST fail verification
    const tampered: ProtocolEnvelope = {
      ...env,
      payload: { transferId: 'tx-interop', files: [{ name: 'evil.exe', size: 4096 }] },
    };
    expect(verifyDesktopEnvelopeSignature(tampered, webKeys.signingPublicKeySpki)).toBe(false);

    // 2. Node signs -> Web Crypto verifies
    const nodeEnv: ProtocolEnvelope = { ...env, senderDeviceId: 'ks-desk-node', seq: 11 };
    const nodeSig = signDesktopEnvelope(nodeEnv, nodeSigning.privateKey);
    expect(canonicalJsonStringify(buildCanonicalSigningObject(nodeEnv)).length).toBeGreaterThan(20);
    expect(
      await verifyCanonicalPayload(nodeSignSpki, buildCanonicalSigningObject(nodeEnv), nodeSig)
    ).toBe(true);

    // 3. Shared ECDH -> AES-256-GCM bidirectional chunk encryption Web <-> Node
    const webAes = await deriveSharedAesKey(webKeys.ecdhPrivateKeyJwk, nodeEcdhSpki);
    const nodeAes = deriveDesktopSharedAesKey(nodeEcdh.privateKey, webKeys.ecdhPublicKeySpki);

    const plainBytes = new TextEncoder().encode('K-SHARE Binary Frame Header + Payload '.repeat(64));
    const webEnc = await encryptAesGcm(webAes, plainBytes);
    const nodeDec = decryptDesktopAesGcm(nodeAes, webEnc.ivBase64, webEnc.ciphertextBase64);
    expect(Buffer.compare(nodeDec, Buffer.from(plainBytes))).toBe(0);

    const nodeEnc = encryptDesktopAesGcm(nodeAes, Buffer.from(plainBytes));
    const webDec = await decryptAesGcm(webAes, nodeEnc.ivBase64, nodeEnc.ciphertextBase64);
    expect(Buffer.compare(Buffer.from(webDec), Buffer.from(plainBytes))).toBe(0);

    // 4. SAS formula matches between Web Crypto & Desktop
    const webSas = await deriveSasVerificationCode(webKeys.fingerprint, 'f'.repeat(64), 'nA', 'nB');
    const deskSas = deriveDesktopSasCode('f'.repeat(64), webKeys.fingerprint, 'nB', 'nA');
    expect(webSas).toBe(deskSas);
  });

  it('derives shared AES-256-GCM session keys and round-trips chunk encryption with SHA-256 integrity', async () => {
    const keysA = await generateDeviceIdentityKeys();
    const keysB = await generateDeviceIdentityKeys();
    const aesA = await deriveSharedAesKey(keysA.ecdhPrivateKeyJwk, keysB.ecdhPublicKeySpki);
    const aesB = await deriveSharedAesKey(keysB.ecdhPrivateKeyJwk, keysA.ecdhPublicKeySpki);

    const sampleChunk = new TextEncoder().encode('K-SHARE chunked binary payload '.repeat(200));
    const expectedHash = await sha256Hex(sampleChunk);
    const encrypted = await encryptAesGcm(aesA, sampleChunk);
    const decrypted = await decryptAesGcm(aesB, encrypted.ivBase64, encrypted.ciphertextBase64);
    const actualHash = await sha256Hex(decrypted);

    expect(actualHash).toBe(expectedHash);
    expect(DEFAULT_CHUNK_SIZE_BYTES).toBe(262144);
  });

  it('computes StreamingSha256 identically to Web Crypto SHA-256 across chunk boundaries', async () => {
    const data = new Uint8Array(150_003);
    for (let i = 0; i < data.length; i++) data[i] = (i * 31) & 0xff;
    const expected = await sha256Hex(data);

    const hasher = new StreamingSha256();
    hasher.update(data.subarray(0, 17));
    hasher.update(data.subarray(17, 65_550));
    hasher.update(data.subarray(65_550));
    expect(hasher.digestHex()).toBe(expected);
  });

  it('flags sensitive clipboard content such as OTPs, API keys, and private keys', () => {
    expect(inspectClipboardSensitivity('482910').isSensitive).toBe(true);
    expect(inspectClipboardSensitivity('ghp_1234567890abcdefghijklmnop').isSensitive).toBe(true);
    expect(inspectClipboardSensitivity('-----BEGIN PRIVATE KEY-----').isSensitive).toBe(true);
    expect(inspectClipboardSensitivity('https://example.com/project-spec').isSensitive).toBe(false);
  });
});

describe('K-SHARE End-to-End Desktop Offline Coordinator, Trust Gate & Direct TCP Transfer', () => {
  it('blocks untrusted auto-acceptance and completes approved E2EE folder transfer over offline LAN coordinator', async () => {
    const senderState = makeTempDir('kshare-sender-state-');
    const senderFiles = makeTempDir('kshare-sender-files-');
    const receiverState = makeTempDir('kshare-recv-state-');
    const receiverDir = makeTempDir('kshare-recv-out-');

    const bundleDir = path.join(senderFiles, 'ProjectBundle');
    fs.mkdirSync(path.join(bundleDir, 'nested'), { recursive: true });
    const samplePayload = Buffer.from('Verified folder payload ' + 'K'.repeat(5000));
    const sampleFile = path.join(bundleDir, 'nested', 'spec.txt');
    fs.writeFileSync(sampleFile, samplePayload);
    const expectedDigest = crypto.createHash('sha256').update(samplePayload).digest('hex');

    let rejectedCount = 0;
    let verifiedFile: { relativePath: string; path: string; sha256: string } | null = null;

    const sender = new KShareDesktopAgent({
      roomId: 'offline-room',
      stateDir: senderState,
      receiveDir: senderFiles,
      onOfferRejected: () => {
        rejectedCount += 1;
      },
    });
    const coord = await sender.startLanCoordinator(0);
    await sender.start();

    // 1. Untrusted receiver with no approval callback MUST reject incoming offer
    const blockingReceiver = new KShareDesktopAgent({
      serverUrl: coord.wsUrl,
      roomId: 'offline-room',
      stateDir: makeTempDir('kshare-block-state-'),
      receiveDir: makeTempDir('kshare-block-out-'),
      acceptanceMode: 'always-ask',
    });
    await blockingReceiver.start();
    await new Promise((r) => setTimeout(r, 80));

    await sender.sendPaths([bundleDir], [blockingReceiver.deviceId], { encryptE2EE: true });
    await new Promise((r) => setTimeout(r, 120));
    expect(rejectedCount).toBe(1);
    blockingReceiver.stop();

    // 2. Receiver approving via explicit callback receives & verifies SHA-256 + folder hierarchy
    const receiver = new KShareDesktopAgent({
      serverUrl: coord.wsUrl,
      roomId: 'offline-room',
      stateDir: receiverState,
      receiveDir: receiverDir,
      acceptanceMode: 'always-ask',
      onIncomingOffer: (ev) => {
        expect(ev.isTrusted).toBe(false);
        ev.accept('replace');
      },
      onFileVerified: (ev) => {
        verifiedFile = ev;
      },
    });
    await receiver.start();
    await new Promise((r) => setTimeout(r, 80));

    await sender.sendPaths([bundleDir], [receiver.deviceId], { encryptE2EE: true });
    await new Promise((r) => setTimeout(r, 250));

    expect(verifiedFile).not.toBeNull();
    expect(verifiedFile!.sha256).toBe(expectedDigest);
    expect(verifiedFile!.relativePath).toBe('ProjectBundle/nested/spec.txt');
    const savedPath = path.join(receiverDir, 'ProjectBundle', 'nested', 'spec.txt');
    expect(fs.existsSync(savedPath)).toBe(true);
    expect(Buffer.compare(fs.readFileSync(savedPath), samplePayload)).toBe(0);

    receiver.stop();
    sender.stop();
  });

  it('transfers E2EE files directly over framed Local TCP with zero WebSocket relay', async () => {
    const senderState = makeTempDir('kshare-tcp-s-');
    const receiverState = makeTempDir('kshare-tcp-r-');
    const srcDir = makeTempDir('kshare-tcp-src-');
    const dstDir = makeTempDir('kshare-tcp-dst-');

    const srcFile = path.join(srcDir, 'direct-tcp.bin');
    const bytes = crypto.randomBytes(128 * 1024);
    fs.writeFileSync(srcFile, bytes);
    const expectedSha = crypto.createHash('sha256').update(bytes).digest('hex');

    let tcpVerifiedSha = '';
    const receiver = new KShareDesktopAgent({
      roomId: 'tcp-direct',
      stateDir: receiverState,
      receiveDir: dstDir,
      onIncomingOffer: (ev) => ev.accept('replace'),
      onFileVerified: (ev) => {
        tcpVerifiedSha = ev.sha256;
      },
    });
    const tcpPort = await receiver.startLocalTcpServer(0);

    const sender = new KShareDesktopAgent({
      roomId: 'tcp-direct',
      stateDir: senderState,
      receiveDir: srcDir,
    });
    await sender.connectTcpPeer(receiver.deviceId, '127.0.0.1', tcpPort);
    // Register over TCP directly (zero WebSocket!)
    (sender as unknown as { send: (t: string, p: unknown, d?: string) => void }).send(
      'device:register',
      sender.getDescriptor(),
      receiver.deviceId
    );
    await new Promise((r) => setTimeout(r, 60));

    // Peer trust + exchange descriptor, then send over direct TCP
    receiver.trustPeer(sender.getDescriptor(), false);
    sender.trustPeer(receiver.getDescriptor(), false);
    (sender as unknown as { peersMap: Map<string, unknown> }).peersMap.set(
      receiver.deviceId,
      receiver.getDescriptor()
    );

    await sender.sendPaths([srcFile], [receiver.deviceId], { encryptE2EE: true });
    await new Promise((r) => setTimeout(r, 250));

    expect(tcpVerifiedSha).toBe(expectedSha);
    expect(Buffer.compare(fs.readFileSync(path.join(dstDir, 'direct-tcp.bin')), bytes)).toBe(0);

    sender.stop();
    receiver.stop();
  });

  it('rejects tampered/forged envelopes on coordinator and refuses to mark corrupted files complete', async () => {
    const coordAgent = new KShareDesktopAgent({
      roomId: 'sec-poc',
      stateDir: makeTempDir('kshare-sec-coord-'),
      receiveDir: makeTempDir('kshare-sec-coord-out-'),
    });
    const coord = await coordAgent.startLanCoordinator(0);

    // 1. Raw WebSocket spoofed registration with wrong fingerprint/signature MUST be rejected
    const { WebSocket } = await import('ws');
    const wsErr = await new Promise<string>((resolve) => {
      const sock = new WebSocket(coord.wsUrl);
      sock.on('open', () => {
        sock.send(
          JSON.stringify({
            protocolVersion: KSHARE_PROTOCOL_VERSION,
            messageId: 'spoof-1',
            seq: 1,
            timestamp: Date.now(),
            senderDeviceId: 'ks-spoofed000000',
            type: 'device:register',
            payload: { deviceId: 'ks-spoofed000000', fingerprint: '0'.repeat(64) },
            signature: 'AAAA',
          })
        );
      });
      sock.on('message', (data) => {
        resolve(data.toString('utf8'));
        sock.close();
      });
    });
    expect(wsErr).toContain('INVALID_SIGNATURE');

    // 2. Mismatched whole-file SHA-256 MUST prevent file promotion from .kshare.part
    const recDir = makeTempDir('kshare-corrupt-out-');
    let verifiedCalled = false;
    const recv = new KShareDesktopAgent({
      serverUrl: coord.wsUrl,
      roomId: 'sec-poc',
      stateDir: makeTempDir('kshare-corrupt-r-'),
      receiveDir: recDir,
      onIncomingOffer: (ev) => ev.accept('replace'),
      onFileVerified: () => {
        verifiedCalled = true;
      },
    });
    const sender = new KShareDesktopAgent({
      serverUrl: coord.wsUrl,
      roomId: 'sec-poc',
      stateDir: makeTempDir('kshare-corrupt-s-'),
      receiveDir: makeTempDir('kshare-corrupt-src-'),
    });
    await recv.start();
    await sender.start();
    await new Promise((r) => setTimeout(r, 80));

    // Send a chunk + wrong transfer:complete digest manually via signed sender
    const srcFile = path.join(makeTempDir('kshare-corrupt-f-'), 'tampered.bin');
    fs.writeFileSync(srcFile, Buffer.from('good-chunk-data'));
    const sendFn = (sender as unknown as { send: (t: string, p: unknown, d?: string) => void }).send.bind(sender);
    const chunkBytes = Buffer.from('good-chunk-data');
    const chunkSha = crypto.createHash('sha256').update(chunkBytes).digest('hex');

    sendFn(
      'transfer:offer',
      {
        transferId: 'tx-corrupt-1',
        senderName: 'Tester',
        senderFingerprint: sender.fingerprint,
        files: [
          {
            fileId: 'f-1',
            name: 'tampered.bin',
            relativePath: 'tampered.bin',
            size: chunkBytes.length,
            mimeType: 'application/octet-stream',
            sha256: 'streaming',
            chunkSize: DEFAULT_CHUNK_SIZE_BYTES,
            totalChunks: 1,
            lastModified: Date.now(),
          },
        ],
        totalBytes: chunkBytes.length,
        isFolderBundle: false,
        encryptedWithSessionKey: false,
        initiatedByGesture: false,
        expiresAt: Date.now() + 60_000,
      },
      recv.deviceId
    );
    await new Promise((r) => setTimeout(r, 60));

    sendFn(
      'transfer:chunk',
      {
        transferId: 'tx-corrupt-1',
        fileId: 'f-1',
        chunkIndex: 0,
        totalChunks: 1,
        byteOffset: 0,
        byteLength: chunkBytes.length,
        dataBase64: chunkBytes.toString('base64'),
        chunkSha256: chunkSha,
      },
      recv.deviceId
    );
    await new Promise((r) => setTimeout(r, 60));

    // Wrong digest intentionally -> must NOT promote tampered.bin
    sendFn(
      'transfer:complete',
      {
        transferId: 'tx-corrupt-1',
        fileDigests: { 'f-1': 'f'.repeat(64) },
      },
      recv.deviceId
    );
    await new Promise((r) => setTimeout(r, 80));

    expect(verifiedCalled).toBe(false);
    expect(fs.existsSync(path.join(recDir, 'tampered.bin'))).toBe(false);
    expect(fs.existsSync(path.join(recDir, 'tampered.bin.kshare.part'))).toBe(true);

    sender.stop();
    recv.stop();
    coordAgent.stop();
  });
});

describe('K-SHARE Local Gesture Recognition & False-Positive Rejection', () => {
  it('classifies open palm, pinch, and grab fist poses accurately', () => {
    expect(classifyHandLandmarks(makeOpenPalmLandmarks()).pose).toBe('open-palm');
    expect(classifyHandLandmarks(makePinchLandmarks()).pose).toBe('pinch');
    expect(classifyHandLandmarks(makeFistLandmarks()).pose).toBe('grab-fist');
  });

  it('rejects single-frame accidental pinches and triggers throw on sustained grab + directional release', () => {
    const sm = new GestureInteractionStateMachine({
      grabLatchFrames: 3,
      releaseLatchFrames: 2,
      cooldownMs: 500,
      throwVelocityThreshold: 0.4,
    });

    const single = sm.processFrame(makePinchLandmarks(), 1000);
    expect(single.isGrabbing).toBe(false);
    expect(single.event).toBeNull();

    sm.processFrame(makeOpenPalmLandmarks(), 1040);

    sm.processFrame(makePinchLandmarks(0, 0), 1100);
    sm.processFrame(makePinchLandmarks(0, 0), 1140);
    const latched = sm.processFrame(makePinchLandmarks(0, 0), 1180);
    expect(latched.isGrabbing).toBe(true);
    expect(latched.event?.type).toBe('grab-started');

    sm.processFrame(makeOpenPalmLandmarks(0.12, -0.05), 1220);
    const thrown = sm.processFrame(makeOpenPalmLandmarks(0.24, -0.1), 1260);
    expect(thrown.isGrabbing).toBe(false);
    expect(thrown.event?.type).toBe('throw-triggered');
    expect(thrown.event?.throwSpeed).toBeGreaterThan(0.4);
  });
});

