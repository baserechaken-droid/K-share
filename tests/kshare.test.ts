import { describe, expect, it } from 'vitest';
import {
  DEFAULT_CHUNK_SIZE_BYTES,
  KSHARE_MIN_SUPPORTED_VERSION,
  KSHARE_PROTOCOL_VERSION,
  negotiateProtocolVersion,
  ReplayProtectionWindow,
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

function makeOpenPalmLandmarks(offsetX = 0, offsetY = 0): HandLandmark[] {
  const pts: HandLandmark[] = Array.from({ length: 21 }, () => ({
    x: 0.5 + offsetX,
    y: 0.5 + offsetY,
    z: 0,
  }));
  pts[0] = { x: 0.5 + offsetX, y: 0.8 + offsetY, z: 0 }; // wrist
  pts[4] = { x: 0.3 + offsetX, y: 0.6 + offsetY, z: 0 }; // thumb tip extended
  pts[5] = { x: 0.42 + offsetX, y: 0.55 + offsetY, z: 0 };
  pts[6] = { x: 0.42 + offsetX, y: 0.42 + offsetY, z: 0 };
  pts[8] = { x: 0.42 + offsetX, y: 0.25 + offsetY, z: 0 }; // index extended
  pts[9] = { x: 0.5 + offsetX, y: 0.54 + offsetY, z: 0 };
  pts[10] = { x: 0.5 + offsetX, y: 0.4 + offsetY, z: 0 };
  pts[12] = { x: 0.5 + offsetX, y: 0.22 + offsetY, z: 0 }; // middle extended
  pts[13] = { x: 0.58 + offsetX, y: 0.55 + offsetY, z: 0 };
  pts[14] = { x: 0.58 + offsetX, y: 0.42 + offsetY, z: 0 };
  pts[16] = { x: 0.58 + offsetX, y: 0.26 + offsetY, z: 0 }; // ring extended
  pts[17] = { x: 0.65 + offsetX, y: 0.58 + offsetY, z: 0 };
  pts[18] = { x: 0.65 + offsetX, y: 0.46 + offsetY, z: 0 };
  pts[20] = { x: 0.65 + offsetX, y: 0.32 + offsetY, z: 0 }; // pinky extended
  return pts;
}

function makePinchLandmarks(offsetX = 0, offsetY = 0): HandLandmark[] {
  const pts = makeOpenPalmLandmarks(offsetX, offsetY);
  // Bring thumb tip #4 and index tip #8 together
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
    ).toBe(false); // duplicate messageId
    expect(
      guard.validate({ senderDeviceId: 'dev-a', messageId: 'm2', seq: 1, timestamp: now }, now).valid
    ).toBe(false); // non-monotonic seq
    expect(
      guard.validate({ senderDeviceId: 'dev-a', messageId: 'm3', seq: 2, timestamp: now - 120_000 }, now).valid
    ).toBe(false); // clock skew exceeded

    // New WebSocket sessionScopeKey allows fresh sequence while still blocking replayed messageId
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
    ).toBe(false); // replayed messageId blocked across connections
  });
});

describe('K-SHARE Cryptography, SAS Pairing & Integrity', () => {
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

    // Single stray pinch frame -> must NOT latch grab
    const single = sm.processFrame(makePinchLandmarks(), 1000);
    expect(single.isGrabbing).toBe(false);
    expect(single.event).toBeNull();

    // Open palm resets stray frame
    sm.processFrame(makeOpenPalmLandmarks(), 1040);

    // 3 sustained pinch frames latch grab
    sm.processFrame(makePinchLandmarks(0, 0), 1100);
    sm.processFrame(makePinchLandmarks(0, 0), 1140);
    const latched = sm.processFrame(makePinchLandmarks(0, 0), 1180);
    expect(latched.isGrabbing).toBe(true);
    expect(latched.event?.type).toBe('grab-started');

    // Directional swipe + open palm release triggers throw
    sm.processFrame(makeOpenPalmLandmarks(0.12, -0.05), 1220);
    const thrown = sm.processFrame(makeOpenPalmLandmarks(0.24, -0.1), 1260);
    expect(thrown.isGrabbing).toBe(false);
    expect(thrown.event?.type).toBe('throw-triggered');
    expect(thrown.event?.throwSpeed).toBeGreaterThan(0.4);
  });
});
