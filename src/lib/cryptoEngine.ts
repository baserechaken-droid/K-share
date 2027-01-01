/**
 * K-SHARE Web Crypto Security Engine
 * - ECDSA P-256 cryptographic device identity & payload signing
 * - ECDH P-256 Diffie-Hellman key exchange -> AES-256-GCM session key derivation
 * - Short Authentication String (SAS) 6-digit pairing verification
 * - SHA-256 chunk & file integrity verification
 * - Sensitive clipboard content detector (blocks accidental OTP/secret leaks)
 */

import {
  buildHkdfSessionInfoString,
  canonicalJsonStringify,
  isValidDeviceIdForFingerprint,
  type DeviceIdentityDescriptor,
} from '../../shared/protocol/kshareProtocol.ts';

export interface StoredDeviceKeyPair {
  deviceId: string;
  signingPublicKeySpki: string;
  signingPrivateKeyJwk: JsonWebKey;
  ecdhPublicKeySpki: string;
  ecdhPrivateKeyJwk: JsonWebKey;
  fingerprint: string;
  createdAt: number;
  keyEpoch?: number;
}

export interface DerivedSessionKeys {
  encryptionKey: CryptoKey;
  authKey: CryptoKey;
}

function getSubtle(): SubtleCrypto {
  if (typeof globalThis !== 'undefined' && globalThis.crypto?.subtle) {
    return globalThis.crypto.subtle;
  }
  throw new Error('Web Crypto API is unavailable in this environment');
}

export function arrayBufferToBase64(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function base64ToUint8Array(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bufferToHex(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function hexToUint8Array(hex: string): Uint8Array {
  const clean = hex.trim();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export async function sha256Hex(data: ArrayBuffer | Uint8Array | string): Promise<string> {
  const subtle = getSubtle();
  const bytes =
    typeof data === 'string'
      ? new TextEncoder().encode(data)
      : data instanceof Uint8Array
        ? data
        : new Uint8Array(data);
  const digest = await subtle.digest('SHA-256', bytes as BufferSource);
  return bufferToHex(digest);
}

export async function generateDeviceIdentityKeys(
  existingDeviceId?: string,
  keyEpoch = 1
): Promise<StoredDeviceKeyPair> {
  const subtle = getSubtle();

  const signingPair = await subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );

  const ecdhPair = await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveKey', 'deriveBits']
  );

  const signingSpki = await subtle.exportKey('spki', signingPair.publicKey);
  const signingJwk = await subtle.exportKey('jwk', signingPair.privateKey);
  const ecdhSpki = await subtle.exportKey('spki', ecdhPair.publicKey);
  const ecdhJwk = await subtle.exportKey('jwk', ecdhPair.privateKey);

  const signingPublicKeySpki = arrayBufferToBase64(signingSpki);
  const ecdhPublicKeySpki = arrayBufferToBase64(ecdhSpki);
  const fingerprint = await sha256Hex(signingSpki);
  const deviceId = existingDeviceId || `ks-${fingerprint.slice(0, 12)}`;

  return {
    deviceId,
    signingPublicKeySpki,
    signingPrivateKeyJwk: signingJwk,
    ecdhPublicKeySpki,
    ecdhPrivateKeyJwk: ecdhJwk,
    fingerprint,
    createdAt: Date.now(),
    keyEpoch,
  };
}

export async function rotateDeviceIdentityKeys(
  previousKeys: StoredDeviceKeyPair
): Promise<StoredDeviceKeyPair> {
  return generateDeviceIdentityKeys(undefined, (previousKeys.keyEpoch || 1) + 1);
}

export async function signCanonicalPayload(
  privateKeyJwk: JsonWebKey,
  payload: unknown
): Promise<string> {
  const subtle = getSubtle();
  const privateKey = await subtle.importKey(
    'jwk',
    privateKeyJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  const bytes = new TextEncoder().encode(canonicalJsonStringify(payload));
  const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, bytes);
  return arrayBufferToBase64(sig);
}

export async function verifyCanonicalPayload(
  publicKeySpkiBase64: string,
  payload: unknown,
  signatureBase64: string
): Promise<boolean> {
  try {
    if (!publicKeySpkiBase64 || !signatureBase64) return false;
    const subtle = getSubtle();
    const spkiBytes = base64ToUint8Array(publicKeySpkiBase64);
    const pubKey = await subtle.importKey(
      'spki',
      spkiBytes as BufferSource,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const sigBytes = base64ToUint8Array(signatureBase64);
    const dataBytes = new TextEncoder().encode(canonicalJsonStringify(payload));
    return await subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      pubKey,
      sigBytes as BufferSource,
      dataBytes as BufferSource
    );
  } catch {
    return false;
  }
}

export async function verifyDescriptorIdentity(desc: DeviceIdentityDescriptor): Promise<boolean> {
  try {
    if (!desc.deviceId || !desc.publicKeySpki || !desc.ecdhPublicKeySpki || !desc.fingerprint) {
      return false;
    }
    const spkiBytes = base64ToUint8Array(desc.publicKeySpki);
    const actualFp = await sha256Hex(spkiBytes);
    if (actualFp.toLowerCase() !== desc.fingerprint.toLowerCase()) {
      return false;
    }
    return isValidDeviceIdForFingerprint(desc.deviceId, actualFp);
  } catch {
    return false;
  }
}

export async function deriveEcdhSharedSecretBytes(
  localEcdhPrivateJwk: JsonWebKey,
  remoteEcdhPublicSpkiBase64: string
): Promise<Uint8Array> {
  const subtle = getSubtle();
  const localPrivate = await subtle.importKey(
    'jwk',
    localEcdhPrivateJwk,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits']
  );
  const remotePub = await subtle.importKey(
    'spki',
    base64ToUint8Array(remoteEcdhPublicSpkiBase64) as BufferSource,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );
  const bits = await subtle.deriveBits({ name: 'ECDH', public: remotePub }, localPrivate, 256);
  return new Uint8Array(bits);
}

/**
 * Legacy v1.0 raw ECDH -> AES-256-GCM key derivation (retained for v1.0 backward compatibility).
 */
export async function deriveSharedAesKey(
  localEcdhPrivateJwk: JsonWebKey,
  remoteEcdhPublicSpkiBase64: string
): Promise<CryptoKey> {
  const subtle = getSubtle();
  const localPrivate = await subtle.importKey(
    'jwk',
    localEcdhPrivateJwk,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveKey', 'deriveBits']
  );
  const remotePub = await subtle.importKey(
    'spki',
    base64ToUint8Array(remoteEcdhPublicSpkiBase64) as BufferSource,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );

  return await subtle.deriveKey(
    { name: 'ECDH', public: remotePub },
    localPrivate,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * v1.1 RFC 5869 HKDF-SHA256 derivation producing independent AES-256-GCM encryption
 * and HMAC-SHA256 authentication subkeys bound to sessionId + peer identities.
 */
export async function deriveHkdfSessionKeys(
  localEcdhPrivateJwk: JsonWebKey,
  remoteEcdhPublicSpkiBase64: string,
  params: {
    sessionId: string;
    saltBase64: string;
    localDeviceId: string;
    remoteDeviceId: string;
  }
): Promise<DerivedSessionKeys> {
  const subtle = getSubtle();
  const rawSecret = await deriveEcdhSharedSecretBytes(localEcdhPrivateJwk, remoteEcdhPublicSpkiBase64);
  const hkdfBase = await subtle.importKey('raw', rawSecret as BufferSource, 'HKDF', false, [
    'deriveKey',
    'deriveBits',
  ]);
  const saltBytes = base64ToUint8Array(params.saltBase64);
  const encInfo = new TextEncoder().encode(
    buildHkdfSessionInfoString(params.sessionId, params.localDeviceId, params.remoteDeviceId, 'enc-aes-256-gcm')
  );
  const authInfo = new TextEncoder().encode(
    buildHkdfSessionInfoString(params.sessionId, params.localDeviceId, params.remoteDeviceId, 'auth-hmac-sha256')
  );

  const [encryptionKey, authKey] = await Promise.all([
    subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: saltBytes as BufferSource, info: encInfo as BufferSource },
      hkdfBase,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    ),
    subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: saltBytes as BufferSource, info: authInfo as BufferSource },
      hkdfBase,
      { name: 'HMAC', hash: 'SHA-256', length: 256 },
      false,
      ['sign', 'verify']
    ),
  ]);

  return { encryptionKey, authKey };
}

export async function deriveHkdfRawBitsHex(
  rawSecret: Uint8Array,
  salt: Uint8Array,
  infoUtf8: string,
  byteLength = 32
): Promise<string> {
  const subtle = getSubtle();
  const base = await subtle.importKey('raw', rawSecret as BufferSource, 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: salt as BufferSource,
      info: new TextEncoder().encode(infoUtf8) as BufferSource,
    },
    base,
    byteLength * 8
  );
  return bufferToHex(bits);
}

export async function deriveSasVerificationCode(
  localFingerprint: string,
  remoteFingerprint: string,
  nonceA: string,
  nonceB: string
): Promise<string> {
  const orderedFingerprints = [localFingerprint, remoteFingerprint].sort().join(':');
  const orderedNonces = [nonceA, nonceB].sort().join(':');
  const hex = await sha256Hex(`${orderedFingerprints}|${orderedNonces}`);
  const numeric = parseInt(hex.slice(0, 8), 16) % 1000000;
  return numeric.toString().padStart(6, '0');
}

export function generateUniqueSessionIv(nonceCounter?: number): Uint8Array {
  const iv = new Uint8Array(12);
  if (typeof nonceCounter === 'number' && Number.isFinite(nonceCounter)) {
    const view = new DataView(iv.buffer);
    view.setUint32(0, nonceCounter >>> 0, false);
    iv.set(globalThis.crypto.getRandomValues(new Uint8Array(8)), 4);
  } else {
    globalThis.crypto.getRandomValues(iv);
  }
  return iv;
}

export async function encryptAesGcm(
  aesKey: CryptoKey,
  plaintext: Uint8Array,
  options?: { aadBytes?: Uint8Array; nonceCounter?: number }
): Promise<{ ivBase64: string; ciphertextBase64: string }> {
  const subtle = getSubtle();
  const iv = generateUniqueSessionIv(options?.nonceCounter);
  const alg: AesGcmParams = { name: 'AES-GCM', iv: iv as BufferSource };
  if (options?.aadBytes) {
    alg.additionalData = options.aadBytes as BufferSource;
  }
  const encrypted = await subtle.encrypt(alg, aesKey, plaintext as BufferSource);
  return {
    ivBase64: arrayBufferToBase64(iv),
    ciphertextBase64: arrayBufferToBase64(encrypted),
  };
}

export async function decryptAesGcm(
  aesKey: CryptoKey,
  ivBase64: string,
  ciphertextBase64: string,
  options?: { aadBytes?: Uint8Array }
): Promise<Uint8Array> {
  const subtle = getSubtle();
  const iv = base64ToUint8Array(ivBase64);
  const ciphertext = base64ToUint8Array(ciphertextBase64);
  const alg: AesGcmParams = { name: 'AES-GCM', iv: iv as BufferSource };
  if (options?.aadBytes) {
    alg.additionalData = options.aadBytes as BufferSource;
  }
  const decrypted = await subtle.decrypt(alg, aesKey, ciphertext as BufferSource);
  return new Uint8Array(decrypted);
}

export async function computeHmacSha256Base64(
  authKey: CryptoKey,
  data: Uint8Array
): Promise<string> {
  const subtle = getSubtle();
  const sig = await subtle.sign('HMAC', authKey, data as BufferSource);
  return arrayBufferToBase64(sig);
}

export async function verifyHmacSha256Base64(
  authKey: CryptoKey,
  data: Uint8Array,
  tagBase64: string
): Promise<boolean> {
  try {
    const subtle = getSubtle();
    const tag = base64ToUint8Array(tagBase64);
    return await subtle.verify('HMAC', authKey, tag as BufferSource, data as BufferSource);
  } catch {
    return false;
  }
}

export interface SensitiveClipboardCheck {
  isSensitive: boolean;
  reasons: string[];
}

/**
 * Inspects clipboard text locally before synchronization to prevent accidental
 * leakage of passwords, OTP codes, private keys, or API secrets.
 */
export function inspectClipboardSensitivity(text: string): SensitiveClipboardCheck {
  const reasons: string[] = [];
  const trimmed = text.trim();

  if (/^\d{6,8}$/.test(trimmed)) {
    reasons.push('Possible one-time verification code (6-8 digits)');
  }
  if (/(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})/.test(trimmed)) {
    reasons.push('Detected API key or access token pattern');
  }
  if (/-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/.test(trimmed)) {
    reasons.push('Detected private cryptographic key block');
  }
  if (/(password|passwd|secret|bearer|token)\s*[:=]\s*\S{4,}/i.test(trimmed)) {
    reasons.push('Detected credential assignment key-value');
  }

  return {
    isSensitive: reasons.length > 0,
    reasons,
  };
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/**
 * Streaming FIPS 180-4 SHA-256 hasher so multi-GB videos and mixed file batches
 * can be hashed incrementally chunk-by-chunk without loading entire files into RAM.
 */
export class StreamingSha256 {
  private h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  private block = new Uint8Array(64);
  private blockLen = 0;
  private totalBytes = 0;
  private w = new Uint32Array(64);

  update(data: Uint8Array): this {
    let offset = 0;
    this.totalBytes += data.length;

    if (this.blockLen > 0) {
      const copyLen = Math.min(64 - this.blockLen, data.length);
      this.block.set(data.subarray(0, copyLen), this.blockLen);
      this.blockLen += copyLen;
      offset += copyLen;
      if (this.blockLen === 64) {
        this.compress(this.block, 0);
        this.blockLen = 0;
      }
    }

    while (offset + 64 <= data.length) {
      this.compress(data, offset);
      offset += 64;
    }

    if (offset < data.length) {
      const rem = data.length - offset;
      this.block.set(data.subarray(offset), 0);
      this.blockLen = rem;
    }
    return this;
  }

  digestHex(): string {
    const padBlock = new Uint8Array(this.blockLen < 56 ? 64 : 128);
    padBlock.set(this.block.subarray(0, this.blockLen), 0);
    padBlock[this.blockLen] = 0x80;

    const bitLen = this.totalBytes * 8;
    const view = new DataView(padBlock.buffer);
    view.setUint32(padBlock.length - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(padBlock.length - 4, bitLen >>> 0, false);

    this.compress(padBlock, 0);
    if (padBlock.length === 128) {
      this.compress(padBlock, 64);
    }

    return Array.from(this.h)
      .map((v) => (v >>> 0).toString(16).padStart(8, '0'))
      .join('');
  }

  private compress(buf: Uint8Array, offset: number): void {
    const w = this.w;
    for (let i = 0; i < 16; i++) {
      const j = offset + i * 4;
      w[i] = ((buf[j] << 24) | (buf[j + 1] << 16) | (buf[j + 2] << 8) | buf[j + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const s0 =
        (((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^
          ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^
          (w[i - 15] >>> 3)) >>>
        0;
      const s1 =
        (((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^
          ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^
          (w[i - 2] >>> 10)) >>>
        0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let [a, b, c, d, e, f, g, h] = this.h;
    for (let i = 0; i < 64; i++) {
      const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    this.h[0] = (this.h[0] + a) >>> 0;
    this.h[1] = (this.h[1] + b) >>> 0;
    this.h[2] = (this.h[2] + c) >>> 0;
    this.h[3] = (this.h[3] + d) >>> 0;
    this.h[4] = (this.h[4] + e) >>> 0;
    this.h[5] = (this.h[5] + f) >>> 0;
    this.h[6] = (this.h[6] + g) >>> 0;
    this.h[7] = (this.h[7] + h) >>> 0;
  }
}

