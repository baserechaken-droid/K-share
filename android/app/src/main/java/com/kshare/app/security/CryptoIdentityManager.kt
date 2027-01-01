package com.kshare.app.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.kshare.app.protocol.DeviceIdentityDescriptor
import com.kshare.app.protocol.ProtocolCanonicalizer
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Hardware-backed Android KeyStore & P-256 ECDSA / ECDH cryptography engine
 * aligned bit-for-bit with Web Crypto (cryptoEngine.ts) and Node Desktop Agent:
 * - Separate ECDSA signing keypair + ECDH P-256 key-agreement keypair
 * - IEEE P1363 (64-byte r||s) signature encoding converted cleanly to/from Android ASN.1 DER
 * - Raw 32-byte P-256 ECDH secret directly mapped to AES-256-GCM
 */
class CryptoIdentityManager(private val context: Context? = null) {
    private val keyStore: KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val signingAlias = "kshare_ecdsa_identity"
    private val ecdhAlias = "kshare_ecdh_identity"
    private val ecdhWrapAlias = "kshare_ecdh_aes_wrap_key"
    private val prefsName = "kshare_keystore_sealed"

    fun ensureSigningKeyPair(): String {
        if (!keyStore.containsAlias(signingAlias)) {
            val kpg = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC,
                "AndroidKeyStore"
            )
            val spec = KeyGenParameterSpec.Builder(
                signingAlias,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build()
            kpg.initialize(spec)
            kpg.generateKeyPair()
        }
        val pubBytes = keyStore.getCertificate(signingAlias).publicKey.encoded
        return Base64.getEncoder().encodeToString(pubBytes)
    }

    /**
     * Ensures a dedicated P-256 ECDH keypair:
     * - API 31+ (Android 12+): directly hardware-backed inside AndroidKeyStore with PURPOSE_AGREE_KEY
     * - API 26-30: standard P-256 EC keypair whose PKCS#8 private key is AES-256-GCM wrapped
     *   using a hardware-backed AndroidKeyStore master wrapping key.
     */
    fun ensureEcdhKeyPair(): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            if (!keyStore.containsAlias(ecdhAlias)) {
                val kpg = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC,
                    "AndroidKeyStore"
                )
                val spec = KeyGenParameterSpec.Builder(
                    ecdhAlias,
                    KeyProperties.PURPOSE_AGREE_KEY
                )
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .build()
                kpg.initialize(spec)
                kpg.generateKeyPair()
            }
            val pubBytes = keyStore.getCertificate(ecdhAlias).publicKey.encoded
            return Base64.getEncoder().encodeToString(pubBytes)
        }

        val ctx = requireNotNull(context) { "Context required for API < 31 ECDH sealed key storage" }
        val prefs = ctx.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
        val existingPub = prefs.getString("ecdh_spki_b64", null)
        if (!existingPub.isNullOrEmpty() && prefs.contains("ecdh_priv_enc_b64")) {
            return existingPub
        }

        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val pair = kpg.generateKeyPair()
        val pubB64 = Base64.getEncoder().encodeToString(pair.public.encoded)
        val wrapKey = getOrCreateWrapKey()
        val (ivB64, encPrivB64) = encryptAesGcm(wrapKey, pair.private.encoded)

        prefs.edit()
            .putString("ecdh_spki_b64", pubB64)
            .putString("ecdh_priv_iv_b64", ivB64)
            .putString("ecdh_priv_enc_b64", encPrivB64)
            .apply()
        return pubB64
    }

    private fun getOrCreateWrapKey(): SecretKey {
        if (!keyStore.containsAlias(ecdhWrapAlias)) {
            val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            val spec = KeyGenParameterSpec.Builder(
                ecdhWrapAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
            kg.init(spec)
            kg.generateKey()
        }
        return (keyStore.getEntry(ecdhWrapAlias, null) as KeyStore.SecretKeyEntry).secretKey
    }

    private fun loadEcdhPrivateKey(): PrivateKey {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            ensureEcdhKeyPair()
            return keyStore.getKey(ecdhAlias, null) as PrivateKey
        }
        ensureEcdhKeyPair()
        val ctx = requireNotNull(context)
        val prefs = ctx.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
        val ivB64 = requireNotNull(prefs.getString("ecdh_priv_iv_b64", null))
        val encB64 = requireNotNull(prefs.getString("ecdh_priv_enc_b64", null))
        val pkcs8 = decryptAesGcm(getOrCreateWrapKey(), ivB64, encB64)
        return KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8))
    }

    fun getFingerprintHex(): String {
        ensureSigningKeyPair()
        val pubBytes = keyStore.getCertificate(signingAlias).publicKey.encoded
        val digest = MessageDigest.getInstance("SHA-256").digest(pubBytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun getDeviceId(): String {
        return "ks-and-${getFingerprintHex().take(12)}"
    }

    /**
     * Signs canonical JSON bytes with ECDSA P-256 SHA-256 and encodes output in 64-byte IEEE P1363
     * format matching Web Crypto and Node (`dsaEncoding: 'ieee-p1363'`).
     */
    fun signPayload(canonicalBytes: ByteArray): String {
        ensureSigningKeyPair()
        val privateKey = keyStore.getKey(signingAlias, null) as PrivateKey
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(privateKey)
        sig.update(canonicalBytes)
        val der = sig.sign()
        val p1363 = EccSignatureCodec.derToP1363(der, 32)
        return Base64.getEncoder().encodeToString(p1363)
    }

    /**
     * Verifies a peer's 64-byte IEEE P1363 (or ASN.1 DER) ECDSA P-256 signature over canonical bytes.
     */
    fun verifyPayload(
        publicKeySpkiBase64: String,
        canonicalBytes: ByteArray,
        signatureBase64: String
    ): Boolean = runCatching {
        if (publicKeySpkiBase64.isBlank() || signatureBase64.isBlank()) return false
        val spkiBytes = Base64.getDecoder().decode(publicKeySpkiBase64)
        val pubKey: PublicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spkiBytes))
        val rawSig = Base64.getDecoder().decode(signatureBase64)
        val derSig = if (rawSig.size == 64) EccSignatureCodec.p1363ToDer(rawSig) else rawSig
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(pubKey)
        verifier.update(canonicalBytes)
        verifier.verify(derSig)
    }.getOrDefault(false)

    fun verifyDescriptorIdentity(descriptor: DeviceIdentityDescriptor): Boolean = runCatching {
        val spkiBytes = Base64.getDecoder().decode(descriptor.publicKeySpki)
        val actualFp = MessageDigest.getInstance("SHA-256")
            .digest(spkiBytes)
            .joinToString("") { "%02x".format(it) }
        actualFp.equals(descriptor.fingerprint, ignoreCase = true) &&
            ProtocolCanonicalizer.isValidDeviceIdForFingerprint(descriptor.deviceId, actualFp)
    }.getOrDefault(false)

    /**
     * Derives the raw 32-byte ECDH P-256 shared secret for HKDF-SHA256 expansion.
     */
    fun deriveEcdhSharedSecretBytes(remoteEcdhPublicSpkiBase64: String): ByteArray {
        val spki = Base64.getDecoder().decode(remoteEcdhPublicSpkiBase64)
        val remotePub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(loadEcdhPrivateKey())
        ka.doPhase(remotePub, true)
        return ka.generateSecret()
    }

    /**
     * Derives the legacy raw 32-byte AES-256-GCM key via ECDH P-256 (ecdh-raw-v1 fallback).
     */
    fun deriveSharedAesKey(remoteEcdhPublicSpkiBase64: String): SecretKey {
        val rawSecret = deriveEcdhSharedSecretBytes(remoteEcdhPublicSpkiBase64)
        return SecretKeySpec(rawSecret, 0, 32, "AES")
    }

    /**
     * Derives independent AES-256-GCM encryption and HMAC-SHA256 authentication subkeys via HKDF-SHA256.
     */
    fun deriveHkdfSessionKeys(
        rawSecret: ByteArray,
        salt: ByteArray,
        sessionId: String,
        deviceIdA: String,
        deviceIdB: String
    ): Pair<SecretKey, ByteArray> {
        return HkdfSha256.deriveSessionKeys(rawSecret, salt, sessionId, deviceIdA, deviceIdB)
    }

    /**
     * Generates a unique 12-byte AES-GCM IV structured as [uint32BE counter || 8B CSPRNG].
     */
    fun generateUniqueSessionIv(counter: Int): ByteArray {
        val buf = ByteBuffer.allocate(12)
        buf.putInt(counter)
        val rand = ByteArray(8)
        SecureRandom().nextBytes(rand)
        buf.put(rand)
        return buf.array()
    }

    fun getKeyEpoch(): Int {
        val prefs = context?.getSharedPreferences(prefsName, Context.MODE_PRIVATE) ?: return 1
        return prefs.getInt("key_epoch", 1)
    }

    /**
     * Rotates both ECDSA signing and ECDH P-256 keypairs in Android KeyStore, incrementing keyEpoch.
     * Returns the previous fingerprint so peers can be notified via signed `identity:rotate`.
     */
    fun rotateIdentityKeys(): String {
        val previousFingerprint = getFingerprintHex()
        runCatching { keyStore.deleteEntry(signingAlias) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            runCatching { keyStore.deleteEntry(ecdhAlias) }
        } else {
            context?.getSharedPreferences(prefsName, Context.MODE_PRIVATE)?.edit()
                ?.remove("ecdh_spki_b64")
                ?.remove("ecdh_priv_iv_b64")
                ?.remove("ecdh_priv_enc_b64")
                ?.apply()
        }
        val nextEpoch = getKeyEpoch() + 1
        context?.getSharedPreferences(prefsName, Context.MODE_PRIVATE)?.edit()
            ?.putInt("key_epoch", nextEpoch)
            ?.apply()
        ensureSigningKeyPair()
        ensureEcdhKeyPair()
        return previousFingerprint
    }

    fun deriveSasCode(
        localFingerprint: String,
        remoteFingerprint: String,
        nonceA: String,
        nonceB: String
    ): String {
        val fps = listOf(localFingerprint, remoteFingerprint).sorted().joinToString(":")
        val nonces = listOf(nonceA, nonceB).sorted().joinToString(":")
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$fps|$nonces".toByteArray(Charsets.UTF_8))
        val hexPrefix = digest.take(4).joinToString("") { "%02x".format(it) }
        val numeric = hexPrefix.toLong(16) % 1_000_000L
        return numeric.toString().padStart(6, '0')
    }

    fun encryptAesGcm(
        key: SecretKey,
        plaintext: ByteArray,
        iv: ByteArray? = null,
        aad: ByteArray? = null
    ): Pair<String, String> {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        if (iv != null) {
            cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        } else {
            cipher.init(Cipher.ENCRYPT_MODE, key)
        }
        if (aad != null && aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        val ciphertext = cipher.doFinal(plaintext)
        return Pair(
            Base64.getEncoder().encodeToString(cipher.iv),
            Base64.getEncoder().encodeToString(ciphertext)
        )
    }

    fun decryptAesGcm(
        key: SecretKey,
        ivBase64: String,
        ciphertextBase64: String,
        aad: ByteArray? = null
    ): ByteArray {
        val iv = Base64.getDecoder().decode(ivBase64)
        val ct = Base64.getDecoder().decode(ciphertextBase64)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        if (aad != null && aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        return cipher.doFinal(ct)
    }
}

/**
 * Pure Kotlin RFC 5869 HKDF-SHA256 & HMAC-SHA256 aligned bit-for-bit with Web Crypto, Node.js,
 * and shared/protocol/cryptoVectors.json.
 */
object HkdfSha256 {
    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    fun extract(salt: ByteArray, ikm: ByteArray): ByteArray {
        val actualSalt = if (salt.isEmpty()) ByteArray(32) else salt
        return hmacSha256(actualSalt, ikm)
    }

    fun expand(prk: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
        require(length in 1..(255 * 32)) { "Invalid HKDF output length: $length" }
        val out = ByteArrayOutputStream()
        var prev = ByteArray(0)
        var counter = 1
        while (out.size() < length) {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(prev)
            mac.update(info)
            mac.update(counter.toByte())
            prev = mac.doFinal()
            out.write(prev)
            counter++
        }
        return out.toByteArray().copyOf(length)
    }

    fun deriveKey(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
        return expand(extract(salt, ikm), info, length)
    }

    fun deriveSessionKeys(
        rawSecret: ByteArray,
        salt: ByteArray,
        sessionId: String,
        deviceIdA: String,
        deviceIdB: String
    ): Pair<SecretKey, ByteArray> {
        val encInfo = ProtocolCanonicalizer.buildHkdfSessionInfoString(sessionId, deviceIdA, deviceIdB, "enc-aes-256-gcm")
        val authInfo = ProtocolCanonicalizer.buildHkdfSessionInfoString(sessionId, deviceIdA, deviceIdB, "auth-hmac-sha256")
        val encBytes = deriveKey(rawSecret, salt, encInfo.toByteArray(Charsets.UTF_8), 32)
        val authBytes = deriveKey(rawSecret, salt, authInfo.toByteArray(Charsets.UTF_8), 32)
        return SecretKeySpec(encBytes, "AES") to authBytes
    }

    fun computeAuthTagBase64(authKey: ByteArray, ciphertext: ByteArray): String {
        return Base64.getEncoder().encodeToString(hmacSha256(authKey, ciphertext))
    }

    fun verifyAuthTagBase64(authKey: ByteArray, ciphertext: ByteArray, expectedBase64: String): Boolean {
        val expected = runCatching { Base64.getDecoder().decode(expectedBase64) }.getOrNull() ?: return false
        val actual = hmacSha256(authKey, ciphertext)
        return MessageDigest.isEqual(actual, expected)
    }
}

/**
 * Pure Kotlin ASN.1 DER <-> IEEE P1363 ECDSA signature converter so Android matches
 * Web Crypto & Node IEEE P1363 (64-byte r || s) signatures without third-party dependencies.
 */
object EccSignatureCodec {
    fun derToP1363(der: ByteArray, componentSize: Int = 32): ByteArray {
        require(der.size >= 8 && der[0] == 0x30.toByte()) { "Invalid ASN.1 DER ECDSA sequence" }
        var offset = 2
        if ((der[1].toInt() and 0x80) != 0) {
            offset = 2 + (der[1].toInt() and 0x7f)
        }
        require(der[offset] == 0x02.toByte()) { "Expected INTEGER for r" }
        val rLen = der[offset + 1].toInt() and 0xff
        val rBytes = der.copyOfRange(offset + 2, offset + 2 + rLen)
        offset += 2 + rLen

        require(der[offset] == 0x02.toByte()) { "Expected INTEGER for s" }
        val sLen = der[offset + 1].toInt() and 0xff
        val sBytes = der.copyOfRange(offset + 2, offset + 2 + sLen)

        val out = ByteArray(componentSize * 2)
        copyPadded(rBytes, out, 0, componentSize)
        copyPadded(sBytes, out, componentSize, componentSize)
        return out
    }

    fun p1363ToDer(p1363: ByteArray): ByteArray {
        require(p1363.size % 2 == 0 && p1363.isNotEmpty()) { "Invalid IEEE P1363 signature length" }
        val half = p1363.size / 2
        val r = toDerInteger(p1363.copyOfRange(0, half))
        val s = toDerInteger(p1363.copyOfRange(half, p1363.size))
        val seqLen = 2 + r.size + 2 + s.size
        val out = ByteArrayOutputStream()
        out.write(0x30)
        if (seqLen > 127) {
            out.write(0x81)
        }
        out.write(seqLen)
        out.write(0x02)
        out.write(r.size)
        out.write(r)
        out.write(0x02)
        out.write(s.size)
        out.write(s)
        return out.toByteArray()
    }

    private fun copyPadded(src: ByteArray, dst: ByteArray, dstOffset: Int, targetLen: Int) {
        var sOff = 0
        while (sOff < src.size - 1 && src[sOff] == 0.toByte()) sOff++
        val cleanLen = src.size - sOff
        val copyLen = minOf(cleanLen, targetLen)
        System.arraycopy(src, src.size - copyLen, dst, dstOffset + (targetLen - copyLen), copyLen)
    }

    private fun toDerInteger(raw: ByteArray): ByteArray {
        var i = 0
        while (i < raw.size - 1 && raw[i] == 0.toByte()) i++
        val trimmed = raw.copyOfRange(i, raw.size)
        return if ((trimmed[0].toInt() and 0x80) != 0) {
            byteArrayOf(0x00) + trimmed
        } else {
            trimmed
        }
    }
}
