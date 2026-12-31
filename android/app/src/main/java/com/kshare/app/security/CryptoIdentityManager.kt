package com.kshare.app.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Hardware-backed Android KeyStore & P-256 ECDSA / ECDH cryptography engine
 * aligned identically with src/lib/cryptoEngine.ts.
 */
class CryptoIdentityManager {
    private val keyStore: KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val signingAlias = "kshare_ecdsa_identity"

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
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build()
            kpg.initialize(spec)
            kpg.generateKeyPair()
        }
        val pubBytes = keyStore.getCertificate(signingAlias).publicKey.encoded
        return Base64.encodeToString(pubBytes, Base64.NO_WRAP)
    }

    fun getFingerprintHex(): String {
        ensureSigningKeyPair()
        val pubBytes = keyStore.getCertificate(signingAlias).publicKey.encoded
        val digest = MessageDigest.getInstance("SHA-256").digest(pubBytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun signPayload(canonicalBytes: ByteArray): String {
        ensureSigningKeyPair()
        val privateKey = keyStore.getKey(signingAlias, null) as java.security.PrivateKey
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(privateKey)
        sig.update(canonicalBytes)
        return Base64.encodeToString(sig.sign(), Base64.NO_WRAP)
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

    fun encryptAesGcm(key: SecretKey, plaintext: ByteArray): Pair<String, String> {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val ciphertext = cipher.doFinal(plaintext)
        return Pair(
            Base64.encodeToString(cipher.iv, Base64.NO_WRAP),
            Base64.encodeToString(ciphertext, Base64.NO_WRAP)
        )
    }

    fun decryptAesGcm(key: SecretKey, ivBase64: String, ciphertextBase64: String): ByteArray {
        val iv = Base64.decode(ivBase64, Base64.NO_WRAP)
        val ct = Base64.decode(ciphertextBase64, Base64.NO_WRAP)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        return cipher.doFinal(ct)
    }
}
