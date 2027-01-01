package com.kshare.app.clipboard

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import com.kshare.app.data.ClipboardHistoryDao
import com.kshare.app.data.ClipboardHistoryEntity
import com.kshare.app.protocol.ClipboardSyncPayload
import com.kshare.app.protocol.KeyAgreementScheme
import com.kshare.app.protocol.ProtocolCanonicalizer
import com.kshare.app.security.CryptoIdentityManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID

data class SensitivityResult(
    val isSensitive: Boolean,
    val reason: String? = null
)

/**
 * Native Android Clipboard Sync Coordinator with:
 * - HKDF-SHA256 / AES-256-GCM E2EE (with ecdh-raw-v1 compatibility fallback)
 * - Sensitivity detection (OTPs, API tokens, private keys, payment numbers)
 * - TTL-expiring Room history
 * - Foreground-gated ClipboardManager integration respecting Android 10+ (API 29+) restrictions
 */
class ClipboardSyncCoordinator(
    private val context: Context,
    private val crypto: CryptoIdentityManager,
    private val historyDao: ClipboardHistoryDao
) {
    private val clipboardManager = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    private val _history = MutableStateFlow<List<ClipboardHistoryEntity>>(emptyList())
    val history: StateFlow<List<ClipboardHistoryEntity>> = _history

    @Volatile
    var isAppInForeground: Boolean = true

    fun inspectSensitivity(text: String): SensitivityResult {
        val trimmed = text.trim()
        if (Regex("^\\d{4,8}$").matches(trimmed)) {
            return SensitivityResult(true, "Looks like a one-time passcode (OTP)")
        }
        if (Regex("-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").containsMatchIn(trimmed)) {
            return SensitivityResult(true, "Contains a private cryptographic key")
        }
        if (Regex("\\b(ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\\b").containsMatchIn(trimmed)) {
            return SensitivityResult(true, "Contains a potential API token or secret")
        }
        if (Regex("\\b(?:\\d[ -]*?){13,19}\\b").containsMatchIn(trimmed)) {
            return SensitivityResult(true, "Contains a potential payment card number")
        }
        if (Regex("(?i)bearer\\s+[a-z0-9._-]{20,}").containsMatchIn(trimmed)) {
            return SensitivityResult(true, "Contains a Bearer auth token")
        }
        return SensitivityResult(false, null)
    }

    suspend fun refreshHistory() {
        historyDao.purgeExpired()
        _history.value = historyDao.getActiveHistory()
    }

    suspend fun clearHistory() {
        historyDao.clearAll()
        _history.value = emptyList()
    }

    /**
     * Reads current system clipboard ONLY when the app is in foreground (Android 10+ restriction).
     */
    fun readLocalClipboardText(): Pair<String, String>? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && !isAppInForeground) {
            return null
        }
        val clip = clipboardManager.primaryClip ?: return null
        if (clip.itemCount <= 0) return null
        val text = clip.getItemAt(0).coerceToText(context)?.toString()?.trim().orEmpty()
        if (text.isBlank()) return null
        val isUri = text.startsWith("http://") || text.startsWith("https://")
        return (if (isUri) "text/uri-list" else "text/plain") to text
    }

    fun writeLocalClipboardText(label: String, text: String): Boolean {
        return runCatching {
            clipboardManager.setPrimaryClip(ClipData.newPlainText(label, text))
            true
        }.getOrDefault(false)
    }

    suspend fun buildOutgoingPayload(
        senderDeviceId: String,
        targetDeviceId: String,
        remoteEcdhSpki: String,
        contentType: String,
        text: String?,
        imageBase64: String?,
        keyScheme: KeyAgreementScheme,
        allowSensitive: Boolean,
        ttlMs: Long = 10 * 60 * 1000L
    ): Result<ClipboardSyncPayload> = runCatching {
        val rawBody = when (contentType) {
            "image/png" -> requireNotNull(imageBase64?.takeIf { it.isNotBlank() }) { "Image payload empty" }
            else -> requireNotNull(text?.takeIf { it.isNotBlank() }) { "Clipboard text empty" }
        }
        val sensitivity = if (contentType != "image/png") inspectSensitivity(rawBody) else SensitivityResult(false)
        check(!sensitivity.isSensitive || allowSensitive) {
            "Blocked sensitive clipboard content: ${sensitivity.reason}"
        }

        val clipId = UUID.randomUUID().toString()
        val now = System.currentTimeMillis()
        val expiresAt = now + ttlMs
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val saltB64 = Base64.getEncoder().encodeToString(salt)
        val plainBytes = rawBody.toByteArray(Charsets.UTF_8)

        val (ivB64, encB64) = if (keyScheme == KeyAgreementScheme.`ecdh-hkdf-sha256-v1`) {
            val rawSecret = crypto.deriveEcdhSharedSecretBytes(remoteEcdhSpki)
            val (encKey, _) = crypto.deriveHkdfSessionKeys(rawSecret, salt, clipId, senderDeviceId, targetDeviceId)
            val aad = ProtocolCanonicalizer.buildClipboardAadString(clipId, senderDeviceId).toByteArray(Charsets.UTF_8)
            val iv = crypto.generateUniqueSessionIv((now and 0x7fff_ffffL).toInt())
            crypto.encryptAesGcm(encKey, plainBytes, iv = iv, aad = aad)
        } else {
            val key = crypto.deriveSharedAesKey(remoteEcdhSpki)
            crypto.encryptAesGcm(key, plainBytes)
        }

        val payload = ClipboardSyncPayload(
            clipId = clipId,
            contentType = contentType,
            text = if (contentType == "image/png") null else encB64,
            imageBase64 = if (contentType == "image/png") encB64 else null,
            ivBase64 = ivB64,
            sessionSaltBase64 = if (keyScheme == KeyAgreementScheme.`ecdh-hkdf-sha256-v1`) saltB64 else null,
            keyScheme = keyScheme,
            encrypted = true,
            sensitiveAuthorized = allowSensitive && sensitivity.isSensitive,
            expiresAt = expiresAt,
            createdAt = now
        )

        historyDao.upsertClip(
            ClipboardHistoryEntity(
                clipId = clipId,
                senderDeviceId = senderDeviceId,
                senderName = "This Device",
                contentType = contentType,
                textContent = if (contentType == "image/png") null else rawBody,
                imageBase64 = if (contentType == "image/png") rawBody else null,
                sensitive = sensitivity.isSensitive,
                direction = "out",
                createdAt = now,
                expiresAt = expiresAt
            )
        )
        refreshHistory()
        payload
    }

    suspend fun handleIncomingPayload(
        senderDeviceId: String,
        senderName: String,
        localDeviceId: String,
        remoteEcdhSpki: String,
        payload: ClipboardSyncPayload
    ): Result<ClipboardHistoryEntity> = runCatching {
        val now = System.currentTimeMillis()
        check(payload.expiresAt > now) { "Clipboard entry expired" }
        val encodedBody = if (payload.contentType == "image/png") {
            requireNotNull(payload.imageBase64)
        } else {
            requireNotNull(payload.text)
        }

        val plainBody = if (payload.encrypted) {
            val ivB64 = requireNotNull(payload.ivBase64)
            val decrypted = if (payload.keyScheme == KeyAgreementScheme.`ecdh-hkdf-sha256-v1` && !payload.sessionSaltBase64.isNullOrBlank()) {
                val rawSecret = crypto.deriveEcdhSharedSecretBytes(remoteEcdhSpki)
                val salt = Base64.getDecoder().decode(payload.sessionSaltBase64)
                val (encKey, _) = crypto.deriveHkdfSessionKeys(rawSecret, salt, payload.clipId, senderDeviceId, localDeviceId)
                val aad = ProtocolCanonicalizer.buildClipboardAadString(payload.clipId, senderDeviceId).toByteArray(Charsets.UTF_8)
                crypto.decryptAesGcm(encKey, ivB64, encodedBody, aad = aad)
            } else {
                val key = crypto.deriveSharedAesKey(remoteEcdhSpki)
                crypto.decryptAesGcm(key, ivB64, encodedBody)
            }
            String(decrypted, Charsets.UTF_8)
        } else {
            encodedBody
        }

        val sensitivity = if (payload.contentType != "image/png") inspectSensitivity(plainBody) else SensitivityResult(false)
        check(!sensitivity.isSensitive || payload.sensitiveAuthorized) {
            "Rejected unauthorized sensitive clipboard content"
        }

        val entry = ClipboardHistoryEntity(
            clipId = payload.clipId,
            senderDeviceId = senderDeviceId,
            senderName = senderName,
            contentType = payload.contentType,
            textContent = if (payload.contentType == "image/png") null else plainBody,
            imageBase64 = if (payload.contentType == "image/png") plainBody else null,
            sensitive = sensitivity.isSensitive,
            direction = "in",
            createdAt = payload.createdAt,
            expiresAt = payload.expiresAt
        )
        historyDao.upsertClip(entry)
        refreshHistory()
        if (payload.contentType != "image/png" && isAppInForeground) {
            writeLocalClipboardText("K-SHARE from $senderName", plainBody)
        }
        entry
    }
}
