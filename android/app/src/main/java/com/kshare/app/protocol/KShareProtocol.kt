package com.kshare.app.protocol

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.put

object KShareProtocolConstants {
    const val PROTOCOL_VERSION = "1.1.0"
    const val MIN_SUPPORTED_VERSION = "1.0.0"
    const val DEFAULT_CHUNK_SIZE_BYTES = 256 * 1024
    const val NSD_SERVICE_TYPE = "_kshare._tcp."
    const val UDP_DISCOVERY_PORT = 41234
    const val UDP_MULTICAST_GROUP = "239.255.77.88"
    const val REPLAY_WINDOW_MS = 5 * 60 * 1000L
}

@Serializable
enum class DevicePlatform {
    android, ios, ipados, windows, macos, linux, web
}

@Serializable
enum class KeyAgreementScheme {
    `ecdh-hkdf-sha256-v1`,
    `ecdh-raw-v1`
}

@Serializable
enum class TransportType {
    `wifi-p2p-direct`,
    `local-wifi-quic`,
    `local-wifi-tcp`,
    `webrtc-datachannel`,
    `websocket-relay`,
    `ble-discovery`
}

@Serializable
enum class VisibilityMode {
    everyone, `trusted-only`, hidden
}

@Serializable
enum class AcceptanceMode {
    `always-ask`, `auto-trusted`
}

@Serializable
data class TcpEndpointInfo(
    val host: String,
    val port: Int
)

@Serializable
data class DeviceIdentityDescriptor(
    val deviceId: String,
    val deviceName: String,
    val platform: DevicePlatform = DevicePlatform.android,
    val osVersion: String,
    val protocolVersion: String = KShareProtocolConstants.PROTOCOL_VERSION,
    val minProtocolVersion: String = KShareProtocolConstants.MIN_SUPPORTED_VERSION,
    val publicKeySpki: String,
    val ecdhPublicKeySpki: String,
    val fingerprint: String,
    val capabilities: List<String>,
    val transports: List<TransportType>,
    val visibility: VisibilityMode,
    val roomId: String,
    val lastSeenAt: Long,
    val keyEpoch: Int? = null,
    val tcpEndpoint: TcpEndpointInfo? = null,
    val wsCoordinatorUrl: String? = null
)

@Serializable
data class LanDiscoveryBeacon(
    val kind: String = "kshare-discovery-v2",
    val descriptor: DeviceIdentityDescriptor,
    val tcpPort: Int,
    val wsCoordinatorUrl: String? = null,
    val issuedAt: Long,
    val nonce: String,
    val signature: String
)

@Serializable
data class CoordinatorWelcomePayload(
    val coordinatorId: String,
    val protocolVersion: String,
    val publicKeySpki: String,
    val fingerprint: String,
    val roomId: String
)

@Serializable
data class IdentityRotatePayload(
    val descriptor: DeviceIdentityDescriptor,
    val previousFingerprint: String,
    val rotatedAt: Long
)

@Serializable
data class TrustRevokePayload(
    val deviceId: String,
    val fingerprint: String,
    val reason: String? = null,
    val revokedAt: Long
)

@Serializable
data class FileEntryManifest(
    val fileId: String,
    val name: String,
    val relativePath: String,
    val size: Long,
    val mimeType: String,
    val sha256: String,
    val chunkSize: Int,
    val totalChunks: Int,
    val lastModified: Long
)

@Serializable
data class ProtocolEnvelope<T>(
    val protocolVersion: String = KShareProtocolConstants.PROTOCOL_VERSION,
    val messageId: String,
    val seq: Long,
    val timestamp: Long,
    val senderDeviceId: String,
    val targetDeviceId: String? = null,
    val type: String,
    val payload: T,
    val signature: String? = null
)

@Serializable
data class DeviceListPayload(
    val devices: List<DeviceIdentityDescriptor>
)

@Serializable
data class DeviceDepartedPayload(
    val deviceId: String
)

@Serializable
data class PairRequestPayload(
    val requester: DeviceIdentityDescriptor,
    val nonce: String
)

@Serializable
data class PairChallengePayload(
    val responder: DeviceIdentityDescriptor,
    val nonce: String,
    val sasCode: String
)

@Serializable
data class PairConfirmPayload(
    val deviceId: String,
    val fingerprint: String,
    val sasVerified: Boolean,
    val sessionExpiresAt: Long
)

@Serializable
data class TransferOfferPayload(
    val transferId: String,
    val broadcastGroupId: String? = null,
    val senderName: String,
    val senderFingerprint: String,
    val files: List<FileEntryManifest>,
    val totalBytes: Long,
    val isFolderBundle: Boolean,
    val folderName: String? = null,
    val encryptedWithSessionKey: Boolean,
    val initiatedByGesture: Boolean,
    val expiresAt: Long,
    val sessionId: String? = null,
    val sessionSaltBase64: String? = null,
    val keyScheme: KeyAgreementScheme? = null,
    val keyVersion: Int? = null,
    val senderTcpEndpoint: TcpEndpointInfo? = null
)

@Serializable
data class TransferAcceptPayload(
    val transferId: String,
    val accepted: Boolean,
    val conflictPolicy: String,
    val preferredTransport: TransportType,
    val resumeFromChunks: Map<String, List<Int>>? = null,
    val selectedKeyScheme: KeyAgreementScheme? = null,
    val receiverTcpEndpoint: TcpEndpointInfo? = null
)

@Serializable
data class TransferRejectPayload(
    val transferId: String,
    val reason: String
)

@Serializable
data class TransferChunkPayload(
    val transferId: String,
    val fileId: String,
    val chunkIndex: Int,
    val totalChunks: Int,
    val byteOffset: Long,
    val byteLength: Int,
    val dataBase64: String,
    val ivBase64: String? = null,
    val nonceCounter: Int? = null,
    val authTagBase64: String? = null,
    val chunkSha256: String
)

@Serializable
data class TransferAckPayload(
    val transferId: String,
    val fileId: String,
    val chunkIndex: Int,
    val status: String
)

@Serializable
data class TransferCompletePayload(
    val transferId: String,
    val fileDigests: Map<String, String>? = null,
    val allChunksTransmitted: Boolean? = null
)

@Serializable
data class TransferVerifiedPayload(
    val transferId: String,
    val fileId: String,
    val verifiedSha256: String,
    val integrityValid: Boolean,
    val bytesReceived: Long,
    val missingChunkIndices: List<Int>? = null,
    val retryRequested: Boolean? = null
)

@Serializable
data class TransferResumeRequestPayload(
    val transferId: String,
    val fileId: String,
    val receivedChunkIndices: List<Int>
)

@Serializable
data class TransferResumeResponsePayload(
    val transferId: String,
    val fileId: String,
    val missingChunkIndices: List<Int>,
    val canResume: Boolean
)

@Serializable
data class ClipboardSyncPayload(
    val clipId: String,
    val contentType: String,
    val text: String? = null,
    val imageBase64: String? = null,
    val ivBase64: String? = null,
    val sessionSaltBase64: String? = null,
    val keyScheme: KeyAgreementScheme? = null,
    val encrypted: Boolean,
    val sensitiveAuthorized: Boolean,
    val expiresAt: Long,
    val createdAt: Long
)

@Serializable
data class ProtocolErrorPayload(
    val code: String,
    val message: String,
    val recoverable: Boolean
)

val KShareJson = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
}

object ProtocolCanonicalizer {
    /**
     * Produces deterministic sorted-key JSON identical to canonicalJsonStringify() in TypeScript.
     */
    fun canonicalize(element: JsonElement): String = when (element) {
        is JsonObject -> {
            val entries = element.entries
                .sortedBy { it.key }
                .joinToString(",") { (k, v) -> "${JsonPrimitive(k)}:${canonicalize(v)}" }
            "{$entries}"
        }
        is JsonArray -> {
            element.joinToString(",", prefix = "[", postfix = "]") { canonicalize(it) }
        }
        is JsonPrimitive -> element.toString()
    }

    inline fun <reified T> buildCanonicalSigningBytes(envelope: ProtocolEnvelope<T>): ByteArray {
        val payloadElem = KShareJson.encodeToJsonElement(envelope.payload)
        val obj = buildJsonObject {
            put("protocolVersion", envelope.protocolVersion)
            put("messageId", envelope.messageId)
            put("seq", envelope.seq)
            put("timestamp", envelope.timestamp)
            put("senderDeviceId", envelope.senderDeviceId)
            envelope.targetDeviceId?.let { put("targetDeviceId", it) }
            put("type", envelope.type)
            put("payload", payloadElem)
        }
        return canonicalize(obj).toByteArray(Charsets.UTF_8)
    }

    fun buildCanonicalBeaconBytes(beacon: LanDiscoveryBeacon): ByteArray {
        val descElem = KShareJson.encodeToJsonElement(beacon.descriptor)
        val obj = buildJsonObject {
            put("kind", beacon.kind)
            put("descriptor", descElem)
            put("tcpPort", beacon.tcpPort)
            beacon.wsCoordinatorUrl?.let { put("wsCoordinatorUrl", it) }
            put("issuedAt", beacon.issuedAt)
            put("nonce", beacon.nonce)
        }
        return canonicalize(obj).toByteArray(Charsets.UTF_8)
    }

    fun buildHkdfSessionInfoString(
        sessionId: String,
        deviceIdA: String,
        deviceIdB: String,
        purpose: String
    ): String {
        val orderedIds = listOf(deviceIdA, deviceIdB).sorted().joinToString(":")
        return "KSHARE-v1.1|$sessionId|$orderedIds|$purpose"
    }

    fun buildChunkAadString(transferId: String, fileId: String, chunkIndex: Int, byteLength: Int): String {
        return "$transferId|$fileId|$chunkIndex|$byteLength"
    }

    fun buildClipboardAadString(clipId: String, senderDeviceId: String): String {
        return "clip|$clipId|$senderDeviceId"
    }

    fun selectKeyAgreementScheme(
        remoteProtocolVersion: String?,
        remoteCapabilities: List<String>?
    ): KeyAgreementScheme {
        if (remoteCapabilities?.contains("hkdf-sha256") == true) {
            return KeyAgreementScheme.`ecdh-hkdf-sha256-v1`
        }
        if (!remoteProtocolVersion.isNullOrBlank()) {
            val parts = remoteProtocolVersion.split(".").map { it.toIntOrNull() ?: 0 }
            if (parts.getOrElse(0) { 0 } > 1 || (parts.getOrElse(0) { 0 } == 1 && parts.getOrElse(1) { 0 } >= 1)) {
                return KeyAgreementScheme.`ecdh-hkdf-sha256-v1`
            }
        }
        return KeyAgreementScheme.`ecdh-raw-v1`
    }

    fun isValidDeviceIdForFingerprint(deviceId: String, fingerprintHex: String): Boolean {
        val cleanFp = fingerprintHex.lowercase()
        if (!Regex("^[a-f0-9]{64}$").matches(cleanFp)) return false
        val fp8 = cleanFp.take(8)
        val fp10 = cleanFp.take(10)
        val fp12 = cleanFp.take(12)
        if (deviceId == "ks-$fp12" || deviceId.startsWith("ks-$fp12-")) return true
        if (deviceId == "ks-desk-$fp10" || deviceId == "ks-desk-$fp12") return true
        if (deviceId == "ks-and-$fp10" || deviceId == "ks-and-$fp12") return true
        if (deviceId.startsWith("ks-$fp8")) return true
        return false
    }

    fun sanitizeRelativePath(rawPath: String): String {
        val parts = rawPath.replace("\\", "/")
            .split("/")
            .map { it.trim() }
            .filter { it.isNotEmpty() && it != "." && it != ".." }
        return if (parts.isEmpty()) "kshare-item-${System.currentTimeMillis()}" else parts.joinToString("/")
    }
}

class ReplayProtectionWindow(private val windowMs: Long = KShareProtocolConstants.REPLAY_WINDOW_MS) {
    private val lastSeqBySender = mutableMapOf<String, Long>()
    private val seenIds = mutableSetOf<String>()

    @Synchronized
    fun validate(senderId: String, seq: Long, timestamp: Long, now: Long = System.currentTimeMillis()): Pair<Boolean, String?> {
        if (kotlin.math.abs(now - timestamp) > windowMs) {
            return false to "STALE_TIMESTAMP"
        }
        val key = "$senderId:$seq"
        if (seenIds.contains(key)) {
            return false to "DUPLICATE_MESSAGE"
        }
        val prevSeq = lastSeqBySender[senderId]
        if (prevSeq != null && seq <= prevSeq) {
            return false to "REPLAY_DETECTED: Non-monotonic sequence number ($seq <= $prevSeq)"
        }
        lastSeqBySender[senderId] = seq
        seenIds.add(key)
        if (seenIds.size > 10_000) {
            val iterator = seenIds.iterator()
            var drop = 5_000
            while (iterator.hasNext() && drop > 0) {
                iterator.next()
                iterator.remove()
                drop--
            }
        }
        return true to null
    }
}

object ProtocolVersionNegotiator {
    fun negotiate(
        localVersion: String,
        localMin: String,
        remoteVersion: String,
        remoteMin: String
    ): String? {
        fun parse(v: String) = v.split(".").map { it.toIntOrNull() ?: 0 }
        fun cmp(a: List<Int>, b: List<Int>): Int {
            for (i in 0 until 3) {
                val av = a.getOrElse(i) { 0 }
                val bv = b.getOrElse(i) { 0 }
                if (av != bv) return av - bv
            }
            return 0
        }

        val lMax = parse(localVersion)
        val lMin = parse(localMin)
        val rMax = parse(remoteVersion)
        val rMin = parse(remoteMin)

        val highest = if (cmp(lMax, rMax) <= 0) lMax else rMax
        val lowest = if (cmp(lMin, rMin) >= 0) lMin else rMin
        return if (cmp(highest, lowest) < 0) null else highest.joinToString(".")
    }
}
