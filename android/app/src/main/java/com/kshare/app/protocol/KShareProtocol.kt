package com.kshare.app.protocol

import kotlinx.serialization.Serializable

object KShareProtocolConstants {
    const val PROTOCOL_VERSION = "1.0.0"
    const val MIN_SUPPORTED_VERSION = "1.0.0"
    const val DEFAULT_CHUNK_SIZE_BYTES = 64 * 1024
    const val NSD_SERVICE_TYPE = "_kshare._tcp."
}

@Serializable
enum class DevicePlatform {
    android, ios, ipados, windows, macos, linux, web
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
    val lastSeenAt: Long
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
