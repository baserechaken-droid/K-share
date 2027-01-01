package com.kshare.app.transfer

import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.OpenableColumns
import androidx.documentfile.provider.DocumentFile
import com.kshare.app.clipboard.ClipboardSyncCoordinator
import com.kshare.app.data.ClipboardHistoryEntity
import com.kshare.app.data.KShareDatabase
import com.kshare.app.data.RestoredTransferRecord
import com.kshare.app.data.TransferFileEntity
import com.kshare.app.data.TransferManifestEntity
import com.kshare.app.data.TransferRecoveryCodec
import com.kshare.app.discovery.DiscoveredEndpoint
import com.kshare.app.protocol.AcceptanceMode
import com.kshare.app.protocol.ClipboardSyncPayload
import com.kshare.app.protocol.CoordinatorWelcomePayload
import com.kshare.app.protocol.DeviceDepartedPayload
import com.kshare.app.protocol.DeviceIdentityDescriptor
import com.kshare.app.protocol.DeviceListPayload
import com.kshare.app.protocol.DevicePlatform
import com.kshare.app.protocol.FileEntryManifest
import com.kshare.app.protocol.IdentityRotatePayload
import com.kshare.app.protocol.KShareJson
import com.kshare.app.protocol.KShareProtocolConstants
import com.kshare.app.protocol.KeyAgreementScheme
import com.kshare.app.protocol.PairChallengePayload
import com.kshare.app.protocol.PairConfirmPayload
import com.kshare.app.protocol.PairRequestPayload
import com.kshare.app.protocol.ProtocolCanonicalizer
import com.kshare.app.protocol.ProtocolEnvelope
import com.kshare.app.protocol.ReplayProtectionWindow
import com.kshare.app.protocol.TcpEndpointInfo
import com.kshare.app.protocol.TransferAcceptPayload
import com.kshare.app.protocol.TransferAckPayload
import com.kshare.app.protocol.TransferChunkPayload
import com.kshare.app.protocol.TransferCompletePayload
import com.kshare.app.protocol.TransferOfferPayload
import com.kshare.app.protocol.TransferRejectPayload
import com.kshare.app.protocol.TransferResumeRequestPayload
import com.kshare.app.protocol.TransferResumeResponsePayload
import com.kshare.app.protocol.TransferVerifiedPayload
import com.kshare.app.protocol.TransportType
import com.kshare.app.protocol.TrustRevokePayload
import com.kshare.app.protocol.VisibilityMode
import com.kshare.app.security.CryptoIdentityManager
import com.kshare.app.security.HkdfSha256
import com.kshare.app.storage.SharedStoragePublisher
import com.kshare.app.storage.SharedStorageRules
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.decodeFromJsonElement
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.RandomAccessFile
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.SecretKey

data class ChunkStreamProgress(
    val bytesTransferred: Long,
    val totalBytes: Long,
    val measuredBytesPerSec: Double,
    val chunkIndex: Int,
    val totalChunks: Int
)

data class PendingIncomingOffer(
    val senderDeviceId: String,
    val senderName: String,
    val isTrusted: Boolean,
    val offer: TransferOfferPayload
)

data class PendingPairingPrompt(
    val peer: DeviceIdentityDescriptor,
    val sasCode: String
)

data class AndroidTransferProgress(
    val transferId: String,
    val peerName: String,
    val direction: String,
    val bytesTransferred: Long,
    val totalBytes: Long,
    val state: String,
    val verifiedSha256: String? = null
)

@Serializable
data class AndroidTrustedDevice(
    val deviceId: String,
    val deviceName: String,
    val fingerprint: String,
    val publicKeySpki: String,
    val ecdhPublicKeySpki: String,
    val autoAccept: Boolean = false,
    val revoked: Boolean = false
)

data class SelectedUploadItem(
    val uri: Uri,
    val name: String,
    val relativePath: String,
    val size: Long,
    val mimeType: String
)

/**
 * Full-featured Android Transfer & Protocol Coordinator (v1.1.0):
 * - Signed ProtocolEnvelope dispatch over WebSocket coordinator OR offline Local TCP ([uint32BE][json])
 * - Pinned ECDSA coordinator verification from `coordinator:welcome`
 * - HKDF-SHA256 E2EE deriving independent AES-256-GCM + HMAC-SHA256 keys (ecdh-raw-v1 fallback)
 * - Persistent Room DB transfer manifests & missing-chunk-only recovery after restart
 * - Strict 6-step `transfer:verified` completion acknowledgement across ALL files (1 retry on failure)
 * - `identity:rotate` and `trust:revoke` lifecycle management
 * - Native E2EE ClipboardSyncCoordinator (text/link/image/png + sensitivity blocking + TTL history)
 */
class AdaptiveTransferEngine(private val context: Context) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    val crypto = CryptoIdentityManager(context)
    private val db = KShareDatabase.getInstance(context)
    private val recoveryDao = db.transferRecoveryDao()
    val storagePublisher = SharedStoragePublisher(context)
    val clipboard = ClipboardSyncCoordinator(context, crypto, db.clipboardHistoryDao())

    private val replayWindow = ReplayProtectionWindow()
    private val seqCounter = AtomicLong(System.currentTimeMillis() * 100)
    private val nonceCounter = AtomicInteger(1)
    private val httpClient = OkHttpClient()

    private val _peers = MutableStateFlow<Map<String, DeviceIdentityDescriptor>>(emptyMap())
    val peers: StateFlow<Map<String, DeviceIdentityDescriptor>> = _peers

    private val _trustedDevices = MutableStateFlow<List<AndroidTrustedDevice>>(emptyList())
    val trustedDevices: StateFlow<List<AndroidTrustedDevice>> = _trustedDevices

    private val _pendingOffer = MutableStateFlow<PendingIncomingOffer?>(null)
    val pendingOffer: StateFlow<PendingIncomingOffer?> = _pendingOffer

    private val _pendingPairing = MutableStateFlow<PendingPairingPrompt?>(null)
    val pendingPairing: StateFlow<PendingPairingPrompt?> = _pendingPairing

    private val _transfers = MutableStateFlow<Map<String, AndroidTransferProgress>>(emptyMap())
    val transfers: StateFlow<Map<String, AndroidTransferProgress>> = _transfers

    private val _interruptedTransfers = MutableStateFlow<List<RestoredTransferRecord>>(emptyList())
    val interruptedTransfers: StateFlow<List<RestoredTransferRecord>> = _interruptedTransfers

    private val _statusMessage = MutableStateFlow<String?>(null)
    val statusMessage: StateFlow<String?> = _statusMessage

    private val _destinationLabel = MutableStateFlow(storagePublisher.getDestinationDisplayLabel())
    val destinationLabel: StateFlow<String> = _destinationLabel

    private val lastFgNotifyMs = AtomicLong(0L)
    private val lastDbPersistChunk = ConcurrentHashMap<String, Int>()

    val clipboardHistory: StateFlow<List<ClipboardHistoryEntity>> = clipboard.history

    private val trustedMap = ConcurrentHashMap<String, AndroidTrustedDevice>()
    private val pendingNonces = ConcurrentHashMap<String, String>()
    private val pendingIncomingOffers = ConcurrentHashMap<String, PendingIncomingOffer>()
    private val incomingTrackers = ConcurrentHashMap<String, IncomingFileState>()
    private val outgoingSources = ConcurrentHashMap<String, Pair<SelectedUploadItem, FileEntryManifest>>()
    private val outgoingOffers = ConcurrentHashMap<String, TransferOfferPayload>()
    private val outgoingVerifiedFiles = ConcurrentHashMap<String, MutableMap<String, Boolean>>()
    private val outgoingRetryCounts = ConcurrentHashMap<String, Int>()
    private val outgoingTargets = ConcurrentHashMap<String, String>()
    private val outgoingSessionKeys = ConcurrentHashMap<String, SessionKeyBundle>()
    private val ackWaiters = ConcurrentHashMap<String, CompletableDeferred<TransferAckPayload>>()
    private val tcpSockets = ConcurrentHashMap<String, Socket>()

    private var pinnedCoordinatorSpki: String? = null
    private var pinnedCoordinatorFingerprint: String? = null
    private var localTcpPort: Int = 0
    private var localLanIp: String? = null

    private var webSocket: WebSocket? = null
    private var localTcpServer: ServerSocket? = null
    private var acceptanceMode: AcceptanceMode = AcceptanceMode.`always-ask`
    private var currentRoomId: String = "kshare-local-mesh"
    private var currentDeviceName: String = "${Build.MANUFACTURER} ${Build.MODEL}"

    private data class SessionKeyBundle(
        val keyScheme: KeyAgreementScheme,
        val encKey: SecretKey,
        val authKey: ByteArray?,
        val sessionId: String,
        val saltBase64: String?
    )

    private data class IncomingFileState(
        val transferId: String,
        val fileId: String,
        val senderDeviceId: String,
        val name: String,
        val relativePath: String,
        val mimeType: String,
        val partFile: File,
        val expectedSize: Long,
        val expectedSha256: String,
        val chunkSize: Int,
        val totalChunks: Int,
        val encrypted: Boolean,
        val keyBundle: SessionKeyBundle?,
        val receivedChunks: MutableSet<Int> = ConcurrentHashMap.newKeySet(),
        val chunkHashes: MutableMap<Int, String> = ConcurrentHashMap()
    )

    fun setCustomSafDestination(treeUri: Uri) {
        storagePublisher.saveCustomSafDestination(treeUri)
        _destinationLabel.value = storagePublisher.getDestinationDisplayLabel()
        _statusMessage.value = "Destination updated: ${_destinationLabel.value}"
    }

    fun resetDestinationToDefaultDownloads() {
        storagePublisher.clearCustomSafDestination()
        _destinationLabel.value = storagePublisher.getDestinationDisplayLabel()
        _statusMessage.value = "Destination reset to ${_destinationLabel.value}"
    }

    init {
        loadTrustedDevices()
        scope.launch {
            clipboard.refreshHistory()
            val restored = TransferRecoveryCodec.restoreInterruptedTransfers(recoveryDao)
            _interruptedTransfers.value = restored
            for (rec in restored) {
                val receivedBytes = rec.files.sumOf { f ->
                    val verifiedCount = rec.verifiedChunksByFile[f.fileId]?.size ?: 0
                    minOf(f.expectedSize, verifiedCount.toLong() * f.chunkSize.toLong())
                }
                updateProgress(
                    transferId = rec.manifest.transferId,
                    peerName = rec.manifest.peerName,
                    direction = rec.manifest.direction,
                    bytesTransferred = receivedBytes,
                    totalBytes = rec.manifest.totalBytes,
                    state = when {
                        !rec.valid -> "failed"
                        rec.manifest.publishState == "publish-failed" -> "publish-failed"
                        else -> "interrupted"
                    }
                )
            }
        }
    }

    fun setLocalLanIp(ip: String?) {
        localLanIp = ip
    }

    fun getLocalDescriptor(): DeviceIdentityDescriptor {
        val signPub = crypto.ensureSigningKeyPair()
        val ecdhPub = crypto.ensureEcdhKeyPair()
        val fp = crypto.getFingerprintHex()
        val tcpEp = if (!localLanIp.isNullOrBlank() && localTcpPort > 0) {
            TcpEndpointInfo(localLanIp!!, localTcpPort)
        } else null
        return DeviceIdentityDescriptor(
            deviceId = crypto.getDeviceId(),
            deviceName = currentDeviceName,
            platform = DevicePlatform.android,
            osVersion = "Android ${Build.VERSION.RELEASE}",
            protocolVersion = KShareProtocolConstants.PROTOCOL_VERSION,
            minProtocolVersion = KShareProtocolConstants.MIN_SUPPORTED_VERSION,
            publicKeySpki = signPub,
            ecdhPublicKeySpki = ecdhPub,
            fingerprint = fp,
            capabilities = listOf(
                "file-transfer",
                "folder-transfer",
                "chunk-resume",
                "e2ee-aes-gcm",
                "hkdf-sha256",
                "local-tcp",
                "udp-lan-discovery",
                "wifi-p2p-direct",
                "clipboard-sync",
                "gesture-mediapipe"
            ),
            transports = listOf(
                TransportType.`local-wifi-tcp`,
                TransportType.`wifi-p2p-direct`,
                TransportType.`websocket-relay`
            ),
            visibility = VisibilityMode.everyone,
            roomId = currentRoomId,
            lastSeenAt = System.currentTimeMillis(),
            keyEpoch = crypto.getKeyEpoch(),
            tcpEndpoint = tcpEp
        )
    }

    fun registerDiscoveredPeer(descriptor: DeviceIdentityDescriptor) {
        if (descriptor.deviceId == crypto.getDeviceId()) return
        if (!crypto.verifyDescriptorIdentity(descriptor)) return
        val existing = _peers.value[descriptor.deviceId]
        val merged = if (existing != null) {
            descriptor.copy(tcpEndpoint = descriptor.tcpEndpoint ?: existing.tcpEndpoint)
        } else {
            descriptor
        }
        _peers.value = _peers.value + (descriptor.deviceId to merged)
    }

    fun startLocalTcpServer(): Int {
        localTcpServer?.takeIf { !it.isClosed }?.let { return it.localPort }
        val server = ServerSocket(0)
        localTcpServer = server
        localTcpPort = server.localPort
        scope.launch {
            while (!server.isClosed) {
                val sock = runCatching { server.accept() }.getOrNull() ?: break
                handleTcpClientLoop(sock)
            }
        }
        return server.localPort
    }

    fun connectCoordinator(wsUrl: String, roomId: String = currentRoomId, deviceName: String = currentDeviceName) {
        currentRoomId = roomId
        currentDeviceName = deviceName
        pinnedCoordinatorSpki = null
        pinnedCoordinatorFingerprint = null
        webSocket?.close(1000, "Reconnect")
        val req = Request.Builder().url(wsUrl).build()
        webSocket = httpClient.newWebSocket(req, object : WebSocketListener() {
            override fun onOpen(ws: WebSocket, response: Response) {
                sendEnvelope("device:register", getLocalDescriptor(), null)
                _statusMessage.value = "Connected to coordinator in room $currentRoomId"
            }

            override fun onMessage(ws: WebSocket, text: String) {
                scope.launch { handleRawEnvelope(text, null) }
            }

            override fun onFailure(ws: WebSocket, t: Throwable, response: Response?) {
                _statusMessage.value = "Coordinator link offline: ${t.message}"
            }
        })
    }

    private fun handleTcpClientLoop(sock: Socket) {
        scope.launch {
            runCatching {
                val input = DataInputStream(sock.getInputStream())
                while (!sock.isClosed) {
                    val len = input.readInt()
                    if (len <= 0 || len > 8 * 1024 * 1024) break
                    val bytes = ByteArray(len)
                    input.readFully(bytes)
                    handleRawEnvelope(String(bytes, Charsets.UTF_8), sock)
                }
            }
        }
    }

    fun connectTcpEndpoint(endpoint: DiscoveredEndpoint) {
        val host = endpoint.hostAddress ?: return
        val port = endpoint.port ?: return
        scope.launch {
            runCatching {
                val sock = Socket(host, port)
                tcpSockets[endpoint.id] = sock
                endpoint.descriptor?.let { registerDiscoveredPeer(it) }
                handleTcpClientLoop(sock)
                sendEnvelope("device:register", getLocalDescriptor(), endpoint.id)
                _statusMessage.value = "Connected via Local TCP to ${endpoint.name}"
            }.onFailure {
                _statusMessage.value = "TCP connect failed: ${it.message}"
            }
        }
    }

    fun collectUrisForSend(uris: List<Uri>, folderTreeUri: Uri? = null): List<SelectedUploadItem> {
        val items = mutableListOf<SelectedUploadItem>()
        for (uri in uris) {
            queryUriItem(uri)?.let { items += it }
        }
        if (folderTreeUri != null) {
            val rootDoc = DocumentFile.fromTreeUri(context, folderTreeUri)
            if (rootDoc != null && rootDoc.isDirectory) {
                val baseName = rootDoc.name ?: "folder"
                walkDocumentTree(rootDoc, baseName, items)
            }
        }
        return items
    }

    private fun walkDocumentTree(dir: DocumentFile, prefix: String, out: MutableList<SelectedUploadItem>) {
        for (child in dir.listFiles()) {
            val childName = child.name ?: continue
            val rel = "$prefix/$childName"
            if (child.isDirectory) {
                walkDocumentTree(child, rel, out)
            } else if (child.isFile) {
                out += SelectedUploadItem(
                    uri = child.uri,
                    name = childName,
                    relativePath = ProtocolCanonicalizer.sanitizeRelativePath(rel),
                    size = child.length(),
                    mimeType = child.type ?: "application/octet-stream"
                )
            }
        }
    }

    private fun queryUriItem(uri: Uri): SelectedUploadItem? {
        var displayName = "kshare-file"
        var size = 0L
        context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (nameIdx >= 0) displayName = cursor.getString(nameIdx) ?: displayName
                if (sizeIdx >= 0) size = cursor.getLong(sizeIdx)
            }
        }
        val mime = context.contentResolver.getType(uri) ?: "application/octet-stream"
        return SelectedUploadItem(
            uri = uri,
            name = displayName,
            relativePath = ProtocolCanonicalizer.sanitizeRelativePath(displayName),
            size = size,
            mimeType = mime
        )
    }

    private fun deriveKeyBundle(
        scheme: KeyAgreementScheme,
        remoteEcdhSpki: String,
        remoteDeviceId: String,
        sessionId: String,
        saltBase64: String?
    ): SessionKeyBundle {
        return if (scheme == KeyAgreementScheme.`ecdh-hkdf-sha256-v1` && !saltBase64.isNullOrBlank()) {
            val rawSecret = crypto.deriveEcdhSharedSecretBytes(remoteEcdhSpki)
            val salt = Base64.getDecoder().decode(saltBase64)
            val (encKey, authKey) = crypto.deriveHkdfSessionKeys(
                rawSecret,
                salt,
                sessionId,
                crypto.getDeviceId(),
                remoteDeviceId
            )
            SessionKeyBundle(scheme, encKey, authKey, sessionId, saltBase64)
        } else {
            val encKey = crypto.deriveSharedAesKey(remoteEcdhSpki)
            SessionKeyBundle(KeyAgreementScheme.`ecdh-raw-v1`, encKey, null, sessionId, null)
        }
    }

    fun sendItems(targetDeviceId: String, items: List<SelectedUploadItem>, encryptE2EE: Boolean = true, byGesture: Boolean = false) {
        if (items.isEmpty()) return
        scope.launch {
            val transferId = UUID.randomUUID().toString()
            val sessionId = UUID.randomUUID().toString()
            val saltB64 = Base64.getEncoder().encodeToString(ByteArray(16).also { SecureRandom().nextBytes(it) })
            val chunkSize = KShareProtocolConstants.DEFAULT_CHUNK_SIZE_BYTES
            val peer = _peers.value[targetDeviceId]
            val keyScheme = ProtocolCanonicalizer.selectKeyAgreementScheme(peer?.protocolVersion, peer?.capabilities)
            val now = System.currentTimeMillis()

            val manifests = items.map { item ->
                val fileId = UUID.randomUUID().toString()
                val manifest = FileEntryManifest(
                    fileId = fileId,
                    name = item.name,
                    relativePath = item.relativePath,
                    size = item.size,
                    mimeType = item.mimeType,
                    sha256 = "streaming",
                    chunkSize = chunkSize,
                    totalChunks = maxOf(1, ((item.size + chunkSize - 1) / chunkSize).toInt()),
                    lastModified = now
                )
                outgoingSources["$transferId:$fileId"] = item to manifest
                manifest
            }
            val totalBytes = manifests.sumOf { it.size }
            val tcpEp = if (!localLanIp.isNullOrBlank() && localTcpPort > 0) TcpEndpointInfo(localLanIp!!, localTcpPort) else null
            val offer = TransferOfferPayload(
                transferId = transferId,
                senderName = currentDeviceName,
                senderFingerprint = crypto.getFingerprintHex(),
                files = manifests,
                totalBytes = totalBytes,
                isFolderBundle = manifests.any { it.relativePath.contains("/") },
                encryptedWithSessionKey = encryptE2EE,
                initiatedByGesture = byGesture,
                expiresAt = now + 600_000L,
                sessionId = sessionId,
                sessionSaltBase64 = saltB64,
                keyScheme = keyScheme,
                keyVersion = crypto.getKeyEpoch(),
                senderTcpEndpoint = tcpEp
            )
            outgoingOffers[transferId] = offer
            outgoingTargets[transferId] = targetDeviceId
            outgoingVerifiedFiles[transferId] = ConcurrentHashMap()
            outgoingRetryCounts[transferId] = 0

            val peerName = peer?.deviceName ?: targetDeviceId
            recoveryDao.upsertManifest(
                TransferManifestEntity(
                    transferId = transferId,
                    direction = "send",
                    peerDeviceId = targetDeviceId,
                    peerName = peerName,
                    senderFingerprint = crypto.getFingerprintHex(),
                    encrypted = encryptE2EE,
                    keyScheme = keyScheme.name,
                    sessionId = sessionId,
                    sessionSaltBase64 = saltB64,
                    totalBytes = totalBytes,
                    state = "awaiting-acceptance",
                    createdAt = now,
                    updatedAt = now
                )
            )
            for (m in manifests) {
                recoveryDao.upsertFile(
                    TransferFileEntity(
                        transferId = transferId,
                        fileId = m.fileId,
                        name = m.name,
                        relativePath = m.relativePath,
                        expectedSize = m.size,
                        expectedSha256 = m.sha256,
                        mimeType = m.mimeType,
                        chunkSize = m.chunkSize,
                        totalChunks = m.totalChunks,
                        receivedChunksJson = "[]",
                        chunkHashesJson = "{}",
                        partFilePath = "",
                        state = "pending",
                        updatedAt = now
                    )
                )
            }

            updateProgress(transferId, peerName, "send", 0L, totalBytes, "awaiting-acceptance")
            sendEnvelope("transfer:offer", offer, targetDeviceId)
        }
    }

    fun resumeInterruptedTransfer(transferId: String) {
        scope.launch {
            val rec = _interruptedTransfers.value.firstOrNull { it.manifest.transferId == transferId } ?: return@launch
            if (!rec.valid) {
                _statusMessage.value = "Cannot resume corrupted metadata: ${rec.rejectionReason}"
                return@launch
            }
            if (rec.manifest.direction == "receive") {
                for (f in rec.files) {
                    val missing = rec.missingChunksByFile[f.fileId] ?: emptyList()
                    val verified = rec.verifiedChunksByFile[f.fileId] ?: emptySet()
                    if (missing.isEmpty()) continue
                    sendEnvelope(
                        "transfer:resume-request",
                        TransferResumeRequestPayload(
                            transferId = transferId,
                            fileId = f.fileId,
                            receivedChunkIndices = verified.sorted()
                        ),
                        rec.manifest.peerDeviceId
                    )
                }
                _statusMessage.value = "Requested missing chunks for interrupted transfer"
            }
        }
    }

    /**
     * Retries publishing already-received, SHA-256-verified files from durable filesDir storage
     * into the active public destination (Downloads/K-SHARE or persisted SAF folder) WITHOUT
     * re-downloading a single chunk over the network.
     */
    fun retryPublishTransfer(transferId: String) {
        scope.launch {
            val rec = _interruptedTransfers.value.firstOrNull { it.manifest.transferId == transferId }
                ?: run {
                    val m = recoveryDao.getManifest(transferId) ?: return@launch
                    val files = recoveryDao.getFilesForTransfer(transferId)
                    RestoredTransferRecord(m, files, emptyMap(), emptyMap(), files.isNotEmpty())
                }
            if (rec.manifest.direction != "receive") return@launch

            var allPublished = true
            for (f in rec.files) {
                if (f.state == "completed" && !f.publishedUri.isNullOrBlank()) continue
                val partFile = File(f.partFilePath)
                if (!partFile.exists() || partFile.length() != f.expectedSize) {
                    allPublished = false
                    recoveryDao.markFilePublishFailed(transferId, f.fileId, "Durable temporary file missing or incomplete")
                    continue
                }
                val digest = MessageDigest.getInstance("SHA-256")
                partFile.inputStream().use { input ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        digest.update(buf, 0, n)
                    }
                }
                val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
                if (f.expectedSha256 != "streaming" && !actualSha.equals(f.expectedSha256, ignoreCase = true)) {
                    allPublished = false
                    recoveryDao.markFilePublishFailed(transferId, f.fileId, "SHA-256 verification failed before retry publish")
                    continue
                }

                updateProgress(transferId, rec.manifest.peerName, "receive", f.expectedSize, rec.manifest.totalBytes, "publishing")
                val res = storagePublisher.publishVerifiedFile(
                    verifiedTempFile = partFile,
                    relativePath = f.relativePath,
                    mimeType = f.mimeType,
                    expectedSize = f.expectedSize,
                    expectedSha256Hex = actualSha
                )
                res.onSuccess { published ->
                    runCatching { partFile.delete() }
                    runCatching { partFile.parentFile?.takeIf { it.list()?.isEmpty() == true }?.delete() }
                    recoveryDao.markFilePublished(transferId, f.fileId, published.uri, published.displayName)
                }.onFailure { err ->
                    allPublished = false
                    recoveryDao.markFilePublishFailed(transferId, f.fileId, err.message ?: "Retry publish failed")
                    _statusMessage.value = "Retry save failed: ${err.message}"
                }
            }

            if (allPublished) {
                recoveryDao.updateManifestPublishState(transferId, "completed", "published")
                _interruptedTransfers.value = _interruptedTransfers.value.filterNot { it.manifest.transferId == transferId }
                updateProgress(transferId, rec.manifest.peerName, "receive", rec.manifest.totalBytes, rec.manifest.totalBytes, "completed")
                _statusMessage.value = "Saved to ${storagePublisher.getDestinationDisplayLabel()}"
            } else {
                recoveryDao.updateManifestPublishState(transferId, "publish-failed", "publish-failed")
                updateProgress(transferId, rec.manifest.peerName, "receive", rec.manifest.totalBytes, rec.manifest.totalBytes, "publish-failed")
            }
        }
    }

    fun sendClipboardItem(
        targetDeviceId: String,
        contentType: String,
        text: String?,
        imageBase64: String? = null,
        allowSensitive: Boolean = false
    ) {
        scope.launch {
            val trusted = trustedMap[targetDeviceId]?.takeIf { !it.revoked }
            if (trusted == null) {
                _statusMessage.value = "Clipboard sync requires a trusted paired device"
                return@launch
            }
            val peer = _peers.value[targetDeviceId]
            val scheme = ProtocolCanonicalizer.selectKeyAgreementScheme(peer?.protocolVersion, peer?.capabilities)
            val result = clipboard.buildOutgoingPayload(
                senderDeviceId = crypto.getDeviceId(),
                targetDeviceId = targetDeviceId,
                remoteEcdhSpki = trusted.ecdhPublicKeySpki,
                contentType = contentType,
                text = text,
                imageBase64 = imageBase64,
                keyScheme = scheme,
                allowSensitive = allowSensitive
            )
            result.onSuccess { payload ->
                sendEnvelope("clipboard:sync", payload, targetDeviceId)
                _statusMessage.value = "Clipboard sent securely to ${trusted.deviceName}"
            }.onFailure { err ->
                _statusMessage.value = err.message ?: "Clipboard send failed"
            }
        }
    }

    fun rotateIdentity() {
        scope.launch {
            val previousFp = crypto.rotateIdentityKeys()
            val newDesc = getLocalDescriptor()
            val payload = IdentityRotatePayload(
                descriptor = newDesc,
                previousFingerprint = previousFp,
                rotatedAt = System.currentTimeMillis()
            )
            sendEnvelope("identity:rotate", payload, null)
            _statusMessage.value = "Identity rotated (epoch ${newDesc.keyEpoch ?: 1})"
        }
    }

    fun revokeTrustedDevice(deviceId: String, reason: String = "Revoked by user") {
        scope.launch {
            val existing = trustedMap[deviceId] ?: return@launch
            val revoked = existing.copy(revoked = true, autoAccept = false)
            trustedMap[deviceId] = revoked
            saveTrustedDevices()
            sendEnvelope(
                "trust:revoke",
                TrustRevokePayload(
                    deviceId = crypto.getDeviceId(),
                    fingerprint = crypto.getFingerprintHex(),
                    reason = reason,
                    revokedAt = System.currentTimeMillis()
                ),
                deviceId
            )
            _statusMessage.value = "Revoked trust for ${existing.deviceName}"
        }
    }

    fun initiatePairing(peer: DeviceIdentityDescriptor) {
        val nonce = Base64.getEncoder().encodeToString(UUID.randomUUID().toString().toByteArray())
        pendingNonces[peer.deviceId] = nonce
        scope.launch {
            sendEnvelope("pair:request", PairRequestPayload(getLocalDescriptor(), nonce), peer.deviceId)
        }
    }

    fun confirmPairing(peer: DeviceIdentityDescriptor, matched: Boolean) {
        _pendingPairing.value = null
        scope.launch {
            if (!matched) {
                sendEnvelope("pair:reject", mapOf("deviceId" to crypto.getDeviceId()), peer.deviceId)
                return@launch
            }
            val rec = AndroidTrustedDevice(
                deviceId = peer.deviceId,
                deviceName = peer.deviceName,
                fingerprint = peer.fingerprint,
                publicKeySpki = peer.publicKeySpki,
                ecdhPublicKeySpki = peer.ecdhPublicKeySpki,
                autoAccept = false
            )
            trustedMap[peer.deviceId] = rec
            saveTrustedDevices()
            sendEnvelope(
                "pair:confirm",
                PairConfirmPayload(
                    deviceId = crypto.getDeviceId(),
                    fingerprint = crypto.getFingerprintHex(),
                    sasVerified = true,
                    sessionExpiresAt = System.currentTimeMillis() + 30L * 24 * 60 * 60 * 1000
                ),
                peer.deviceId
            )
        }
    }

    fun respondToIncomingOffer(transferId: String, accept: Boolean) {
        val req = pendingIncomingOffers.remove(transferId) ?: return
        if (_pendingOffer.value?.offer?.transferId == transferId) {
            _pendingOffer.value = null
        }
        scope.launch {
            if (!accept) {
                sendEnvelope("transfer:reject", TransferRejectPayload(transferId, "Declined by user"), req.senderDeviceId)
                return@launch
            }
            val peer = _peers.value[req.senderDeviceId]
            val trusted = trustedMap[req.senderDeviceId]?.takeIf { !it.revoked }
            val ecdhSpki = trusted?.ecdhPublicKeySpki ?: peer?.ecdhPublicKeySpki ?: ""
            val negotiatedScheme = req.offer.keyScheme
                ?: ProtocolCanonicalizer.selectKeyAgreementScheme(peer?.protocolVersion, peer?.capabilities)
            val sessionId = req.offer.sessionId ?: transferId

            val keyBundle = if (req.offer.encryptedWithSessionKey) {
                if (ecdhSpki.isBlank()) {
                    sendEnvelope("transfer:reject", TransferRejectPayload(transferId, "Missing ECDH key"), req.senderDeviceId)
                    return@launch
                }
                deriveKeyBundle(negotiatedScheme, ecdhSpki, req.senderDeviceId, sessionId, req.offer.sessionSaltBase64)
            } else null

            val availableForTemp = storagePublisher.getAvailableBytesForTempStorage()
            if (!SharedStorageRules.hasSufficientSpace(availableForTemp, req.offer.totalBytes)) {
                sendEnvelope(
                    "transfer:reject",
                    TransferRejectPayload(transferId, "Insufficient storage space on recipient device"),
                    req.senderDeviceId
                )
                _statusMessage.value = "Declined transfer: insufficient storage space"
                return@launch
            }

            val resumeMap = mutableMapOf<String, List<Int>>()
            // Durable app storage (filesDir), NEVER cacheDir, so OS cleanup cannot erase resumable progress.
            val tempDir = File(context.filesDir, "kshare_pending_parts/$transferId").apply { mkdirs() }
            val now = System.currentTimeMillis()

            recoveryDao.upsertManifest(
                TransferManifestEntity(
                    transferId = transferId,
                    direction = "receive",
                    peerDeviceId = req.senderDeviceId,
                    peerName = req.senderName,
                    senderFingerprint = req.offer.senderFingerprint,
                    encrypted = req.offer.encryptedWithSessionKey,
                    keyScheme = negotiatedScheme.name,
                    sessionId = sessionId,
                    sessionSaltBase64 = req.offer.sessionSaltBase64,
                    totalBytes = req.offer.totalBytes,
                    state = "transferring",
                    createdAt = now,
                    updatedAt = now,
                    destinationUri = storagePublisher.getCustomSafTreeUri()?.toString(),
                    destinationLabel = storagePublisher.getDestinationDisplayLabel(),
                    publishState = "pending"
                )
            )

            for (f in req.offer.files) {
                val safeRel = ProtocolCanonicalizer.sanitizeRelativePath(f.relativePath.ifBlank { f.name })
                val partFile = File(tempDir, "${f.fileId}.kshare.part")
                val state = IncomingFileState(
                    transferId = transferId,
                    fileId = f.fileId,
                    senderDeviceId = req.senderDeviceId,
                    name = f.name,
                    relativePath = safeRel,
                    mimeType = f.mimeType,
                    partFile = partFile,
                    expectedSize = f.size,
                    expectedSha256 = f.sha256,
                    chunkSize = f.chunkSize,
                    totalChunks = f.totalChunks,
                    encrypted = req.offer.encryptedWithSessionKey,
                    keyBundle = keyBundle
                )
                incomingTrackers["$transferId:${f.fileId}"] = state
                recoveryDao.upsertFile(
                    TransferFileEntity(
                        transferId = transferId,
                        fileId = f.fileId,
                        name = f.name,
                        relativePath = safeRel,
                        expectedSize = f.size,
                        expectedSha256 = f.sha256,
                        mimeType = f.mimeType,
                        chunkSize = f.chunkSize,
                        totalChunks = f.totalChunks,
                        receivedChunksJson = "[]",
                        chunkHashesJson = "{}",
                        partFilePath = partFile.absolutePath,
                        state = "transferring",
                        updatedAt = now,
                        tempStorageKind = "files"
                    )
                )
            }

            updateProgress(transferId, req.senderName, "receive", 0L, req.offer.totalBytes, "transferring")
            sendEnvelope(
                "transfer:accept",
                TransferAcceptPayload(
                    transferId = transferId,
                    accepted = true,
                    conflictPolicy = "rename",
                    preferredTransport = if (tcpSockets.containsKey(req.senderDeviceId)) TransportType.`local-wifi-tcp` else TransportType.`websocket-relay`,
                    resumeFromChunks = resumeMap,
                    selectedKeyScheme = negotiatedScheme
                ),
                req.senderDeviceId
            )
        }
    }

    private suspend fun handleRawEnvelope(raw: String, sourceTcpSock: Socket?) {
        val env = runCatching {
            KShareJson.decodeFromString<ProtocolEnvelope<JsonElement>>(raw)
        }.getOrNull() ?: return

        if (sourceTcpSock != null && env.senderDeviceId.isNotBlank()) {
            tcpSockets[env.senderDeviceId] = sourceTcpSock
        }

        val isServerMsg = env.senderDeviceId == "kshare-relay-coordinator" || env.senderDeviceId == "kshare-lan-coordinator"
        if (isServerMsg) {
            if (env.type == "coordinator:welcome") {
                val welcome = runCatching { KShareJson.decodeFromJsonElement<CoordinatorWelcomePayload>(env.payload) }.getOrNull() ?: return
                val actualFp = MessageDigest.getInstance("SHA-256")
                    .digest(Base64.getDecoder().decode(welcome.publicKeySpki))
                    .joinToString("") { "%02x".format(it) }
                if (!actualFp.equals(welcome.fingerprint, ignoreCase = true)) return
                val sig = env.signature ?: return
                if (!crypto.verifyPayload(welcome.publicKeySpki, ProtocolCanonicalizer.buildCanonicalSigningBytes(env), sig)) return
                pinnedCoordinatorSpki = welcome.publicKeySpki
                pinnedCoordinatorFingerprint = actualFp
                return
            }
            val pinned = pinnedCoordinatorSpki
            if (pinned != null) {
                val sig = env.signature ?: return
                if (!crypto.verifyPayload(pinned, ProtocolCanonicalizer.buildCanonicalSigningBytes(env), sig)) return
            }
        } else {
            val (ok, _) = replayWindow.validate(env.senderDeviceId, env.seq, env.timestamp)
            if (!ok) return

            val signingKeySpki = when (env.type) {
                "device:register" -> {
                    val desc = KShareJson.decodeFromJsonElement<DeviceIdentityDescriptor>(env.payload)
                    if (desc.deviceId != env.senderDeviceId || !crypto.verifyDescriptorIdentity(desc)) return
                    desc.publicKeySpki
                }
                "identity:rotate" -> {
                    val rot = KShareJson.decodeFromJsonElement<IdentityRotatePayload>(env.payload)
                    if (!crypto.verifyDescriptorIdentity(rot.descriptor)) return
                    val knownFp = trustedMap[env.senderDeviceId]?.fingerprint ?: _peers.value[env.senderDeviceId]?.fingerprint
                    if (knownFp != null && !knownFp.equals(rot.previousFingerprint, ignoreCase = true)) return
                    rot.descriptor.publicKeySpki
                }
                "pair:request" -> {
                    val req = KShareJson.decodeFromJsonElement<PairRequestPayload>(env.payload)
                    if (req.requester.deviceId != env.senderDeviceId || !crypto.verifyDescriptorIdentity(req.requester)) return
                    req.requester.publicKeySpki
                }
                "pair:challenge" -> {
                    val ch = KShareJson.decodeFromJsonElement<PairChallengePayload>(env.payload)
                    if (ch.responder.deviceId != env.senderDeviceId || !crypto.verifyDescriptorIdentity(ch.responder)) return
                    ch.responder.publicKeySpki
                }
                else -> {
                    val pinned = trustedMap[env.senderDeviceId]?.takeIf { !it.revoked }?.publicKeySpki
                    pinned ?: _peers.value[env.senderDeviceId]?.takeIf { crypto.verifyDescriptorIdentity(it) }?.publicKeySpki ?: return
                }
            }

            val canonicalBytes = ProtocolCanonicalizer.buildCanonicalSigningBytes(env)
            val sig = env.signature ?: return
            if (!crypto.verifyPayload(signingKeySpki, canonicalBytes, sig)) return
        }

        runCatching {
            when (env.type) {
                "device:register" -> {
                    val desc = KShareJson.decodeFromJsonElement<DeviceIdentityDescriptor>(env.payload)
                    registerDiscoveredPeer(desc)
                    sendEnvelope("device:list", DeviceListPayload(listOf(getLocalDescriptor())), desc.deviceId)
                }
                "device:list" -> {
                    val payload = KShareJson.decodeFromJsonElement<DeviceListPayload>(env.payload)
                    val validPeers = payload.devices.filter { it.deviceId != crypto.getDeviceId() && crypto.verifyDescriptorIdentity(it) }
                    _peers.value = validPeers.associateBy { it.deviceId }
                }
                "device:departed" -> {
                    val left = KShareJson.decodeFromJsonElement<DeviceDepartedPayload>(env.payload)
                    _peers.value = _peers.value - left.deviceId
                }
                "identity:rotate" -> {
                    val rot = KShareJson.decodeFromJsonElement<IdentityRotatePayload>(env.payload)
                    _peers.value = _peers.value + (rot.descriptor.deviceId to rot.descriptor)
                    trustedMap[env.senderDeviceId]?.let { existing ->
                        trustedMap[env.senderDeviceId] = existing.copy(
                            deviceId = rot.descriptor.deviceId,
                            deviceName = rot.descriptor.deviceName,
                            fingerprint = rot.descriptor.fingerprint,
                            publicKeySpki = rot.descriptor.publicKeySpki,
                            ecdhPublicKeySpki = rot.descriptor.ecdhPublicKeySpki
                        )
                        saveTrustedDevices()
                    }
                }
                "trust:revoke" -> {
                    trustedMap[env.senderDeviceId]?.let { existing ->
                        trustedMap[env.senderDeviceId] = existing.copy(revoked = true, autoAccept = false)
                        saveTrustedDevices()
                    }
                }
                "pair:request" -> {
                    val req = KShareJson.decodeFromJsonElement<PairRequestPayload>(env.payload)
                    _peers.value = _peers.value + (req.requester.deviceId to req.requester)
                    val localNonce = Base64.getEncoder().encodeToString(UUID.randomUUID().toString().toByteArray())
                    val sas = crypto.deriveSasCode(crypto.getFingerprintHex(), req.requester.fingerprint, req.nonce, localNonce)
                    sendEnvelope("pair:challenge", PairChallengePayload(getLocalDescriptor(), localNonce, sas), req.requester.deviceId)
                    _pendingPairing.value = PendingPairingPrompt(req.requester, sas)
                }
                "pair:challenge" -> {
                    val ch = KShareJson.decodeFromJsonElement<PairChallengePayload>(env.payload)
                    val localNonce = pendingNonces[ch.responder.deviceId] ?: return
                    val expectedSas = crypto.deriveSasCode(crypto.getFingerprintHex(), ch.responder.fingerprint, localNonce, ch.nonce)
                    if (expectedSas == ch.sasCode) {
                        _pendingPairing.value = PendingPairingPrompt(ch.responder, expectedSas)
                    } else {
                        sendEnvelope("pair:reject", mapOf("deviceId" to crypto.getDeviceId()), ch.responder.deviceId)
                    }
                }
                "pair:confirm" -> {
                    val confirm = KShareJson.decodeFromJsonElement<PairConfirmPayload>(env.payload)
                    val peer = _peers.value[env.senderDeviceId]
                    if (peer != null && confirm.sasVerified && confirm.fingerprint == peer.fingerprint) {
                        trustedMap[peer.deviceId] = AndroidTrustedDevice(
                            deviceId = peer.deviceId,
                            deviceName = peer.deviceName,
                            fingerprint = peer.fingerprint,
                            publicKeySpki = peer.publicKeySpki,
                            ecdhPublicKeySpki = peer.ecdhPublicKeySpki,
                            autoAccept = false,
                            revoked = false
                        )
                        saveTrustedDevices()
                    }
                }
                "clipboard:sync" -> {
                    val trusted = trustedMap[env.senderDeviceId]?.takeIf { !it.revoked } ?: return
                    val payload = KShareJson.decodeFromJsonElement<ClipboardSyncPayload>(env.payload)
                    val res = clipboard.handleIncomingPayload(
                        senderDeviceId = env.senderDeviceId,
                        senderName = trusted.deviceName,
                        localDeviceId = crypto.getDeviceId(),
                        remoteEcdhSpki = trusted.ecdhPublicKeySpki,
                        payload = payload
                    )
                    res.onSuccess {
                        _statusMessage.value = "Received clipboard item from ${trusted.deviceName}"
                    }.onFailure { err ->
                        _statusMessage.value = "Clipboard blocked: ${err.message}"
                    }
                }
                "transfer:offer" -> {
                    val offer = KShareJson.decodeFromJsonElement<TransferOfferPayload>(env.payload)
                    val trusted = trustedMap[env.senderDeviceId]?.takeIf { !it.revoked }
                    val pending = PendingIncomingOffer(
                        senderDeviceId = env.senderDeviceId,
                        senderName = _peers.value[env.senderDeviceId]?.deviceName ?: offer.senderName,
                        isTrusted = trusted != null,
                        offer = offer
                    )
                    pendingIncomingOffers[offer.transferId] = pending
                    if (trusted != null && trusted.autoAccept && acceptanceMode == AcceptanceMode.`auto-trusted`) {
                        respondToIncomingOffer(offer.transferId, accept = true)
                    } else {
                        _pendingOffer.value = pending
                    }
                }
                "transfer:accept" -> {
                    val acc = KShareJson.decodeFromJsonElement<TransferAcceptPayload>(env.payload)
                    if (acc.accepted) {
                        streamAcceptedOffer(env.senderDeviceId, acc)
                    }
                }
                "transfer:chunk" -> {
                    val chunk = KShareJson.decodeFromJsonElement<TransferChunkPayload>(env.payload)
                    handleIncomingChunk(env.senderDeviceId, chunk)
                }
                "transfer:ack" -> {
                    val ack = KShareJson.decodeFromJsonElement<TransferAckPayload>(env.payload)
                    ackWaiters.remove("${ack.transferId}:${ack.fileId}:${ack.chunkIndex}")?.complete(ack)
                }
                "transfer:resume-request" -> {
                    val req = KShareJson.decodeFromJsonElement<TransferResumeRequestPayload>(env.payload)
                    val pair = outgoingSources["${req.transferId}:${req.fileId}"]
                    if (pair != null) {
                        val manifest = pair.second
                        val received = req.receivedChunkIndices.toSet()
                        val missing = (0 until manifest.totalChunks).filterNot { it in received }
                        sendEnvelope(
                            "transfer:resume-response",
                            TransferResumeResponsePayload(req.transferId, req.fileId, missing, canResume = true),
                            env.senderDeviceId
                        )
                    }
                }
                "transfer:complete" -> {
                    val complete = KShareJson.decodeFromJsonElement<TransferCompletePayload>(env.payload)
                    handleTransferComplete(env.senderDeviceId, complete)
                }
                "transfer:verified" -> {
                    val ver = KShareJson.decodeFromJsonElement<TransferVerifiedPayload>(env.payload)
                    handleOutgoingVerifiedAck(env.senderDeviceId, ver)
                }
            }
        }
    }

    private suspend fun streamAcceptedOffer(targetId: String, accept: TransferAcceptPayload) {
        val offer = outgoingOffers[accept.transferId] ?: return
        val peer = _peers.value[targetId]
        val ecdhSpki = trustedMap[targetId]?.takeIf { !it.revoked }?.ecdhPublicKeySpki ?: peer?.ecdhPublicKeySpki ?: ""
        val selectedScheme = accept.selectedKeyScheme ?: offer.keyScheme ?: KeyAgreementScheme.`ecdh-raw-v1`
        val keyBundle = if (offer.encryptedWithSessionKey && ecdhSpki.isNotBlank()) {
            deriveKeyBundle(selectedScheme, ecdhSpki, targetId, offer.sessionId ?: offer.transferId, offer.sessionSaltBase64)
        } else null
        if (keyBundle != null) {
            outgoingSessionKeys[accept.transferId] = keyBundle
        }

        val digests = mutableMapOf<String, String>()
        var totalSent = 0L
        recoveryDao.updateManifestState(accept.transferId, "transferring")

        for (manifest in offer.files) {
            val pair = outgoingSources["${offer.transferId}:${manifest.fileId}"] ?: continue
            val item = pair.first
            val skip = accept.resumeFromChunks?.get(manifest.fileId)?.toSet() ?: emptySet()
            val shaRes = streamUriInChunks(
                transferId = offer.transferId,
                fileId = manifest.fileId,
                uri = item.uri,
                totalBytes = manifest.size,
                alreadyVerifiedChunks = skip,
                chunkSize = manifest.chunkSize,
                keyBundle = keyBundle
            ) { idx, b64, ivB64, counter, authTagB64, chunkSha, plainLen, offset, _ ->
                val waiter = CompletableDeferred<TransferAckPayload>()
                ackWaiters["${offer.transferId}:${manifest.fileId}:$idx"] = waiter
                sendEnvelope(
                    "transfer:chunk",
                    TransferChunkPayload(
                        transferId = offer.transferId,
                        fileId = manifest.fileId,
                        chunkIndex = idx,
                        totalChunks = manifest.totalChunks,
                        byteOffset = offset,
                        byteLength = plainLen,
                        dataBase64 = b64,
                        ivBase64 = ivB64,
                        nonceCounter = counter,
                        authTagBase64 = authTagB64,
                        chunkSha256 = chunkSha
                    ),
                    targetId
                )
                val ack = runCatching { withTimeout(15_000L) { waiter.await() } }.getOrNull()
                if (ack?.status == "ok") {
                    totalSent += plainLen
                    updateProgress(offer.transferId, peer?.deviceName ?: targetId, "send", totalSent, offer.totalBytes, "transferring")
                    true
                } else {
                    false
                }
            }
            shaRes.onSuccess { digest -> digests[manifest.fileId] = digest }
        }

        // Strict 6-step handshake: DO NOT mark "completed" yet; await transfer:verified for ALL files.
        recoveryDao.updateManifestState(accept.transferId, "verifying")
        updateProgress(offer.transferId, peer?.deviceName ?: targetId, "send", offer.totalBytes, offer.totalBytes, "verifying")
        sendEnvelope(
            "transfer:complete",
            TransferCompletePayload(offer.transferId, digests, allChunksTransmitted = true),
            targetId
        )
    }

    private suspend fun handleOutgoingVerifiedAck(senderId: String, ver: TransferVerifiedPayload) {
        val offer = outgoingOffers[ver.transferId] ?: return
        val peerName = _peers.value[senderId]?.deviceName ?: senderId
        val statusMap = outgoingVerifiedFiles.getOrPut(ver.transferId) { ConcurrentHashMap() }
        statusMap[ver.fileId] = ver.integrityValid

        if (!ver.integrityValid) {
            if (ver.retryRequested == false) {
                recoveryDao.updateManifestState(ver.transferId, "failed")
                updateProgress(ver.transferId, peerName, "send", ver.bytesReceived, offer.totalBytes, "recipient-publish-failed")
                _statusMessage.value = "Recipient verified file but could not save to storage — recipient can retry save locally"
                return
            }
            val retries = outgoingRetryCounts.getOrDefault(ver.transferId, 0)
            if (retries < 1) {
                outgoingRetryCounts[ver.transferId] = retries + 1
                _statusMessage.value = "Integrity verification failed for ${ver.fileId}, retrying once..."
                val retryAccept = TransferAcceptPayload(
                    transferId = ver.transferId,
                    accepted = true,
                    conflictPolicy = "replace",
                    preferredTransport = if (tcpSockets.containsKey(senderId)) TransportType.`local-wifi-tcp` else TransportType.`websocket-relay`,
                    selectedKeyScheme = outgoingSessionKeys[ver.transferId]?.keyScheme ?: offer.keyScheme
                )
                streamAcceptedOffer(senderId, retryAccept)
            } else {
                recoveryDao.updateManifestState(ver.transferId, "failed")
                updateProgress(ver.transferId, peerName, "send", 0L, offer.totalBytes, "failed")
            }
            return
        }

        val allVerified = offer.files.all { statusMap[it.fileId] == true }
        if (allVerified) {
            recoveryDao.updateManifestState(ver.transferId, "completed")
            updateProgress(
                transferId = ver.transferId,
                peerName = peerName,
                direction = "send",
                bytesTransferred = offer.totalBytes,
                totalBytes = offer.totalBytes,
                state = "completed",
                verifiedSha256 = ver.verifiedSha256
            )
            _statusMessage.value = "Transfer verified & completed by $peerName"
        }
    }

    private fun handleIncomingChunk(senderId: String, chunk: TransferChunkPayload) {
        val state = incomingTrackers["${chunk.transferId}:${chunk.fileId}"] ?: return
        if (state.senderDeviceId != senderId) return

        val plainBytes = runCatching {
            if (state.encrypted) {
                val bundle = requireNotNull(state.keyBundle)
                val iv = requireNotNull(chunk.ivBase64)
                if (bundle.authKey != null && !chunk.authTagBase64.isNullOrBlank()) {
                    val tagInput = "$iv|${chunk.chunkSha256}".toByteArray(Charsets.UTF_8)
                    check(HkdfSha256.verifyAuthTagBase64(bundle.authKey, tagInput, chunk.authTagBase64)) {
                        "HMAC-SHA256 tag verification failed"
                    }
                }
                val aad = if (bundle.keyScheme == KeyAgreementScheme.`ecdh-hkdf-sha256-v1`) {
                    ProtocolCanonicalizer.buildChunkAadString(chunk.transferId, chunk.fileId, chunk.chunkIndex, chunk.byteLength)
                        .toByteArray(Charsets.UTF_8)
                } else null
                crypto.decryptAesGcm(bundle.encKey, iv, chunk.dataBase64, aad = aad)
            } else {
                Base64.getDecoder().decode(chunk.dataBase64)
            }
        }.getOrElse {
            scope.launch {
                sendEnvelope("transfer:ack", TransferAckPayload(chunk.transferId, chunk.fileId, chunk.chunkIndex, "decrypt-error"), senderId)
            }
            return
        }

        val availableBytes = storagePublisher.getAvailableBytesForTempStorage()
        if (!SharedStorageRules.hasSufficientSpace(availableBytes, plainBytes.size.toLong())) {
            scope.launch {
                sendEnvelope("transfer:ack", TransferAckPayload(chunk.transferId, chunk.fileId, chunk.chunkIndex, "storage-full"), senderId)
            }
            _statusMessage.value = "Transfer paused: insufficient device storage"
            return
        }

        if (!writeVerifiedTempChunk(state.partFile, chunk.byteOffset, plainBytes, chunk.chunkSha256)) {
            scope.launch {
                sendEnvelope("transfer:ack", TransferAckPayload(chunk.transferId, chunk.fileId, chunk.chunkIndex, "checksum-mismatch"), senderId)
            }
            return
        }

        val isNewChunk = state.receivedChunks.add(chunk.chunkIndex)
        state.chunkHashes[chunk.chunkIndex] = chunk.chunkSha256.lowercase()
        val cur = _transfers.value[chunk.transferId]
        if (cur != null && isNewChunk) {
            updateProgress(chunk.transferId, cur.peerName, "receive", cur.bytesTransferred + plainBytes.size, cur.totalBytes, "transferring")
        }

        // Batch DB writes on large files (every 4 chunks / ~1 MB) plus always persist first & final chunks
        val fileKey = "${chunk.transferId}:${chunk.fileId}"
        val receivedCount = state.receivedChunks.size
        val lastPersisted = lastDbPersistChunk[fileKey] ?: 0
        val shouldPersistNow = receivedCount == 1 ||
            receivedCount >= state.totalChunks ||
            receivedCount - lastPersisted >= 4 ||
            state.totalChunks <= 8

        scope.launch {
            if (shouldPersistNow) {
                lastDbPersistChunk[fileKey] = receivedCount
                recoveryDao.updateFileProgress(
                    transferId = chunk.transferId,
                    fileId = chunk.fileId,
                    receivedChunksJson = TransferRecoveryCodec.encodeChunkSet(state.receivedChunks),
                    chunkHashesJson = TransferRecoveryCodec.encodeChunkHashes(state.chunkHashes),
                    state = "transferring"
                )
            }
            sendEnvelope("transfer:ack", TransferAckPayload(chunk.transferId, chunk.fileId, chunk.chunkIndex, "ok"), senderId)
        }
    }

    /**
     * Strict 9-step safe transfer publishing sequence:
     * 1-4 already persisted in durable filesDir + Room -> 5 verify full size & SHA-256 ->
     * 6 publish to Download/K-SHARE (MediaStore) or persisted SAF destination ->
     * 7 confirm destination write succeeded -> 8 mark completed & send transfer:verified ->
     * 9 remove durable temp file ONLY after confirmed publication.
     */
    private suspend fun handleTransferComplete(senderId: String, complete: TransferCompletePayload) {
        val digests = complete.fileDigests ?: emptyMap()
        val peerName = _peers.value[senderId]?.deviceName ?: senderId
        var allValid = true

        for ((key, state) in incomingTrackers.entries) {
            if (!key.startsWith("${complete.transferId}:") || state.senderDeviceId != senderId) continue
            val expectedSha = (digests[state.fileId] ?: state.expectedSha256).lowercase()
            val hasValidDigest = Regex("^[a-f0-9]{64}$").matches(expectedSha)
            val isZeroByteFile = state.expectedSize == 0L
            val missingChunks = if (isZeroByteFile) emptyList() else (0 until state.totalChunks).filterNot { it in state.receivedChunks }
            if (isZeroByteFile && !state.partFile.exists()) {
                runCatching { state.partFile.createNewFile() }
            }

            if (!hasValidDigest || missingChunks.isNotEmpty() || !state.partFile.exists()) {
                allValid = false
                sendEnvelope(
                    "transfer:verified",
                    TransferVerifiedPayload(
                        transferId = complete.transferId,
                        fileId = state.fileId,
                        verifiedSha256 = "",
                        integrityValid = false,
                        bytesReceived = if (state.partFile.exists()) state.partFile.length() else 0L,
                        missingChunkIndices = missingChunks,
                        retryRequested = true
                    ),
                    senderId
                )
                continue
            }

            // Persist final chunk map synchronously before verification & publication
            recoveryDao.updateFileProgress(
                state.transferId,
                state.fileId,
                TransferRecoveryCodec.encodeChunkSet(state.receivedChunks),
                TransferRecoveryCodec.encodeChunkHashes(state.chunkHashes),
                "verifying"
            )

            val digest = MessageDigest.getInstance("SHA-256")
            state.partFile.inputStream().use { input ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    digest.update(buf, 0, n)
                }
            }
            val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
            val integrityValid = state.partFile.length() == state.expectedSize && actualSha == expectedSha

            if (!integrityValid) {
                allValid = false
                updateProgress(complete.transferId, peerName, "receive", state.partFile.length(), state.expectedSize, "failed")
                recoveryDao.markFilePublishFailed(state.transferId, state.fileId, "SHA-256 verification failed")
                sendEnvelope(
                    "transfer:verified",
                    TransferVerifiedPayload(
                        transferId = complete.transferId,
                        fileId = state.fileId,
                        verifiedSha256 = actualSha,
                        integrityValid = false,
                        bytesReceived = state.partFile.length(),
                        retryRequested = true
                    ),
                    senderId
                )
                continue
            }

            // Publish verified durable temp file into shared Downloads/K-SHARE or persisted SAF folder
            updateProgress(complete.transferId, peerName, "receive", state.expectedSize, state.expectedSize, "publishing")
            val publishResult = storagePublisher.publishVerifiedFile(
                verifiedTempFile = state.partFile,
                relativePath = state.relativePath,
                mimeType = state.mimeType,
                expectedSize = state.expectedSize,
                expectedSha256Hex = actualSha
            )

            publishResult.onSuccess { published ->
                // Clean up durable temp file ONLY after confirmed publication
                recoveryDao.markFilePublished(
                    transferId = state.transferId,
                    fileId = state.fileId,
                    publishedUri = published.uri,
                    publishedDisplayName = published.displayName
                )
                runCatching { state.partFile.delete() }
                runCatching {
                    state.partFile.parentFile?.takeIf { it.list()?.isEmpty() == true }?.delete()
                }
                incomingTrackers.remove(key)
                lastDbPersistChunk.remove(key)
                sendEnvelope(
                    "transfer:verified",
                    TransferVerifiedPayload(
                        transferId = complete.transferId,
                        fileId = state.fileId,
                        verifiedSha256 = actualSha,
                        integrityValid = true,
                        bytesReceived = published.bytesWritten,
                        retryRequested = false
                    ),
                    senderId
                )
                updateProgress(complete.transferId, peerName, "receive", published.bytesWritten, state.expectedSize, "completed", actualSha)
                _statusMessage.value = "Saved ${published.displayName} to ${published.relativeFolder.ifBlank { storagePublisher.getDestinationDisplayLabel() }}"
            }.onFailure { err ->
                allValid = false
                // Retain durable temp file so user can free space or fix destination and Retry Save without re-downloading!
                recoveryDao.markFilePublishFailed(state.transferId, state.fileId, err.message ?: "Shared storage publish failed")
                updateProgress(complete.transferId, peerName, "receive", state.partFile.length(), state.expectedSize, "publish-failed")
                _statusMessage.value = "Verified temp file retained — tap Retry Save: ${err.message}"
                sendEnvelope(
                    "transfer:verified",
                    TransferVerifiedPayload(
                        transferId = complete.transferId,
                        fileId = state.fileId,
                        verifiedSha256 = actualSha,
                        integrityValid = false,
                        bytesReceived = state.partFile.length(),
                        retryRequested = false
                    ),
                    senderId
                )
            }
        }

        recoveryDao.updateManifestPublishState(
            transferId = complete.transferId,
            state = if (allValid) "completed" else "publish-failed",
            publishState = if (allValid) "published" else "publish-failed"
        )
    }

    private inline fun <reified T> sendEnvelope(type: String, payload: T, targetDeviceId: String?) {
        val envUnsigned = ProtocolEnvelope(
            messageId = UUID.randomUUID().toString(),
            seq = seqCounter.incrementAndGet(),
            timestamp = System.currentTimeMillis(),
            senderDeviceId = crypto.getDeviceId(),
            targetDeviceId = targetDeviceId,
            type = type,
            payload = payload,
            signature = null
        )
        val canonical = ProtocolCanonicalizer.buildCanonicalSigningBytes(envUnsigned)
        val signedEnv = envUnsigned.copy(signature = crypto.signPayload(canonical))
        val encoded = KShareJson.encodeToString(signedEnv)

        val tcpSock = targetDeviceId?.let { tcpSockets[it] }
        if (tcpSock != null && !tcpSock.isClosed) {
            runCatching {
                val payloadBytes = encoded.toByteArray(Charsets.UTF_8)
                val out = DataOutputStream(tcpSock.getOutputStream())
                synchronized(out) {
                    out.writeInt(payloadBytes.size)
                    out.write(payloadBytes)
                    out.flush()
                }
                return
            }
        }
        webSocket?.send(encoded)
    }

    private suspend fun streamUriInChunks(
        transferId: String,
        fileId: String,
        uri: Uri,
        totalBytes: Long,
        alreadyVerifiedChunks: Set<Int> = emptySet(),
        chunkSize: Int = KShareProtocolConstants.DEFAULT_CHUNK_SIZE_BYTES,
        keyBundle: SessionKeyBundle? = null,
        onChunkReady: suspend (
            chunkIndex: Int,
            dataBase64: String,
            ivBase64: String?,
            nonceCounter: Int?,
            authTagBase64: String?,
            chunkSha256: String,
            plainLen: Int,
            byteOffset: Long,
            progress: ChunkStreamProgress
        ) -> Boolean
    ): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val fullDigest = MessageDigest.getInstance("SHA-256")
            val totalChunks = maxOf(1, ((totalBytes + chunkSize - 1) / chunkSize).toInt())
            val buffer = ByteArray(chunkSize)
            var bytesSent = 0L
            val startNs = System.nanoTime()

            context.contentResolver.openInputStream(uri)?.use { input ->
                var chunkIdx = 0
                var offset = 0L
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    fullDigest.update(buffer, 0, read)

                    if (alreadyVerifiedChunks.contains(chunkIdx)) {
                        bytesSent += read
                        offset += read
                        chunkIdx++
                        continue
                    }

                    val slice = if (read == buffer.size) buffer else buffer.copyOf(read)
                    val chunkHash = MessageDigest.getInstance("SHA-256")
                        .digest(slice)
                        .joinToString("") { "%02x".format(it) }

                    var ivB64: String? = null
                    var counter: Int? = null
                    var authTagB64: String? = null
                    val b64: String

                    if (keyBundle != null) {
                        val cnt = nonceCounter.getAndIncrement()
                        counter = cnt
                        val iv = crypto.generateUniqueSessionIv(cnt)
                        val aad = if (keyBundle.keyScheme == KeyAgreementScheme.`ecdh-hkdf-sha256-v1`) {
                            ProtocolCanonicalizer.buildChunkAadString(transferId, fileId, chunkIdx, slice.size)
                                .toByteArray(Charsets.UTF_8)
                        } else null
                        val enc = crypto.encryptAesGcm(keyBundle.encKey, slice, iv = iv, aad = aad)
                        ivB64 = enc.first
                        b64 = enc.second
                        if (keyBundle.authKey != null) {
                            val tagInput = "$ivB64|$chunkHash".toByteArray(Charsets.UTF_8)
                            authTagB64 = HkdfSha256.computeAuthTagBase64(keyBundle.authKey, tagInput)
                        }
                    } else {
                        b64 = Base64.getEncoder().encodeToString(slice)
                    }

                    bytesSent += read
                    val elapsedSec = maxOf(0.05, (System.nanoTime() - startNs) / 1_000_000_000.0)
                    val progress = ChunkStreamProgress(
                        bytesTransferred = bytesSent,
                        totalBytes = totalBytes,
                        measuredBytesPerSec = bytesSent / elapsedSec,
                        chunkIndex = chunkIdx,
                        totalChunks = totalChunks
                    )
                    val accepted = onChunkReady(chunkIdx, b64, ivB64, counter, authTagB64, chunkHash, slice.size, offset, progress)
                    check(accepted) { "Chunk $chunkIdx rejected or interrupted" }
                    offset += read
                    chunkIdx++
                }
            } ?: error("Unable to open input stream for $uri")

            fullDigest.digest().joinToString("") { "%02x".format(it) }
        }
    }

    fun writeVerifiedTempChunk(
        tempFile: File,
        byteOffset: Long,
        data: ByteArray,
        expectedSha256: String
    ): Boolean {
        val actual = MessageDigest.getInstance("SHA-256")
            .digest(data)
            .joinToString("") { "%02x".format(it) }
        if (actual != expectedSha256) return false

        RandomAccessFile(tempFile, "rw").use { raf ->
            raf.seek(byteOffset)
            raf.write(data)
        }
        return true
    }

    private fun updateProgress(
        transferId: String,
        peerName: String,
        direction: String,
        bytesTransferred: Long,
        totalBytes: Long,
        state: String,
        verifiedSha256: String? = null
    ) {
        val nextMap = _transfers.value + (
            transferId to AndroidTransferProgress(transferId, peerName, direction, bytesTransferred, totalBytes, state, verifiedSha256)
        )
        _transfers.value = nextMap

        val activeCount = nextMap.values.count { it.state == "transferring" || it.state == "verifying" || it.state == "publishing" }
        if (activeCount > 0) {
            val now = System.currentTimeMillis()
            if (state != "transferring" || now - lastFgNotifyMs.get() >= 500L) {
                lastFgNotifyMs.set(now)
                val pct = if (totalBytes > 0) ((bytesTransferred * 100L) / totalBytes).toInt().coerceIn(0, 100) else -1
                TransferForegroundService.startOrUpdate(
                    context,
                    title = if (direction == "receive") "Receiving from $peerName" else "Sending to $peerName",
                    detail = "$state${if (pct >= 0) " · $pct%" else ""}",
                    progress = pct
                )
            }
        } else {
            TransferForegroundService.stop(context)
        }
    }

    private fun loadTrustedDevices() {
        val prefs = context.getSharedPreferences("kshare_trusted", Context.MODE_PRIVATE)
        val raw = prefs.getString("devices_json", null) ?: return
        runCatching {
            val list = KShareJson.decodeFromString<List<AndroidTrustedDevice>>(raw)
            trustedMap.clear()
            list.forEach { trustedMap[it.deviceId] = it }
            _trustedDevices.value = trustedMap.values.toList()
        }
    }

    private fun saveTrustedDevices() {
        val list = trustedMap.values.toList()
        _trustedDevices.value = list
        val prefs = context.getSharedPreferences("kshare_trusted", Context.MODE_PRIVATE)
        prefs.edit().putString("devices_json", KShareJson.encodeToString(list)).apply()
    }

    fun dispose() {
        TransferForegroundService.stop(context)
        webSocket?.close(1000, "Disposed")
        runCatching { localTcpServer?.close() }
        tcpSockets.values.forEach { runCatching { it.close() } }
        tcpSockets.clear()
    }
}
