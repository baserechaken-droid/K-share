package com.kshare.app.transfer

import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.OpenableColumns
import androidx.documentfile.provider.DocumentFile
import com.kshare.app.discovery.DiscoveredEndpoint
import com.kshare.app.protocol.AcceptanceMode
import com.kshare.app.protocol.DeviceDepartedPayload
import com.kshare.app.protocol.DeviceIdentityDescriptor
import com.kshare.app.protocol.DeviceListPayload
import com.kshare.app.protocol.DevicePlatform
import com.kshare.app.protocol.FileEntryManifest
import com.kshare.app.protocol.KShareJson
import com.kshare.app.protocol.KShareProtocolConstants
import com.kshare.app.protocol.PairChallengePayload
import com.kshare.app.protocol.PairConfirmPayload
import com.kshare.app.protocol.PairRequestPayload
import com.kshare.app.protocol.ProtocolCanonicalizer
import com.kshare.app.protocol.ProtocolEnvelope
import com.kshare.app.protocol.ReplayProtectionWindow
import com.kshare.app.protocol.TransferAcceptPayload
import com.kshare.app.protocol.TransferAckPayload
import com.kshare.app.protocol.TransferChunkPayload
import com.kshare.app.protocol.TransferCompletePayload
import com.kshare.app.protocol.TransferOfferPayload
import com.kshare.app.protocol.TransferRejectPayload
import com.kshare.app.protocol.TransferResumeRequestPayload
import com.kshare.app.protocol.TransferVerifiedPayload
import com.kshare.app.protocol.TransportType
import com.kshare.app.protocol.VisibilityMode
import com.kshare.app.security.CryptoIdentityManager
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
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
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
 * Full-featured Android Transfer & Protocol Coordinator:
 * - Signed ProtocolEnvelope dispatch over WebSocket coordinator OR offline Local TCP ([uint32][json])
 * - ECDH P-256 + AES-256-GCM chunk encryption/decryption interoperable with Web & Desktop
 * - Untrusted incoming offer gating (requires explicit consent unless trusted + autoAccept)
 * - Folder tree traversal via SAF DocumentFile preserving directory hierarchy
 * - Resume tracking + strict SHA-256 verification before promoting files into Downloads/K-SHARE
 */
class AdaptiveTransferEngine(private val context: Context) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val crypto = CryptoIdentityManager(context)
    private val replayWindow = ReplayProtectionWindow()
    private val seqCounter = AtomicLong(System.currentTimeMillis() * 100)
    private val httpClient = OkHttpClient()

    private val _peers = MutableStateFlow<Map<String, DeviceIdentityDescriptor>>(emptyMap())
    val peers: StateFlow<Map<String, DeviceIdentityDescriptor>> = _peers

    private val _pendingOffer = MutableStateFlow<PendingIncomingOffer?>(null)
    val pendingOffer: StateFlow<PendingIncomingOffer?> = _pendingOffer

    private val _pendingPairing = MutableStateFlow<PendingPairingPrompt?>(null)
    val pendingPairing: StateFlow<PendingPairingPrompt?> = _pendingPairing

    private val _transfers = MutableStateFlow<Map<String, AndroidTransferProgress>>(emptyMap())
    val transfers: StateFlow<Map<String, AndroidTransferProgress>> = _transfers

    private val _statusMessage = MutableStateFlow<String?>(null)
    val statusMessage: StateFlow<String?> = _statusMessage

    private val trustedMap = ConcurrentHashMap<String, AndroidTrustedDevice>()
    private val pendingNonces = ConcurrentHashMap<String, String>()
    private val pendingIncomingOffers = ConcurrentHashMap<String, PendingIncomingOffer>()
    private val incomingTrackers = ConcurrentHashMap<String, IncomingFileState>()
    private val outgoingSources = ConcurrentHashMap<String, Pair<SelectedUploadItem, FileEntryManifest>>()
    private val outgoingOffers = ConcurrentHashMap<String, TransferOfferPayload>()
    private val ackWaiters = ConcurrentHashMap<String, CompletableDeferred<TransferAckPayload>>()
    private val tcpSockets = ConcurrentHashMap<String, Socket>()

    private var webSocket: WebSocket? = null
    private var localTcpServer: ServerSocket? = null
    private var acceptanceMode: AcceptanceMode = AcceptanceMode.`always-ask`
    private var currentRoomId: String = "kshare-local-mesh"
    private var currentDeviceName: String = "${Build.MANUFACTURER} ${Build.MODEL}"

    private data class IncomingFileState(
        val transferId: String,
        val fileId: String,
        val senderDeviceId: String,
        val relativePath: String,
        val partFile: File,
        val expectedSize: Long,
        val expectedSha256: String,
        val chunkSize: Int,
        val totalChunks: Int,
        val encrypted: Boolean,
        val aesKey: SecretKey?,
        val receivedChunks: MutableSet<Int> = mutableSetOf()
    )

    init {
        loadTrustedDevices()
    }

    fun getLocalDescriptor(): DeviceIdentityDescriptor {
        val signPub = crypto.ensureSigningKeyPair()
        val ecdhPub = crypto.ensureEcdhKeyPair()
        val fp = crypto.getFingerprintHex()
        return DeviceIdentityDescriptor(
            deviceId = crypto.getDeviceId(),
            deviceName = currentDeviceName,
            platform = DevicePlatform.android,
            osVersion = "Android ${Build.VERSION.RELEASE}",
            publicKeySpki = signPub,
            ecdhPublicKeySpki = ecdhPub,
            fingerprint = fp,
            capabilities = listOf(
                "file-transfer",
                "folder-transfer",
                "chunk-resume",
                "e2ee-aes-gcm",
                "local-tcp",
                "wifi-p2p-direct",
                "gesture-mediapipe"
            ),
            transports = listOf(TransportType.`local-wifi-tcp`, TransportType.`wifi-p2p-direct`, TransportType.`websocket-relay`),
            visibility = VisibilityMode.everyone,
            roomId = currentRoomId,
            lastSeenAt = System.currentTimeMillis()
        )
    }

    fun startLocalTcpServer(): Int {
        localTcpServer?.takeIf { !it.isClosed }?.let { return it.localPort }
        val server = ServerSocket(0)
        localTcpServer = server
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
        webSocket?.close(1000, "Reconnect")
        val req = Request.Builder().url(wsUrl).build()
        webSocket = httpClient.newWebSocket(req, object : WebSocketListener() {
            override fun onOpen(ws: WebSocket, response: Response) {
                val desc = getLocalDescriptor()
                sendEnvelope("device:register", desc, null)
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

    fun sendItems(targetDeviceId: String, items: List<SelectedUploadItem>, encryptE2EE: Boolean = true, byGesture: Boolean = false) {
        if (items.isEmpty()) return
        scope.launch {
            val transferId = UUID.randomUUID().toString()
            val chunkSize = KShareProtocolConstants.DEFAULT_CHUNK_SIZE_BYTES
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
                    lastModified = System.currentTimeMillis()
                )
                outgoingSources["$transferId:$fileId"] = item to manifest
                manifest
            }
            val totalBytes = manifests.sumOf { it.size }
            val offer = TransferOfferPayload(
                transferId = transferId,
                senderName = currentDeviceName,
                senderFingerprint = crypto.getFingerprintHex(),
                files = manifests,
                totalBytes = totalBytes,
                isFolderBundle = manifests.any { it.relativePath.contains("/") },
                encryptedWithSessionKey = encryptE2EE,
                initiatedByGesture = byGesture,
                expiresAt = System.currentTimeMillis() + 600_000L
            )
            outgoingOffers[transferId] = offer
            val peerName = _peers.value[targetDeviceId]?.deviceName ?: targetDeviceId
            updateProgress(transferId, peerName, "send", 0L, totalBytes, "awaiting-acceptance")
            sendEnvelope("transfer:offer", offer, targetDeviceId)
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
            val trusted = trustedMap[req.senderDeviceId]
            val ecdhSpki = trusted?.ecdhPublicKeySpki ?: peer?.ecdhPublicKeySpki ?: ""
            val aesKey = if (req.offer.encryptedWithSessionKey) {
                if (ecdhSpki.isBlank()) {
                    sendEnvelope("transfer:reject", TransferRejectPayload(transferId, "Missing ECDH key"), req.senderDeviceId)
                    return@launch
                }
                crypto.deriveSharedAesKey(ecdhSpki)
            } else null

            val resumeMap = mutableMapOf<String, List<Int>>()
            val tempDir = File(context.cacheDir, "kshare_parts/$transferId").apply { mkdirs() }
            for (f in req.offer.files) {
                val safeRel = ProtocolCanonicalizer.sanitizeRelativePath(f.relativePath.ifBlank { f.name })
                val partFile = File(tempDir, "${f.fileId}.kshare.part")
                incomingTrackers["$transferId:${f.fileId}"] = IncomingFileState(
                    transferId = transferId,
                    fileId = f.fileId,
                    senderDeviceId = req.senderDeviceId,
                    relativePath = safeRel,
                    partFile = partFile,
                    expectedSize = f.size,
                    expectedSha256 = f.sha256,
                    chunkSize = f.chunkSize,
                    totalChunks = f.totalChunks,
                    encrypted = req.offer.encryptedWithSessionKey,
                    aesKey = aesKey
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
                    resumeFromChunks = resumeMap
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
        if (!isServerMsg) {
            val (ok, _) = replayWindow.validate(env.senderDeviceId, env.seq, env.timestamp)
            if (!ok) return

            val signingKeySpki = when (env.type) {
                "device:register" -> {
                    val desc = KShareJson.decodeFromJsonElement<DeviceIdentityDescriptor>(env.payload)
                    if (desc.deviceId != env.senderDeviceId || !crypto.verifyDescriptorIdentity(desc)) return
                    desc.publicKeySpki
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

        when (env.type) {
            "device:register" -> {
                val desc = KShareJson.decodeFromJsonElement<DeviceIdentityDescriptor>(env.payload)
                _peers.value = _peers.value + (desc.deviceId to desc)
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
                        autoAccept = false
                    )
                    saveTrustedDevices()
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
            "transfer:complete" -> {
                val complete = KShareJson.decodeFromJsonElement<TransferCompletePayload>(env.payload)
                handleTransferComplete(env.senderDeviceId, complete)
            }
        }
    }

    private suspend fun streamAcceptedOffer(targetId: String, accept: TransferAcceptPayload) {
        val offer = outgoingOffers[accept.transferId] ?: return
        val peer = _peers.value[targetId]
        val ecdhSpki = trustedMap[targetId]?.ecdhPublicKeySpki ?: peer?.ecdhPublicKeySpki ?: ""
        val aesKey = if (offer.encryptedWithSessionKey && ecdhSpki.isNotBlank()) {
            crypto.deriveSharedAesKey(ecdhSpki)
        } else null

        val digests = mutableMapOf<String, String>()
        var totalSent = 0L

        for (manifest in offer.files) {
            val pair = outgoingSources["${offer.transferId}:${manifest.fileId}"] ?: continue
            val item = pair.first
            val skip = accept.resumeFromChunks?.get(manifest.fileId)?.toSet() ?: emptySet()
            val shaRes = streamUriInChunks(
                uri = item.uri,
                totalBytes = manifest.size,
                alreadyVerifiedChunks = skip,
                chunkSize = manifest.chunkSize,
                aesKey = aesKey
            ) { idx, b64, ivB64, chunkSha, plainLen, offset, progress ->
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

        sendEnvelope("transfer:complete", TransferCompletePayload(offer.transferId, digests), targetId)
        updateProgress(offer.transferId, peer?.deviceName ?: targetId, "send", offer.totalBytes, offer.totalBytes, "completed")
    }

    private fun handleIncomingChunk(senderId: String, chunk: TransferChunkPayload) {
        val state = incomingTrackers["${chunk.transferId}:${chunk.fileId}"] ?: return
        if (state.senderDeviceId != senderId) return

        val plainBytes = runCatching {
            if (state.encrypted) {
                val key = requireNotNull(state.aesKey)
                val iv = requireNotNull(chunk.ivBase64)
                crypto.decryptAesGcm(key, iv, chunk.dataBase64)
            } else {
                Base64.getDecoder().decode(chunk.dataBase64)
            }
        }.getOrElse {
            scope.launch {
                sendEnvelope("transfer:ack", TransferAckPayload(chunk.transferId, chunk.fileId, chunk.chunkIndex, "decrypt-error"), senderId)
            }
            return
        }

        if (!writeVerifiedTempChunk(state.partFile, chunk.byteOffset, plainBytes, chunk.chunkSha256)) {
            scope.launch {
                sendEnvelope("transfer:ack", TransferAckPayload(chunk.transferId, chunk.fileId, chunk.chunkIndex, "checksum-mismatch"), senderId)
            }
            return
        }

        state.receivedChunks.add(chunk.chunkIndex)
        val cur = _transfers.value[chunk.transferId]
        if (cur != null) {
            updateProgress(chunk.transferId, cur.peerName, "receive", cur.bytesTransferred + plainBytes.size, cur.totalBytes, "transferring")
        }
        scope.launch {
            sendEnvelope("transfer:ack", TransferAckPayload(chunk.transferId, chunk.fileId, chunk.chunkIndex, "ok"), senderId)
        }
    }

    private fun handleTransferComplete(senderId: String, complete: TransferCompletePayload) {
        val digests = complete.fileDigests ?: emptyMap()
        val exportRoot = File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "K-SHARE").apply { mkdirs() }

        for ((key, state) in incomingTrackers.entries) {
            if (!key.startsWith("${complete.transferId}:") || state.senderDeviceId != senderId) continue
            val expectedSha = (digests[state.fileId] ?: state.expectedSha256).lowercase()
            val hasValidDigest = Regex("^[a-f0-9]{64}$").matches(expectedSha)
            val allChunksReceived = state.receivedChunks.size == state.totalChunks

            if (!hasValidDigest || !allChunksReceived || !state.partFile.exists()) {
                scope.launch {
                    sendEnvelope("transfer:verified", TransferVerifiedPayload(complete.transferId, state.fileId, "", false, state.partFile.length()), senderId)
                }
                continue
            }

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
            val valid = state.partFile.length() == state.expectedSize && actualSha == expectedSha

            if (valid) {
                val dest = File(exportRoot, state.relativePath)
                if (dest.canonicalPath.startsWith(exportRoot.canonicalPath + File.separator)) {
                    dest.parentFile?.mkdirs()
                    state.partFile.copyTo(dest, overwrite = true)
                    state.partFile.delete()
                }
                incomingTrackers.remove(key)
                updateProgress(complete.transferId, _peers.value[senderId]?.deviceName ?: senderId, "receive", state.expectedSize, state.expectedSize, "completed", actualSha)
            } else {
                updateProgress(complete.transferId, _peers.value[senderId]?.deviceName ?: senderId, "receive", state.partFile.length(), state.expectedSize, "failed")
            }

            scope.launch {
                sendEnvelope("transfer:verified", TransferVerifiedPayload(complete.transferId, state.fileId, actualSha, valid, state.partFile.length()), senderId)
            }
        }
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

    suspend fun streamUriInChunks(
        uri: Uri,
        totalBytes: Long,
        alreadyVerifiedChunks: Set<Int> = emptySet(),
        chunkSize: Int = KShareProtocolConstants.DEFAULT_CHUNK_SIZE_BYTES,
        aesKey: SecretKey? = null,
        onChunkReady: suspend (chunkIndex: Int, dataBase64: String, ivBase64: String?, chunkSha256: String, plainLen: Int, byteOffset: Long, progress: ChunkStreamProgress) -> Boolean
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

                    val (ivB64, b64) = if (aesKey != null) {
                        val enc = crypto.encryptAesGcm(aesKey, slice)
                        enc.first to enc.second
                    } else {
                        null to Base64.getEncoder().encodeToString(slice)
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
                    val accepted = onChunkReady(chunkIdx, b64, ivB64, chunkHash, slice.size, offset, progress)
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
        _transfers.value = _transfers.value + (
            transferId to AndroidTransferProgress(transferId, peerName, direction, bytesTransferred, totalBytes, state, verifiedSha256)
        )
    }

    private fun loadTrustedDevices() {
        val prefs = context.getSharedPreferences("kshare_trusted", Context.MODE_PRIVATE)
        val raw = prefs.getString("devices_json", null) ?: return
        runCatching {
            val list = KShareJson.decodeFromString<List<AndroidTrustedDevice>>(raw)
            trustedMap.clear()
            list.forEach { trustedMap[it.deviceId] = it }
        }
    }

    private fun saveTrustedDevices() {
        val prefs = context.getSharedPreferences("kshare_trusted", Context.MODE_PRIVATE)
        prefs.edit().putString("devices_json", KShareJson.encodeToString(trustedMap.values.toList())).apply()
    }

    fun dispose() {
        webSocket?.close(1000, "Disposed")
        runCatching { localTcpServer?.close() }
        tcpSockets.values.forEach { runCatching { it.close() } }
        tcpSockets.clear()
    }
}
