package com.kshare.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.core.content.ContextCompat
import com.kshare.app.discovery.DiscoveredEndpoint
import com.kshare.app.discovery.NearbyDiscoveryCoordinator
import com.kshare.app.gesture.GestureAction
import com.kshare.app.gesture.GestureSector
import com.kshare.app.gesture.HandGestureStateMachine
import com.kshare.app.gesture.KShareCameraGestureAnalyzer
import com.kshare.app.transfer.AdaptiveTransferEngine
import com.kshare.app.transfer.SelectedUploadItem
import com.kshare.app.ui.KShareMainScreen
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Entry Activity orchestrating Android file/folder pickers, OS Share Sheet Intents,
 * runtime permissions (BLE, Wi-Fi Direct, Camera, Notifications), UDP/NSD/TCP discovery,
 * CameraX + MediaPipe gesture recognition with L/U/R calibration & manual fallback,
 * Room recovery resume, key rotation/revocation, and foreground-gated E2EE clipboard sync.
 */
class MainActivity : ComponentActivity() {
    private lateinit var discoveryCoordinator: NearbyDiscoveryCoordinator
    private lateinit var transferEngine: AdaptiveTransferEngine
    private val cameraExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    private var gestureAnalyzer: KShareCameraGestureAnalyzer? = null

    private val queuedItemsState = mutableStateOf<List<SelectedUploadItem>>(emptyList())
    private val sharedTextState = mutableStateOf<String?>(null)
    private val gestureCameraActiveState = mutableStateOf(false)
    private val gestureStatusState = mutableStateOf("Idle")
    private val selectedPeerIdState = mutableStateOf<String?>(null)
    private val sectorTargetsState = mutableStateOf<Map<GestureSector, String>>(emptyMap())

    private val permissionsLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { grants ->
        discoveryCoordinator.startLocalNsdDiscovery()
        discoveryCoordinator.startWifiDirectDiscovery()
        discoveryCoordinator.startLowPowerBleScan()
        discoveryCoordinator.startBleAdvertisement(transferEngine.getLocalDescriptor().deviceId)
        if (grants[Manifest.permission.CAMERA] == true && gestureCameraActiveState.value) {
            gestureStatusState.value = "Camera ready — pinch or close fist to grab"
        }
    }

    private val pickMultipleFilesLauncher = registerForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()
    ) { uris ->
        if (uris.isNotEmpty()) {
            val picked = transferEngine.collectUrisForSend(uris, null)
            queuedItemsState.value = queuedItemsState.value + picked
        }
    }

    private val pickFolderLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocumentTree()
    ) { treeUri ->
        if (treeUri != null) {
            val picked = transferEngine.collectUrisForSend(emptyList(), treeUri)
            queuedItemsState.value = queuedItemsState.value + picked
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        transferEngine = AdaptiveTransferEngine(this)
        discoveryCoordinator = NearbyDiscoveryCoordinator(this, transferEngine.crypto)

        val localTcpPort = transferEngine.startLocalTcpServer()
        transferEngine.setLocalLanIp(discoveryCoordinator.getLocalIpv4Address())
        val localDesc = transferEngine.getLocalDescriptor()

        discoveryCoordinator.registerLocalNsdService(localDesc.deviceName, localTcpPort)
        discoveryCoordinator.startUdpLanDiscovery(
            localDescriptorProvider = { transferEngine.getLocalDescriptor() },
            localTcpPort = localTcpPort,
            onVerifiedDescriptor = { verifiedDesc ->
                transferEngine.registerDiscoveredPeer(verifiedDesc)
            }
        )
        permissionsLauncher.launch(discoveryCoordinator.requiredRuntimePermissions().toTypedArray())

        handleIncomingShareIntent(intent)

        setContent {
            val endpointsMap by discoveryCoordinator.endpoints.collectAsState()
            val protocolPeersMap by transferEngine.peers.collectAsState()
            val trustedDevices by transferEngine.trustedDevices.collectAsState()
            val pendingOffer by transferEngine.pendingOffer.collectAsState()
            val pendingPairing by transferEngine.pendingPairing.collectAsState()
            val transfersMap by transferEngine.transfers.collectAsState()
            val interruptedTransfers by transferEngine.interruptedTransfers.collectAsState()
            val clipboardHistory by transferEngine.clipboardHistory.collectAsState()
            val statusMsg by transferEngine.statusMessage.collectAsState()
            val queuedItems by queuedItemsState
            val gestureActive by gestureCameraActiveState
            val gestureStatus by gestureStatusState
            val selectedPeerId by selectedPeerIdState
            val sectorTargets by sectorTargetsState

            KShareMainScreen(
                deviceName = localDesc.deviceName,
                fingerprint = transferEngine.crypto.getFingerprintHex(),
                keyEpoch = transferEngine.crypto.getKeyEpoch(),
                endpoints = endpointsMap.values.toList(),
                peers = protocolPeersMap.values.toList(),
                trustedDevices = trustedDevices,
                queuedItems = queuedItems,
                sharedText = sharedTextState.value,
                transfers = transfersMap.values.toList(),
                interruptedTransfers = interruptedTransfers,
                clipboardHistory = clipboardHistory,
                pendingOffer = pendingOffer,
                pendingPairing = pendingPairing,
                gestureActive = gestureActive,
                gestureStatus = gestureStatus,
                statusMessage = statusMsg,
                selectedPeerId = selectedPeerId,
                sectorTargets = sectorTargets,
                onPickFiles = { pickMultipleFilesLauncher.launch(arrayOf("*/*")) },
                onPickFolder = { pickFolderLauncher.launch(null) },
                onClearQueue = { queuedItemsState.value = emptyList() },
                onToggleGestureCamera = {
                    val hasCam = ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
                        PackageManager.PERMISSION_GRANTED
                    if (!hasCam) {
                        permissionsLauncher.launch(arrayOf(Manifest.permission.CAMERA))
                    } else {
                        gestureCameraActiveState.value = !gestureCameraActiveState.value
                        if (!gestureCameraActiveState.value) {
                            gestureStatusState.value = "Idle"
                        }
                    }
                },
                onBindGesturePreview = { previewView -> bindCameraXGesture(previewView) },
                onAssignSectorTarget = { sector, deviceId ->
                    sectorTargetsState.value = if (deviceId == null) {
                        sectorTargetsState.value - sector
                    } else {
                        sectorTargetsState.value + (sector to deviceId)
                    }
                },
                onConnectCoordinator = { wsUrl, roomId ->
                    transferEngine.connectCoordinator(wsUrl, roomId, localDesc.deviceName)
                },
                onSelectEndpoint = { ep -> handleSelectEndpoint(ep) },
                onSelectPeer = { peer -> selectedPeerIdState.value = peer.deviceId },
                onPairPeer = { peer -> transferEngine.initiatePairing(peer) },
                onRevokeTrusted = { deviceId -> transferEngine.revokeTrustedDevice(deviceId) },
                onRotateIdentity = { transferEngine.rotateIdentity() },
                onSendToPeer = { peerId ->
                    val items = queuedItemsState.value
                    if (items.isNotEmpty()) {
                        transferEngine.sendItems(peerId, items, encryptE2EE = true, byGesture = false)
                    }
                },
                onResumeTransfer = { transferId -> transferEngine.resumeInterruptedTransfer(transferId) },
                onSendClipboardText = { targetId, text, allowSensitive ->
                    val type = if (text.trim().startsWith("http://") || text.trim().startsWith("https://")) {
                        "text/uri-list"
                    } else "text/plain"
                    transferEngine.sendClipboardItem(targetId, type, text, allowSensitive = allowSensitive)
                },
                onPullSystemClipboard = {
                    transferEngine.clipboard.readLocalClipboardText()?.second
                },
                onRespondOffer = { transferId, accept ->
                    transferEngine.respondToIncomingOffer(transferId, accept)
                },
                onConfirmPairing = { peer, matched ->
                    transferEngine.confirmPairing(peer, matched)
                }
            )
        }
    }

    override fun onResume() {
        super.onResume()
        transferEngine.clipboard.isAppInForeground = true
    }

    override fun onPause() {
        super.onPause()
        transferEngine.clipboard.isAppInForeground = false
    }

    private fun handleSelectEndpoint(ep: DiscoveredEndpoint) {
        if (ep.p2pDeviceAddress != null) {
            discoveryCoordinator.connectWifiDirectPeer(ep.p2pDeviceAddress) { connected ->
                val ip = discoveryCoordinator.wifiDirectGroupOwnerIp.value
                if (connected && ip != null && ep.port != null) {
                    transferEngine.connectTcpEndpoint(ep.copy(hostAddress = ip))
                }
            }
        } else if (ep.hostAddress != null && ep.port != null) {
            transferEngine.connectTcpEndpoint(ep)
        }
    }

    private fun bindCameraXGesture(previewView: PreviewView) {
        if (!gestureCameraActiveState.value) return
        val cameraProviderFuture = ProcessCameraProvider.getInstance(this)
        cameraProviderFuture.addListener({
            val cameraProvider = cameraProviderFuture.get()
            val preview = Preview.Builder().build().also {
                it.surfaceProvider = previewView.surfaceProvider
            }

            gestureAnalyzer?.close()
            val analyzer = KShareCameraGestureAnalyzer(
                context = this,
                isFrontCamera = true,
                onAction = { action ->
                    runOnUiThread {
                        when (action) {
                            is GestureAction.GrabStarted -> {
                                gestureStatusState.value = "Grabbed (${action.pose.name}) — release toward target"
                            }
                            is GestureAction.ThrowTriggered -> {
                                val resolved = HandGestureStateMachine.resolveGestureTarget(
                                    angleDeg = action.angleDeg,
                                    sectorAssignments = sectorTargetsState.value,
                                    fallbackDeviceId = selectedPeerIdState.value
                                        ?: transferEngine.peers.value.keys.firstOrNull()
                                )
                                gestureStatusState.value = "Throw ${action.sector.name} (${resolved.reason})"
                                val targetId = resolved.deviceId
                                val items = queuedItemsState.value
                                if (targetId != null && items.isNotEmpty()) {
                                    transferEngine.sendItems(targetId, items, encryptE2EE = true, byGesture = true)
                                }
                            }
                            GestureAction.Released -> {
                                gestureStatusState.value = "Released (below throw threshold)"
                            }
                        }
                    }
                },
                onError = { err ->
                    runOnUiThread { gestureStatusState.value = "CV notice: $err" }
                }
            )
            gestureAnalyzer = analyzer

            val imageAnalysis = ImageAnalysis.Builder()
                .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                .build()
                .also { it.setAnalyzer(cameraExecutor, analyzer) }

            runCatching {
                cameraProvider.unbindAll()
                cameraProvider.bindToLifecycle(
                    this,
                    CameraSelector.DEFAULT_FRONT_CAMERA,
                    preview,
                    imageAnalysis
                )
            }
        }, ContextCompat.getMainExecutor(this))
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingShareIntent(intent)
    }

    private fun handleIncomingShareIntent(intent: Intent?) {
        if (intent == null) return
        when (intent.action) {
            Intent.ACTION_SEND -> {
                val uri: Uri? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(Intent.EXTRA_STREAM)
                }
                if (uri != null) {
                    queuedItemsState.value = queuedItemsState.value + transferEngine.collectUrisForSend(listOf(uri), null)
                }
                intent.getStringExtra(Intent.EXTRA_TEXT)?.let {
                    sharedTextState.value = it
                }
            }
            Intent.ACTION_SEND_MULTIPLE -> {
                val uris: ArrayList<Uri>? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM)
                }
                if (!uris.isNullOrEmpty()) {
                    queuedItemsState.value = queuedItemsState.value + transferEngine.collectUrisForSend(uris, null)
                }
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        gestureAnalyzer?.close()
        cameraExecutor.shutdownNow()
        discoveryCoordinator.stopAll()
        transferEngine.dispose()
    }
}
