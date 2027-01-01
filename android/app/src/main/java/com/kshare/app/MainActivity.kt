package com.kshare.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.util.Size
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.core.content.ContextCompat
import com.kshare.app.discovery.DiscoveredEndpoint
import com.kshare.app.discovery.NearbyDiscoveryCoordinator
import com.kshare.app.gesture.GestureAction
import com.kshare.app.gesture.GestureModelState
import com.kshare.app.gesture.GesturePerfMetrics
import com.kshare.app.gesture.GestureSector
import com.kshare.app.gesture.HandGestureStateMachine
import com.kshare.app.gesture.KShareCameraGestureAnalyzer
import com.kshare.app.gesture.MediaPipeGestureModelHolder
import com.kshare.app.transfer.AdaptiveTransferEngine
import com.kshare.app.transfer.SelectedUploadItem
import com.kshare.app.ui.KShareMainScreen
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/**
 * Entry Activity orchestrating Android file/folder pickers, OS Share Sheet Intents,
 * SAF public destination selection, non-camera startup runtime permissions (BLE, Wi-Fi Direct,
 * Notifications, legacy storage on API 26-28), lazy Gesture CAMERA permission, async singleton
 * MediaPipe HandLandmarker initialization, low-latency RGBA CameraX gesture analysis,
 * Room recovery resume, key rotation/revocation, and foreground-gated E2EE clipboard sync.
 */
class MainActivity : ComponentActivity() {
    private lateinit var discoveryCoordinator: NearbyDiscoveryCoordinator
    private lateinit var transferEngine: AdaptiveTransferEngine
    private lateinit var modelHolder: MediaPipeGestureModelHolder
    private val cameraExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    private val modelLoaderExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    private var gestureAnalyzer: KShareCameraGestureAnalyzer? = null
    private val gestureSessionGen = AtomicInteger(0)
    @Volatile
    private var gestureActivationStartMs: Long = 0L

    private val queuedItemsState = mutableStateOf<List<SelectedUploadItem>>(emptyList())
    private val sharedTextState = mutableStateOf<String?>(null)
    private val gestureCameraActiveState = mutableStateOf(false)
    private val gestureStatusState = mutableStateOf("Idle")
    private val gestureMetricsState = mutableStateOf(GesturePerfMetrics())
    private val selectedPeerIdState = mutableStateOf<String?>(null)
    private val sectorTargetsState = mutableStateOf<Map<GestureSector, String>>(emptyMap())

    private val permissionsLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { _ ->
        discoveryCoordinator.startLocalNsdDiscovery()
        discoveryCoordinator.startWifiDirectDiscovery()
        discoveryCoordinator.startLowPowerBleScan()
        discoveryCoordinator.startBleAdvertisement(transferEngine.getLocalDescriptor().deviceId)
    }

    private val cameraPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            activateGestureMode()
        } else {
            gestureCameraActiveState.value = false
            gestureStatusState.value = "Camera permission denied — manual tap-to-send remains available"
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

    private val selectDestinationLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocumentTree()
    ) { treeUri ->
        if (treeUri != null) {
            val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            runCatching {
                contentResolver.takePersistableUriPermission(treeUri, flags)
            }
            transferEngine.setCustomSafDestination(treeUri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        transferEngine = AdaptiveTransferEngine(this)
        discoveryCoordinator = NearbyDiscoveryCoordinator(this, transferEngine.crypto)
        modelHolder = MediaPipeGestureModelHolder(applicationContext)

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
        val startupPermissions = discoveryCoordinator.requiredRuntimePermissions()
        if (startupPermissions.isNotEmpty()) {
            permissionsLauncher.launch(startupPermissions.toTypedArray())
        } else {
            discoveryCoordinator.startLocalNsdDiscovery()
            discoveryCoordinator.startWifiDirectDiscovery()
            discoveryCoordinator.startLowPowerBleScan()
            discoveryCoordinator.startBleAdvertisement(localDesc.deviceId)
        }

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
            val destinationLabel by transferEngine.destinationLabel.collectAsState()
            val gestureModelState by modelHolder.state.collectAsState()
            val queuedItems by queuedItemsState
            val gestureActive by gestureCameraActiveState
            val gestureStatus by gestureStatusState
            val gestureMetrics by gestureMetricsState
            val selectedPeerId by selectedPeerIdState
            val sectorTargets by sectorTargetsState

            KShareMainScreen(
                deviceName = localDesc.deviceName,
                fingerprint = transferEngine.crypto.getFingerprintHex(),
                keyEpoch = transferEngine.crypto.getKeyEpoch(),
                destinationLabel = destinationLabel,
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
                gestureModelState = gestureModelState,
                gestureMetrics = gestureMetrics,
                statusMessage = statusMsg,
                selectedPeerId = selectedPeerId,
                sectorTargets = sectorTargets,
                onPickFiles = { pickMultipleFilesLauncher.launch(arrayOf("*/*")) },
                onPickFolder = { pickFolderLauncher.launch(null) },
                onChooseDestination = { selectDestinationLauncher.launch(null) },
                onResetDestination = { transferEngine.resetDestinationToDefaultDownloads() },
                onClearQueue = { queuedItemsState.value = emptyList() },
                onToggleGestureCamera = {
                    if (gestureCameraActiveState.value) {
                        deactivateGestureMode()
                    } else {
                        val hasCam = ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
                            PackageManager.PERMISSION_GRANTED
                        if (!hasCam) {
                            cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
                        } else {
                            activateGestureMode()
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
                onRetryPublish = { transferId -> transferEngine.retryPublishTransfer(transferId) },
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

    private fun activateGestureMode() {
        gestureSessionGen.incrementAndGet()
        gestureActivationStartMs = SystemClock.elapsedRealtime()
        gestureCameraActiveState.value = true
        gestureStatusState.value = when (val s = modelHolder.state.value) {
            is GestureModelState.Ready -> "Model ready (${s.initDurationMs}ms) — pinch or grab to start"
            is GestureModelState.Error -> "Model error: ${s.message}"
            else -> "Starting camera preview & loading hand model..."
        }
        // Async singleton init on dedicated background executor — independent of discovery/transfers
        modelHolder.ensureLoadedAsync(modelLoaderExecutor)
    }

    private fun deactivateGestureMode() {
        gestureSessionGen.incrementAndGet()
        gestureCameraActiveState.value = false
        gestureStatusState.value = "Idle"
        gestureAnalyzer?.resetState()
        gestureAnalyzer?.releaseBuffers()
        gestureAnalyzer = null
        runCatching {
            val providerFuture = ProcessCameraProvider.getInstance(this)
            providerFuture.addListener({
                runCatching { providerFuture.get().unbindAll() }
            }, ContextCompat.getMainExecutor(this))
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
        val bindGen = gestureSessionGen.get()
        val cameraProviderFuture = ProcessCameraProvider.getInstance(this)
        cameraProviderFuture.addListener({
            if (!gestureCameraActiveState.value || gestureSessionGen.get() != bindGen) return@addListener
            val cameraProvider = cameraProviderFuture.get()
            val preview = Preview.Builder().build().also {
                it.surfaceProvider = previewView.surfaceProvider
            }

            gestureAnalyzer?.releaseBuffers()
            val analyzer = KShareCameraGestureAnalyzer(
                modelHolder = modelHolder,
                isFrontCamera = true,
                activationElapsedMs = gestureActivationStartMs,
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
                                    explicitManualDeviceId = selectedPeerIdState.value
                                )
                                val targetId = resolved.deviceId
                                val items = queuedItemsState.value
                                if (targetId == null) {
                                    gestureStatusState.value = "Select or calibrate a target device first"
                                } else if (items.isEmpty()) {
                                    gestureStatusState.value = "Throw ${action.sector.name} ready (${resolved.reason}) — queue files first"
                                } else {
                                    gestureStatusState.value = "Throw ${action.sector.name} (${resolved.reason})"
                                    transferEngine.sendItems(targetId, items, encryptE2EE = true, byGesture = true)
                                }
                            }
                            GestureAction.Released -> {
                                gestureStatusState.value = "Released (below throw threshold)"
                            }
                        }
                    }
                },
                onMetrics = { metrics ->
                    runOnUiThread { gestureMetricsState.value = metrics }
                },
                onError = { err ->
                    runOnUiThread { gestureStatusState.value = "CV notice: $err" }
                }
            )
            gestureAnalyzer = analyzer

            val resolutionSelector = ResolutionSelector.Builder()
                .setResolutionStrategy(
                    ResolutionStrategy(
                        Size(640, 480),
                        ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER
                    )
                )
                .build()

            val imageAnalysis = ImageAnalysis.Builder()
                .setResolutionSelector(resolutionSelector)
                .setOutputImageFormat(ImageAnalysis.OUTPUT_IMAGE_FORMAT_RGBA_8888)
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
            }.onFailure { err ->
                gestureStatusState.value = "Camera unavailable: ${err.message ?: "binding failed"}"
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
        gestureAnalyzer?.releaseBuffers()
        gestureAnalyzer = null
        modelHolder.release()
        cameraExecutor.shutdownNow()
        modelLoaderExecutor.shutdownNow()
        discoveryCoordinator.stopAll()
        transferEngine.dispose()
    }
}

