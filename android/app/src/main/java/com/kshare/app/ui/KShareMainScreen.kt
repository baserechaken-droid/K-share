package com.kshare.app.ui

import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import com.kshare.app.data.ClipboardHistoryEntity
import com.kshare.app.data.RestoredTransferRecord
import com.kshare.app.discovery.DiscoveredEndpoint
import com.kshare.app.gesture.GestureModelState
import com.kshare.app.gesture.GesturePerfMetrics
import com.kshare.app.gesture.GestureSector
import com.kshare.app.protocol.DeviceIdentityDescriptor
import com.kshare.app.transfer.AndroidTransferProgress
import com.kshare.app.transfer.AndroidTrustedDevice
import com.kshare.app.transfer.PendingIncomingOffer
import com.kshare.app.transfer.PendingPairingPrompt
import com.kshare.app.transfer.SelectedUploadItem

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun KShareMainScreen(
    deviceName: String,
    fingerprint: String,
    keyEpoch: Int,
    destinationLabel: String,
    endpoints: List<DiscoveredEndpoint>,
    peers: List<DeviceIdentityDescriptor>,
    trustedDevices: List<AndroidTrustedDevice>,
    queuedItems: List<SelectedUploadItem>,
    sharedText: String?,
    transfers: List<AndroidTransferProgress>,
    interruptedTransfers: List<RestoredTransferRecord>,
    clipboardHistory: List<ClipboardHistoryEntity>,
    pendingOffer: PendingIncomingOffer?,
    pendingPairing: PendingPairingPrompt?,
    gestureActive: Boolean,
    gestureStatus: String,
    gestureModelState: GestureModelState,
    gestureMetrics: GesturePerfMetrics,
    statusMessage: String?,
    selectedPeerId: String?,
    sectorTargets: Map<GestureSector, String>,
    onPickFiles: () -> Unit,
    onPickFolder: () -> Unit,
    onChooseDestination: () -> Unit,
    onResetDestination: () -> Unit,
    onClearQueue: () -> Unit,
    onToggleGestureCamera: () -> Unit,
    onBindGesturePreview: (PreviewView) -> Unit,
    onAssignSectorTarget: (GestureSector, String?) -> Unit,
    onConnectCoordinator: (wsUrl: String, roomId: String) -> Unit,
    onSelectEndpoint: (DiscoveredEndpoint) -> Unit,
    onSelectPeer: (DeviceIdentityDescriptor) -> Unit,
    onPairPeer: (DeviceIdentityDescriptor) -> Unit,
    onRevokeTrusted: (String) -> Unit,
    onRotateIdentity: () -> Unit,
    onSendToPeer: (String) -> Unit,
    onResumeTransfer: (String) -> Unit,
    onRetryPublish: (String) -> Unit,
    onSendClipboardText: (targetId: String, text: String, allowSensitive: Boolean) -> Unit,
    onPullSystemClipboard: () -> String?,
    onRespondOffer: (transferId: String, accept: Boolean) -> Unit,
    onConfirmPairing: (DeviceIdentityDescriptor, Boolean) -> Unit
) {
    val bgCharcoal = Color(0xFF060B18)
    val surfaceCharcoal = Color(0xFF0E1629)
    val accentCyan = Color(0xFF06B6D4)

    var selectedTab by remember { mutableIntStateOf(0) }
    var coordinatorUrl by remember { mutableStateOf("ws://192.168.1.42:3737/ws/kshare") }
    var roomId by remember { mutableStateOf("kshare-local-mesh") }
    var clipDraft by remember { mutableStateOf("") }
    var allowSensitiveClip by remember { mutableStateOf(false) }

    val tabs = listOf("Share", "Clipboard", "Trust")

    Scaffold(
        containerColor = bgCharcoal,
        topBar = {
            Column {
                TopAppBar(
                    title = {
                        Column {
                            Text(
                                text = "K-SHARE",
                                fontWeight = FontWeight.Bold,
                                color = Color.White
                            )
                            Text(
                                text = "Key ${fingerprint.take(12)} · Epoch $keyEpoch",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = Color(0xFF94A3B8)
                            )
                        }
                    },
                    colors = TopAppBarDefaults.topAppBarColors(containerColor = surfaceCharcoal)
                )
                TabRow(selectedTabIndex = selectedTab, containerColor = surfaceCharcoal) {
                    tabs.forEachIndexed { idx, label ->
                        Tab(
                            selected = selectedTab == idx,
                            onClick = { selectedTab = idx },
                            text = { Text(label, color = if (selectedTab == idx) accentCyan else Color(0xFF94A3B8)) }
                        )
                    }
                }
            }
        }
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            if (selectedTab == 0) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = surfaceCharcoal),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text("Local Node: $deviceName", style = MaterialTheme.typography.titleMedium, color = Color.White)
                            if (statusMessage != null) {
                                Text(statusMessage, style = MaterialTheme.typography.bodySmall, color = accentCyan)
                            }
                            if (!sharedText.isNullOrBlank()) {
                                Text("OS Shared Link/Text: $sharedText", style = MaterialTheme.typography.bodySmall, color = Color(0xFFE2E8F0))
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(onClick = onPickFiles, colors = ButtonDefaults.buttonColors(containerColor = accentCyan)) {
                                    Text("Add Files", color = Color(0xFF060B18), fontWeight = FontWeight.SemiBold)
                                }
                                OutlinedButton(onClick = onPickFolder) {
                                    Text("Folder", color = Color.White)
                                }
                                OutlinedButton(onClick = onToggleGestureCamera) {
                                    Text(if (gestureActive) "Stop Cam" else "Gesture", color = Color.White)
                                }
                            }
                            if (queuedItems.isNotEmpty()) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text("Queued: ${queuedItems.size} item(s)", color = Color(0xFF34D399), fontWeight = FontWeight.Medium)
                                    TextButton(onClick = onClearQueue) { Text("Clear") }
                                }
                            }
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(
                                    "Save destination: $destinationLabel",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = Color(0xFFCBD5E1)
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedButton(onClick = onChooseDestination) {
                                        Text("Choose Folder", color = Color.White, style = MaterialTheme.typography.labelSmall)
                                    }
                                    if (!destinationLabel.startsWith("Internal storage/Download/")) {
                                        TextButton(onClick = onResetDestination) {
                                            Text("Use Default", style = MaterialTheme.typography.labelSmall)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if (gestureActive) {
                    item {
                        val modelReadout = when (gestureModelState) {
                            GestureModelState.Idle -> "Model idle"
                            GestureModelState.Loading -> "Loading hand model..."
                            is GestureModelState.Ready -> {
                                val cam = if (gestureMetrics.cameraStartupMs > 0) {
                                    " · cam ${gestureMetrics.cameraStartupMs}ms"
                                } else ""
                                val avg = if (gestureMetrics.framesProcessed > 0) {
                                    " · avg ${"%.1f".format(gestureMetrics.avgFrameMs)}ms/frame"
                                } else ""
                                "Model ready in ${gestureModelState.initDurationMs}ms$cam$avg"
                            }
                            is GestureModelState.Error -> "Model error: ${gestureModelState.message}"
                        }
                        Card(
                            colors = CardDefaults.cardColors(containerColor = surfaceCharcoal),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("MediaPipe Gesture Stage — $gestureStatus", style = MaterialTheme.typography.bodySmall, color = Color.White)
                                Text(
                                    modelReadout,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = accentCyan
                                )
                                if (sectorTargets.isEmpty() && selectedPeerId == null) {
                                    Text(
                                        "Target Required: select a device below or assign a calibrated L/U/R sector before throwing.",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = Color(0xFFFBBF24)
                                    )
                                } else if (sectorTargets.isEmpty()) {
                                    Text(
                                        "Fallback Target Lock (Manual Selection): camera coordinates alone do not determine physical device positions.",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = Color(0xFFFBBF24)
                                    )
                                }
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    GestureSector.entries.forEach { sector ->
                                        val assigned = sectorTargets[sector]
                                        OutlinedButton(
                                            onClick = {
                                                val next = if (assigned != null) null else selectedPeerId
                                                onAssignSectorTarget(sector, next)
                                            }
                                        ) {
                                            Text(
                                                "${sector.name.first()}: ${assigned?.take(6) ?: "Set"}",
                                                color = if (assigned != null) accentCyan else Color.White,
                                                style = MaterialTheme.typography.labelSmall
                                            )
                                        }
                                    }
                                }
                                AndroidView(
                                    factory = { ctx -> PreviewView(ctx).also { pv -> onBindGesturePreview(pv) } },
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(210.dp)
                                )
                            }
                        }
                    }
                }

                if (interruptedTransfers.isNotEmpty()) {
                    item {
                        Text("Interrupted Transfers (Room Recovery)", style = MaterialTheme.typography.titleSmall, color = Color(0xFFFBBF24))
                    }
                    items(interruptedTransfers, key = { "int-${it.manifest.transferId}" }) { rec ->
                        val verifiedCount = rec.verifiedChunksByFile.values.sumOf { it.size }
                        val missingCount = rec.missingChunksByFile.values.sumOf { it.size }
                        Card(
                            colors = CardDefaults.cardColors(containerColor = surfaceCharcoal),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(14.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(rec.manifest.peerName, color = Color.White, fontWeight = FontWeight.Medium)
                                    Text(
                                        if (rec.valid) "Verified $verifiedCount chunks · $missingCount missing" else (rec.rejectionReason ?: "Corrupted metadata"),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = Color(0xFF94A3B8)
                                    )
                                }
                                if (rec.valid) {
                                    val readyToRetryPublish = rec.manifest.direction == "receive" &&
                                        (rec.manifest.publishState == "publish-failed" || missingCount == 0)
                                    Button(
                                        onClick = {
                                            if (readyToRetryPublish) onRetryPublish(rec.manifest.transferId)
                                            else onResumeTransfer(rec.manifest.transferId)
                                        },
                                        colors = ButtonDefaults.buttonColors(containerColor = accentCyan)
                                    ) {
                                        Text(
                                            if (readyToRetryPublish) "Retry Save" else "Resume",
                                            color = Color(0xFF060B18)
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = surfaceCharcoal),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("Offline LAN / Relay Coordinator", style = MaterialTheme.typography.titleSmall, color = Color.White)
                            OutlinedTextField(
                                value = coordinatorUrl,
                                onValueChange = { coordinatorUrl = it },
                                label = { Text("Coordinator WebSocket URL") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                                OutlinedTextField(
                                    value = roomId,
                                    onValueChange = { roomId = it },
                                    label = { Text("Room") },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f)
                                )
                                Button(
                                    onClick = { onConnectCoordinator(coordinatorUrl, roomId) },
                                    colors = ButtonDefaults.buttonColors(containerColor = accentCyan)
                                ) {
                                    Text("Connect", color = Color(0xFF060B18))
                                }
                            }
                        }
                    }
                }

                item {
                    Text("Protocol Peers (${peers.size})", style = MaterialTheme.typography.titleSmall, color = Color(0xFFE2E8F0))
                }

                items(peers, key = { it.deviceId }) { peer ->
                    val isSelected = selectedPeerId == peer.deviceId
                    Card(
                        onClick = { onSelectPeer(peer) },
                        colors = CardDefaults.cardColors(containerColor = if (isSelected) Color(0xFF172542) else surfaceCharcoal),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(peer.deviceName, color = Color.White, fontWeight = FontWeight.Medium)
                                Text(
                                    "${peer.platform.name.uppercase()} · ${peer.fingerprint.take(10)}",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = Color(0xFF94A3B8)
                                )
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(onClick = { onPairPeer(peer) }) { Text("Pair", color = Color.White) }
                                Button(
                                    enabled = queuedItems.isNotEmpty(),
                                    onClick = { onSendToPeer(peer.deviceId) },
                                    colors = ButtonDefaults.buttonColors(containerColor = accentCyan)
                                ) {
                                    Text("Send", color = Color(0xFF060B18))
                                }
                            }
                        }
                    }
                }

                item {
                    Text("Nearby Discovery Endpoints (${endpoints.size})", style = MaterialTheme.typography.titleSmall, color = Color(0xFFE2E8F0))
                }

                items(endpoints, key = { it.id }) { ep ->
                    Card(
                        onClick = { onSelectEndpoint(ep) },
                        colors = CardDefaults.cardColors(containerColor = surfaceCharcoal),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column {
                                Text(ep.name, color = Color.White, fontWeight = FontWeight.Medium)
                                Text(
                                    "${ep.transport}${ep.hostAddress?.let { " · $it:${ep.port}" } ?: ""}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = Color(0xFF94A3B8)
                                )
                            }
                            Text("Link", color = accentCyan, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }

                if (transfers.isNotEmpty()) {
                    item {
                        Text("Transfers (${transfers.size})", style = MaterialTheme.typography.titleSmall, color = Color(0xFFE2E8F0))
                    }
                    items(transfers, key = { it.transferId }) { tr ->
                        val frac = if (tr.totalBytes > 0) (tr.bytesTransferred.toFloat() / tr.totalBytes.toFloat()).coerceIn(0f, 1f) else 1f
                        Card(
                            colors = CardDefaults.cardColors(containerColor = surfaceCharcoal),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                    Text("${tr.direction.uppercase()} · ${tr.peerName}", color = Color.White, fontWeight = FontWeight.Medium)
                                    Text(tr.state, color = accentCyan, style = MaterialTheme.typography.bodySmall)
                                }
                                LinearProgressIndicator(progress = { frac }, modifier = Modifier.fillMaxWidth())
                                Text(
                                    "${tr.bytesTransferred} / ${tr.totalBytes} B${tr.verifiedSha256?.let { " · SHA-256 ${it.take(12)}" } ?: ""}",
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = Color(0xFF94A3B8)
                                )
                            }
                        }
                    }
                }
            } else if (selectedTab == 1) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = surfaceCharcoal),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("Encrypted Clipboard Sync (Trusted Only)", style = MaterialTheme.typography.titleSmall, color = Color.White)
                            OutlinedTextField(
                                value = clipDraft,
                                onValueChange = { clipDraft = it },
                                label = { Text("Text or https:// link") },
                                modifier = Modifier.fillMaxWidth()
                            )
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(checked = allowSensitiveClip, onCheckedChange = { allowSensitiveClip = it })
                                Text("Authorize sensitive values (OTP / tokens)", style = MaterialTheme.typography.labelSmall, color = Color(0xFFCBD5E1))
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(onClick = { onPullSystemClipboard()?.let { clipDraft = it } }) {
                                    Text("Paste Clipboard", color = Color.White)
                                }
                                Button(
                                    enabled = selectedPeerId != null && clipDraft.isNotBlank(),
                                    onClick = {
                                        val tid = selectedPeerId ?: return@Button
                                        onSendClipboardText(tid, clipDraft, allowSensitiveClip)
                                        clipDraft = ""
                                    },
                                    colors = ButtonDefaults.buttonColors(containerColor = accentCyan)
                                ) {
                                    Text("Send E2EE", color = Color(0xFF060B18))
                                }
                            }
                        }
                    }
                }
                item {
                    Text("Clipboard History (${clipboardHistory.size})", style = MaterialTheme.typography.titleSmall, color = Color(0xFFE2E8F0))
                }
                items(clipboardHistory, key = { it.clipId }) { entry ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = surfaceCharcoal),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(
                                "${entry.direction.uppercase()} · ${entry.senderName} · ${entry.contentType}",
                                style = MaterialTheme.typography.labelSmall,
                                color = accentCyan
                            )
                            Text(
                                entry.textContent ?: "[Encrypted PNG image]",
                                color = Color.White,
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                }
            } else {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = surfaceCharcoal),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("Device Identity & Keys", style = MaterialTheme.typography.titleSmall, color = Color.White)
                            Text(
                                "Fingerprint: ${fingerprint.take(32)}...",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                color = Color(0xFF94A3B8)
                            )
                            OutlinedButton(onClick = onRotateIdentity) {
                                Text("Rotate Device Keys (Epoch ${keyEpoch + 1})", color = accentCyan)
                            }
                        }
                    }
                }
                item {
                    Text("Trusted Paired Devices (${trustedDevices.size})", style = MaterialTheme.typography.titleSmall, color = Color(0xFFE2E8F0))
                }
                items(trustedDevices, key = { it.deviceId }) { dev ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = surfaceCharcoal),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(dev.deviceName, color = Color.White, fontWeight = FontWeight.Medium)
                                Text(
                                    "${dev.fingerprint.take(16)} · ${if (dev.revoked) "REVOKED" else "ACTIVE"}",
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (dev.revoked) Color(0xFFF87171) else Color(0xFF34D399)
                                )
                            }
                            if (!dev.revoked) {
                                TextButton(onClick = { onRevokeTrusted(dev.deviceId) }) {
                                    Text("Revoke", color = Color(0xFFF87171))
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (pendingOffer != null) {
        AlertDialog(
            onDismissRequest = { onRespondOffer(pendingOffer.offer.transferId, false) },
            title = { Text("Incoming Transfer Request") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("From: ${pendingOffer.senderName}")
                    Text(if (pendingOffer.isTrusted) "Status: Trusted Peer" else "Status: Unpaired Peer (Verify before accepting)")
                    Text("Items: ${pendingOffer.offer.files.size} (${pendingOffer.offer.totalBytes} bytes)")
                    pendingOffer.offer.files.take(5).forEach { f ->
                        Text("• ${f.relativePath}", style = MaterialTheme.typography.bodySmall)
                    }
                }
            },
            confirmButton = {
                Button(onClick = { onRespondOffer(pendingOffer.offer.transferId, true) }) { Text("Accept & Verify") }
            },
            dismissButton = {
                TextButton(onClick = { onRespondOffer(pendingOffer.offer.transferId, false) }) { Text("Decline") }
            }
        )
    }

    if (pendingPairing != null) {
        AlertDialog(
            onDismissRequest = { onConfirmPairing(pendingPairing.peer, false) },
            title = { Text("Verify Pairing Code") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Confirm this 6-digit SAS code matches on ${pendingPairing.peer.deviceName}:")
                    Text(
                        text = pendingPairing.sasCode,
                        style = MaterialTheme.typography.headlineMedium,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "Key: ${pendingPairing.peer.fingerprint.take(24)}...",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )
                }
            },
            confirmButton = {
                Button(onClick = { onConfirmPairing(pendingPairing.peer, true) }) { Text("Codes Match") }
            },
            dismissButton = {
                TextButton(onClick = { onConfirmPairing(pendingPairing.peer, false) }) { Text("Reject") }
            }
        )
    }
}
