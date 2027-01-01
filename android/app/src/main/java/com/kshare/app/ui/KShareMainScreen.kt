package com.kshare.app.ui

import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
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
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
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
import com.kshare.app.discovery.DiscoveredEndpoint
import com.kshare.app.protocol.DeviceIdentityDescriptor
import com.kshare.app.transfer.AndroidTransferProgress
import com.kshare.app.transfer.PendingIncomingOffer
import com.kshare.app.transfer.PendingPairingPrompt
import com.kshare.app.transfer.SelectedUploadItem

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun KShareMainScreen(
    deviceName: String,
    fingerprint: String,
    endpoints: List<DiscoveredEndpoint>,
    peers: List<DeviceIdentityDescriptor>,
    queuedItems: List<SelectedUploadItem>,
    sharedText: String?,
    transfers: List<AndroidTransferProgress>,
    pendingOffer: PendingIncomingOffer?,
    pendingPairing: PendingPairingPrompt?,
    gestureActive: Boolean,
    gestureStatus: String,
    statusMessage: String?,
    selectedPeerId: String?,
    onPickFiles: () -> Unit,
    onPickFolder: () -> Unit,
    onClearQueue: () -> Unit,
    onToggleGestureCamera: () -> Unit,
    onBindGesturePreview: (PreviewView) -> Unit,
    onConnectCoordinator: (wsUrl: String, roomId: String) -> Unit,
    onSelectEndpoint: (DiscoveredEndpoint) -> Unit,
    onSelectPeer: (DeviceIdentityDescriptor) -> Unit,
    onPairPeer: (DeviceIdentityDescriptor) -> Unit,
    onSendToPeer: (String) -> Unit,
    onRespondOffer: (transferId: String, accept: Boolean) -> Unit,
    onConfirmPairing: (DeviceIdentityDescriptor, Boolean) -> Unit
) {
    val bgCharcoal = Color(0xFF0B0D11)
    val surfaceCharcoal = Color(0xFF12151C)
    val accentBlue = Color(0xFF2563EB)

    var coordinatorUrl by remember { mutableStateOf("ws://192.168.1.42:3737/ws/kshare") }
    var roomId by remember { mutableStateOf("kshare-local-mesh") }

    Scaffold(
        containerColor = bgCharcoal,
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = "K-SHARE",
                            fontWeight = FontWeight.Bold,
                            color = Color.White
                        )
                        Text(
                            text = "Key ${fingerprint.take(12)}",
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            color = Color(0xFF94A3B8)
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = surfaceCharcoal)
            )
        }
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = surfaceCharcoal),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(
                            text = "Local Node: $deviceName",
                            style = MaterialTheme.typography.titleMedium,
                            color = Color.White
                        )
                        if (statusMessage != null) {
                            Text(
                                text = statusMessage,
                                style = MaterialTheme.typography.bodySmall,
                                color = Color(0xFF60A5FA)
                            )
                        }
                        if (!sharedText.isNullOrBlank()) {
                            Text(
                                text = "OS Shared Link/Text: $sharedText",
                                style = MaterialTheme.typography.bodySmall,
                                color = Color(0xFFE2E8F0)
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                onClick = onPickFiles,
                                colors = ButtonDefaults.buttonColors(containerColor = accentBlue)
                            ) {
                                Text("Add Files")
                            }
                            OutlinedButton(onClick = onPickFolder) {
                                Text("Add Folder", color = Color.White)
                            }
                            OutlinedButton(onClick = onToggleGestureCamera) {
                                Text(if (gestureActive) "Stop Camera" else "Gesture Mode", color = Color.White)
                            }
                        }
                        if (queuedItems.isNotEmpty()) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "Queued: ${queuedItems.size} item(s)",
                                    color = Color(0xFF34D399),
                                    fontWeight = FontWeight.Medium
                                )
                                TextButton(onClick = onClearQueue) {
                                    Text("Clear")
                                }
                            }
                        }
                    }
                }
            }

            if (gestureActive) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = surfaceCharcoal),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(
                                text = "On-Device MediaPipe Gesture Stage — $gestureStatus",
                                style = MaterialTheme.typography.bodySmall,
                                color = Color.White
                            )
                            AndroidView(
                                factory = { ctx ->
                                    PreviewView(ctx).also { pv -> onBindGesturePreview(pv) }
                                },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(210.dp)
                            )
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
                        Text(
                            text = "Offline LAN / Relay Coordinator",
                            style = MaterialTheme.typography.titleSmall,
                            color = Color.White
                        )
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
                                colors = ButtonDefaults.buttonColors(containerColor = accentBlue)
                            ) {
                                Text("Connect")
                            }
                        }
                    }
                }
            }

            item {
                Text(
                    text = "Protocol Peers (${peers.size})",
                    style = MaterialTheme.typography.titleSmall,
                    color = Color(0xFFE2E8F0)
                )
            }

            items(peers, key = { it.deviceId }) { peer ->
                val isSelected = selectedPeerId == peer.deviceId
                Card(
                    onClick = { onSelectPeer(peer) },
                    colors = CardDefaults.cardColors(
                        containerColor = if (isSelected) Color(0xFF1E293B) else surfaceCharcoal
                    ),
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
                                text = "${peer.platform.name.uppercase()} · ${peer.fingerprint.take(10)}",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = Color(0xFF94A3B8)
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(onClick = { onPairPeer(peer) }) {
                                Text("Pair", color = Color.White)
                            }
                            Button(
                                enabled = queuedItems.isNotEmpty(),
                                onClick = { onSendToPeer(peer.deviceId) },
                                colors = ButtonDefaults.buttonColors(containerColor = accentBlue)
                            ) {
                                Text("Send")
                            }
                        }
                    }
                }
            }

            item {
                Text(
                    text = "Nearby Hardware Endpoints (${endpoints.size})",
                    style = MaterialTheme.typography.titleSmall,
                    color = Color(0xFFE2E8F0)
                )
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
                                text = "${ep.transport}${ep.hostAddress?.let { " · $it:${ep.port}" } ?: ""}",
                                style = MaterialTheme.typography.bodySmall,
                                color = Color(0xFF94A3B8)
                            )
                        }
                        Text("Link", color = accentBlue, fontWeight = FontWeight.SemiBold)
                    }
                }
            }

            if (transfers.isNotEmpty()) {
                item {
                    Text(
                        text = "Transfers (${transfers.size})",
                        style = MaterialTheme.typography.titleSmall,
                        color = Color(0xFFE2E8F0)
                    )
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
                                Text(tr.state, color = Color(0xFF60A5FA), style = MaterialTheme.typography.bodySmall)
                            }
                            LinearProgressIndicator(progress = { frac }, modifier = Modifier.fillMaxWidth())
                            Text(
                                text = "${tr.bytesTransferred} / ${tr.totalBytes} B${tr.verifiedSha256?.let { " · SHA-256 ${it.take(12)}" } ?: ""}",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = Color(0xFF94A3B8)
                            )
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
                Button(onClick = { onRespondOffer(pendingOffer.offer.transferId, true) }) {
                    Text("Accept & Verify")
                }
            },
            dismissButton = {
                TextButton(onClick = { onRespondOffer(pendingOffer.offer.transferId, false) }) {
                    Text("Decline")
                }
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
                Button(onClick = { onConfirmPairing(pendingPairing.peer, true) }) {
                    Text("Codes Match")
                }
            },
            dismissButton = {
                TextButton(onClick = { onConfirmPairing(pendingPairing.peer, false) }) {
                    Text("Reject")
                }
            }
        )
    }
}
