package com.kshare.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.kshare.app.discovery.DiscoveredEndpoint

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun KShareMainScreen(
    deviceName: String,
    endpoints: List<DiscoveredEndpoint>,
    onPickFiles: () -> Unit,
    onToggleGestureCamera: () -> Unit,
    onSelectEndpoint: (DiscoveredEndpoint) -> Unit
) {
    val bgCharcoal = Color(0xFF0B0D11)
    val surfaceCharcoal = Color(0xFF12151C)
    val accentBlue = Color(0xFF2563EB)

    Scaffold(
        containerColor = bgCharcoal,
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = "K-SHARE",
                        fontWeight = FontWeight.Bold,
                        color = Color.White
                    )
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = surfaceCharcoal)
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Card(
                colors = CardDefaults.cardColors(containerColor = surfaceCharcoal),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(
                        text = "Local Node: $deviceName",
                        style = MaterialTheme.typography.titleMedium,
                        color = Color.White
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "See a nearby device. Grab a file. Share instantly.",
                        style = MaterialTheme.typography.bodySmall,
                        color = Color(0xFF94A3B8)
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Button(
                            onClick = onPickFiles,
                            colors = ButtonDefaults.buttonColors(containerColor = accentBlue)
                        ) {
                            Text("Select Files")
                        }
                        OutlinedButton(onClick = onToggleGestureCamera) {
                            Text("Gesture Mode", color = Color.White)
                        }
                    }
                }
            }

            Text(
                text = "Nearby Compatible Devices (${endpoints.size})",
                style = MaterialTheme.typography.titleSmall,
                color = Color(0xFFE2E8F0)
            )

            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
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
                                    text = ep.transport,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = Color(0xFF94A3B8)
                                )
                            }
                            Text("Send", color = accentBlue, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        }
    }
}
