package com.kshare.app

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.*
import com.kshare.app.discovery.NearbyDiscoveryCoordinator
import com.kshare.app.ui.KShareMainScreen

/**
 * Entry Activity handling standard launch and incoming OS Share Sheet Intents
 * (single or mixed multiple files, images, videos, PDFs, or text links from any app).
 */
class MainActivity : ComponentActivity() {
    private lateinit var discoveryCoordinator: NearbyDiscoveryCoordinator
    private val sharedUrisState = mutableStateOf<List<Uri>>(emptyList())
    private val sharedTextState = mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        discoveryCoordinator = NearbyDiscoveryCoordinator(this)
        discoveryCoordinator.startLocalNsdDiscovery()
        handleIncomingShareIntent(intent)

        setContent {
            val endpointsMap by discoveryCoordinator.endpoints.collectAsState()
            val sharedUris by sharedUrisState

            KShareMainScreen(
                deviceName = "${Build.MANUFACTURER} ${Build.MODEL}",
                endpoints = endpointsMap.values.toList(),
                onPickFiles = { /* Launch ActivityResultContracts.OpenMultipleDocuments */ },
                onToggleGestureCamera = { /* Toggle CameraX HandGestureAnalyzer */ },
                onSelectEndpoint = { endpoint ->
                    if (sharedUris.isNotEmpty()) {
                        // Dispatch queued OS-shared URIs via AdaptiveTransferEngine
                    }
                }
            )
        }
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
                    sharedUrisState.value = listOf(uri)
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
                    sharedUrisState.value = uris
                }
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        discoveryCoordinator.stopAll()
    }
}
