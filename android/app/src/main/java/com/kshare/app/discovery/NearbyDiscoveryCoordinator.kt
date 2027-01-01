package com.kshare.app.discovery

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.NetworkInfo
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WpsInfo
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pDevice
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import android.os.ParcelUuid
import androidx.core.content.ContextCompat
import com.kshare.app.protocol.KShareProtocolConstants
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.util.UUID

data class DiscoveredEndpoint(
    val id: String,
    val name: String,
    val transport: String,
    val hostAddress: String? = null,
    val port: Int? = null,
    val rssi: Int? = null,
    val p2pDeviceAddress: String? = null
)

/**
 * Coordinates Android native NSD (mDNS/Bonjour), BLE advertisements/scanning,
 * and Wi-Fi Direct P2P peer discovery/negotiation with proper runtime permission
 * checks and clean callback/receiver lifecycle management.
 */
class NearbyDiscoveryCoordinator(private val context: Context) {

    private val nsdManager = context.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val btManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val wifiP2pManager = context.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
    private val wifiP2pChannel: WifiP2pManager.Channel? =
        wifiP2pManager?.initialize(context, context.mainLooper, null)

    private val _endpoints = MutableStateFlow<Map<String, DiscoveredEndpoint>>(emptyMap())
    val endpoints: StateFlow<Map<String, DiscoveredEndpoint>> = _endpoints

    private val _wifiDirectGroupOwnerIp = MutableStateFlow<String?>(null)
    val wifiDirectGroupOwnerIp: StateFlow<String?> = _wifiDirectGroupOwnerIp

    private var discoveryListener: NsdManager.DiscoveryListener? = null
    private var registrationListener: NsdManager.RegistrationListener? = null
    private var bleScanCallback: ScanCallback? = null
    private var bleAdvertiseCallback: AdvertiseCallback? = null
    private var wifiP2pReceiver: BroadcastReceiver? = null
    private var localServiceName: String? = null

    private val kshareBleUuid = ParcelUuid(UUID.fromString("0000FE9A-0000-1000-8000-00805F9B34FB"))

    fun requiredRuntimePermissions(): List<String> {
        val perms = mutableListOf(Manifest.permission.CAMERA)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            perms += Manifest.permission.NEARBY_WIFI_DEVICES
            perms += Manifest.permission.POST_NOTIFICATIONS
        } else {
            perms += Manifest.permission.ACCESS_FINE_LOCATION
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            perms += Manifest.permission.BLUETOOTH_SCAN
            perms += Manifest.permission.BLUETOOTH_ADVERTISE
            perms += Manifest.permission.BLUETOOTH_CONNECT
        }
        return perms
    }

    private fun hasPermission(permission: String): Boolean {
        return ContextCompat.checkSelfPermission(context, permission) == PackageManager.PERMISSION_GRANTED
    }

    fun registerLocalNsdService(serviceName: String, tcpPort: Int) {
        if (tcpPort <= 0 || registrationListener != null) return
        val info = NsdServiceInfo().apply {
            this.serviceName = serviceName
            this.serviceType = KShareProtocolConstants.NSD_SERVICE_TYPE
            this.port = tcpPort
        }
        val listener = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(nsdServiceInfo: NsdServiceInfo) {
                localServiceName = nsdServiceInfo.serviceName
            }
            override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                registrationListener = null
            }
            override fun onServiceUnregistered(serviceInfo: NsdServiceInfo) {
                registrationListener = null
            }
            override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
        }
        registrationListener = listener
        runCatching {
            nsdManager.registerService(info, NsdManager.PROTOCOL_DNS_SD, listener)
        }.onFailure {
            registrationListener = null
        }
    }

    fun startLocalNsdDiscovery() {
        if (discoveryListener != null) return
        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {}
            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                if (serviceInfo.serviceName == localServiceName) return
                runCatching {
                    @Suppress("DEPRECATION")
                    nsdManager.resolveService(serviceInfo, object : NsdManager.ResolveListener {
                        override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) {}
                        override fun onServiceResolved(info: NsdServiceInfo) {
                            if (info.serviceName == localServiceName) return
                            @Suppress("DEPRECATION")
                            val host = info.host?.hostAddress
                            val endpoint = DiscoveredEndpoint(
                                id = info.serviceName,
                                name = info.serviceName,
                                transport = "local-wifi-tcp",
                                hostAddress = host,
                                port = info.port
                            )
                            _endpoints.value = _endpoints.value + (endpoint.id to endpoint)
                        }
                    })
                }
            }

            override fun onServiceLost(serviceInfo: NsdServiceInfo) {
                _endpoints.value = _endpoints.value - serviceInfo.serviceName
            }

            override fun onDiscoveryStopped(serviceType: String) {
                discoveryListener = null
            }
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                discoveryListener = null
            }
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
                discoveryListener = null
            }
        }
        discoveryListener = listener
        runCatching {
            nsdManager.discoverServices(
                KShareProtocolConstants.NSD_SERVICE_TYPE,
                NsdManager.PROTOCOL_DNS_SD,
                listener
            )
        }.onFailure {
            discoveryListener = null
        }
    }

    @SuppressLint("MissingPermission")
    fun startLowPowerBleScan() {
        if (bleScanCallback != null) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            if (!hasPermission(Manifest.permission.BLUETOOTH_SCAN)) return
        } else if (!hasPermission(Manifest.permission.ACCESS_FINE_LOCATION)) {
            return
        }

        val scanner = btManager?.adapter?.bluetoothLeScanner ?: return
        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                val hasKShareUuid = result.scanRecord?.serviceUuids?.contains(kshareBleUuid) == true
                if (!hasKShareUuid) return
                val addr = result.device.address
                val safeName = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S || hasPermission(Manifest.permission.BLUETOOTH_CONNECT)) {
                    result.device.name ?: "K-SHARE BLE Peer"
                } else {
                    "K-SHARE BLE Peer"
                }
                _endpoints.value = _endpoints.value + (
                    addr to DiscoveredEndpoint(
                        id = addr,
                        name = safeName,
                        transport = "ble-discovery",
                        rssi = result.rssi
                    )
                )
            }
        }
        val filter = ScanFilter.Builder().setServiceUuid(kshareBleUuid).build()
        val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_POWER).build()
        bleScanCallback = callback
        runCatching {
            scanner.startScan(listOf(filter), settings, callback)
        }.onFailure {
            bleScanCallback = null
        }
    }

    @SuppressLint("MissingPermission")
    fun startBleAdvertisement(deviceShortId: String) {
        if (bleAdvertiseCallback != null) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && !hasPermission(Manifest.permission.BLUETOOTH_ADVERTISE)) {
            return
        }
        val advertiser = btManager?.adapter?.bluetoothLeAdvertiser ?: return
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_POWER)
            .setConnectable(false)
            .build()
        val data = AdvertiseData.Builder()
            .addServiceUuid(kshareBleUuid)
            .addServiceData(kshareBleUuid, deviceShortId.toByteArray(Charsets.UTF_8).take(8).toByteArray())
            .build()
        val cb = object : AdvertiseCallback() {}
        bleAdvertiseCallback = cb
        runCatching {
            advertiser.startAdvertising(settings, data, cb)
        }.onFailure {
            bleAdvertiseCallback = null
        }
    }

    @SuppressLint("MissingPermission")
    fun startWifiDirectDiscovery() {
        val manager = wifiP2pManager ?: return
        val channel = wifiP2pChannel ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (!hasPermission(Manifest.permission.NEARBY_WIFI_DEVICES)) return
        } else if (!hasPermission(Manifest.permission.ACCESS_FINE_LOCATION)) {
            return
        }

        if (wifiP2pReceiver == null) {
            val receiver = object : BroadcastReceiver() {
                override fun onReceive(ctx: Context, intent: Intent) {
                    when (intent.action) {
                        WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION -> {
                            manager.requestPeers(channel) { peers ->
                                val updated = _endpoints.value.toMutableMap()
                                for (dev: WifiP2pDevice in peers.deviceList) {
                                    updated["p2p:${dev.deviceAddress}"] = DiscoveredEndpoint(
                                        id = "p2p:${dev.deviceAddress}",
                                        name = dev.deviceName.ifBlank { dev.deviceAddress },
                                        transport = "wifi-p2p-direct",
                                        p2pDeviceAddress = dev.deviceAddress
                                    )
                                }
                                _endpoints.value = updated
                            }
                        }
                        WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION -> {
                            @Suppress("DEPRECATION")
                            val netInfo = intent.getParcelableExtra<NetworkInfo>(WifiP2pManager.EXTRA_NETWORK_INFO)
                            if (netInfo?.isConnected == true) {
                                manager.requestConnectionInfo(channel) { info ->
                                    _wifiDirectGroupOwnerIp.value = info?.groupOwnerAddress?.hostAddress
                                }
                            } else {
                                _wifiDirectGroupOwnerIp.value = null
                            }
                        }
                    }
                }
            }
            wifiP2pReceiver = receiver
            val filter = IntentFilter().apply {
                addAction(WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION)
                addAction(WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("DEPRECATION")
                context.registerReceiver(receiver, filter)
            }
        }

        manager.discoverPeers(channel, null)
    }

    @SuppressLint("MissingPermission")
    fun connectWifiDirectPeer(macAddress: String, onResult: (Boolean) -> Unit = {}) {
        val manager = wifiP2pManager ?: return onResult(false)
        val channel = wifiP2pChannel ?: return onResult(false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (!hasPermission(Manifest.permission.NEARBY_WIFI_DEVICES)) return onResult(false)
        } else if (!hasPermission(Manifest.permission.ACCESS_FINE_LOCATION)) {
            return onResult(false)
        }
        val config = WifiP2pConfig().apply {
            deviceAddress = macAddress
            wps.setup = WpsInfo.PBC
        }
        manager.connect(channel, config, object : WifiP2pManager.ActionListener {
            override fun onSuccess() = onResult(true)
            override fun onFailure(reason: Int) = onResult(false)
        })
    }

    @SuppressLint("MissingPermission")
    fun stopAll() {
        discoveryListener?.let {
            runCatching { nsdManager.stopServiceDiscovery(it) }
        }
        discoveryListener = null

        registrationListener?.let {
            runCatching { nsdManager.unregisterService(it) }
        }
        registrationListener = null

        bleScanCallback?.let { cb ->
            runCatching { btManager?.adapter?.bluetoothLeScanner?.stopScan(cb) }
        }
        bleScanCallback = null

        bleAdvertiseCallback?.let { cb ->
            runCatching { btManager?.adapter?.bluetoothLeAdvertiser?.stopAdvertising(cb) }
        }
        bleAdvertiseCallback = null

        wifiP2pReceiver?.let { r ->
            runCatching { context.unregisterReceiver(r) }
        }
        wifiP2pReceiver = null
        wifiP2pChannel?.let { ch ->
            runCatching { wifiP2pManager?.stopPeerDiscovery(ch, null) }
        }
    }
}
