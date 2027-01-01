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
import android.net.wifi.WifiManager
import android.net.wifi.WpsInfo
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pDevice
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import android.os.ParcelUuid
import androidx.core.content.ContextCompat
import com.kshare.app.protocol.DeviceIdentityDescriptor
import com.kshare.app.protocol.KShareJson
import com.kshare.app.protocol.KShareProtocolConstants
import com.kshare.app.protocol.LanDiscoveryBeacon
import com.kshare.app.protocol.ProtocolCanonicalizer
import com.kshare.app.security.CryptoIdentityManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.net.DatagramPacket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.MulticastSocket
import java.net.NetworkInterface
import java.util.Base64
import java.util.UUID

data class DiscoveredEndpoint(
    val id: String,
    val name: String,
    val transport: String,
    val hostAddress: String? = null,
    val port: Int? = null,
    val rssi: Int? = null,
    val p2pDeviceAddress: String? = null,
    val wsCoordinatorUrl: String? = null,
    val descriptor: DeviceIdentityDescriptor? = null,
    val lastSeenAt: Long = System.currentTimeMillis()
)

/**
 * Unified offline discovery coordinator bridging Android NSD (mDNS), signed UDP LAN broadcast +
 * multicast beacons (`239.255.77.88:41234`), BLE advertisements/scanning, and Wi-Fi Direct P2P.
 * Deduplicates peers across transports by verified deviceId and evicts stale entries via TTL.
 */
class NearbyDiscoveryCoordinator(
    private val context: Context,
    private val crypto: CryptoIdentityManager? = null,
    private val staleTtlMs: Long = 12_000L
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val nsdManager = context.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val btManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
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

    private var multicastLock: WifiManager.MulticastLock? = null
    private var udpSocket: MulticastSocket? = null
    private var udpListenJob: Job? = null
    private var udpBroadcastJob: Job? = null
    private var sweepJob: Job? = null

    private val kshareBleUuid = ParcelUuid(UUID.fromString("0000FE9A-0000-1000-8000-00805F9B34FB"))

    /**
     * Startup permissions for local discovery & notifications ONLY.
     * CAMERA is intentionally NOT requested here — it is requested lazily when Gesture mode opens.
     */
    fun requiredRuntimePermissions(): List<String> {
        val perms = mutableListOf<String>()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            perms += Manifest.permission.NEARBY_WIFI_DEVICES
            perms += Manifest.permission.POST_NOTIFICATIONS
        } else {
            perms += Manifest.permission.ACCESS_FINE_LOCATION
        }
        if (Build.VERSION.SDK_INT <= Build.VERSION_CODES.P) {
            perms += Manifest.permission.WRITE_EXTERNAL_STORAGE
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

    private fun hasNearbyOrLocationPermission(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            hasPermission(Manifest.permission.NEARBY_WIFI_DEVICES) ||
                hasPermission(Manifest.permission.ACCESS_FINE_LOCATION)
        } else {
            hasPermission(Manifest.permission.ACCESS_FINE_LOCATION)
        }
    }

    fun getLocalIpv4Address(): String? = runCatching {
        NetworkInterface.getNetworkInterfaces()?.toList()
            ?.filter { it.isUp && !it.isLoopback }
            ?.flatMap { it.inetAddresses.toList() }
            ?.firstOrNull { it is Inet4Address && !it.isLoopbackAddress }
            ?.hostAddress
    }.getOrNull()

    private fun upsertEndpoint(endpoint: DiscoveredEndpoint) {
        val current = _endpoints.value.toMutableMap()
        val existing = current[endpoint.id]
        val merged = if (existing != null) {
            existing.copy(
                name = endpoint.name.ifBlank { existing.name },
                hostAddress = endpoint.hostAddress ?: existing.hostAddress,
                port = endpoint.port ?: existing.port,
                rssi = endpoint.rssi ?: existing.rssi,
                p2pDeviceAddress = endpoint.p2pDeviceAddress ?: existing.p2pDeviceAddress,
                wsCoordinatorUrl = endpoint.wsCoordinatorUrl ?: existing.wsCoordinatorUrl,
                descriptor = endpoint.descriptor ?: existing.descriptor,
                transport = if (endpoint.port != null && endpoint.hostAddress != null) endpoint.transport else existing.transport,
                lastSeenAt = endpoint.lastSeenAt
            )
        } else {
            endpoint
        }
        current[endpoint.id] = merged
        _endpoints.value = current
    }

    fun sweepStaleEndpoints(now: Long = System.currentTimeMillis()) {
        val filtered = _endpoints.value.filterValues { now - it.lastSeenAt <= staleTtlMs }
        if (filtered.size != _endpoints.value.size) {
            _endpoints.value = filtered
        }
    }

    /**
     * Starts signed UDP LAN broadcast + multicast discovery (`239.255.77.88:41234`) so Android
     * discovers Windows/Linux/macOS K-SHARE desktop agents directly without an internet server.
     */
    fun startUdpLanDiscovery(
        localDescriptorProvider: () -> DeviceIdentityDescriptor,
        localTcpPort: Int,
        wsCoordinatorUrl: String? = null,
        onVerifiedDescriptor: (DeviceIdentityDescriptor) -> Unit = {}
    ) {
        if (udpListenJob?.isActive == true) return
        val localId = localDescriptorProvider().deviceId
        runCatching {
            val lock = wifiManager?.createMulticastLock("kshare_udp_discovery")?.apply {
                setReferenceCounted(false)
                acquire()
            }
            multicastLock = lock

            val sock = MulticastSocket(KShareProtocolConstants.UDP_DISCOVERY_PORT).apply {
                reuseAddress = true
                broadcast = true
            }
            val group = InetAddress.getByName(KShareProtocolConstants.UDP_MULTICAST_GROUP)
            runCatching { sock.joinGroup(group) }
            udpSocket = sock

            udpListenJob = scope.launch {
                val buf = ByteArray(16 * 1024)
                while (isActive && !sock.isClosed) {
                    val pkt = DatagramPacket(buf, buf.size)
                    val ok = runCatching { sock.receive(pkt) }.isSuccess
                    if (!ok) break
                    val raw = String(pkt.data, pkt.offset, pkt.length, Charsets.UTF_8)
                    val remoteIp = pkt.address?.hostAddress
                    handleIncomingUdpBeacon(raw, remoteIp, localId, onVerifiedDescriptor)
                }
            }

            udpBroadcastJob = scope.launch {
                while (isActive && !sock.isClosed) {
                    runCatching {
                        val desc = localDescriptorProvider()
                        val unsigned = LanDiscoveryBeacon(
                            kind = "kshare-discovery-v2",
                            descriptor = desc,
                            tcpPort = localTcpPort,
                            wsCoordinatorUrl = wsCoordinatorUrl,
                            issuedAt = System.currentTimeMillis(),
                            nonce = Base64.getEncoder().encodeToString(UUID.randomUUID().toString().toByteArray()),
                            signature = ""
                        )
                        val sig = crypto?.signPayload(ProtocolCanonicalizer.buildCanonicalBeaconBytes(unsigned)) ?: ""
                        val signed = unsigned.copy(signature = sig)
                        val bytes = KShareJson.encodeToString(signed).toByteArray(Charsets.UTF_8)
                        val bcast = InetAddress.getByName("255.255.255.255")
                        sock.send(DatagramPacket(bytes, bytes.size, bcast, KShareProtocolConstants.UDP_DISCOVERY_PORT))
                        sock.send(DatagramPacket(bytes, bytes.size, group, KShareProtocolConstants.UDP_DISCOVERY_PORT))
                    }
                    delay(3_000L)
                }
            }

            if (sweepJob?.isActive != true) {
                sweepJob = scope.launch {
                    while (isActive) {
                        delay(4_000L)
                        sweepStaleEndpoints()
                    }
                }
            }
        }
    }

    private fun handleIncomingUdpBeacon(
        raw: String,
        remoteIp: String?,
        localDeviceId: String,
        onVerifiedDescriptor: (DeviceIdentityDescriptor) -> Unit
    ) {
        val v2 = runCatching { KShareJson.decodeFromString<LanDiscoveryBeacon>(raw) }.getOrNull()
        if (v2 != null && v2.kind == "kshare-discovery-v2") {
            val desc = v2.descriptor
            if (desc.deviceId == localDeviceId) return
            if (kotlin.math.abs(System.currentTimeMillis() - v2.issuedAt) > KShareProtocolConstants.REPLAY_WINDOW_MS) return
            val mgr = crypto
            if (mgr != null) {
                if (!mgr.verifyDescriptorIdentity(desc)) return
                val validSig = mgr.verifyPayload(
                    desc.publicKeySpki,
                    ProtocolCanonicalizer.buildCanonicalBeaconBytes(v2),
                    v2.signature
                )
                if (!validSig) return
            }
            val host = desc.tcpEndpoint?.host ?: remoteIp
            val port = if (v2.tcpPort > 0) v2.tcpPort else desc.tcpEndpoint?.port
            val enrichedDesc = if (host != null && port != null) {
                desc.copy(tcpEndpoint = com.kshare.app.protocol.TcpEndpointInfo(host, port))
            } else {
                desc
            }
            upsertEndpoint(
                DiscoveredEndpoint(
                    id = desc.deviceId,
                    name = desc.deviceName,
                    transport = "local-wifi-tcp",
                    hostAddress = host,
                    port = port,
                    wsCoordinatorUrl = v2.wsCoordinatorUrl ?: desc.wsCoordinatorUrl,
                    descriptor = enrichedDesc,
                    lastSeenAt = System.currentTimeMillis()
                )
            )
            onVerifiedDescriptor(enrichedDesc)
            return
        }

        // Legacy kshare-lan-beacon fallback compatibility
        runCatching {
            val obj = KShareJson.parseToJsonElement(raw).jsonObject
            if (obj["kind"]?.jsonPrimitive?.content == "kshare-lan-beacon") {
                val devId = obj["deviceId"]?.jsonPrimitive?.content ?: return
                if (devId == localDeviceId) return
                val devName = obj["deviceName"]?.jsonPrimitive?.content ?: devId
                val tcpPort = obj["tcpPort"]?.jsonPrimitive?.content?.toIntOrNull()
                val wsUrl = obj["wsUrl"]?.jsonPrimitive?.content
                upsertEndpoint(
                    DiscoveredEndpoint(
                        id = devId,
                        name = devName,
                        transport = "local-wifi-tcp",
                        hostAddress = remoteIp,
                        port = tcpPort,
                        wsCoordinatorUrl = wsUrl,
                        lastSeenAt = System.currentTimeMillis()
                    )
                )
            }
        }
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
                            upsertEndpoint(
                                DiscoveredEndpoint(
                                    id = info.serviceName,
                                    name = info.serviceName,
                                    transport = "local-wifi-tcp",
                                    hostAddress = host,
                                    port = info.port,
                                    lastSeenAt = System.currentTimeMillis()
                                )
                            )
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
                upsertEndpoint(
                    DiscoveredEndpoint(
                        id = addr,
                        name = safeName,
                        transport = "ble-discovery",
                        rssi = result.rssi,
                        lastSeenAt = System.currentTimeMillis()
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
        if (!hasNearbyOrLocationPermission()) return

        if (wifiP2pReceiver == null) {
            val receiver = object : BroadcastReceiver() {
                override fun onReceive(ctx: Context, intent: Intent) {
                    when (intent.action) {
                        WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION -> {
                            manager.requestPeers(channel) { peers ->
                                for (dev: WifiP2pDevice in peers.deviceList) {
                                    upsertEndpoint(
                                        DiscoveredEndpoint(
                                            id = "p2p:${dev.deviceAddress}",
                                            name = dev.deviceName.ifBlank { dev.deviceAddress },
                                            transport = "wifi-p2p-direct",
                                            p2pDeviceAddress = dev.deviceAddress,
                                            lastSeenAt = System.currentTimeMillis()
                                        )
                                    )
                                }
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
        if (!hasNearbyOrLocationPermission()) return onResult(false)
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
        udpListenJob?.cancel()
        udpBroadcastJob?.cancel()
        sweepJob?.cancel()
        runCatching { udpSocket?.close() }
        udpSocket = null
        runCatching { multicastLock?.takeIf { it.isHeld }?.release() }
        multicastLock = null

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
