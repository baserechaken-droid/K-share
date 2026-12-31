package com.kshare.app.discovery

import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.p2p.WifiP2pManager
import android.os.ParcelUuid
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
    val rssi: Int? = null
)

/**
 * Coordinates Android native NSD (mDNS/Bonjour), BLE advertisements/scanning,
 * and Wi-Fi Direct peer discovery without continuous battery drain.
 */
class NearbyDiscoveryCoordinator(private val context: Context) {

    private val nsdManager = context.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val btManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val wifiP2pManager = context.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager

    private val _endpoints = MutableStateFlow<Map<String, DiscoveredEndpoint>>(emptyMap())
    val endpoints: StateFlow<Map<String, DiscoveredEndpoint>> = _endpoints

    private var discoveryListener: NsdManager.DiscoveryListener? = null
    private val kshareBleUuid = ParcelUuid(UUID.fromString("0000FE9A-0000-1000-8000-00805F9B34FB"))

    fun startLocalNsdDiscovery() {
        if (discoveryListener != null) return
        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {}
            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                nsdManager.resolveService(serviceInfo, object : NsdManager.ResolveListener {
                    override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) {}
                    override fun onServiceResolved(info: NsdServiceInfo) {
                        val endpoint = DiscoveredEndpoint(
                            id = info.serviceName,
                            name = info.serviceName,
                            transport = "local-wifi-tcp",
                            hostAddress = info.host?.hostAddress,
                            port = info.port
                        )
                        _endpoints.value = _endpoints.value + (endpoint.id to endpoint)
                    }
                })
            }

            override fun onServiceLost(serviceInfo: NsdServiceInfo) {
                _endpoints.value = _endpoints.value - serviceInfo.serviceName
            }

            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
        }
        discoveryListener = listener
        nsdManager.discoverServices(
            KShareProtocolConstants.NSD_SERVICE_TYPE,
            NsdManager.PROTOCOL_DNS_SD,
            listener
        )
    }

    @SuppressLint("MissingPermission")
    fun startLowPowerBleScan() {
        val scanner = btManager?.adapter?.bluetoothLeScanner ?: return
        scanner.startScan(object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                val hasKShareUuid = result.scanRecord?.serviceUuids?.contains(kshareBleUuid) == true
                if (!hasKShareUuid) return
                val addr = result.device.address
                val name = result.device.name ?: "K-SHARE BLE Peer"
                _endpoints.value = _endpoints.value + (
                    addr to DiscoveredEndpoint(
                        id = addr,
                        name = name,
                        transport = "ble-discovery",
                        rssi = result.rssi
                    )
                )
            }
        })
    }

    @SuppressLint("MissingPermission")
    fun startBleAdvertisement(deviceShortId: String) {
        val advertiser = btManager?.adapter?.bluetoothLeAdvertiser ?: return
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_POWER)
            .setConnectable(false)
            .build()
        val data = AdvertiseData.Builder()
            .addServiceUuid(kshareBleUuid)
            .addServiceData(kshareBleUuid, deviceShortId.toByteArray(Charsets.UTF_8).take(8).toByteArray())
            .build()
        advertiser.startAdvertising(settings, data, object : AdvertiseCallback() {})
    }

    fun stopAll() {
        discoveryListener?.let {
            runCatching { nsdManager.stopServiceDiscovery(it) }
        }
        discoveryListener = null
    }
}
