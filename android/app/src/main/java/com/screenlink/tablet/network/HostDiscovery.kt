package com.screenlink.tablet.network

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import com.screenlink.tablet.protocol.ProtocolConstants
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.concurrent.Executors

data class DiscoveredHost(
    val id: String,
    val name: String,
    val host: String,
    val controlPort: Int = ProtocolConstants.DEFAULT_CONTROL_PORT,
    val mediaPort: Int = ProtocolConstants.DEFAULT_MEDIA_PORT,
    val os: String = "linux",
    val source: String = "mdns", // "usb" | "tether" | "mdns"
)

/**
 * Discovers ScreenLink desktop hosts via Android `NsdManager` (`_screenlink._tcp.`)
 * with scoped `MulticastLock`, plus detects active USB tethering interfaces (`rndis0`/`ncm0`/`usb0`).
 */
class HostDiscoveryManager(private val context: Context) {
    private val nsdManager = context.getSystemService(Context.NSD_SERVICE) as? NsdManager
    private val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
    private var multicastLock: WifiManager.MulticastLock? = null
    private var discoveryListener: NsdManager.DiscoveryListener? = null
    private val executor = Executors.newSingleThreadExecutor()

    private val _hosts = MutableStateFlow<List<DiscoveredHost>>(emptyList())
    val hosts: StateFlow<List<DiscoveredHost>> = _hosts

    fun startDiscovery() {
        stopDiscovery()
        refreshUsbTetherHost()

        try {
            multicastLock = wifiManager?.createMulticastLock("screenlink-mdns")?.apply {
                setReferenceCounted(false)
                acquire()
            }
        } catch (_: Exception) {
        }

        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                if (!serviceInfo.serviceType.contains("_screenlink")) return
                resolveServiceCompat(serviceInfo)
            }

            override fun onServiceLost(serviceInfo: NsdServiceInfo) {
                val current = _hosts.value.filterNot { it.name == serviceInfo.serviceName && it.source == "mdns" }
                _hosts.value = current
            }
        }
        discoveryListener = listener
        try {
            nsdManager?.discoverServices("_screenlink._tcp.", NsdManager.PROTOCOL_DNS_SD, listener)
        } catch (_: Exception) {
        }
    }

    @Suppress("DEPRECATION")
    private fun resolveServiceCompat(serviceInfo: NsdServiceInfo) {
        val mgr = nsdManager ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            try {
                mgr.registerServiceInfoCallback(
                    serviceInfo,
                    executor,
                    object : NsdManager.ServiceInfoCallback {
                        override fun onServiceInfoCallbackRegistrationFailed(errorCode: Int) {}
                        override fun onServiceUpdated(info: NsdServiceInfo) {
                            val ip = info.hostAddresses.firstOrNull { it is Inet4Address }?.hostAddress ?: return
                            addOrUpdate(info, ip)
                        }
                        override fun onServiceLost() {}
                        override fun onServiceInfoCallbackUnregistered() {}
                    }
                )
            } catch (_: Exception) {
            }
        } else {
            try {
                mgr.resolveService(
                    serviceInfo,
                    object : NsdManager.ResolveListener {
                        override fun onResolveFailed(si: NsdServiceInfo, errorCode: Int) {}
                        override fun onServiceResolved(info: NsdServiceInfo) {
                            val ip = info.host?.hostAddress ?: return
                            addOrUpdate(info, ip)
                        }
                    }
                )
            } catch (_: Exception) {
            }
        }
    }

    private fun addOrUpdate(info: NsdServiceInfo, ip: String) {
        val attrs = info.attributes
        val hostName = attrs["host"]?.decodeToString() ?: info.serviceName
        val os = attrs["os"]?.decodeToString() ?: "linux"
        val id = attrs["id"]?.decodeToString() ?: "$ip:${info.port}"
        val udpPort = attrs["udp"]?.decodeToString()?.toIntOrNull() ?: ProtocolConstants.DEFAULT_MEDIA_PORT
        val entry = DiscoveredHost(
            id = id,
            name = hostName,
            host = ip,
            controlPort = if (info.port > 0) info.port else ProtocolConstants.DEFAULT_CONTROL_PORT,
            mediaPort = udpPort,
            os = os,
            source = "mdns",
        )
        val filtered = _hosts.value.filterNot { it.id == entry.id || (it.host == ip && it.controlPort == entry.controlPort) }
        _hosts.value = filtered + entry
    }

    fun refreshUsbTetherHost() {
        val gateway = detectUsbTetherGateway() ?: return
        val entry = DiscoveredHost(
            id = "usb-tether-$gateway",
            name = "USB Tethering Host ($gateway)",
            host = gateway,
            controlPort = ProtocolConstants.DEFAULT_CONTROL_PORT,
            mediaPort = ProtocolConstants.DEFAULT_MEDIA_PORT,
            os = "windows",
            source = "tether",
        )
        val filtered = _hosts.value.filterNot { it.source == "tether" }
        _hosts.value = listOf(entry) + filtered
    }

    private fun detectUsbTetherGateway(): String? {
        return try {
            val ifaces = NetworkInterface.getNetworkInterfaces()?.toList() ?: return null
            for (iface in ifaces) {
                val n = iface.name.lowercase()
                if (!iface.isUp) continue
                if (n.startsWith("rndis") || n.startsWith("ncm") || n.startsWith("usb")) {
                    val addr = iface.inetAddresses.toList().firstOrNull { it is Inet4Address && !it.isLoopbackAddress }
                    val ip = addr?.hostAddress ?: continue
                    val parts = ip.split(".")
                    if (parts.size == 4) {
                        return "${parts[0]}.${parts[1]}.${parts[2]}.1"
                    }
                }
            }
            null
        } catch (_: Exception) {
            null
        }
    }

    fun stopDiscovery() {
        discoveryListener?.let {
            try {
                nsdManager?.stopServiceDiscovery(it)
            } catch (_: Exception) {
            }
        }
        discoveryListener = null
        try {
            if (multicastLock?.isHeld == true) {
                multicastLock?.release()
            }
        } catch (_: Exception) {
        }
        multicastLock = null
    }
}
