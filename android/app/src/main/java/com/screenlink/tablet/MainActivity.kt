package com.screenlink.tablet

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.util.Base64
import android.view.KeyEvent
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.*
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import com.screenlink.tablet.input.TabletInputController
import com.screenlink.tablet.media.LowLatencyAudioPlayer
import com.screenlink.tablet.media.LowLatencyVideoDecoder
import com.screenlink.tablet.network.ConnectionRequest
import com.screenlink.tablet.network.HostDiscoveryManager
import com.screenlink.tablet.network.ScreenLinkClient
import com.screenlink.tablet.network.SessionState
import com.screenlink.tablet.protocol.ScreenLinkCrypto
import com.screenlink.tablet.state.SavedHostProfile
import com.screenlink.tablet.state.SavedHostsStore
import com.screenlink.tablet.ui.ScreenLinkRoot
import java.util.Locale
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong

class MainActivity : ComponentActivity() {
    private lateinit var discovery: HostDiscoveryManager
    private lateinit var savedHostsStore: SavedHostsStore
    private lateinit var videoDecoder: LowLatencyVideoDecoder
    private lateinit var audioPlayer: LowLatencyAudioPlayer
    private lateinit var client: ScreenLinkClient
    private lateinit var inputController: TabletInputController

    private var wifiLock: WifiManager.WifiLock? = null
    private var thermalListener: PowerManager.OnThermalStatusChangedListener? = null
    private var lastClipboardHash: String? = null
    private val clipboardSeq = AtomicLong(1)
    private var pendingSurface: android.view.Surface? = null
    private var lastConnectedRequest: ConnectionRequest? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)

        discovery = HostDiscoveryManager(this)
        savedHostsStore = SavedHostsStore(this)
        videoDecoder = LowLatencyVideoDecoder()
        audioPlayer = LowLatencyAudioPlayer()

        lateinit var clientRef: ScreenLinkClient
        inputController = TabletInputController { msgType, payload ->
            clientRef.sendInput(msgType, payload)
        }

        clientRef = ScreenLinkClient(
            videoDecoder = videoDecoder,
            audioPlayer = audioPlayer,
            onRemoteClipboard = { remoteText ->
                runOnUiThread { applyRemoteClipboard(remoteText) }
            },
            onDisplayAck = { ack ->
                inputController.remoteWidth = ack.actualW
                inputController.remoteHeight = ack.actualH
                runOnUiThread {
                    pendingSurface?.let { surf ->
                        videoDecoder.configure(surf, ack.actualW, ack.actualH, ack.actualCodec == 2)
                    }
                }
            },
        )
        client = clientRef

        registerThermalGuard()

        val initialUri = intent?.dataString
        setContent {
            val sessionState by client.state.collectAsState()
            val telemetry by client.telemetry.collectAsState()
            val discoveredHosts by discovery.hosts.collectAsState()
            var savedHosts by remember { mutableStateOf(savedHostsStore.loadAll()) }
            var isSpanish by remember { mutableStateOf(Locale.getDefault().language.startsWith("es")) }

            LaunchedEffect(sessionState) {
                when (val s = sessionState) {
                    is SessionState.Streaming -> {
                        enterStreamingLocks()
                        inputController.targetIsMacOs = s.os == "macos"
                        lastConnectedRequest?.let { req ->
                            savedHosts = savedHostsStore.upsert(
                                SavedHostProfile(
                                    id = UUID.randomUUID().toString(),
                                    name = s.hostName.ifBlank { req.host },
                                    host = req.host,
                                    controlPort = req.controlPort,
                                    mediaPort = req.mediaPort,
                                    os = s.os,
                                    tokenBase64 = Base64.encodeToString(s.sessionToken, Base64.NO_WRAP),
                                    preferredWidth = req.width,
                                    preferredHeight = req.height,
                                    preferredFps = req.fps,
                                    preferredMode = req.displayMode,
                                )
                            )
                        }
                    }
                    is SessionState.Idle, is SessionState.Error -> {
                        releaseStreamingLocks()
                    }
                    else -> {}
                }
            }

            ScreenLinkRoot(
                sessionState = sessionState,
                telemetry = telemetry,
                discoveredHosts = discoveredHosts,
                savedHosts = savedHosts,
                inputController = inputController,
                isSpanish = isSpanish,
                initialPairUri = initialUri,
                onToggleLang = { isSpanish = !isSpanish },
                onConnect = { req ->
                    lastConnectedRequest = req
                    client.connect(req)
                },
                onDisconnect = {
                    client.disconnect()
                    videoDecoder.release()
                    audioPlayer.release()
                    releaseStreamingLocks()
                },
                onDeleteSavedHost = { id ->
                    savedHosts = savedHostsStore.remove(id)
                },
                onSurfaceReady = { surface ->
                    pendingSurface = surface
                    val t = client.telemetry.value
                    videoDecoder.configure(surface, t.actualWidth, t.actualHeight, false)
                    client.sendIdrRequest(0)
                },
                onSurfaceDestroyed = {
                    pendingSurface = null
                    videoDecoder.release()
                },
                onReconfigure = { w, h, fps, mode, rot, bitrate, audio ->
                    client.reconfigureDisplay(w, h, fps, mode, rot, bitrate, audio)
                },
                onToggleMute = { muted -> audioPlayer.muted.set(muted) },
                onToggleFreeze = { frozen ->
                    videoDecoder.frozen.set(frozen)
                    if (!frozen) client.sendIdrRequest(4)
                },
                onSyncClipboardNow = { pushLocalClipboardToHost() },
            )
        }
    }

    override fun onStart() {
        super.onStart()
        discovery.startDiscovery()
    }

    override fun onStop() {
        super.onStop()
        discovery.stopDiscovery()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus && client.state.value is SessionState.Streaming) {
            pushLocalClipboardToHost()
        }
    }

    override fun dispatchKeyEvent(event: KeyEvent): Boolean {
        if (client.state.value is SessionState.Streaming) {
            if (inputController.handleAndroidKeyEvent(event)) {
                return true
            }
        }
        return super.dispatchKeyEvent(event)
    }

    override fun onDestroy() {
        client.disconnect()
        videoDecoder.release()
        audioPlayer.release()
        releaseStreamingLocks()
        unregisterThermalGuard()
        super.onDestroy()
    }

    private fun enterStreamingLocks() {
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        val controller = WindowInsetsControllerCompat(window, window.decorView)
        controller.systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
        controller.hide(WindowInsetsCompat.Type.systemBars())

        if (wifiLock == null) {
            val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                WifiManager.WIFI_MODE_FULL_LOW_LATENCY
            } else {
                @Suppress("DEPRECATION")
                WifiManager.WIFI_MODE_FULL_HIGH_PERF
            }
            wifiLock = wm?.createWifiLock(mode, "screenlink-low-latency")?.apply {
                setReferenceCounted(false)
                acquire()
            }
        }
    }

    private fun releaseStreamingLocks() {
        window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        val controller = WindowInsetsControllerCompat(window, window.decorView)
        controller.show(WindowInsetsCompat.Type.systemBars())
        try {
            if (wifiLock?.isHeld == true) wifiLock?.release()
        } catch (_: Exception) {
        }
        wifiLock = null
    }

    private fun pushLocalClipboardToHost() {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        val text = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString() ?: return
        if (text.isEmpty() || text.toByteArray(Charsets.UTF_8).size > 1_048_576) return
        val hash = ScreenLinkCrypto.clipboardSha256Hex(text)
        if (hash == lastClipboardHash) return
        lastClipboardHash = hash
        client.sendClipboard(clipboardSeq.getAndIncrement(), text)
    }

    private fun applyRemoteClipboard(text: String) {
        val hash = ScreenLinkCrypto.clipboardSha256Hex(text)
        if (hash == lastClipboardHash) return
        lastClipboardHash = hash
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        cm.setPrimaryClip(ClipData.newPlainText("ScreenLink", text))
    }

    private fun registerThermalGuard() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
            val listener = PowerManager.OnThermalStatusChangedListener { status ->
                if (status >= PowerManager.THERMAL_STATUS_SEVERE && client.state.value is SessionState.Streaming) {
                    val t = client.telemetry.value
                    // Gracefully step down FPS/bitrate to keep tablet cool and responsive.
                    client.reconfigureDisplay(t.actualWidth, t.actualHeight, 30, t.actualMode, 0, 8_000, true)
                }
            }
            thermalListener = listener
            pm.addThermalStatusListener(listener)
        }
    }

    private fun unregisterThermalGuard() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
            thermalListener?.let { pm.removeThermalStatusListener(it) }
            thermalListener = null
        }
    }
}
