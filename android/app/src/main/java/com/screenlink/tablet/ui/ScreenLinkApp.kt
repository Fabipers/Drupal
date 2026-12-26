package com.screenlink.tablet.ui

import android.view.SurfaceHolder
import android.view.SurfaceView
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.VolumeOff
import androidx.compose.material.icons.automirrored.filled.VolumeUp
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import com.screenlink.tablet.input.AspectFitMode
import com.screenlink.tablet.input.InputMode
import com.screenlink.tablet.input.TabletInputController
import com.screenlink.tablet.network.ConnectionRequest
import com.screenlink.tablet.network.DiscoveredHost
import com.screenlink.tablet.network.LiveTelemetry
import com.screenlink.tablet.network.SessionState
import com.screenlink.tablet.protocol.PairingUriParser
import com.screenlink.tablet.protocol.ProtocolConstants
import com.screenlink.tablet.state.SavedHostProfile
import kotlin.math.roundToInt

private val BgDark = Color(0xFF090E1A)
private val CardDark = Color(0xFF111827)
private val AccentCyan = Color(0xFF38BDF8)
private val OkGreen = Color(0xFF22C55E)
private val WarnAmber = Color(0xFFF59E0B)
private val ErrRed = Color(0xFFEF4444)

@Composable
fun ScreenLinkRoot(
    sessionState: SessionState,
    telemetry: LiveTelemetry,
    discoveredHosts: List<DiscoveredHost>,
    savedHosts: List<SavedHostProfile>,
    inputController: TabletInputController,
    isSpanish: Boolean,
    onToggleLang: () -> Unit,
    onConnect: (ConnectionRequest) -> Unit,
    onDisconnect: () -> Unit,
    onDeleteSavedHost: (String) -> Unit,
    onSurfaceReady: (android.view.Surface) -> Unit,
    onSurfaceDestroyed: () -> Unit,
    onReconfigure: (w: Int, h: Int, fps: Int, mode: Int, rot: Int, bitrate: Int, audio: Boolean) -> Unit,
    onToggleMute: (Boolean) -> Unit,
    onToggleFreeze: (Boolean) -> Unit,
    onSyncClipboardNow: () -> Unit,
    initialPairUri: String? = null,
) {
    val colorScheme = darkColorScheme(
        primary = AccentCyan,
        background = BgDark,
        surface = CardDark,
        onBackground = Color.White,
        onSurface = Color.White,
    )

    MaterialTheme(colorScheme = colorScheme) {
        when (sessionState) {
            is SessionState.Streaming,
            is SessionState.Reconnecting -> {
                StreamingSessionScreen(
                    sessionState = sessionState,
                    telemetry = telemetry,
                    inputController = inputController,
                    isSpanish = isSpanish,
                    onSurfaceReady = onSurfaceReady,
                    onSurfaceDestroyed = onSurfaceDestroyed,
                    onDisconnect = onDisconnect,
                    onReconfigure = onReconfigure,
                    onToggleMute = onToggleMute,
                    onToggleFreeze = onToggleFreeze,
                    onSyncClipboardNow = onSyncClipboardNow,
                )
            }
            else -> {
                HomeDashboardScreen(
                    sessionState = sessionState,
                    discoveredHosts = discoveredHosts,
                    savedHosts = savedHosts,
                    isSpanish = isSpanish,
                    initialPairUri = initialPairUri,
                    onToggleLang = onToggleLang,
                    onConnect = onConnect,
                    onDeleteSavedHost = onDeleteSavedHost,
                )
            }
        }
    }
}

@Composable
private fun HomeDashboardScreen(
    sessionState: SessionState,
    discoveredHosts: List<DiscoveredHost>,
    savedHosts: List<SavedHostProfile>,
    isSpanish: Boolean,
    initialPairUri: String?,
    onToggleLang: () -> Unit,
    onConnect: (ConnectionRequest) -> Unit,
    onDeleteSavedHost: (String) -> Unit,
) {
    val ctx = LocalContext.current
    val nativeRes = remember {
        val wm = ctx.getSystemService(android.content.Context.WINDOW_SERVICE) as? android.view.WindowManager
        val (rawW, rawH) = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R && wm != null) {
            val b = wm.maximumWindowMetrics.bounds
            b.width() to b.height()
        } else {
            val dm = android.util.DisplayMetrics()
            @Suppress("DEPRECATION")
            wm?.defaultDisplay?.getRealMetrics(dm)
            val fallbackDm = ctx.resources.displayMetrics
            (if (dm.widthPixels > 0) dm.widthPixels else fallbackDm.widthPixels) to
                (if (dm.heightPixels > 0) dm.heightPixels else fallbackDm.heightPixels)
        }
        val w = (maxOf(rawW, rawH).coerceIn(1280, 3840)) and 1.inv()
        val h = (minOf(rawW, rawH).coerceIn(720, 2400)) and 1.inv()
        "${w}x${h}"
    }
    var manualHost by remember { mutableStateOf("192.168.0.165") }
    var manualPort by remember { mutableStateOf(ProtocolConstants.DEFAULT_CONTROL_PORT.toString()) }
    var pinInput by remember { mutableStateOf("719562") }
    var qrUriInput by remember { mutableStateOf(initialPairUri ?: "") }
    var selectedRes by remember { mutableStateOf("1920x1080") }
    var selectedFps by remember { mutableStateOf(60) }
    var displayMode by remember { mutableStateOf(0) } // 0=Extend, 1=Mirror
    var useUdpWifi by remember { mutableStateOf(false) }
    var audioEnabled by remember { mutableStateOf(true) }
    var showPinDialogFor by remember { mutableStateOf<DiscoveredHost?>(null) }
    var dialogPin by remember { mutableStateOf("") }

    LaunchedEffect(initialPairUri) {
        if (!initialPairUri.isNullOrBlank()) {
            PairingUriParser.parse(initialPairUri)?.let { t ->
                manualHost = t.host
                manualPort = t.port.toString()
                pinInput = t.pin
            }
        }
    }

    val (reqW, reqH) = remember(selectedRes) {
        val parts = selectedRes.split("x")
        (parts.getOrNull(0)?.toIntOrNull() ?: 1920) to (parts.getOrNull(1)?.toIntOrNull() ?: 1080)
    }

    Surface(modifier = Modifier.fillMaxSize(), color = BgDark) {
        Column(modifier = Modifier.fillMaxSize().padding(20.dp)) {
            // Top bar
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column {
                    Text("ScreenLink", fontSize = 28.sp, fontWeight = FontWeight.Bold, color = Color.White)
                    Text(
                        if (isSpanish) "Pantalla extendida de ultra baja latencia (MacBook & PC)"
                        else "Ultra-Low-Latency Extended Display (MacBook & PC)",
                        color = Color(0xFF94A3B8),
                        fontSize = 14.sp,
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onToggleLang) {
                        Text(if (isSpanish) "EN" else "ES")
                    }
                }
            }

            Spacer(Modifier.height(16.dp))

            if (sessionState is SessionState.Error) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF450A0A)),
                    modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp),
                ) {
                    Text(
                        text = sessionState.message,
                        color = Color(0xFFFCA5A5),
                        modifier = Modifier.padding(12.dp),
                    )
                }
            } else if (sessionState is SessionState.Connecting) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp))
            }

            // Two-column tablet layout
            Row(modifier = Modifier.fillMaxSize(), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                // Left column: USB 1-Tap + Saved Hosts + Discovered Wi-Fi Hosts
                LazyColumn(
                    modifier = Modifier.weight(1.2f).fillMaxHeight(),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    // 1-Tap USB Wired Card
                    item {
                        Card(
                            colors = CardDefaults.cardColors(containerColor = Color(0xFF0C2A42)),
                            shape = RoundedCornerShape(16.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(16.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        if (isSpanish) "Modo USB por Cable (Sin Delay)"
                                        else "USB Wired Mode (Lowest Latency)",
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 18.sp,
                                        color = AccentCyan,
                                    )
                                    Text(
                                        if (isSpanish) "Usa adb reverse en 127.0.0.1:19800 mientras carga la tablet."
                                        else "Connects over adb reverse 127.0.0.1:19800 while charging.",
                                        color = Color(0xFFCBD5E1),
                                        fontSize = 13.sp,
                                    )
                                }
                                Button(
                                    onClick = {
                                        showPinDialogFor = DiscoveredHost(
                                            id = "usb-adb",
                                            name = "USB Wired Host (127.0.0.1)",
                                            host = "127.0.0.1",
                                            source = "usb",
                                        )
                                        dialogPin = pinInput
                                    },
                                ) {
                                    Icon(Icons.Default.Usb, contentDescription = null)
                                    Spacer(Modifier.width(6.dp))
                                    Text(if (isSpanish) "Conectar USB" else "Connect USB")
                                }
                            }
                        }
                    }

                    // Saved Hosts (MacBook / Desktop PC)
                    item {
                        Text(
                            if (isSpanish) "Equipos Guardados (1 Toque)" else "Saved Computers (1-Tap Switch)",
                            fontWeight = FontWeight.SemiBold,
                            color = Color(0xFFE2E8F0),
                            fontSize = 16.sp,
                        )
                    }
                    if (savedHosts.isEmpty()) {
                        item {
                            Text(
                                if (isSpanish) "Empareja tu MacBook o PC una vez y aparecerá aquí."
                                else "Pair your MacBook or PC once and it will appear here.",
                                color = Color(0xFF64748B),
                                fontSize = 13.sp,
                            )
                        }
                    } else {
                        items(savedHosts, key = { it.id }) { profile ->
                            Card(
                                colors = CardDefaults.cardColors(containerColor = CardDark),
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth().padding(14.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            "${profile.name} (${profile.os.uppercase()})",
                                            fontWeight = FontWeight.Bold,
                                            color = Color.White,
                                        )
                                        Text(
                                            "${profile.host}:${profile.controlPort} · ${profile.preferredWidth}x${profile.preferredHeight}@${profile.preferredFps}",
                                            color = Color(0xFF94A3B8),
                                            fontSize = 12.sp,
                                        )
                                    }
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        IconButton(onClick = { onDeleteSavedHost(profile.id) }) {
                                            Icon(Icons.Default.Delete, contentDescription = null, tint = ErrRed)
                                        }
                                        Button(
                                            onClick = {
                                                onConnect(
                                                    ConnectionRequest(
                                                        host = profile.host,
                                                        controlPort = profile.controlPort,
                                                        mediaPort = profile.mediaPort,
                                                        pin = pinInput.trim(),
                                                        savedToken = profile.tokenBytes(),
                                                        width = reqW,
                                                        height = reqH,
                                                        fps = selectedFps,
                                                        displayMode = displayMode,
                                                        audioEnabled = audioEnabled,
                                                        useUdpMedia = useUdpWifi && profile.host != "127.0.0.1",
                                                    )
                                                )
                                            }
                                        ) {
                                            Text(if (isSpanish) "Conectar" else "Connect")
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Discovered Wi-Fi LAN Hosts
                    item {
                        Text(
                            if (isSpanish) "Detectados en Wi-Fi / Red Local" else "Discovered on Wi-Fi LAN",
                            fontWeight = FontWeight.SemiBold,
                            color = Color(0xFFE2E8F0),
                            fontSize = 16.sp,
                        )
                    }
                    if (discoveredHosts.isEmpty()) {
                        item {
                            Text(
                                if (isSpanish) "Buscando equipos con screenlink-host activo..."
                                else "Scanning for computers running screenlink-host...",
                                color = Color(0xFF64748B),
                                fontSize = 13.sp,
                            )
                        }
                    } else {
                        items(discoveredHosts, key = { it.id }) { host ->
                            Card(
                                colors = CardDefaults.cardColors(containerColor = CardDark),
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.fillMaxWidth().clickable {
                                    showPinDialogFor = host
                                    dialogPin = pinInput
                                },
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth().padding(14.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column {
                                        Text(host.name, fontWeight = FontWeight.Bold)
                                        Text(
                                            "${host.host}:${host.controlPort} · ${host.os.uppercase()} · ${host.source.uppercase()}",
                                            color = Color(0xFF94A3B8),
                                            fontSize = 12.sp,
                                        )
                                    }
                                    Icon(Icons.Default.Wifi, contentDescription = null, tint = AccentCyan)
                                }
                            }
                        }
                    }
                }

                // Right column: Manual IP / QR Pairing & Display Preset Controls
                Card(
                    colors = CardDefaults.cardColors(containerColor = CardDark),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.weight(1f).fillMaxHeight(),
                ) {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize().padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        item {
                            Text(
                                if (isSpanish) "Conexión Manual o Enlace QR" else "Manual IP or QR Pairing Link",
                                fontWeight = FontWeight.Bold,
                                color = AccentCyan,
                                fontSize = 16.sp,
                            )
                        }
                        item {
                            OutlinedTextField(
                                value = qrUriInput,
                                onValueChange = { raw ->
                                    qrUriInput = raw
                                    PairingUriParser.parse(raw)?.let { parsed ->
                                        manualHost = parsed.host
                                        manualPort = parsed.port.toString()
                                        pinInput = parsed.pin
                                    }
                                },
                                label = { Text("screenlink://pair?...") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                        item {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedTextField(
                                    value = manualHost,
                                    onValueChange = { manualHost = it },
                                    label = { Text(if (isSpanish) "IP del Equipo" else "Host IP") },
                                    singleLine = true,
                                    modifier = Modifier.weight(2f),
                                )
                                OutlinedTextField(
                                    value = manualPort,
                                    onValueChange = { manualPort = it },
                                    label = { Text(if (isSpanish) "Puerto" else "Port") },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                )
                            }
                        }
                        item {
                            OutlinedTextField(
                                value = pinInput,
                                onValueChange = { if (it.length <= 6 && it.all { c -> c.isDigit() }) pinInput = it },
                                label = { Text(if (isSpanish) "PIN de 6 dígitos" else "6-Digit PIN") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                        item {
                            Text(
                                if (isSpanish) "Perfil de Pantalla" else "Display Profile",
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 14.sp,
                            )
                            Spacer(Modifier.height(6.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                FilterChip(
                                    selected = displayMode == 0,
                                    onClick = { displayMode = 0 },
                                    label = { Text(if (isSpanish) "Extender" else "Extend") },
                                )
                                FilterChip(
                                    selected = displayMode == 1,
                                    onClick = { displayMode = 1 },
                                    label = { Text(if (isSpanish) "Espejo" else "Mirror") },
                                )
                                FilterChip(
                                    selected = useUdpWifi,
                                    onClick = { useUdpWifi = !useUdpWifi },
                                    label = { Text("UDP Wi-Fi") },
                                )
                                FilterChip(
                                    selected = audioEnabled,
                                    onClick = { audioEnabled = !audioEnabled },
                                    label = { Text("Audio") },
                                )
                            }
                        }
                        item {
                            val resOptions = remember(nativeRes) {
                                (listOf(nativeRes) + listOf(
                                    "1920x1080",
                                    "1920x1200",
                                    "2240x1400",
                                    "2560x1440",
                                    "2560x1600",
                                    "1280x720",
                                )).distinct()
                            }
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                resOptions.forEach { res ->
                                    val label = if (res == nativeRes) {
                                        if (isSpanish) "Nativa ($res)" else "Native ($res)"
                                    } else res
                                    FilterChip(
                                        selected = selectedRes == res,
                                        onClick = { selectedRes = res },
                                        label = { Text(label) },
                                    )
                                }
                            }
                        }
                        item {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                listOf(30, 60, 90, 120).forEach { fps ->
                                    FilterChip(
                                        selected = selectedFps == fps,
                                        onClick = { selectedFps = fps },
                                        label = { Text("${fps}Hz") },
                                    )
                                }
                            }
                        }
                        item {
                            Button(
                                onClick = {
                                    onConnect(
                                        ConnectionRequest(
                                            host = manualHost.trim(),
                                            controlPort = manualPort.toIntOrNull() ?: ProtocolConstants.DEFAULT_CONTROL_PORT,
                                            pin = pinInput.trim(),
                                            width = reqW,
                                            height = reqH,
                                            fps = selectedFps,
                                            displayMode = displayMode,
                                            audioEnabled = audioEnabled,
                                            useUdpMedia = useUdpWifi && manualHost.trim() != "127.0.0.1",
                                        )
                                    )
                                },
                                enabled = manualHost.isNotBlank() && pinInput.length == 6,
                                modifier = Modifier.fillMaxWidth().height(50.dp),
                            ) {
                                Text(if (isSpanish) "Iniciar Pantalla Extendida" else "Start Extended Display")
                            }
                        }
                    }
                }
            }
        }
    }

    showPinDialogFor?.let { host ->
        AlertDialog(
            onDismissRequest = { showPinDialogFor = null },
            title = { Text("${host.name} (${host.host})") },
            text = {
                OutlinedTextField(
                    value = dialogPin,
                    onValueChange = { if (it.length <= 6 && it.all { c -> c.isDigit() }) dialogPin = it },
                    label = { Text(if (isSpanish) "Ingresa el PIN de 6 dígitos" else "Enter 6-Digit PIN") },
                    singleLine = true,
                )
            },
            confirmButton = {
                Button(
                    enabled = dialogPin.length == 6,
                    onClick = {
                        showPinDialogFor = null
                        onConnect(
                            ConnectionRequest(
                                host = host.host,
                                controlPort = host.controlPort,
                                mediaPort = host.mediaPort,
                                pin = dialogPin,
                                width = reqW,
                                height = reqH,
                                fps = selectedFps,
                                displayMode = displayMode,
                                audioEnabled = audioEnabled,
                                useUdpMedia = useUdpWifi && host.host != "127.0.0.1",
                            )
                        )
                    }
                ) {
                    Text(if (isSpanish) "Conectar" else "Connect")
                }
            },
            dismissButton = {
                TextButton(onClick = { showPinDialogFor = null }) {
                    Text(if (isSpanish) "Cancelar" else "Cancel")
                }
            },
        )
    }
}

@Composable
private fun StreamingSessionScreen(
    sessionState: SessionState,
    telemetry: LiveTelemetry,
    inputController: TabletInputController,
    isSpanish: Boolean,
    onSurfaceReady: (android.view.Surface) -> Unit,
    onSurfaceDestroyed: () -> Unit,
    onDisconnect: () -> Unit,
    onReconfigure: (w: Int, h: Int, fps: Int, mode: Int, rot: Int, bitrate: Int, audio: Boolean) -> Unit,
    onToggleMute: (Boolean) -> Unit,
    onToggleFreeze: (Boolean) -> Unit,
    onSyncClipboardNow: () -> Unit,
) {
    var hudExpanded by remember { mutableStateOf(false) }
    var showStats by remember { mutableStateOf(true) }
    var showKeyboardBar by remember { mutableStateOf(false) }
    var oledDim by remember { mutableStateOf(false) }
    var muted by remember { mutableStateOf(false) }
    var frozen by remember { mutableStateOf(false) }
    var inputMode by remember { mutableStateOf(inputController.mode) }
    var fitMode by remember { mutableStateOf(inputController.fitMode) }
    var pillOffsetX by remember { mutableStateOf(24f) }
    var pillOffsetY by remember { mutableStateOf(120f) }

    Box(modifier = Modifier.fillMaxSize().background(Color.Black)) {
        // Zero-latency direct SurfaceView video canvas + Touch/Trackpad/Stylus input
        AndroidView(
            modifier = Modifier.fillMaxSize(),
            factory = { ctx ->
                SurfaceView(ctx).apply {
                    holder.addCallback(object : SurfaceHolder.Callback {
                        override fun surfaceCreated(holder: SurfaceHolder) {
                            onSurfaceReady(holder.surface)
                        }
                        override fun surfaceChanged(holder: SurfaceHolder, format: Int, w: Int, h: Int) {}
                        override fun surfaceDestroyed(holder: SurfaceHolder) {
                            onSurfaceDestroyed()
                        }
                    })
                    setOnTouchListener { v, ev ->
                        inputController.handleMotionEvent(ev, v.width.toFloat(), v.height.toFloat())
                    }
                    setOnHoverListener { v, ev ->
                        inputController.handleMotionEvent(ev, v.width.toFloat(), v.height.toFloat())
                    }
                }
            }
        )

        // Live Telemetry Corner Pill (FPS, decode ms, RTT ms, Mbps, HW/SW badge, transport)
        if (showStats) {
            val badgeColor = when {
                telemetry.rttMs > 25f || !telemetry.isHardwareDecoder -> WarnAmber
                else -> OkGreen
            }
            Row(
                modifier = Modifier
                    .align(Alignment.TopEnd)
                    .padding(12.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(Color(0xBB090E1A))
                    .padding(horizontal = 10.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "${telemetry.transportLabel} · ${if (telemetry.isHardwareDecoder) "HW" else "SW"}",
                    color = badgeColor,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                )
                Text(
                    text = "%.0f FPS · RTT %.1fms · Dec %.1fms · %.1f Mbps".format(
                        telemetry.fps, telemetry.rttMs, telemetry.decodeMs, telemetry.bitrateMbps
                    ),
                    color = Color.White,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                )
            }
        }

        // Reconnecting non-destructive banner
        if (sessionState is SessionState.Reconnecting) {
            Box(
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .padding(top = 16.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(Color(0xDD78350F))
                    .padding(horizontal = 16.dp, vertical = 8.dp),
            ) {
                Text(
                    if (isSpanish) "Reconectando a ${sessionState.host} (intento ${sessionState.attempt})..."
                    else "Reconnecting to ${sessionState.host} (attempt ${sessionState.attempt})...",
                    color = Color.White,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }

        // Draggable Floating Action Pill
        Box(
            modifier = Modifier
                .offset { IntOffset(pillOffsetX.roundToInt(), pillOffsetY.roundToInt()) }
                .pointerInput(Unit) {
                    detectDragGestures { change, dragAmount ->
                        change.consume()
                        pillOffsetX = (pillOffsetX + dragAmount.x).coerceAtLeast(0f)
                        pillOffsetY = (pillOffsetY + dragAmount.y).coerceAtLeast(0f)
                    }
                }
        ) {
            if (!hudExpanded) {
                SmallFloatingActionButton(
                    onClick = { hudExpanded = true },
                    containerColor = Color(0xCC0F172A),
                    contentColor = AccentCyan,
                    shape = CircleShape,
                ) {
                    Icon(Icons.Default.Tune, contentDescription = "HUD")
                }
            } else {
                Card(
                    colors = CardDefaults.cardColors(containerColor = Color(0xEE0F172A)),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.width(340.dp),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                "${telemetry.hostName.ifBlank { "ScreenLink" }} · ${telemetry.actualWidth}x${telemetry.actualHeight}",
                                fontWeight = FontWeight.Bold,
                                color = AccentCyan,
                                fontSize = 14.sp,
                            )
                            IconButton(onClick = { hudExpanded = false }) {
                                Icon(Icons.Default.Close, contentDescription = "Close", tint = Color.White)
                            }
                        }

                        // Input Mode selector: Touch / Trackpad / Stylus-Only
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(
                                InputMode.DIRECT_TOUCH to (if (isSpanish) "Táctil" else "Touch"),
                                InputMode.TRACKPAD to "Trackpad",
                                InputMode.STYLUS_ONLY to (if (isSpanish) "Solo Lápiz" else "Stylus"),
                            ).forEach { (m, label) ->
                                FilterChip(
                                    selected = inputMode == m,
                                    onClick = {
                                        inputMode = m
                                        inputController.mode = m
                                    },
                                    label = { Text(label, fontSize = 12.sp) },
                                )
                            }
                        }

                        // Aspect Fit / Fill / Native
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            AspectFitMode.entries.forEach { fm ->
                                FilterChip(
                                    selected = fitMode == fm,
                                    onClick = {
                                        fitMode = fm
                                        inputController.fitMode = fm
                                    },
                                    label = { Text(fm.name, fontSize = 12.sp) },
                                )
                            }
                        }

                        // Live Resolution Switcher (no disconnect required!)
                        val ctx = LocalContext.current
                        val liveResOptions = remember {
                            val wm = ctx.getSystemService(android.content.Context.WINDOW_SERVICE) as? android.view.WindowManager
                            val (rawW, rawH) = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R && wm != null) {
                                val b = wm.maximumWindowMetrics.bounds
                                b.width() to b.height()
                            } else {
                                val dm = android.util.DisplayMetrics()
                                @Suppress("DEPRECATION")
                                wm?.defaultDisplay?.getRealMetrics(dm)
                                val f = ctx.resources.displayMetrics
                                (if (dm.widthPixels > 0) dm.widthPixels else f.widthPixels) to
                                    (if (dm.heightPixels > 0) dm.heightPixels else f.heightPixels)
                            }
                            val nw = (maxOf(rawW, rawH).coerceIn(1280, 3840)) and 1.inv()
                            val nh = (minOf(rawW, rawH).coerceIn(720, 2400)) and 1.inv()
                            listOf(
                                (1920 to 1080) to "1920×1080",
                                (nw to nh) to (if (isSpanish) "Nativa ${nw}×${nh}" else "Native ${nw}×${nh}"),
                                (1920 to 1200) to "1920×1200",
                                (2240 to 1400) to "2240×1400",
                                (2560 to 1440) to "2560×1440",
                                (2560 to 1600) to "2560×1600",
                            ).distinctBy { it.first }
                        }
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            liveResOptions.forEach { (wh, label) ->
                                val (w, h) = wh
                                val isCur = telemetry.actualWidth == w && telemetry.actualHeight == h
                                FilterChip(
                                    selected = isCur,
                                    onClick = {
                                        onReconfigure(w, h, 60, telemetry.actualMode, 0, 22_000, !muted)
                                    },
                                    label = { Text(label, fontSize = 11.sp) },
                                )
                            }
                        }

                        // Quick actions
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(onClick = {
                                muted = !muted
                                onToggleMute(muted)
                            }) {
                                Icon(
                                    if (muted) Icons.AutoMirrored.Filled.VolumeOff
                                    else Icons.AutoMirrored.Filled.VolumeUp,
                                    null,
                                )
                            }
                            OutlinedButton(onClick = { showKeyboardBar = !showKeyboardBar }) {
                                Icon(Icons.Default.Keyboard, null)
                            }
                            OutlinedButton(onClick = { showStats = !showStats }) {
                                Icon(Icons.Default.Speed, null)
                            }
                            OutlinedButton(onClick = {
                                frozen = !frozen
                                onToggleFreeze(frozen)
                            }) {
                                Icon(if (frozen) Icons.Default.PlayArrow else Icons.Default.Pause, null)
                            }
                        }

                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(onClick = onSyncClipboardNow) {
                                Text(if (isSpanish) "Portapapeles" else "Clipboard", fontSize = 12.sp)
                            }
                            OutlinedButton(onClick = {
                                val nextMode = if (telemetry.actualMode == 0) 1 else 0
                                onReconfigure(telemetry.actualWidth, telemetry.actualHeight, 60, nextMode, 0, 18_000, !muted)
                            }) {
                                Text(
                                    if (telemetry.actualMode == 0) (if (isSpanish) "→ Espejo" else "→ Mirror")
                                    else (if (isSpanish) "→ Extender" else "→ Extend"),
                                    fontSize = 12.sp,
                                )
                            }
                            OutlinedButton(onClick = { oledDim = true; hudExpanded = false }) {
                                Text("OLED", fontSize = 12.sp)
                            }
                        }

                        Button(
                            onClick = onDisconnect,
                            colors = ButtonDefaults.buttonColors(containerColor = ErrRed),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(if (isSpanish) "Desconectar / Cambiar Equipo" else "Disconnect / Switch Host")
                        }
                    }
                }
            }
        }

        // Virtual Modifier Keyboard Bar
        if (showKeyboardBar) {
            Row(
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .fillMaxWidth()
                    .background(Color(0xDD0F172A))
                    .padding(8.dp),
                horizontalArrangement = Arrangement.SpaceEvenly,
            ) {
                val keys = listOf(
                    "Esc" to 0x29,
                    "Tab" to 0x2B,
                    "Cmd/Ctrl+C" to -1,
                    "Cmd/Ctrl+V" to -2,
                    "Enter" to 0x28,
                    "←" to 0x50,
                    "→" to 0x4F,
                )
                keys.forEach { (label, code) ->
                    FilledTonalButton(onClick = {
                        val mod = if (inputController.targetIsMacOs) 0x08 else 0x01
                        when (code) {
                            -1 -> {
                                inputController.sendKey(0x06, true, mod)
                                inputController.sendKey(0x06, false, mod)
                            }
                            -2 -> {
                                inputController.sendKey(0x19, true, mod)
                                inputController.sendKey(0x19, false, mod)
                            }
                            else -> {
                                inputController.sendKey(code, true, 0)
                                inputController.sendKey(code, false, 0)
                            }
                        }
                    }) {
                        Text(label, fontSize = 12.sp)
                    }
                }
            }
        }

        // OLED Dim / Lock Curtain (tap anywhere to wake)
        if (oledDim) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(Color(0xF5000000))
                    .clickable { oledDim = false },
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    if (isSpanish) "Modo OLED Activo · Toca para volver" else "OLED Dim Active · Tap to Wake",
                    color = Color(0xFF334155),
                )
            }
        }
    }
}
