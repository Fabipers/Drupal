package com.screenlink.tablet.network

import android.os.Build
import com.screenlink.tablet.media.LowLatencyAudioPlayer
import com.screenlink.tablet.media.LowLatencyVideoDecoder
import com.screenlink.tablet.protocol.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

data class ConnectionRequest(
    val host: String,
    val controlPort: Int = ProtocolConstants.DEFAULT_CONTROL_PORT,
    val mediaPort: Int = ProtocolConstants.DEFAULT_MEDIA_PORT,
    val pin: String = "",
    val savedToken: ByteArray? = null,
    val width: Int = 1920,
    val height: Int = 1080,
    val fps: Int = 60,
    val dpi: Int = 240,
    val bitrateKbps: Int = 18_000,
    val displayMode: Int = 0, // 0=Extend, 1=Mirror
    val rotation: Int = 0,
    val audioEnabled: Boolean = true,
    val useUdpMedia: Boolean = false,
    val enableAead: Boolean = true,
)

data class LiveTelemetry(
    val fps: Float = 0f,
    val rttMs: Float = 0f,
    val decodeMs: Float = 0f,
    val bitrateMbps: Float = 0f,
    val framesRendered: Long = 0L,
    val framesDropped: Long = 0L,
    val isHardwareDecoder: Boolean = true,
    val decoderName: String = "",
    val encoderName: String = "",
    val transportLabel: String = "USB/TCP",
    val encrypted: Boolean = false,
    val hostOs: String = "linux",
    val hostName: String = "",
    val actualWidth: Int = 1920,
    val actualHeight: Int = 1080,
    val actualMode: Int = 0,
)

sealed class SessionState {
    object Idle : SessionState()
    data class Connecting(val host: String) : SessionState()
    data class Streaming(val hostName: String, val os: String, val sessionToken: ByteArray) : SessionState()
    data class Reconnecting(val host: String, val attempt: Int, val reason: String) : SessionState()
    data class Error(val message: String) : SessionState()
}

/**
 * Low-latency ScreenLink v1 network client managing split TCP (`TCP_NODELAY`) and
 * optional UDP media transport, PIN/Token HMAC auth, ChaCha20-Poly1305 AEAD,
 * NTP RTT telemetry, AIMD bitrate feedback, and non-destructive auto-reconnect.
 */
class ScreenLinkClient(
    private val videoDecoder: LowLatencyVideoDecoder,
    private val audioPlayer: LowLatencyAudioPlayer,
    private val onRemoteClipboard: (String) -> Unit,
    private val onDisplayAck: (DisplayConfigAckPayload) -> Unit,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var sessionJob: Job? = null
    private val writeLock = Any()

    @Volatile private var ctrlSocket: Socket? = null
    @Volatile private var ctrlOut: BufferedOutputStream? = null
    @Volatile private var udpSocket: DatagramSocket? = null
    @Volatile private var aeadKey: ByteArray? = null
    @Volatile private var aeadActive: Boolean = false
    @Volatile private var lastGoodFrameId: Long = 0L
    @Volatile private var lastRequest: ConnectionRequest? = null

    private val running = AtomicBoolean(false)
    private val channelSeqs = ConcurrentHashMap<Int, AtomicLong>()
    private val reassembler = UdpVideoReassembler()
    private val abr = AimdBitrateController()
    private val pingCounter = AtomicLong(1)

    private val _state = MutableStateFlow<SessionState>(SessionState.Idle)
    val state: StateFlow<SessionState> = _state

    private val _telemetry = MutableStateFlow(LiveTelemetry())
    val telemetry: StateFlow<LiveTelemetry> = _telemetry

    fun connect(req: ConnectionRequest) {
        disconnect()
        lastRequest = req
        running.set(true)
        sessionJob = scope.launch {
            runWithReconnect(req)
        }
    }

    private suspend fun runWithReconnect(initialReq: ConnectionRequest) {
        var req = initialReq
        var attempt = 0
        var backoffMs = 500L

        while (running.get()) {
            _state.value = if (attempt == 0) {
                SessionState.Connecting(req.host)
            } else {
                SessionState.Reconnecting(req.host, attempt, "Reconnecting...")
            }

            try {
                val issuedToken = runSingleSession(req)
                if (issuedToken != null) {
                    req = req.copy(savedToken = issuedToken)
                }
                if (!running.get()) break
            } catch (e: CancellationException) {
                break
            } catch (e: Exception) {
                val msg = e.message ?: "Connection lost"
                if (msg.contains("Invalid Token")) {
                    if (req.savedToken != null && ScreenLinkCrypto.validatePin(req.pin)) {
                        req = req.copy(savedToken = null)
                        continue
                    }
                    _state.value = SessionState.Error(
                        "Token anterior expirado tras reiniciar el equipo: borra el equipo guardado (icono papelera) o conecta ingresando tu PIN de 6 dígitos."
                    )
                    running.set(false)
                    break
                }
                if (msg.contains("Invalid PIN") || msg.contains("Rate limited") || msg.contains("Revoked")) {
                    _state.value = SessionState.Error(msg)
                    running.set(false)
                    break
                }
                attempt += 1
                if (attempt > 8 || !running.get()) {
                    _state.value = SessionState.Error(msg)
                    running.set(false)
                    break
                }
                _state.value = SessionState.Reconnecting(req.host, attempt, msg)
                delay(backoffMs)
                backoffMs = (backoffMs * 2L).coerceAtMost(4_000L)
            } finally {
                closeSockets()
            }
        }
    }

    private suspend fun runSingleSession(req: ConnectionRequest): ByteArray? {
        channelSeqs.clear()
        reassembler.reset()
        videoDecoder.resetStreamCache()
        aeadKey = null
        aeadActive = false

        val sock = Socket()
        sock.tcpNoDelay = true
        sock.receiveBufferSize = 2 * 1024 * 1024
        sock.connect(InetSocketAddress(req.host, req.controlPort), 5_000)
        sock.soTimeout = 10_000
        ctrlSocket = sock
        val input = DataInputStream(BufferedInputStream(sock.getInputStream(), 256 * 1024))
        ctrlOut = BufferedOutputStream(sock.getOutputStream(), 64 * 1024)

        // 1. HELLO
        val caps = ProtocolConstants.CAP_H264 or
            ProtocolConstants.CAP_HEVC or
            ProtocolConstants.CAP_PCM16 or
            ProtocolConstants.CAP_STYLUS or
            ProtocolConstants.CAP_MULTITOUCH or
            ProtocolConstants.CAP_UDP_MEDIA or
            ProtocolConstants.CAP_AEAD_CHACHA20 or
            ProtocolConstants.CAP_CLIPBOARD or
            ProtocolConstants.CAP_ADAPTIVE_PLAYBACK
        val hello = HelloPayload(
            capsFlags = caps,
            maxW = req.width,
            maxH = req.height,
            maxFps = req.fps,
            dpi = req.dpi,
            deviceName = "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifBlank { "Android Tablet" },
        )
        sendPacket(ProtocolConstants.MSG_HELLO, hello.encode(), encrypt = false)

        val ackPkt = readPacket(input)
        require(ackPkt.header.msgType == ProtocolConstants.MSG_HELLO_ACK) {
            "Expected HELLO_ACK, got 0x${ackPkt.header.msgType.toString(16)}"
        }
        val helloAck = HelloAckPayload.decode(ackPkt.payload)
        val osSlug = when (helloAck.osType) {
            1 -> "macos"
            2 -> "windows"
            else -> "linux"
        }

        // 2. AUTH_REQUEST
        val clientNonce = ScreenLinkCrypto.generateNonce()
        val authReq: AuthRequestPayload
        val derivedKey: ByteArray
        if (req.savedToken != null && req.savedToken.size == 32) {
            val mac = ScreenLinkCrypto.computeTokenChallengeMac(req.savedToken, helloAck.sessionNonce, clientNonce)
            authReq = AuthRequestPayload(1, clientNonce, mac)
            derivedKey = ScreenLinkCrypto.deriveAeadKeyFromToken(req.savedToken, helloAck.sessionNonce, clientNonce)
        } else {
            require(ScreenLinkCrypto.validatePin(req.pin)) { "Invalid PIN (6 digits required)" }
            val mac = ScreenLinkCrypto.computePinChallengeMac(req.pin, helloAck.sessionNonce, clientNonce)
            authReq = AuthRequestPayload(0, clientNonce, mac)
            derivedKey = ScreenLinkCrypto.deriveAeadKeyFromPin(req.pin, helloAck.sessionNonce, clientNonce)
        }
        sendPacket(ProtocolConstants.MSG_AUTH_REQUEST, authReq.encode(), encrypt = false)

        val authResPkt = readPacket(input)
        require(authResPkt.header.msgType == ProtocolConstants.MSG_AUTH_RESULT) { "Expected AUTH_RESULT" }
        val authRes = AuthResultPayload.decode(authResPkt.payload)
        when (authRes.status) {
            0 -> {}
            1 -> throw IllegalStateException("Invalid PIN")
            2 -> throw IllegalStateException("Rate limited — wait 60s")
            3 -> throw IllegalStateException("Invalid Token")
            4 -> throw IllegalStateException("Token Revoked by Host")
            else -> throw IllegalStateException("Auth failed (${authRes.status})")
        }

        aeadKey = derivedKey
        aeadActive = req.enableAead && (helloAck.capsFlags and ProtocolConstants.CAP_AEAD_CHACHA20) != 0

        // 3. Optional UDP media socket for Wi-Fi mode
        var localUdpPort = 0
        val useUdp = req.useUdpMedia && req.host != "127.0.0.1" && helloAck.udpMediaPort > 0
        if (useUdp) {
            val ds = DatagramSocket(0)
            ds.receiveBufferSize = 2 * 1024 * 1024
            ds.soTimeout = 100
            udpSocket = ds
            localUdpPort = ds.localPort
        }

        // 4. DISPLAY_CONFIG_REQ
        val dispReq = DisplayConfigReqPayload(
            width = req.width,
            height = req.height,
            fps = req.fps,
            dpi = req.dpi,
            codec = 1,
            bitrateKbps = req.bitrateKbps,
            displayMode = req.displayMode,
            rotation = req.rotation,
            audioCodec = if (req.audioEnabled) 2 else 0,
            transportMode = if (useUdp) 1 else 0,
            clientUdpPort = localUdpPort,
        )
        sendPacket(ProtocolConstants.MSG_DISPLAY_CONFIG_REQ, dispReq.encode())

        // Wait for DISPLAY_CONFIG_ACK (ignoring early heartbeats/video config)
        var dispAck: DisplayConfigAckPayload? = null
        while (dispAck == null && running.get()) {
            val pkt = readPacket(input)
            when (pkt.header.msgType) {
                ProtocolConstants.MSG_DISPLAY_CONFIG_ACK -> dispAck = DisplayConfigAckPayload.decode(pkt.payload)
                ProtocolConstants.MSG_VIDEO_CONFIG -> videoDecoder.submitCodecConfig(pkt.payload)
                ProtocolConstants.MSG_AUDIO_CONFIG -> audioPlayer.configure(AudioConfigPayload.decode(pkt.payload))
                ProtocolConstants.MSG_ERROR -> throw IllegalStateException("Host returned ERROR during display config")
            }
        }
        val confirmedAck = dispAck ?: return authRes.sessionToken
        onDisplayAck(confirmedAck)

        val transportLabel = when {
            req.host == "127.0.0.1" -> "USB (ADB)"
            useUdp -> "Wi-Fi UDP"
            else -> "Wi-Fi TCP"
        }
        _telemetry.value = _telemetry.value.copy(
            encoderName = confirmedAck.encoderName,
            bitrateMbps = confirmedAck.actualBitrateKbps / 1000f,
            transportLabel = transportLabel,
            encrypted = aeadActive,
            hostOs = osSlug,
            hostName = helloAck.hostName,
            actualWidth = confirmedAck.actualW,
            actualHeight = confirmedAck.actualH,
            actualMode = confirmedAck.actualDisplayMode,
        )
        _state.value = SessionState.Streaming(helloAck.hostName, osSlug, authRes.sessionToken)

        // Start heartbeat + NTP RTT + UDP reader coroutines
        val startMs = System.currentTimeMillis()
        val hbJob = scope.launch {
            while (isActive && running.get()) {
                delay(1_000)
                try {
                    sendPacket(
                        ProtocolConstants.MSG_HEARTBEAT,
                        ControlEncoders.heartbeat(System.currentTimeMillis() - startMs),
                    )
                    val pid = pingCounter.getAndIncrement()
                    sendPacket(
                        ProtocolConstants.MSG_PING,
                        ControlEncoders.ping(pid, System.nanoTime() / 1_000L),
                    )
                } catch (_: Exception) {
                    break
                }
            }
        }

        val udpJob = if (useUdp) {
            scope.launch {
                val buf = ByteArray(2048)
                val dp = DatagramPacket(buf, buf.size)
                val ds = udpSocket ?: return@launch
                while (isActive && running.get()) {
                    try {
                        ds.receive(dp)
                        val raw = buf.copyOf(dp.length)
                        var pkt = WirePacket.decode(raw)
                        if ((pkt.header.flags and ProtocolConstants.FLAG_ENCRYPTED) != 0) {
                            val k = aeadKey ?: continue
                            pkt = ScreenLinkCrypto.decryptFrame(k, pkt, ProtocolConstants.DIR_HOST_TO_CLIENT)
                        }
                        handleIncomingPacket(pkt)
                    } catch (_: java.net.SocketTimeoutException) {
                        if (reassembler.checkTimeout(System.nanoTime() / 1_000L)) {
                            sendIdrRequest(1)
                        }
                    } catch (_: Exception) {
                        if (!running.get()) break
                    }
                }
            }
        } else null

        // Main TCP read loop + periodic telemetry refresh (works identically for UDP & TCP media)
        sock.soTimeout = 5_000
        val telemetryJob = scope.launch {
            var prevRendered = videoDecoder.framesRendered.get()
            var prevNs = System.nanoTime()
            while (isActive && running.get()) {
                delay(500)
                val nowRendered = videoDecoder.framesRendered.get()
                val nowNs = System.nanoTime()
                val dt = (nowNs - prevNs) / 1_000_000_000f
                val fps = if (dt > 0f) (nowRendered - prevRendered) / dt else 0f
                prevRendered = nowRendered
                prevNs = nowNs
                _telemetry.value = _telemetry.value.copy(
                    fps = fps,
                    decodeMs = videoDecoder.lastDecodeUs.get() / 1000f,
                    framesRendered = nowRendered,
                    framesDropped = videoDecoder.framesDropped.get(),
                    isHardwareDecoder = videoDecoder.isHardwareDecoder.get(),
                    decoderName = videoDecoder.decoderName,
                )
            }
        }

        try {
            while (running.get()) {
                val pkt = readPacket(input)
                handleIncomingPacket(pkt)
            }
        } finally {
            hbJob.cancel()
            udpJob?.cancel()
            telemetryJob.cancel()
        }

        return authRes.sessionToken
    }

    private fun handleIncomingPacket(pkt: WirePacket) {
        when (pkt.header.msgType) {
            ProtocolConstants.MSG_DISPLAY_CONFIG_ACK -> {
                val ack = DisplayConfigAckPayload.decode(pkt.payload)
                if (ack.actualW != _telemetry.value.actualWidth || ack.actualH != _telemetry.value.actualHeight) {
                    videoDecoder.resetStreamCache()
                }
                reassembler.reset()
                onDisplayAck(ack)
                _telemetry.value = _telemetry.value.copy(
                    encoderName = ack.encoderName,
                    bitrateMbps = ack.actualBitrateKbps / 1000f,
                    actualWidth = ack.actualW,
                    actualHeight = ack.actualH,
                    actualMode = ack.actualDisplayMode,
                )
                sendIdrRequest(3)
            }
            ProtocolConstants.MSG_VIDEO_CONFIG -> {
                videoDecoder.submitCodecConfig(pkt.payload)
            }
            ProtocolConstants.MSG_VIDEO_FRAME -> {
                val vf = VideoFramePayload.decode(pkt.payload)
                val isKey = (pkt.header.flags and ProtocolConstants.FLAG_KEYFRAME) != 0
                if (vf.fragCount == 1) {
                    lastGoodFrameId = vf.frameId
                    videoDecoder.decodeFrame(vf.naluBytes, vf.capturePtsUs, isKey)
                } else {
                    val (assembled, needIdr) = reassembler.push(vf, isKey, System.nanoTime() / 1_000L)
                    if (needIdr) sendIdrRequest(1)
                    assembled?.let { frame ->
                        lastGoodFrameId = frame.frameId
                        videoDecoder.decodeFrame(frame.data, frame.capturePtsUs, frame.isKeyframe)
                    }
                }
            }
            ProtocolConstants.MSG_AUDIO_CONFIG -> {
                audioPlayer.configure(AudioConfigPayload.decode(pkt.payload))
            }
            ProtocolConstants.MSG_AUDIO_FRAME -> {
                val af = AudioFramePayload.decode(pkt.payload)
                audioPlayer.writePcm(af.data)
            }
            ProtocolConstants.MSG_PONG -> {
                val pong = PongPayload.decode(pkt.payload)
                val t4 = System.nanoTime() / 1_000L
                if (t4 >= pong.t1SenderUs && pong.t3SendUs >= pong.t2RecvUs) {
                    val (rttUs, _) = NtpRttCalculator.compute(pong.t1SenderUs, pong.t2RecvUs, pong.t3SendUs, t4)
                    val newBitrate = abr.update(0, rttUs, videoDecoder.lastDecodeUs.get(), 16_666L)
                    _telemetry.value = _telemetry.value.copy(
                        rttMs = rttUs / 1000f,
                        bitrateMbps = newBitrate / 1000f,
                    )
                    sendPacket(
                        ProtocolConstants.MSG_BITRATE_ADAPT,
                        ControlEncoders.bitrateAdapt(
                            newBitrate,
                            0,
                            videoDecoder.lastDecodeUs.get().toInt(),
                            rttUs.toInt(),
                        ),
                    )
                }
            }
            ProtocolConstants.MSG_CLIPBOARD_SYNC -> {
                val (_, text) = ControlEncoders.decodeClipboardSync(pkt.payload)
                onRemoteClipboard(text)
            }
            ProtocolConstants.MSG_DISCONNECT -> {
                running.set(false)
                _state.value = SessionState.Idle
            }
        }
    }

    private fun readPacket(input: DataInputStream): WirePacket {
        val hdrBuf = ByteArray(ProtocolConstants.HEADER_LEN)
        input.readFully(hdrBuf)
        val header = FrameHeader.decode(hdrBuf)
        val body = ByteArray(header.payloadLen.toInt())
        if (body.isNotEmpty()) {
            input.readFully(body)
        }
        val raw = WirePacket(header, body)
        return if ((header.flags and ProtocolConstants.FLAG_ENCRYPTED) != 0) {
            val k = aeadKey ?: throw IllegalStateException("Encrypted frame received before AEAD key")
            ScreenLinkCrypto.decryptFrame(k, raw, ProtocolConstants.DIR_HOST_TO_CLIENT)
        } else {
            raw
        }
    }

    fun sendPacket(msgType: Int, payload: ByteArray, extraFlags: Int = 0, encrypt: Boolean = aeadActive) {
        val out = ctrlOut ?: return
        val channel = ProtocolConstants.channelForMsgType(msgType)
        val seq = channelSeqs.computeIfAbsent(channel) { AtomicLong(0) }.getAndIncrement()
        val header = FrameHeader(
            msgType = msgType,
            flags = extraFlags,
            channel = channel,
            seq = seq,
            timestampUs = System.nanoTime() / 1_000L,
            payloadLen = payload.size.toLong(),
        )
        var pkt = WirePacket(header, payload)
        if (encrypt) {
            val k = aeadKey
            if (k != null) {
                pkt = ScreenLinkCrypto.encryptFrame(k, pkt, ProtocolConstants.DIR_CLIENT_TO_HOST)
            }
        }
        val wire = pkt.encode()
        synchronized(writeLock) {
            try {
                out.write(wire)
                out.flush()
            } catch (_: Exception) {
            }
        }
    }

    fun sendInput(msgType: Int, payload: ByteArray) {
        scope.launch { sendPacket(msgType, payload) }
    }

    fun sendIdrRequest(reason: Int = 4) {
        scope.launch {
            sendPacket(ProtocolConstants.MSG_IDR_REQUEST, ControlEncoders.idrRequest(lastGoodFrameId, reason))
        }
    }

    fun sendClipboard(seq: Long, text: String) {
        scope.launch {
            sendPacket(ProtocolConstants.MSG_CLIPBOARD_SYNC, ControlEncoders.clipboardSync(seq, text))
        }
    }

    fun reconfigureDisplay(
        width: Int,
        height: Int,
        fps: Int,
        displayMode: Int,
        rotation: Int,
        bitrateKbps: Int,
        audioEnabled: Boolean,
    ) {
        val prev = lastRequest ?: return
        val updated = prev.copy(
            width = width,
            height = height,
            fps = fps,
            displayMode = displayMode,
            rotation = rotation,
            bitrateKbps = bitrateKbps,
            audioEnabled = audioEnabled,
        )
        lastRequest = updated
        val reqPayload = DisplayConfigReqPayload(
            width = width,
            height = height,
            fps = fps,
            dpi = updated.dpi,
            codec = 1,
            bitrateKbps = bitrateKbps,
            displayMode = displayMode,
            rotation = rotation,
            audioCodec = if (audioEnabled) 2 else 0,
            transportMode = if (udpSocket != null) 1 else 0,
            clientUdpPort = udpSocket?.localPort ?: 0,
        )
        scope.launch {
            sendPacket(ProtocolConstants.MSG_DISPLAY_CONFIG_REQ, reqPayload.encode())
        }
    }

    fun disconnect() {
        running.set(false)
        try {
            sendPacket(ProtocolConstants.MSG_DISCONNECT, ControlEncoders.disconnect(0))
        } catch (_: Exception) {
        }
        sessionJob?.cancel()
        sessionJob = null
        closeSockets()
        _state.value = SessionState.Idle
    }

    private fun closeSockets() {
        try { ctrlSocket?.close() } catch (_: Exception) {}
        try { udpSocket?.close() } catch (_: Exception) {}
        ctrlSocket = null
        ctrlOut = null
        udpSocket = null
    }
}
