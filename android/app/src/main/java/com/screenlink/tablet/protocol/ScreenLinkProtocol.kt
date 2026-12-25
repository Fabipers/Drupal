package com.screenlink.tablet.protocol

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.net.URI
import java.net.URLDecoder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

object ProtocolConstants {
    const val MAGIC: Int = 0x534C
    const val VERSION: Int = 0x01
    const val HEADER_LEN: Int = 24
    const val AEAD_TAG_LEN: Int = 16
    const val DEFAULT_CONTROL_PORT: Int = 19800
    const val DEFAULT_MEDIA_PORT: Int = 19801
    const val MAX_UDP_PAYLOAD: Int = 1360
    const val MAX_VIDEO_FRAME: Int = 8_388_608
    const val MAX_CLIPBOARD: Int = 1_048_576

    const val FLAG_KEYFRAME: Int = 0x01
    const val FLAG_CODEC_CONFIG: Int = 0x02
    const val FLAG_ENCRYPTED: Int = 0x04
    const val FLAG_FRAGMENTED: Int = 0x08
    const val FLAG_END_OF_FRAME: Int = 0x10

    const val CH_CONTROL: Int = 0x00
    const val CH_VIDEO: Int = 0x01
    const val CH_AUDIO: Int = 0x02
    const val CH_INPUT: Int = 0x03
    const val CH_CLIPBOARD: Int = 0x04

    const val CAP_H264: Int = 0x0000_0001
    const val CAP_HEVC: Int = 0x0000_0002
    const val CAP_OPUS: Int = 0x0000_0004
    const val CAP_PCM16: Int = 0x0000_0008
    const val CAP_STYLUS: Int = 0x0000_0010
    const val CAP_MULTITOUCH: Int = 0x0000_0020
    const val CAP_UDP_MEDIA: Int = 0x0000_0040
    const val CAP_AEAD_CHACHA20: Int = 0x0000_0080
    const val CAP_CLIPBOARD: Int = 0x0000_0100
    const val CAP_ADAPTIVE_PLAYBACK: Int = 0x0000_0200

    const val MSG_HELLO: Int = 0x01
    const val MSG_HELLO_ACK: Int = 0x02
    const val MSG_AUTH_REQUEST: Int = 0x03
    const val MSG_AUTH_RESULT: Int = 0x04
    const val MSG_DISPLAY_CONFIG_REQ: Int = 0x05
    const val MSG_DISPLAY_CONFIG_ACK: Int = 0x06
    const val MSG_PING: Int = 0x07
    const val MSG_PONG: Int = 0x08
    const val MSG_HEARTBEAT: Int = 0x09
    const val MSG_DISCONNECT: Int = 0x0A
    const val MSG_ERROR: Int = 0x0F
    const val MSG_VIDEO_CONFIG: Int = 0x10
    const val MSG_VIDEO_FRAME: Int = 0x11
    const val MSG_IDR_REQUEST: Int = 0x20
    const val MSG_BITRATE_ADAPT: Int = 0x21
    const val MSG_AUDIO_CONFIG: Int = 0x30
    const val MSG_AUDIO_FRAME: Int = 0x31
    const val MSG_INPUT_MOUSE_MOVE: Int = 0x40
    const val MSG_INPUT_MOUSE_BTN: Int = 0x41
    const val MSG_INPUT_MOUSE_SCROLL: Int = 0x42
    const val MSG_INPUT_KEY: Int = 0x43
    const val MSG_INPUT_TOUCH: Int = 0x44
    const val MSG_INPUT_STYLUS: Int = 0x45
    const val MSG_CLIPBOARD_SYNC: Int = 0x50

    const val DIR_HOST_TO_CLIENT: Int = 0
    const val DIR_CLIENT_TO_HOST: Int = 1

    fun channelForMsgType(msgType: Int): Int = when (msgType) {
        MSG_HELLO, MSG_HELLO_ACK, MSG_AUTH_REQUEST, MSG_AUTH_RESULT,
        MSG_DISPLAY_CONFIG_REQ, MSG_DISPLAY_CONFIG_ACK, MSG_PING, MSG_PONG,
        MSG_HEARTBEAT, MSG_DISCONNECT, MSG_ERROR, MSG_IDR_REQUEST, MSG_BITRATE_ADAPT -> CH_CONTROL
        MSG_VIDEO_CONFIG, MSG_VIDEO_FRAME -> CH_VIDEO
        MSG_AUDIO_CONFIG, MSG_AUDIO_FRAME -> CH_AUDIO
        MSG_INPUT_MOUSE_MOVE, MSG_INPUT_MOUSE_BTN, MSG_INPUT_MOUSE_SCROLL,
        MSG_INPUT_KEY, MSG_INPUT_TOUCH, MSG_INPUT_STYLUS -> CH_INPUT
        MSG_CLIPBOARD_SYNC -> CH_CLIPBOARD
        else -> throw IllegalArgumentException("Unknown ScreenLink msgType: 0x${msgType.toString(16)}")
    }
}

data class FrameHeader(
    val msgType: Int,
    val flags: Int,
    val channel: Int,
    val reserved: Int = 0,
    val seq: Long,
    val timestampUs: Long,
    val payloadLen: Long,
) {
    fun encode(): ByteArray {
        val buf = ByteBuffer.allocate(ProtocolConstants.HEADER_LEN).order(ByteOrder.BIG_ENDIAN)
        buf.putShort(ProtocolConstants.MAGIC.toShort())
        buf.put(ProtocolConstants.VERSION.toByte())
        buf.put(msgType.toByte())
        buf.put(flags.toByte())
        buf.put(channel.toByte())
        buf.putShort(reserved.toShort())
        buf.putInt(seq.toInt())
        buf.putLong(timestampUs)
        buf.putInt(payloadLen.toInt())
        return buf.array()
    }

    companion object {
        fun decode(bytes: ByteArray): FrameHeader {
            require(bytes.size >= ProtocolConstants.HEADER_LEN) { "Header truncated" }
            val buf = ByteBuffer.wrap(bytes, 0, ProtocolConstants.HEADER_LEN).order(ByteOrder.BIG_ENDIAN)
            val magic = buf.short.toInt() and 0xFFFF
            require(magic == ProtocolConstants.MAGIC) { "Bad magic: 0x${magic.toString(16)}" }
            val ver = buf.get().toInt() and 0xFF
            require(ver == ProtocolConstants.VERSION) { "Unsupported version: $ver" }
            val msgType = buf.get().toInt() and 0xFF
            val flags = buf.get().toInt() and 0xFF
            val channel = buf.get().toInt() and 0xFF
            val reserved = buf.short.toInt() and 0xFFFF
            val seq = buf.int.toLong() and 0xFFFF_FFFFL
            val ts = buf.long
            val payloadLen = buf.int.toLong() and 0xFFFF_FFFFL
            val expectedChannel = ProtocolConstants.channelForMsgType(msgType)
            require(channel == expectedChannel) { "Channel mismatch for msgType 0x${msgType.toString(16)}" }
            return FrameHeader(msgType, flags, channel, reserved, seq, ts, payloadLen)
        }
    }
}

data class WirePacket(val header: FrameHeader, val payload: ByteArray) {
    fun encode(): ByteArray {
        val h = header.encode()
        val out = ByteArray(h.size + payload.size)
        System.arraycopy(h, 0, out, 0, h.size)
        System.arraycopy(payload, 0, out, h.size, payload.size)
        return out
    }

    companion object {
        fun decode(raw: ByteArray): WirePacket {
            val h = FrameHeader.decode(raw)
            require(raw.size == ProtocolConstants.HEADER_LEN + h.payloadLen.toInt()) {
                "Packet length mismatch: got ${raw.size}, expected ${ProtocolConstants.HEADER_LEN + h.payloadLen}"
            }
            val body = raw.copyOfRange(ProtocolConstants.HEADER_LEN, raw.size)
            return WirePacket(h, body)
        }
    }
}

// --- Message Payloads ---

data class HelloPayload(
    val clientProtoVer: Int = 1,
    val capsFlags: Int,
    val maxW: Int,
    val maxH: Int,
    val maxFps: Int,
    val dpi: Int,
    val deviceName: String,
) {
    fun encode(): ByteArray {
        val nameBytes = deviceName.toByteArray(Charsets.UTF_8)
        val out = ByteBuffer.allocate(16 + nameBytes.size).order(ByteOrder.BIG_ENDIAN)
        out.putShort(clientProtoVer.toShort())
        out.putInt(capsFlags)
        out.putShort(maxW.toShort())
        out.putShort(maxH.toShort())
        out.putShort(maxFps.toShort())
        out.putShort(dpi.toShort())
        out.putShort(nameBytes.size.toShort())
        out.put(nameBytes)
        return out.array()
    }
}

data class HelloAckPayload(
    val hostProtoVer: Int,
    val capsFlags: Int,
    val osType: Int,
    val authRequired: Boolean,
    val udpMediaPort: Int,
    val sessionNonce: ByteArray,
    val hostName: String,
) {
    companion object {
        fun decode(bytes: ByteArray): HelloAckPayload {
            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
            val protoVer = buf.short.toInt() and 0xFFFF
            val caps = buf.int
            val osType = buf.get().toInt() and 0xFF
            val authReq = (buf.get().toInt() and 0xFF) != 0
            val udpPort = buf.short.toInt() and 0xFFFF
            val nonce = ByteArray(32)
            buf.get(nonce)
            val nameLen = buf.short.toInt() and 0xFFFF
            val nameBytes = ByteArray(nameLen)
            buf.get(nameBytes)
            require(!buf.hasRemaining()) { "Trailing bytes in HELLO_ACK" }
            return HelloAckPayload(
                protoVer, caps, osType, authReq, udpPort, nonce,
                String(nameBytes, Charsets.UTF_8),
            )
        }
    }
}

data class AuthRequestPayload(
    val authMethod: Int, // 0=PinHmac, 1=TokenHmac
    val clientNonce: ByteArray,
    val hmacSha256: ByteArray,
) {
    fun encode(): ByteArray {
        require(clientNonce.size == 32 && hmacSha256.size == 32)
        val out = ByteArray(65)
        out[0] = authMethod.toByte()
        System.arraycopy(clientNonce, 0, out, 1, 32)
        System.arraycopy(hmacSha256, 0, out, 33, 32)
        return out
    }
}

data class AuthResultPayload(
    val status: Int, // 0=Ok, 1=InvalidPin, 2=RateLimited, 3=InvalidToken, 4=TokenRevoked
    val sessionToken: ByteArray,
) {
    companion object {
        fun decode(bytes: ByteArray): AuthResultPayload {
            require(bytes.size == 33) { "AUTH_RESULT must be 33 bytes" }
            val status = bytes[0].toInt() and 0xFF
            val token = bytes.copyOfRange(1, 33)
            return AuthResultPayload(status, token)
        }
    }
}

data class DisplayConfigReqPayload(
    val width: Int,
    val height: Int,
    val fps: Int,
    val dpi: Int,
    val codec: Int = 1, // 1=H264, 2=HEVC
    val bitrateKbps: Int = 18_000,
    val displayMode: Int = 0, // 0=Extend, 1=Mirror
    val rotation: Int = 0, // 0..3
    val audioCodec: Int = 2, // 0=Off, 1=Opus, 2=Pcm16Le
    val transportMode: Int = 0, // 0=TcpMedia, 1=UdpMedia
    val clientUdpPort: Int = 0,
) {
    fun encode(): ByteArray {
        val buf = ByteBuffer.allocate(19).order(ByteOrder.BIG_ENDIAN)
        buf.putShort(width.toShort())
        buf.putShort(height.toShort())
        buf.putShort(fps.toShort())
        buf.putShort(dpi.toShort())
        buf.put(codec.toByte())
        buf.putInt(bitrateKbps)
        buf.put(displayMode.toByte())
        buf.put(rotation.toByte())
        buf.put(audioCodec.toByte())
        buf.put(transportMode.toByte())
        buf.putShort(clientUdpPort.toShort())
        return buf.array()
    }
}

data class DisplayConfigAckPayload(
    val status: Int,
    val actualW: Int,
    val actualH: Int,
    val actualFps: Int,
    val actualCodec: Int,
    val actualBitrateKbps: Int,
    val actualDisplayMode: Int,
    val encoderName: String,
) {
    companion object {
        fun decode(bytes: ByteArray): DisplayConfigAckPayload {
            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
            val status = buf.get().toInt() and 0xFF
            val w = buf.short.toInt() and 0xFFFF
            val h = buf.short.toInt() and 0xFFFF
            val fps = buf.short.toInt() and 0xFFFF
            val codec = buf.get().toInt() and 0xFF
            val bitrate = buf.int
            val mode = buf.get().toInt() and 0xFF
            val nameLen = buf.short.toInt() and 0xFFFF
            val nameBytes = ByteArray(nameLen)
            buf.get(nameBytes)
            require(!buf.hasRemaining()) { "Trailing bytes in DISPLAY_CONFIG_ACK" }
            return DisplayConfigAckPayload(
                status, w, h, fps, codec, bitrate, mode,
                String(nameBytes, Charsets.UTF_8),
            )
        }
    }
}

data class VideoFramePayload(
    val frameId: Long,
    val fragIdx: Int,
    val fragCount: Int,
    val capturePtsUs: Long,
    val encodeUs: Long,
    val naluBytes: ByteArray,
) {
    companion object {
        fun decode(bytes: ByteArray): VideoFramePayload {
            require(bytes.size >= 21) { "VIDEO_FRAME too short" }
            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
            val frameId = buf.int.toLong() and 0xFFFF_FFFFL
            val fragIdx = buf.short.toInt() and 0xFFFF
            val fragCount = buf.short.toInt() and 0xFFFF
            val pts = buf.long
            val encUs = buf.int.toLong() and 0xFFFF_FFFFL
            val nalu = bytes.copyOfRange(20, bytes.size)
            return VideoFramePayload(frameId, fragIdx, fragCount, pts, encUs, nalu)
        }
    }
}

data class AudioConfigPayload(
    val codec: Int,
    val sampleRate: Int,
    val channels: Int,
    val frameSamples: Int,
) {
    companion object {
        fun decode(bytes: ByteArray): AudioConfigPayload {
            require(bytes.size == 8)
            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
            return AudioConfigPayload(
                codec = buf.get().toInt() and 0xFF,
                sampleRate = buf.int,
                channels = buf.get().toInt() and 0xFF,
                frameSamples = buf.short.toInt() and 0xFFFF,
            )
        }
    }
}

data class AudioFramePayload(
    val audioPtsUs: Long,
    val sampleCount: Int,
    val data: ByteArray,
) {
    companion object {
        fun decode(bytes: ByteArray): AudioFramePayload {
            require(bytes.size >= 11)
            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
            val pts = buf.long
            val count = buf.short.toInt() and 0xFFFF
            val data = bytes.copyOfRange(10, bytes.size)
            return AudioFramePayload(pts, count, data)
        }
    }
}

data class PongPayload(
    val pingId: Long,
    val t1SenderUs: Long,
    val t2RecvUs: Long,
    val t3SendUs: Long,
) {
    companion object {
        fun decode(bytes: ByteArray): PongPayload {
            require(bytes.size == 28)
            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
            return PongPayload(
                pingId = buf.int.toLong() and 0xFFFF_FFFFL,
                t1SenderUs = buf.long,
                t2RecvUs = buf.long,
                t3SendUs = buf.long,
            )
        }
    }
}

data class TouchPointerWire(
    val pointerId: Int,
    val action: Int, // 0=Down, 1=Move, 2=Up, 3=Cancel
    val xNorm: Int,
    val yNorm: Int,
    val pressure: Int,
)

object ControlEncoders {
    fun ping(pingId: Long, t1Us: Long): ByteArray =
        ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN)
            .putInt(pingId.toInt()).putLong(t1Us).array()

    fun heartbeat(uptimeMs: Long): ByteArray =
        ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN)
            .putLong(uptimeMs).array()

    fun disconnect(reasonCode: Int = 0): ByteArray = byteArrayOf(reasonCode.toByte())

    fun idrRequest(lastGoodFrameId: Long, reason: Int): ByteArray =
        ByteBuffer.allocate(5).order(ByteOrder.BIG_ENDIAN)
            .putInt(lastGoodFrameId.toInt()).put(reason.toByte()).array()

    fun bitrateAdapt(targetKbps: Int, lossPermille: Int, decodeAvgUs: Int, rttUs: Int): ByteArray =
        ByteBuffer.allocate(14).order(ByteOrder.BIG_ENDIAN)
            .putInt(targetKbps)
            .putShort(lossPermille.toShort())
            .putInt(decodeAvgUs)
            .putInt(rttUs)
            .array()

    fun mouseMoveAbs(xNorm: Int, yNorm: Int): ByteArray =
        ByteBuffer.allocate(5).order(ByteOrder.BIG_ENDIAN)
            .put(0.toByte())
            .putShort(xNorm.coerceIn(0, 65535).toShort())
            .putShort(yNorm.coerceIn(0, 65535).toShort())
            .array()

    fun mouseMoveRel(dx: Int, dy: Int): ByteArray =
        ByteBuffer.allocate(5).order(ByteOrder.BIG_ENDIAN)
            .put(1.toByte())
            .putShort(dx.coerceIn(-32768, 32767).toShort())
            .putShort(dy.coerceIn(-32768, 32767).toShort())
            .array()

    fun mouseBtn(button: Int, down: Boolean, xNorm: Int, yNorm: Int): ByteArray =
        ByteBuffer.allocate(6).order(ByteOrder.BIG_ENDIAN)
            .put(button.toByte())
            .put((if (down) 1 else 0).toByte())
            .putShort(xNorm.coerceIn(0, 65535).toShort())
            .putShort(yNorm.coerceIn(0, 65535).toShort())
            .array()

    fun mouseScroll(dxPx: Int, dyPx: Int, xNorm: Int, yNorm: Int): ByteArray =
        ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN)
            .putShort(dxPx.coerceIn(-32768, 32767).toShort())
            .putShort(dyPx.coerceIn(-32768, 32767).toShort())
            .putShort(xNorm.coerceIn(0, 65535).toShort())
            .putShort(yNorm.coerceIn(0, 65535).toShort())
            .array()

    fun key(hidUsage: Int, down: Boolean, modifiers: Int, utf8: String = ""): ByteArray {
        val textBytes = utf8.toByteArray(Charsets.UTF_8)
        require(textBytes.size <= 255)
        return ByteBuffer.allocate(5 + textBytes.size).order(ByteOrder.BIG_ENDIAN)
            .putShort(hidUsage.toShort())
            .put((if (down) 1 else 0).toByte())
            .put(modifiers.toByte())
            .put(textBytes.size.toByte())
            .put(textBytes)
            .array()
    }

    fun touch(pointers: List<TouchPointerWire>): ByteArray {
        require(pointers.isNotEmpty() && pointers.size <= 32)
        val baos = ByteArrayOutputStream(1 + pointers.size * 9)
        val dos = DataOutputStream(baos)
        dos.writeByte(pointers.size)
        for (p in pointers) {
            dos.writeShort(p.pointerId)
            dos.writeByte(p.action)
            dos.writeShort(p.xNorm.coerceIn(0, 65535))
            dos.writeShort(p.yNorm.coerceIn(0, 65535))
            dos.writeShort(p.pressure.coerceIn(0, 65535))
        }
        return baos.toByteArray()
    }

    fun stylus(
        action: Int,
        toolFlags: Int,
        xNorm: Int,
        yNorm: Int,
        pressure: Int,
        tiltXDeg: Int,
        tiltYDeg: Int,
        orientation: Int,
    ): ByteArray =
        ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN)
            .put(action.toByte())
            .put((toolFlags and 0x0F).toByte())
            .putShort(xNorm.coerceIn(0, 65535).toShort())
            .putShort(yNorm.coerceIn(0, 65535).toShort())
            .putShort(pressure.coerceIn(0, 65535).toShort())
            .put(tiltXDeg.coerceIn(-90, 90).toByte())
            .put(tiltYDeg.coerceIn(-90, 90).toByte())
            .putShort(orientation.coerceIn(0, 65535).toShort())
            .array()

    fun clipboardSync(seq: Long, text: String): ByteArray {
        val textBytes = text.toByteArray(Charsets.UTF_8)
        require(textBytes.size <= ProtocolConstants.MAX_CLIPBOARD)
        return ByteBuffer.allocate(9 + textBytes.size).order(ByteOrder.BIG_ENDIAN)
            .put(1.toByte()) // TextPlainUtf8
            .putInt(seq.toInt())
            .putInt(textBytes.size)
            .put(textBytes)
            .array()
    }

    fun decodeClipboardSync(bytes: ByteArray): Pair<Long, String> {
        require(bytes.size >= 9)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
        val mime = buf.get().toInt() and 0xFF
        require(mime == 1) { "Unsupported clipboard mime: $mime" }
        val seq = buf.int.toLong() and 0xFFFF_FFFFL
        val len = buf.int
        require(len >= 0 && len <= ProtocolConstants.MAX_CLIPBOARD && bytes.size == 9 + len)
        val textBytes = ByteArray(len)
        buf.get(textBytes)
        return seq to String(textBytes, Charsets.UTF_8)
    }
}

// --- Cryptography (PIN HMAC, Token HMAC, HKDF-SHA256, ChaCha20-Poly1305 AEAD) ---

object ScreenLinkCrypto {
    private val HKDF_INFO = "screenlink-v1-aead-key".toByteArray(Charsets.UTF_8)
    private val secureRandom = SecureRandom()

    fun generateNonce(): ByteArray = ByteArray(32).also { secureRandom.nextBytes(it) }

    fun validatePin(pin: String): Boolean =
        pin.length == 6 && pin.all { it in '0'..'9' }

    fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    fun clipboardSha256Hex(text: String): String =
        sha256(text.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }

    fun hmacSha256(key: ByteArray, msg: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(msg)
    }

    fun computePinChallengeMac(pin: String, sessionNonce: ByteArray, clientNonce: ByteArray): ByteArray {
        require(validatePin(pin)) { "PIN must be 6 ASCII digits" }
        val pinKey = sha256(pin.toByteArray(Charsets.UTF_8))
        return hmacSha256(pinKey, sessionNonce + clientNonce)
    }

    fun computeTokenChallengeMac(token: ByteArray, sessionNonce: ByteArray, clientNonce: ByteArray): ByteArray {
        require(token.size == 32)
        return hmacSha256(token, sessionNonce + clientNonce)
    }

    fun deriveAeadKeyFromIkm(ikm: ByteArray, sessionNonce: ByteArray, clientNonce: ByteArray): ByteArray {
        val salt = sessionNonce + clientNonce
        val prk = hmacSha256(salt, ikm)
        return hmacSha256(prk, HKDF_INFO + byteArrayOf(0x01))
    }

    fun deriveAeadKeyFromPin(pin: String, sessionNonce: ByteArray, clientNonce: ByteArray): ByteArray {
        require(validatePin(pin))
        return deriveAeadKeyFromIkm(sha256(pin.toByteArray(Charsets.UTF_8)), sessionNonce, clientNonce)
    }

    fun deriveAeadKeyFromToken(token: ByteArray, sessionNonce: ByteArray, clientNonce: ByteArray): ByteArray {
        require(token.size == 32)
        return deriveAeadKeyFromIkm(token, sessionNonce, clientNonce)
    }

    fun buildAeadNonce(channel: Int, seq: Long, direction: Int): ByteArray {
        require(seq != 0xFFFF_FFFFL) { "Nonce exhausted at u32::MAX" }
        return ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN)
            .put(channel.toByte())
            .put(0.toByte()).put(0.toByte()).put(0.toByte())
            .putInt(seq.toInt())
            .putInt(direction)
            .array()
    }

    fun encryptFrame(key: ByteArray, plainPacket: WirePacket, direction: Int): WirePacket {
        val encHeader = plainPacket.header.copy(
            flags = plainPacket.header.flags or ProtocolConstants.FLAG_ENCRYPTED,
            payloadLen = plainPacket.payload.size.toLong() + ProtocolConstants.AEAD_TAG_LEN,
        )
        val aad = encHeader.encode()
        val nonce = buildAeadNonce(encHeader.channel, encHeader.seq, direction)
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
        cipher.updateAAD(aad)
        val ct = cipher.doFinal(plainPacket.payload)
        return WirePacket(encHeader, ct)
    }

    fun decryptFrame(key: ByteArray, encPacket: WirePacket, direction: Int): WirePacket {
        val aad = encPacket.header.encode()
        val nonce = buildAeadNonce(encPacket.header.channel, encPacket.header.seq, direction)
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
        cipher.updateAAD(aad)
        val pt = cipher.doFinal(encPacket.payload)
        val plainHeader = encPacket.header.copy(
            flags = encPacket.header.flags and ProtocolConstants.FLAG_ENCRYPTED.inv(),
            payloadLen = pt.size.toLong(),
        )
        return WirePacket(plainHeader, pt)
    }
}

// --- Zero-Queueing Single-Slot UDP Video Reassembler ---

data class ReassembledVideoFrame(
    val frameId: Long,
    val capturePtsUs: Long,
    val encodeUs: Long,
    val isKeyframe: Boolean,
    val data: ByteArray,
)

class UdpVideoReassembler(
    private val frameTimeoutUs: Long = 50_000L,
    private val idrMinIntervalUs: Long = 150_000L,
) {
    private var activeFrameId: Long? = null
    private var activeFragCount: Int = 0
    private var activePtsUs: Long = 0
    private var activeEncodeUs: Long = 0
    private var activeKeyframe: Boolean = false
    private var activeFirstSeenUs: Long = 0
    private var activeBytesTotal: Int = 0
    private val fragments = HashMap<Int, ByteArray>()

    private var lastCompletedFrameId: Long? = null
    private var highestSeenFrameId: Long? = null
    private var lastIdrSentUs: Long = Long.MIN_VALUE
    var needsIdr: Boolean = false
        private set

    fun reset() {
        clearActive()
        lastCompletedFrameId = null
        highestSeenFrameId = null
        needsIdr = false
    }

    private fun clearActive() {
        activeFrameId = null
        activeFragCount = 0
        activeBytesTotal = 0
        fragments.clear()
    }

    private fun compareFrameId(candidate: Long, reference: Long): Int {
        val diff = ((candidate - reference) and 0xFFFF_FFFFL).toInt()
        return diff.compareTo(0)
    }

    private fun shouldEmitIdr(nowUs: Long): Boolean {
        if (lastIdrSentUs == Long.MIN_VALUE || nowUs - lastIdrSentUs >= idrMinIntervalUs) {
            lastIdrSentUs = nowUs
            return true
        }
        return false
    }

    /**
     * Feeds a decoded `VIDEO_FRAME` fragment. Returns `Pair(completedFrame?, sendIdrRequest)`.
     */
    fun push(
        vf: VideoFramePayload,
        isKeyframe: Boolean,
        nowUs: Long,
    ): Pair<ReassembledVideoFrame?, Boolean> {
        if (vf.fragCount <= 0 || vf.fragIdx >= vf.fragCount || vf.naluBytes.isEmpty()) {
            return null to false
        }

        // Drop stale frames quietly.
        lastCompletedFrameId?.let { lastDone ->
            if (compareFrameId(vf.frameId, lastDone) <= 0) return null to false
        }
        activeFrameId?.let { cur ->
            if (compareFrameId(vf.frameId, cur) < 0) return null to false
        } ?: highestSeenFrameId?.let { hi ->
            if (compareFrameId(vf.frameId, hi) <= 0) return null to false
        }

        // Suppress non-keyframes while recovering an IDR.
        if (needsIdr && !isKeyframe) {
            highestSeenFrameId = vf.frameId
            return null to shouldEmitIdr(nowUs)
        }

        var triggerIdr = false
        if (activeFrameId != null && activeFrameId != vf.frameId) {
            // Superseded incomplete frame -> drop partial & request IDR unless this new frame is a keyframe.
            clearActive()
            if (!isKeyframe) {
                needsIdr = true
                highestSeenFrameId = vf.frameId
                return null to shouldEmitIdr(nowUs)
            }
        }

        // Check whole-frame gap for non-keyframes.
        if (activeFrameId == null && !isKeyframe) {
            lastCompletedFrameId?.let { lastDone ->
                val expectedNext = (lastDone + 1L) and 0xFFFF_FFFFL
                if (vf.frameId != expectedNext) {
                    needsIdr = true
                    highestSeenFrameId = vf.frameId
                    return null to shouldEmitIdr(nowUs)
                }
            }
        }

        if (activeFrameId == null) {
            activeFrameId = vf.frameId
            activeFragCount = vf.fragCount
            activePtsUs = vf.capturePtsUs
            activeEncodeUs = vf.encodeUs
            activeKeyframe = isKeyframe
            activeFirstSeenUs = nowUs
            activeBytesTotal = 0
            fragments.clear()
        } else if (vf.fragCount != activeFragCount) {
            return null to false
        }

        if (!fragments.containsKey(vf.fragIdx)) {
            if (activeBytesTotal + vf.naluBytes.size > ProtocolConstants.MAX_VIDEO_FRAME) {
                clearActive()
                needsIdr = true
                return null to shouldEmitIdr(nowUs)
            }
            fragments[vf.fragIdx] = vf.naluBytes
            activeBytesTotal += vf.naluBytes.size
        }
        highestSeenFrameId = vf.frameId

        if (fragments.size == activeFragCount) {
            val out = ByteArray(activeBytesTotal)
            var offset = 0
            for (i in 0 until activeFragCount) {
                val part = fragments[i] ?: return null to false
                System.arraycopy(part, 0, out, offset, part.size)
                offset += part.size
            }
            val done = ReassembledVideoFrame(
                frameId = vf.frameId,
                capturePtsUs = activePtsUs,
                encodeUs = activeEncodeUs,
                isKeyframe = activeKeyframe,
                data = out,
            )
            lastCompletedFrameId = vf.frameId
            if (activeKeyframe) needsIdr = false
            clearActive()
            return done to triggerIdr
        }

        return null to false
    }

    fun checkTimeout(nowUs: Long): Boolean {
        if (activeFrameId != null && nowUs - activeFirstSeenUs >= frameTimeoutUs) {
            clearActive()
            needsIdr = true
            return shouldEmitIdr(nowUs)
        }
        return false
    }
}

// --- NTP 4-Timestamp RTT & AIMD Adaptive Bitrate ---

object NtpRttCalculator {
    fun compute(t1Us: Long, t2Us: Long, t3Us: Long, t4Us: Long): Pair<Long, Long> {
        require(t4Us >= t1Us && t3Us >= t2Us) { "Invalid NTP timestamps" }
        val rtt = maxOf(0L, (t4Us - t1Us) - (t3Us - t2Us))
        val offset = ((t2Us - t1Us) + (t3Us - t4Us)) / 2L
        return rtt to offset
    }
}

class AimdBitrateController(
    var currentKbps: Int = 18_000,
    private val minKbps: Int = 4_000,
    private val maxKbps: Int = 50_000,
    private val lossThresholdPermille: Int = 5,
    private val rttHighUs: Long = 15_000L,
    private val rttCleanUs: Long = 8_000L,
    private val increaseStepKbps: Int = 2_000,
    private val cleanIntervalsRequired: Int = 4,
) {
    private var cleanStreak = 0

    fun update(lossPermille: Int, rttUs: Long, decodeAvgUs: Long, frameIntervalUs: Long): Int {
        val decodeOverloaded = decodeAvgUs * 5L > frameIntervalUs * 4L
        if (lossPermille > lossThresholdPermille || rttUs > rttHighUs || decodeOverloaded) {
            currentKbps = maxOf(minKbps, ((currentKbps.toLong() * 3L) / 4L).toInt())
            cleanStreak = 0
        } else if (lossPermille == 0 && rttUs < rttCleanUs) {
            cleanStreak += 1
            if (cleanStreak >= cleanIntervalsRequired) {
                currentKbps = minOf(maxKbps, currentKbps + increaseStepKbps)
                cleanStreak = 0
            }
        } else {
            cleanStreak = 0
        }
        return currentKbps
    }
}

// --- QR Pairing URI Parser ---

data class PairingTarget(
    val host: String,
    val port: Int,
    val pin: String,
    val fingerprint: String,
    val name: String,
    val os: String,
)

object PairingUriParser {
    fun parse(raw: String): PairingTarget? {
        return try {
            val uri = URI(raw.trim())
            if (uri.scheme != "screenlink" || uri.host != "pair") return null
            val params = (uri.rawQuery ?: "").split("&").mapNotNull { kv ->
                val parts = kv.split("=", limit = 2)
                if (parts.size == 2) {
                    parts[0] to URLDecoder.decode(parts[1], "UTF-8")
                } else null
            }.toMap()
            val host = params["host"]?.takeIf { it.isNotBlank() } ?: return null
            val port = params["port"]?.toIntOrNull() ?: ProtocolConstants.DEFAULT_CONTROL_PORT
            val pin = params["pin"] ?: ""
            PairingTarget(
                host = host,
                port = port,
                pin = pin,
                fingerprint = params["fp"] ?: "",
                name = params["name"]?.ifBlank { host } ?: host,
                os = params["os"] ?: "linux",
            )
        } catch (_: Exception) {
            null
        }
    }
}
