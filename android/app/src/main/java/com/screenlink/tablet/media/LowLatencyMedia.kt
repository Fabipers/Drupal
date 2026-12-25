package com.screenlink.tablet.media

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import android.media.MediaCodec
import android.media.MediaCodecList
import android.media.MediaFormat
import android.os.Build
import android.view.Surface
import com.screenlink.tablet.protocol.AudioConfigPayload
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Hardware-first zero-latency Android `MediaCodec` video decoder rendering directly to a `SurfaceView`.
 *
 * Key latency optimizations:
 * - Prefers hardware decoders advertising `FEATURE_LowLatency`
 * - Sets `KEY_LOW_LATENCY = 1` (API 30+), `KEY_PRIORITY = 0`, `KEY_OPERATING_RATE = Short.MAX_VALUE`
 * - Zero frame buffering: immediately releases decoded output buffers to the Surface (`render = true`)
 * - Freeze-frame support holds current displayed frame without dropping the network session
 */
class LowLatencyVideoDecoder {
    private var codec: MediaCodec? = null
    private var currentMime: String = MediaFormat.MIMETYPE_VIDEO_AVC
    private var currentSurface: Surface? = null
    private var width: Int = 1920
    private var height: Int = 1080
    private var codecConfigBytes: ByteArray? = null

    val isHardwareDecoder = AtomicBoolean(true)
    val frozen = AtomicBoolean(false)
    val lastDecodeUs = AtomicLong(0)
    val framesRendered = AtomicLong(0)
    val framesDropped = AtomicLong(0)
    var decoderName: String = "pending"
        private set

    @Synchronized
    fun configure(surface: Surface, width: Int, height: Int, isHevc: Boolean, codecConfig: ByteArray? = null) {
        release()
        this.currentSurface = surface
        this.width = width
        this.height = height
        this.currentMime = if (isHevc) MediaFormat.MIMETYPE_VIDEO_HEVC else MediaFormat.MIMETYPE_VIDEO_AVC
        if (codecConfig != null) {
            this.codecConfigBytes = codecConfig
        }

        val chosenName = selectLowLatencyDecoder(currentMime)
        val mc = if (chosenName != null) {
            decoderName = chosenName
            isHardwareDecoder.set(!isSoftwareName(chosenName))
            MediaCodec.createByCodecName(chosenName)
        } else {
            val fallback = MediaCodec.createDecoderByType(currentMime)
            decoderName = fallback.name
            isHardwareDecoder.set(!isSoftwareName(fallback.name))
            fallback
        }

        val format = MediaFormat.createVideoFormat(currentMime, width, height)
        format.setInteger(MediaFormat.KEY_PRIORITY, 0)
        format.setInteger(MediaFormat.KEY_OPERATING_RATE, Short.MAX_VALUE.toInt())
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            format.setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
        }
        format.setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, width * height)
        codecConfigBytes?.let { cfg ->
            format.setByteBuffer("csd-0", ByteBuffer.wrap(cfg))
        }

        mc.configure(format, surface, null, 0)
        mc.start()
        codec = mc
    }

    @Synchronized
    fun submitCodecConfig(configAnnexB: ByteArray) {
        codecConfigBytes = configAnnexB
        val mc = codec ?: return
        val inIdx = mc.dequeueInputBuffer(5_000)
        if (inIdx >= 0) {
            val buf = mc.getInputBuffer(inIdx) ?: return
            buf.clear()
            buf.put(configAnnexB)
            mc.queueInputBuffer(inIdx, 0, configAnnexB.size, 0L, MediaCodec.BUFFER_FLAG_CODEC_CONFIG)
        }
    }

    @Synchronized
    fun decodeFrame(naluAnnexB: ByteArray, ptsUs: Long, isKeyframe: Boolean) {
        if (frozen.get()) return
        val mc = codec ?: return
        val startNs = System.nanoTime()

        try {
            val inIdx = mc.dequeueInputBuffer(8_000)
            if (inIdx >= 0) {
                val inputBuf = mc.getInputBuffer(inIdx)
                if (inputBuf != null && inputBuf.capacity() >= naluAnnexB.size) {
                    inputBuf.clear()
                    inputBuf.put(naluAnnexB)
                    val flags = if (isKeyframe) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0
                    mc.queueInputBuffer(inIdx, 0, naluAnnexB.size, ptsUs, flags)
                } else {
                    mc.queueInputBuffer(inIdx, 0, 0, 0, 0)
                    framesDropped.incrementAndGet()
                }
            } else {
                framesDropped.incrementAndGet()
            }

            // Drain all available output buffers immediately, rendering the latest frame.
            val info = MediaCodec.BufferInfo()
            var outIdx = mc.dequeueOutputBuffer(info, 2_000)
            while (outIdx >= 0) {
                mc.releaseOutputBuffer(outIdx, !frozen.get())
                framesRendered.incrementAndGet()
                val elapsedUs = (System.nanoTime() - startNs) / 1_000L
                lastDecodeUs.set(elapsedUs)
                outIdx = mc.dequeueOutputBuffer(info, 0)
            }
        } catch (_: IllegalStateException) {
            framesDropped.incrementAndGet()
        }
    }

    @Synchronized
    fun release() {
        try {
            codec?.stop()
        } catch (_: Exception) {
        }
        try {
            codec?.release()
        } catch (_: Exception) {
        }
        codec = null
    }

    private fun selectLowLatencyDecoder(mime: String): String? {
        val list = MediaCodecList(MediaCodecList.REGULAR_CODECS)
        var bestHw: String? = null
        for (info in list.codecInfos) {
            if (info.isEncoder) continue
            if (!info.supportedTypes.any { it.equals(mime, ignoreCase = true) }) continue
            val isSw = isSoftwareName(info.name)
            val caps = try { info.getCapabilitiesForType(mime) } catch (_: Exception) { null }
            val hasLowLatency = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
                caps?.isFeatureSupported(android.media.MediaCodecInfo.CodecCapabilities.FEATURE_LowLatency) == true
            if (!isSw && hasLowLatency) return info.name
            if (!isSw && bestHw == null) bestHw = info.name
        }
        return bestHw
    }

    private fun isSoftwareName(name: String): Boolean {
        val low = name.lowercase()
        return low.startsWith("omx.google.") || low.startsWith("c2.android.") || low.contains(".sw.")
    }
}

/**
 * Low-latency `AudioTrack` player (`PERFORMANCE_MODE_LOW_LATENCY`) supporting
 * 48 kHz stereo PCM16LE without ever stalling the video pipeline.
 */
class LowLatencyAudioPlayer {
    private var track: AudioTrack? = null
    val muted = AtomicBoolean(false)

    @Synchronized
    fun configure(config: AudioConfigPayload) {
        release()
        val channelMask = if (config.channels == 1) {
            AudioFormat.CHANNEL_OUT_MONO
        } else {
            AudioFormat.CHANNEL_OUT_STEREO
        }
        val minBuf = AudioTrack.getMinBufferSize(
            config.sampleRate,
            channelMask,
            AudioFormat.ENCODING_PCM_16BIT,
        ).coerceAtLeast(config.frameSamples * config.channels * 4)

        val builder = AudioTrack.Builder()
            .setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_MEDIA)
                    .setContentType(AudioAttributes.CONTENT_TYPE_MOVIE)
                    .build()
            )
            .setAudioFormat(
                AudioFormat.Builder()
                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .setSampleRate(config.sampleRate)
                    .setChannelMask(channelMask)
                    .build()
            )
            .setBufferSizeInBytes(minBuf)
            .setTransferMode(AudioTrack.MODE_STREAM)
            .setPerformanceMode(AudioTrack.PERFORMANCE_MODE_LOW_LATENCY)

        track = builder.build().apply { play() }
    }

    @Synchronized
    fun writePcm(pcmBytes: ByteArray) {
        if (muted.get()) return
        track?.write(pcmBytes, 0, pcmBytes.size, AudioTrack.WRITE_NON_BLOCKING)
    }

    @Synchronized
    fun setVolume(gain: Float) {
        track?.setVolume(gain.coerceIn(0f, 1f))
    }

    @Synchronized
    fun release() {
        try {
            track?.stop()
        } catch (_: Exception) {
        }
        try {
            track?.release()
        } catch (_: Exception) {
        }
        track = null
    }
}
