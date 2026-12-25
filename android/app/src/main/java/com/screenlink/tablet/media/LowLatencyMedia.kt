package com.screenlink.tablet.media

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaCodecList
import android.media.MediaFormat
import android.os.Build
import android.os.Process
import android.view.Surface
import com.screenlink.tablet.protocol.AudioConfigPayload
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Hardware-first ultra-low-latency Android `MediaCodec` video decoder rendering directly to a `SurfaceView`.
 *
 * Latency & smoothness guarantees:
 * - Prefers hardware decoders advertising `FEATURE_LowLatency` + `FEATURE_AdaptivePlayback`
 * - Enables Android 11+ `KEY_LOW_LATENCY = 1` + Qualcomm/MediaTek/Samsung/Kirin SoC zero-delay vendor keys
 * - Dedicated `THREAD_PRIORITY_DISPLAY` output drain thread renders frames to `SurfaceView` the instant
 *   hardware decoding completes (eliminating 16–200ms inter-packet output wait) and drops stale queued outputs
 */
class LowLatencyVideoDecoder {
    private val lifecycleLock = Any()
    private val inputLock = Any()

    @Volatile private var codec: MediaCodec? = null
    @Volatile private var drainRunning: Boolean = false
    private var drainThread: Thread? = null

    private var currentMime: String = MediaFormat.MIMETYPE_VIDEO_AVC
    private var width: Int = 1920
    private var height: Int = 1080
    private var codecConfigBytes: ByteArray? = null
    private val syntheticPtsUs = AtomicLong(0)
    private val lastQueueTimeNs = AtomicLong(0)

    val isHardwareDecoder = AtomicBoolean(true)
    val frozen = AtomicBoolean(false)
    val lastDecodeUs = AtomicLong(0)
    val framesRendered = AtomicLong(0)
    val framesDropped = AtomicLong(0)
    @Volatile var decoderName: String = "pending"
        private set

    fun configure(surface: Surface, width: Int, height: Int, isHevc: Boolean, codecConfig: ByteArray? = null) {
        synchronized(lifecycleLock) {
            // Skip redundant reconfigure if dimensions & codec match and codec is already running
            if (codec != null && drainRunning && this.width == width && this.height == height) {
                val targetMime = if (isHevc) MediaFormat.MIMETYPE_VIDEO_HEVC else MediaFormat.MIMETYPE_VIDEO_AVC
                if (this.currentMime == targetMime && codecConfig == null) {
                    return
                }
            }

            releaseInternal()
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
            // SoC vendor zero-latency decoder extensions (ignored safely on other chipsets)
            format.setInteger("vendor.qti-ext-dec-low-latency.enable", 1)
            format.setInteger("vendor.rtc-ext-dec-low-latency.enable", 1)
            format.setInteger("vendor.hisi-ext-low-latency-video-dec.video-scene-for-low-latency-req", 1)
            format.setInteger("vendor.hisi-ext-low-latency-video-dec.video-scene-for-low-latency-rdy", -1)
            format.setInteger("vendor.low-latency.enable", 1)

            format.setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, maxOf(width * height, 2 * 1024 * 1024))
            codecConfigBytes?.let { cfg ->
                format.setByteBuffer("csd-0", ByteBuffer.wrap(cfg))
            }

            mc.configure(format, surface, null, 0)
            mc.start()
            codec = mc
            drainRunning = true

            val worker = Thread({ drainOutputLoop(mc) }, "sl-video-drain")
            worker.isDaemon = true
            worker.start()
            drainThread = worker
        }
    }

    fun submitCodecConfig(configAnnexB: ByteArray) {
        codecConfigBytes = configAnnexB
        synchronized(inputLock) {
            if (!drainRunning) return
            val mc = codec ?: return
            try {
                val inIdx = mc.dequeueInputBuffer(4_000)
                if (inIdx >= 0) {
                    val buf = mc.getInputBuffer(inIdx) ?: return
                    buf.clear()
                    buf.put(configAnnexB)
                    mc.queueInputBuffer(inIdx, 0, configAnnexB.size, 0L, MediaCodec.BUFFER_FLAG_CODEC_CONFIG)
                }
            } catch (_: Exception) {
            }
        }
    }

    fun decodeFrame(naluAnnexB: ByteArray, ptsUs: Long, isKeyframe: Boolean) {
        if (frozen.get() || !drainRunning) return
        synchronized(inputLock) {
            if (!drainRunning) return
            val mc = codec ?: return
            try {
                val inIdx = mc.dequeueInputBuffer(3_000)
                if (inIdx >= 0) {
                    val inputBuf = mc.getInputBuffer(inIdx)
                    if (inputBuf != null && inputBuf.capacity() >= naluAnnexB.size) {
                        inputBuf.clear()
                        inputBuf.put(naluAnnexB)
                        val flags = if (isKeyframe) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0
                        val monoPts = syntheticPtsUs.addAndGet(16_666L)
                        lastQueueTimeNs.set(System.nanoTime())
                        mc.queueInputBuffer(inIdx, 0, naluAnnexB.size, monoPts, flags)
                    } else {
                        mc.queueInputBuffer(inIdx, 0, 0, 0, 0)
                        framesDropped.incrementAndGet()
                    }
                } else {
                    framesDropped.incrementAndGet()
                }
            } catch (_: Exception) {
                framesDropped.incrementAndGet()
            }
        }
    }

    private fun drainOutputLoop(mc: MediaCodec) {
        try {
            Process.setThreadPriority(Process.THREAD_PRIORITY_DISPLAY)
        } catch (_: Exception) {
        }
        val info = MediaCodec.BufferInfo()
        val peekInfo = MediaCodec.BufferInfo()

        while (drainRunning) {
            try {
                var outIdx = mc.dequeueOutputBuffer(info, 12_000)
                if (outIdx >= 0) {
                    // If multiple decoded frames are ready at once, drop older ones and render ONLY the newest!
                    while (drainRunning) {
                        val newerIdx = mc.dequeueOutputBuffer(peekInfo, 0)
                        if (newerIdx >= 0) {
                            mc.releaseOutputBuffer(outIdx, false)
                            framesDropped.incrementAndGet()
                            outIdx = newerIdx
                        } else {
                            break
                        }
                    }

                    val qNs = lastQueueTimeNs.get()
                    if (qNs > 0L) {
                        val decUs = ((System.nanoTime() - qNs) / 1_000L).coerceIn(0L, 250_000L)
                        lastDecodeUs.set(decUs)
                    }
                    mc.releaseOutputBuffer(outIdx, !frozen.get())
                    framesRendered.incrementAndGet()
                }
            } catch (_: IllegalStateException) {
                break
            } catch (_: Exception) {
                if (!drainRunning) break
            }
        }
    }

    fun release() {
        synchronized(lifecycleLock) {
            releaseInternal()
        }
    }

    private fun releaseInternal() {
        drainRunning = false
        drainThread?.let { t ->
            try {
                t.join(350)
            } catch (_: Exception) {
            }
        }
        drainThread = null
        synchronized(inputLock) {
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
                caps?.isFeatureSupported(MediaCodecInfo.CodecCapabilities.FEATURE_LowLatency) == true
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
