import Foundation
import CoreGraphics
import CoreMedia
import CoreVideo
import VideoToolbox
@preconcurrency import ScreenCaptureKit
import CVirtualDisplay

struct HelperConfig {
    var command: String = "preflight"
    var displayID: UInt32 = 0
    var width: Int = 1920
    var height: Int = 1080
    var fps: Int = 60
    var bitrateKbps: Int = 18_000
    var hiDPI: Bool = true
}

func parseArgs() -> HelperConfig {
    var cfg = HelperConfig()
    let args = CommandLine.arguments
    var i = 1
    if i < args.count && !args[i].hasPrefix("--") {
        cfg.command = args[i]
        i += 1
    }
    while i < args.count {
        let key = args[i]
        let nextVal = (i + 1 < args.count) ? args[i + 1] : nil
        switch key {
        case "--display-id":
            if let v = nextVal, let n = UInt32(v) { cfg.displayID = n }
            i += 2
        case "--width":
            if let v = nextVal, let n = Int(v) { cfg.width = max(640, min(3840, n & ~1)) }
            i += 2
        case "--height":
            if let v = nextVal, let n = Int(v) { cfg.height = max(480, min(2400, n & ~1)) }
            i += 2
        case "--fps":
            if let v = nextVal, let n = Int(v) { cfg.fps = max(15, min(120, n)) }
            i += 2
        case "--bitrate-kbps":
            if let v = nextVal, let n = Int(v) { cfg.bitrateKbps = max(1000, min(80_000, n)) }
            i += 2
        case "--hidpi":
            if let v = nextVal { cfg.hiDPI = (v == "1" || v.lowercased() == "true") }
            i += 2
        default:
            i += 1
        }
    }
    return cfg
}

// MARK: - Hardware Low-Latency H.264 VideoToolbox Encoder -> Annex-B SLVF stdout

final class VideoToolboxH264Encoder {
    private var session: VTCompressionSession?
    private let lock = NSLock()
    private let outLock = NSLock()
    private var forceNextKeyframe: Bool = true
    private var usingLowLatencyRC: Bool = false
    private var currentBitrateKbps: Int
    private let width: Int32
    private let height: Int32
    private let fps: Int

    init?(width: Int, height: Int, fps: Int, bitrateKbps: Int) {
        self.width = Int32(width)
        self.height = Int32(height)
        self.fps = fps
        self.currentBitrateKbps = bitrateKbps

        let allowLowLat = (width * height <= 2560 * 1600)
        if !createSession(preferLowLatencyRC: allowLowLat) {
            if allowLowLat && createSession(preferLowLatencyRC: false) {
                return
            }
            return nil
        }
    }

    @discardableResult
    private func createSession(preferLowLatencyRC: Bool) -> Bool {
        if let old = session {
            VTCompressionSessionInvalidate(old)
            session = nil
        }

        let callback: VTCompressionOutputCallback = { refcon, sourceFrameRefCon, status, _, sampleBuffer in
            let encStartNs: UInt64 = {
                if let ptr = sourceFrameRefCon {
                    let box = Unmanaged<NSNumber>.fromOpaque(ptr).takeRetainedValue()
                    return box.uint64Value
                }
                return DispatchTime.now().uptimeNanoseconds
            }()
            guard let refcon = refcon else { return }
            let encoder = Unmanaged<VideoToolboxH264Encoder>.fromOpaque(refcon).takeUnretainedValue()
            guard status == noErr,
                  let sampleBuffer = sampleBuffer,
                  CMSampleBufferDataIsReady(sampleBuffer) else {
                encoder.handleCallbackError(status: status)
                return
            }
            encoder.handleEncodedSample(sampleBuffer: sampleBuffer, startNs: encStartNs)
        }

        var created: VTCompressionSession?
        var status: OSStatus = -1
        var activeLowLat = false

        if preferLowLatencyRC {
            let lowLatSpec: [CFString: Any] = [
                kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: kCFBooleanTrue as Any,
                kVTVideoEncoderSpecification_EnableLowLatencyRateControl: kCFBooleanTrue as Any
            ]
            status = VTCompressionSessionCreate(
                allocator: kCFAllocatorDefault,
                width: self.width,
                height: self.height,
                codecType: kCMVideoCodecType_H264,
                encoderSpecification: lowLatSpec as CFDictionary,
                imageBufferAttributes: nil,
                compressedDataAllocator: nil,
                outputCallback: callback,
                refcon: Unmanaged.passUnretained(self).toOpaque(),
                compressionSessionOut: &created
            )
            if status == noErr && created != nil {
                activeLowLat = true
            }
        }

        if status != noErr || created == nil {
            let hwSpec: [CFString: Any] = [
                kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: kCFBooleanTrue as Any
            ]
            status = VTCompressionSessionCreate(
                allocator: kCFAllocatorDefault,
                width: self.width,
                height: self.height,
                codecType: kCMVideoCodecType_H264,
                encoderSpecification: hwSpec as CFDictionary,
                imageBufferAttributes: nil,
                compressedDataAllocator: nil,
                outputCallback: callback,
                refcon: Unmanaged.passUnretained(self).toOpaque(),
                compressionSessionOut: &created
            )
            activeLowLat = false
        }

        guard status == noErr, let s = created else {
            fputs("screenlink-vd-helper: VTCompressionSessionCreate failed (\(status))\n", stderr)
            return false
        }

        // CRITICAL: Never use kVTProfileLevel_H264_Baseline_AutoLevel! VideoToolbox emits plain Baseline
        // (profile_idc=66, constraint_set1=0 = FMO/ASO) which Android hardware MediaCodec decoders reject,
        // AND EnableLowLatencyRateControl only supports High/ConstrainedHigh/Main hardware pipelines.
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_RealTime, value: kCFBooleanTrue)
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_AllowFrameReordering, value: kCFBooleanFalse)

        var profileStatus: OSStatus = -1
        if activeLowLat {
            if #available(macOS 12.0, *) {
                profileStatus = VTSessionSetProperty(
                    s,
                    key: kVTCompressionPropertyKey_ProfileLevel,
                    value: kVTProfileLevel_H264_ConstrainedHigh_AutoLevel
                )
            }
        }
        if profileStatus != noErr {
            let mainSt = VTSessionSetProperty(
                s,
                key: kVTCompressionPropertyKey_ProfileLevel,
                value: kVTProfileLevel_H264_Main_AutoLevel
            )
            if mainSt != noErr {
                VTSessionSetProperty(
                    s,
                    key: kVTCompressionPropertyKey_ProfileLevel,
                    value: kVTProfileLevel_H264_High_AutoLevel
                )
            }
        }

        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality, value: kCFBooleanTrue)

        var zeroDelay: Int32 = 0
        if let num = CFNumberCreate(kCFAllocatorDefault, .sInt32Type, &zeroDelay) {
            VTSessionSetProperty(s, key: kVTCompressionPropertyKey_MaxFrameDelayCount, value: num)
        }
        var maxInterval = Int32(max(30, fps))
        if let num = CFNumberCreate(kCFAllocatorDefault, .sInt32Type, &maxInterval) {
            VTSessionSetProperty(s, key: kVTCompressionPropertyKey_MaxKeyFrameInterval, value: num)
        }
        var maxDuration = Double(1.0)
        if let num = CFNumberCreate(kCFAllocatorDefault, .doubleType, &maxDuration) {
            VTSessionSetProperty(s, key: kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration, value: num)
        }
        var fpsNum = Int32(fps)
        if let num = CFNumberCreate(kCFAllocatorDefault, .sInt32Type, &fpsNum) {
            VTSessionSetProperty(s, key: kVTCompressionPropertyKey_ExpectedFrameRate, value: num)
        }

        self.usingLowLatencyRC = activeLowLat
        self.session = s
        self.forceNextKeyframe = true
        applyBitrate(kbps: currentBitrateKbps)
        VTCompressionSessionPrepareToEncodeFrames(s)
        return true
    }

    private func handleCallbackError(status: OSStatus) {
        fputs("screenlink-vd-helper: VT encode callback error (\(status)) lowLat=\(usingLowLatencyRC)\n", stderr)
        lock.lock()
        let shouldFallback = usingLowLatencyRC
        if shouldFallback {
            usingLowLatencyRC = false
            forceNextKeyframe = true
        }
        lock.unlock()
        if shouldFallback {
            _ = createSession(preferLowLatencyRC: false)
        }
    }

    private func applyBitrate(kbps: Int) {
        guard let s = session else { return }
        var bps = Int32(max(1_000, min(80_000, kbps)) * 1000)
        if let num = CFNumberCreate(kCFAllocatorDefault, .sInt32Type, &bps) {
            VTSessionSetProperty(s, key: kVTCompressionPropertyKey_AverageBitRate, value: num)
        }
    }

    func setBitrate(kbps: Int) {
        currentBitrateKbps = kbps
        applyBitrate(kbps: kbps)
    }

    func requestKeyframe() {
        lock.lock()
        forceNextKeyframe = true
        lock.unlock()
    }

    func encode(imageBuffer: CVImageBuffer, pts: CMTime) {
        guard let s = session else { return }
        lock.lock()
        let forceIdr = forceNextKeyframe
        forceNextKeyframe = false
        lock.unlock()

        var frameProps: CFDictionary?
        if forceIdr {
            frameProps = [kVTEncodeFrameOptionKey_ForceKeyFrame: kCFBooleanTrue as Any] as CFDictionary
        }
        let startBox = Unmanaged.passRetained(NSNumber(value: DispatchTime.now().uptimeNanoseconds)).toOpaque()
        var flagsOut = VTEncodeInfoFlags()
        let st = VTCompressionSessionEncodeFrame(
            s,
            imageBuffer: imageBuffer,
            presentationTimeStamp: pts,
            duration: .invalid,
            frameProperties: frameProps,
            sourceFrameRefcon: startBox,
            infoFlagsOut: &flagsOut
        )
        if st != noErr {
            _ = Unmanaged<NSNumber>.fromOpaque(startBox).takeRetainedValue()
            fputs("screenlink-vd-helper: VTCompressionSessionEncodeFrame failed (\(st)) lowLat=\(usingLowLatencyRC)\n", stderr)
            if usingLowLatencyRC && createSession(preferLowLatencyRC: false), let fallbackSession = session {
                let retryBox = Unmanaged.passRetained(NSNumber(value: DispatchTime.now().uptimeNanoseconds)).toOpaque()
                let idrProps = [kVTEncodeFrameOptionKey_ForceKeyFrame: kCFBooleanTrue as Any] as CFDictionary
                let st2 = VTCompressionSessionEncodeFrame(
                    fallbackSession,
                    imageBuffer: imageBuffer,
                    presentationTimeStamp: pts,
                    duration: .invalid,
                    frameProperties: idrProps,
                    sourceFrameRefcon: retryBox,
                    infoFlagsOut: &flagsOut
                )
                if st2 != noErr {
                    _ = Unmanaged<NSNumber>.fromOpaque(retryBox).takeRetainedValue()
                }
            }
        }
    }

    func invalidate() {
        if let s = session {
            VTCompressionSessionInvalidate(s)
            session = nil
        }
    }

    private func handleEncodedSample(sampleBuffer: CMSampleBuffer, startNs: UInt64) {
        let nowNs = DispatchTime.now().uptimeNanoseconds
        let encodeUs = UInt32(min(UInt64(UInt32.max), (nowNs >= startNs ? (nowNs - startNs) : 0) / 1_000))

        let attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false) as? [[CFString: Any]]
        let notSync = (attachments?.first?[kCMSampleAttachmentKey_NotSync] as? Bool) ?? false
        let isKeyframe = !notSync

        let startCode: [UInt8] = [0x00, 0x00, 0x00, 0x01]
        var configData = Data()

        if isKeyframe, let fmt = CMSampleBufferGetFormatDescription(sampleBuffer) {
            var paramCount: Int = 0
            var nalHeaderLen: Int32 = 4
            if CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                fmt, parameterSetIndex: 0, parameterSetPointerOut: nil, parameterSetSizeOut: nil,
                parameterSetCountOut: &paramCount, nalUnitHeaderLengthOut: &nalHeaderLen
            ) == noErr && paramCount >= 2 {
                for idx in 0..<paramCount {
                    var ptr: UnsafePointer<UInt8>?
                    var size: Int = 0
                    if CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                        fmt, parameterSetIndex: idx, parameterSetPointerOut: &ptr, parameterSetSizeOut: &size,
                        parameterSetCountOut: nil, nalUnitHeaderLengthOut: nil
                    ) == noErr, let p = ptr, size > 0 {
                        configData.append(contentsOf: startCode)
                        configData.append(p, count: size)
                    }
                }
            }
        }

        guard let dataBuffer = CMSampleBufferGetDataBuffer(sampleBuffer) else { return }
        var totalLen: Int = 0
        var dataPtr: UnsafeMutablePointer<Int8>?
        guard CMBlockBufferGetDataPointer(
            dataBuffer, atOffset: 0, lengthAtOffsetOut: nil, totalLengthOut: &totalLen, dataPointerOut: &dataPtr
        ) == kCMBlockBufferNoErr, let basePtr = dataPtr, totalLen > 4 else {
            return
        }

        let rawPtr = UnsafeRawPointer(basePtr).assumingMemoryBound(to: UInt8.self)
        var annexB = Data(capacity: configData.count + totalLen + 16)
        if !configData.isEmpty {
            annexB.append(configData)
        }

        var offset = 0
        while offset + 4 <= totalLen {
            let naluLen = (Int(rawPtr[offset]) << 24)
                | (Int(rawPtr[offset + 1]) << 16)
                | (Int(rawPtr[offset + 2]) << 8)
                | Int(rawPtr[offset + 3])
            offset += 4
            if naluLen <= 0 || offset + naluLen > totalLen {
                break
            }
            annexB.append(contentsOf: startCode)
            annexB.append(rawPtr.advanced(by: offset), count: naluLen)
            offset += naluLen
        }

        if annexB.isEmpty { return }

        // SLVF binary packet: [magic 4B "SLVF"][flags 1B][encodeUs 4B BE][configLen 4B BE][dataLen 4B BE][config][data]
        var packet = Data(capacity: 17 + configData.count + annexB.count)
        packet.append(contentsOf: [0x53, 0x4C, 0x56, 0x46])
        packet.append(isKeyframe ? 0x01 : 0x00)
        var encBe = encodeUs.bigEndian
        var cfgLenBe = UInt32(configData.count).bigEndian
        var datLenBe = UInt32(annexB.count).bigEndian
        withUnsafeBytes(of: &encBe) { packet.append(contentsOf: $0) }
        withUnsafeBytes(of: &cfgLenBe) { packet.append(contentsOf: $0) }
        withUnsafeBytes(of: &datLenBe) { packet.append(contentsOf: $0) }
        if !configData.isEmpty {
            packet.append(configData)
        }
        packet.append(annexB)

        outLock.lock()
        FileHandle.standardOutput.write(packet)
        outLock.unlock()
    }
}

// MARK: - ScreenCaptureKit Real-Time Streamer

final class ScreenStreamer: NSObject, SCStreamOutput, SCStreamDelegate {
    private let cfg: HelperConfig
    private let encoder: VideoToolboxH264Encoder
    private let captureQueue = DispatchQueue(label: "com.screenlink.sck.capture", qos: .userInteractive)
    private var stream: SCStream?
    private var idleTimer: DispatchSourceTimer?
    private var lastImageBuffer: CVImageBuffer?
    private var lastEncodeTime: Date = .distantPast
    private var syntheticPtsCounter: Int64 = 0

    init?(cfg: HelperConfig) {
        guard let enc = VideoToolboxH264Encoder(
            width: cfg.width, height: cfg.height, fps: cfg.fps, bitrateKbps: cfg.bitrateKbps
        ) else {
            return nil
        }
        self.cfg = cfg
        self.encoder = enc
        super.init()
    }

    func start() {
        if !CGPreflightScreenCaptureAccess() {
            _ = CGRequestScreenCaptureAccess()
        }

        SCShareableContent.getExcludingDesktopWindows(false, onScreenWindowsOnly: false) { [weak self] content, err in
            guard let self = self else { return }
            guard let content = content, err == nil else {
                fputs("screenlink-vd-helper: ScreenCaptureKit permission missing or failed: \(err?.localizedDescription ?? "unknown")\n", stderr)
                exit(3)
            }

            let mainID = CGMainDisplayID()
            let target = content.displays.first(where: { self.cfg.displayID != 0 && $0.displayID == self.cfg.displayID })
                ?? content.displays.first(where: { $0.displayID == mainID })
                ?? content.displays.first

            guard let scDisplay = target else {
                fputs("screenlink-vd-helper: no SCDisplay available to capture\n", stderr)
                exit(4)
            }

            let filter = SCContentFilter(display: scDisplay, excludingWindows: [])
            let scConfig = SCStreamConfiguration()
            scConfig.width = self.cfg.width
            scConfig.height = self.cfg.height
            scConfig.minimumFrameInterval = CMTime(value: 1, timescale: CMTimeScale(max(15, self.cfg.fps)))
            scConfig.pixelFormat = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
            scConfig.showsCursor = true
            scConfig.queueDepth = 3

            let scStream = SCStream(filter: filter, configuration: scConfig, delegate: self)
            do {
                try scStream.addStreamOutput(self, type: .screen, sampleHandlerQueue: self.captureQueue)
            } catch {
                fputs("screenlink-vd-helper: addStreamOutput error: \(error)\n", stderr)
                exit(5)
            }
            self.stream = scStream

            scStream.startCapture { startErr in
                if let startErr = startErr {
                    fputs("screenlink-vd-helper: startCapture failed: \(startErr.localizedDescription)\n", stderr)
                    exit(6)
                }
                fputs("screenlink-vd-helper: streaming SCDisplay \(scDisplay.displayID) at \(self.cfg.width)x\(self.cfg.height)@\(self.cfg.fps)\n", stderr)
            }

            self.startIdleKeepaliveTimer()
            self.startStdinControlLoop()
        }
    }

    func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .screen,
              CMSampleBufferIsValid(sampleBuffer),
              let imageBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else {
            return
        }
        lastImageBuffer = imageBuffer
        lastEncodeTime = Date()
        syntheticPtsCounter &+= 1
        let pts = CMTime(value: syntheticPtsCounter, timescale: CMTimeScale(max(15, cfg.fps)))
        encoder.encode(imageBuffer: imageBuffer, pts: pts)
    }

    func stream(_ stream: SCStream, didStopWithError error: Error) {
        fputs("screenlink-vd-helper: SCStream stopped: \(error.localizedDescription)\n", stderr)
        exit(0)
    }

    private func startIdleKeepaliveTimer() {
        let timer = DispatchSource.makeTimerSource(queue: captureQueue)
        timer.schedule(deadline: .now() + .milliseconds(100), repeating: .milliseconds(100))
        timer.setEventHandler { [weak self] in
            guard let self = self, let buf = self.lastImageBuffer else { return }
            if Date().timeIntervalSince(self.lastEncodeTime) >= 0.09 {
                self.lastEncodeTime = Date()
                self.syntheticPtsCounter &+= 1
                let pts = CMTime(value: self.syntheticPtsCounter, timescale: CMTimeScale(max(15, self.cfg.fps)))
                self.encoder.encode(imageBuffer: buf, pts: pts)
            }
        }
        timer.resume()
        self.idleTimer = timer
    }

    private func startStdinControlLoop() {
        DispatchQueue.global(qos: .utility).async { [weak self] in
            while let line = readLine() {
                let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed == "IDR" {
                    self?.captureQueue.async {
                        guard let self = self else { return }
                        self.encoder.requestKeyframe()
                        if let buf = self.lastImageBuffer {
                            self.lastEncodeTime = Date()
                            self.syntheticPtsCounter &+= 1
                            let pts = CMTime(value: self.syntheticPtsCounter, timescale: CMTimeScale(max(15, self.cfg.fps)))
                            self.encoder.encode(imageBuffer: buf, pts: pts)
                        }
                    }
                } else if trimmed.hasPrefix("BITRATE ") {
                    let parts = trimmed.split(separator: " ")
                    if parts.count >= 2, let kbps = Int(parts[1]) {
                        self?.captureQueue.async {
                            self?.encoder.setBitrate(kbps: kbps)
                        }
                    }
                } else if trimmed == "QUIT" {
                    break
                }
            }
            self?.shutdownAndExit()
        }
    }

    func shutdownAndExit() {
        idleTimer?.cancel()
        if let s = stream {
            s.stopCapture { _ in
                self.encoder.invalidate()
                exit(0)
            }
        } else {
            encoder.invalidate()
            exit(0)
        }
    }
}

// MARK: - CLI Entrypoint

func printPreflightJSON(promptPermissions: Bool) {
    let screenOk = promptPermissions ? CGRequestScreenCaptureAccess() : CGPreflightScreenCaptureAccess()
    let axOk = promptPermissions ? sl_request_accessibility() : sl_check_accessibility()
    let mainBounds = CGDisplayBounds(CGMainDisplayID())
    let payload: [String: Any] = [
        "screen_recording_granted": screenOk,
        "accessibility_granted": axOk,
        "cg_virtual_display_available": sl_is_virtual_display_supported(),
        "main_display_id": CGMainDisplayID(),
        "main_width": Int(mainBounds.size.width),
        "main_height": Int(mainBounds.size.height),
        "macos_version": ProcessInfo.processInfo.operatingSystemVersionString
    ]
    if let data = try? JSONSerialization.data(withJSONObject: payload, options: []),
       let str = String(data: data, encoding: .utf8) {
        print(str)
    }
}

let cfg = parseArgs()
switch cfg.command {
case "preflight":
    printPreflightJSON(promptPermissions: false)
case "request-permissions":
    printPreflightJSON(promptPermissions: true)
case "create-display":
    var displayID: UInt32 = 0
    guard let handle = sl_create_virtual_display(
        UInt32(cfg.width),
        UInt32(cfg.height),
        Double(cfg.fps),
        cfg.hiDPI,
        &displayID
    ), displayID != 0 else {
        fputs("screenlink-vd-helper: failed to create CGVirtualDisplay\n", stderr)
        exit(1)
    }
    let bounds = CGDisplayBounds(displayID)
    print("{\"status\":\"ok\",\"display_id\":\(displayID),\"origin_x\":\(Int(bounds.origin.x)),\"origin_y\":\(Int(bounds.origin.y)),\"point_w\":\(Int(bounds.size.width)),\"point_h\":\(Int(bounds.size.height))}")
    fflush(stdout)

    // Exit cleanly on SIGTERM/SIGINT or stdin EOF, destroying CGVirtualDisplay on main thread.
    let sigTerm = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
    signal(SIGTERM, SIG_IGN)
    sigTerm.setEventHandler {
        sl_destroy_virtual_display(handle)
        exit(0)
    }
    sigTerm.resume()

    let sigInt = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
    signal(SIGINT, SIG_IGN)
    sigInt.setEventHandler {
        sl_destroy_virtual_display(handle)
        exit(0)
    }
    sigInt.resume()

    DispatchQueue.global(qos: .utility).async {
        while readLine() != nil {}
        DispatchQueue.main.async {
            sl_destroy_virtual_display(handle)
            exit(0)
        }
    }

    RunLoop.main.run()

case "stream":
    guard let streamer = ScreenStreamer(cfg: cfg) else {
        exit(2)
    }
    signal(SIGPIPE, SIG_IGN)
    RunLoop.main.perform {
        streamer.start()
    }
    RunLoop.main.run()

default:
    fputs("Usage: screenlink-vd-helper [preflight|request-permissions|create-display|stream]\n", stderr)
    exit(2)
}
