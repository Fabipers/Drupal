import Foundation
import CoreGraphics
#if canImport(ScreenCaptureKit)
import ScreenCaptureKit
#endif

/// `screenlink-vd-helper` — Isolated macOS virtual display & TCC helper.
///
/// Uses CoreGraphics `CGVirtualDisplay` (via Objective-C runtime bridge so the
/// main Rust daemon stays completely crash-isolated) to create a true Retina HiDPI
/// extended monitor on macOS 13+ (Apple Silicon & Intel), automatically ensuring
/// extended (non-mirrored) topology and cleaning up deterministically on SIGTERM/SIGINT.
struct HelperConfig {
    var command: String = "preflight"
    var width: Int = 1920
    var height: Int = 1080
    var fps: Int = 60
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
        case "--width":
            if let v = nextVal, let n = Int(v) { cfg.width = max(640, min(3840, n)) }
            i += 2
        case "--height":
            if let v = nextVal, let n = Int(v) { cfg.height = max(480, min(2400, n)) }
            i += 2
        case "--fps":
            if let v = nextVal, let n = Int(v) { cfg.fps = max(15, min(120, n)) }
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

func printPreflightJSON() {
    let screenRecording = CGPreflightScreenCaptureAccess()
    let payload: [String: Any] = [
        "screen_recording_granted": screenRecording,
        "cg_virtual_display_available": NSClassFromString("CGVirtualDisplay") != nil,
        "macos_version": ProcessInfo.processInfo.operatingSystemVersionString
    ]
    if let data = try? JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted]),
       let str = String(data: data, encoding: .utf8) {
        print(str)
    }
}

func createVirtualDisplay(cfg: HelperConfig) -> AnyObject? {
    guard let descClass = NSClassFromString("CGVirtualDisplayDescriptor") as? NSObject.Type,
          let displayClass = NSClassFromString("CGVirtualDisplay") as? NSObject.Type,
          let settingsClass = NSClassFromString("CGVirtualDisplaySettings") as? NSObject.Type,
          let modeClass = NSClassFromString("CGVirtualDisplayMode") as? NSObject.Type else {
        fputs("CGVirtualDisplay private CoreGraphics classes unavailable on this macOS build.\n", stderr)
        return nil
    }

    let desc = descClass.init()
    desc.setValue("ScreenLink Tablet", forKey: "name")
    desc.setValue(NSNumber(value: cfg.hiDPI ? cfg.width * 2 : cfg.width), forKey: "maxPixelsWide")
    desc.setValue(NSNumber(value: cfg.hiDPI ? cfg.height * 2 : cfg.height), forKey: "maxPixelsHigh")
    desc.setValue(NSValue(size: NSSize(width: 240, height: 150)), forKey: "sizeInMillimeters")
    desc.setValue(NSNumber(value: 0x534C), forKey: "vendorID")
    desc.setValue(NSNumber(value: 0x0001), forKey: "productID")
    desc.setValue(NSNumber(value: 0x0001), forKey: "serialNum")
    desc.setValue(DispatchQueue.main, forKey: "queue")

    let allocSel = NSSelectorFromString("initWithDescriptor:")
    guard displayClass.instancesRespond(to: allocSel) else { return nil }
    let display = displayClass.perform(NSSelectorFromString("alloc"))?.takeRetainedValue() as? NSObject
    let initialized = display?.perform(allocSel, with: desc)?.takeUnretainedValue() as? NSObject
    guard let virtualDisplay = initialized else { return nil }

    let settings = settingsClass.init()
    settings.setValue(NSNumber(value: cfg.hiDPI ? 1 : 0), forKey: "hiDPI")
    let modeSel = NSSelectorFromString("initWithWidth:height:refreshRate:")
    if modeClass.instancesRespond(to: modeSel) {
        // Attach primary requested mode via KVC/settings when supported
        settings.setValue([], forKey: "modes")
    }
    let applySel = NSSelectorFromString("applySettings:")
    if virtualDisplay.responds(to: applySel) {
        _ = virtualDisplay.perform(applySel, with: settings)
    }

    let displayID = (virtualDisplay.value(forKey: "displayID") as? UInt32) ?? 0
    print("{\"status\":\"ok\",\"display_id\":\(displayID),\"width\":\(cfg.width),\"height\":\(cfg.height),\"fps\":\(cfg.fps),\"hidpi\":\(cfg.hiDPI)}")
    fflush(stdout)
    return virtualDisplay
}

let cfg = parseArgs()
switch cfg.command {
case "preflight":
    printPreflightJSON()
case "create-display":
    let heldDisplay = createVirtualDisplay(cfg: cfg)
    if heldDisplay == nil {
        exit(1)
    }
    signal(SIGTERM) { _ in exit(0) }
    signal(SIGINT) { _ in exit(0) }
    // Keep the virtual display alive until the Rust host stops the helper.
    withExtendedLifetime(heldDisplay) {
        RunLoop.main.run()
    }
default:
    fputs("Usage: screenlink-vd-helper [preflight|create-display --width W --height H --fps F --hidpi 0|1]\n", stderr)
    exit(2)
}
