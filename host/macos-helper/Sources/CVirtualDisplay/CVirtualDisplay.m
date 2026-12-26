#import "CVirtualDisplay.h"
#import <AppKit/AppKit.h>
#import <ApplicationServices/ApplicationServices.h>
#import <CoreGraphics/CoreGraphics.h>

@interface SLVirtualDisplayDescriptor : NSObject
@property (retain, nonatomic) dispatch_queue_t queue;
@property (retain, nonatomic) NSString *name;
@property (nonatomic) unsigned int maxPixelsWide;
@property (nonatomic) unsigned int maxPixelsHigh;
@property (nonatomic) CGSize sizeInMillimeters;
@property (nonatomic) unsigned int productID;
@property (nonatomic) unsigned int vendorID;
@property (nonatomic) unsigned int serialNum;
@end

@interface SLVirtualDisplayMode : NSObject
- (instancetype)initWithWidth:(unsigned int)width height:(unsigned int)height refreshRate:(double)refreshRate;
@end

@interface SLVirtualDisplaySettings : NSObject
@property (retain, nonatomic) NSArray *modes;
@property (nonatomic) unsigned int hiDPI;
@end

@interface SLVirtualDisplay : NSObject
- (instancetype)initWithDescriptor:(SLVirtualDisplayDescriptor *)descriptor;
- (BOOL)applySettings:(SLVirtualDisplaySettings *)settings;
@property (readonly, nonatomic) unsigned int displayID;
@end

static CGDisplayModeRef sl_find_matching_mode(CGDirectDisplayID display, size_t targetW, size_t targetH, bool preferHiDPI) {
    NSDictionary *opts = @{ (__bridge NSString *)kCGDisplayShowDuplicateLowResolutionModes: @YES };
    NSArray *modes = CFBridgingRelease(CGDisplayCopyAllDisplayModes(display, (__bridge CFDictionaryRef)opts));
    CGDisplayModeRef fallback = NULL;
    for (id obj in modes) {
        CGDisplayModeRef m = (__bridge CGDisplayModeRef)obj;
        size_t w = CGDisplayModeGetWidth(m);
        size_t h = CGDisplayModeGetHeight(m);
        size_t pw = CGDisplayModeGetPixelWidth(m);
        if (w == targetW && h == targetH) {
            if (preferHiDPI && pw == 2 * targetW) {
                return m;
            }
            if (!fallback) {
                fallback = m;
            }
        }
    }
    return fallback;
}

bool sl_is_virtual_display_supported(void) {
    return NSClassFromString(@"CGVirtualDisplay") != nil &&
           NSClassFromString(@"CGVirtualDisplayDescriptor") != nil &&
           NSClassFromString(@"CGVirtualDisplayMode") != nil &&
           NSClassFromString(@"CGVirtualDisplaySettings") != nil;
}

static void sl_add_mode_pair(NSMutableArray *list, Class modeClass, unsigned int w, unsigned int h, double rate, unsigned int maxW, unsigned int maxH) {
    if (w <= maxW && h <= maxH) {
        id m1 = [[modeClass alloc] initWithWidth:w height:h refreshRate:rate];
        if (m1) [list addObject:m1];
    }
    if (w * 2 <= maxW && h * 2 <= maxH) {
        id m2 = [[modeClass alloc] initWithWidth:(w * 2) height:(h * 2) refreshRate:rate];
        if (m2) [list addObject:m2];
    }
}

void *sl_create_virtual_display(
    uint32_t width,
    uint32_t height,
    double fps,
    bool hidpi,
    uint32_t *out_display_id
) {
    @autoreleasepool {
        if (!sl_is_virtual_display_supported()) {
            return NULL;
        }
        Class descClass = NSClassFromString(@"CGVirtualDisplayDescriptor");
        Class modeClass = NSClassFromString(@"CGVirtualDisplayMode");
        Class settingsClass = NSClassFromString(@"CGVirtualDisplaySettings");
        Class displayClass = NSClassFromString(@"CGVirtualDisplay");

        // Honor the exact requested workspace resolution (up to 3840x2400) without shrinking to 720p,
        // while advertising 2x HiDPI backing up to 5120x3200 so macOS Displays settings also offers Retina scaling.
        unsigned int reqW = (width < 640 ? 640 : (width > 3840 ? 3840 : width)) & ~1u;
        unsigned int reqH = (height < 480 ? 480 : (height > 2400 ? 2400 : height)) & ~1u;
        double rate = (fps < 15.0 || fps > 120.0) ? 60.0 : fps;

        unsigned int maxW = 3840;
        unsigned int maxH = 2400;

        SLVirtualDisplayDescriptor *desc = [[descClass alloc] init];
        desc.queue = dispatch_get_main_queue();
        desc.name = @"ScreenLink Tablet";
        desc.maxPixelsWide = maxW;
        desc.maxPixelsHigh = maxH;
        desc.sizeInMillimeters = CGSizeMake(280.0, 175.0);
        desc.vendorID = 0x534C;
        desc.productID = 0x0004;
        desc.serialNum = 0x0001;

        SLVirtualDisplay *display = [[displayClass alloc] initWithDescriptor:desc];
        if (!display) {
            return NULL;
        }

        SLVirtualDisplaySettings *settings = [[settingsClass alloc] init];
        settings.hiDPI = hidpi ? 1 : 0;

        NSMutableArray *modeList = [NSMutableArray array];
        // Requested exact resolution (both 1x and 2x HiDPI when within 3840x2400)
        sl_add_mode_pair(modeList, modeClass, reqW, reqH, rate, maxW, maxH);

        // Additional popular 16:10 & 16:9 tablet workspace presets selectable in macOS System Settings -> Displays
        const unsigned int presets[][2] = {
            {1280, 800},
            {1440, 900},
            {1680, 1050},
            {1920, 1080},
            {1920, 1200},
            {2240, 1400},
            {2560, 1440},
            {2560, 1600},
        };
        for (size_t i = 0; i < sizeof(presets) / sizeof(presets[0]); i++) {
            if (presets[i][0] != reqW || presets[i][1] != reqH) {
                sl_add_mode_pair(modeList, modeClass, presets[i][0], presets[i][1], rate, maxW, maxH);
            }
        }
        settings.modes = modeList;

        if (![display applySettings:settings]) {
            // Safe single-mode fallback if macOS WindowServer rejects the extended mode table
            NSMutableArray *fallbackModes = [NSMutableArray array];
            sl_add_mode_pair(fallbackModes, modeClass, reqW, reqH, rate, maxW, maxH);
            settings.modes = fallbackModes;
            if (![display applySettings:settings]) {
                return NULL;
            }
        }

        CGDirectDisplayID vid = display.displayID;
        if (vid == 0) {
            return NULL;
        }

        // Wait for WindowServer to register the requested full workspace resolution mode.
        CGDisplayModeRef targetMode = NULL;
        for (int tries = 0; !targetMode && tries < 25; tries++) {
            [NSThread sleepForTimeInterval:0.04];
            targetMode = sl_find_matching_mode(vid, reqW, reqH, hidpi);
        }

        CGDirectDisplayID mainID = CGMainDisplayID();
        CGRect mainBounds = CGDisplayBounds(mainID);
        int32_t rightX = (int32_t)(mainBounds.origin.x + mainBounds.size.width);
        int32_t topY = (int32_t)mainBounds.origin.y;

        CGDisplayConfigRef config = NULL;
        if (CGBeginDisplayConfiguration(&config) == kCGErrorSuccess && config != NULL) {
            CGConfigureDisplayMirrorOfDisplay(config, vid, kCGNullDirectDisplay);
            if (targetMode != NULL) {
                CGConfigureDisplayWithDisplayMode(config, vid, targetMode, NULL);
            }
            CGConfigureDisplayOrigin(config, vid, rightX, topY);
            CGCompleteDisplayConfiguration(config, kCGConfigureForSession);
        }

        if (out_display_id) {
            *out_display_id = (uint32_t)vid;
        }
        return (__bridge_retained void *)display;
    }
}

void sl_destroy_virtual_display(void *handle) {
    if (!handle) return;
    if ([NSThread isMainThread]) {
        id obj = (__bridge_transfer id)handle;
        (void)obj;
    } else {
        dispatch_sync(dispatch_get_main_queue(), ^{
            id obj = (__bridge_transfer id)handle;
            (void)obj;
        });
    }
}

bool sl_check_accessibility(void) {
    return AXIsProcessTrusted() ? true : false;
}

bool sl_request_accessibility(void) {
    NSDictionary *opts = @{ (__bridge NSString *)kAXTrustedCheckOptionPrompt: @YES };
    return AXIsProcessTrustedWithOptions((__bridge CFDictionaryRef)opts) ? true : false;
}
