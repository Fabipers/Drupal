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

static CGDisplayModeRef sl_find_matching_mode(CGDirectDisplayID display, size_t logicalW, size_t logicalH, bool wantHiDPI) {
    NSDictionary *opts = @{ (__bridge NSString *)kCGDisplayShowDuplicateLowResolutionModes: @YES };
    NSArray *modes = CFBridgingRelease(CGDisplayCopyAllDisplayModes(display, (__bridge CFDictionaryRef)opts));
    CGDisplayModeRef fallback = NULL;
    for (id obj in modes) {
        CGDisplayModeRef m = (__bridge CGDisplayModeRef)obj;
        size_t w = CGDisplayModeGetWidth(m);
        size_t h = CGDisplayModeGetHeight(m);
        size_t pw = CGDisplayModeGetPixelWidth(m);
        if (w == logicalW && h == logicalH) {
            if (wantHiDPI && pw == 2 * logicalW) {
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

        unsigned int reqW = (width < 640 ? 640 : width) & ~1u;
        unsigned int reqH = (height < 480 ? 480 : height) & ~1u;
        double rate = (fps < 15.0 || fps > 120.0) ? 60.0 : fps;

        // Compute comfortable tablet logical UI resolution when HiDPI Retina is enabled.
        unsigned int logicalW = reqW;
        unsigned int logicalH = reqH;
        if (hidpi && reqW >= 1600) {
            logicalW = ((reqW * 2) / 3) & ~1u;
            logicalH = ((reqH * 2) / 3) & ~1u;
        }
        unsigned int maxW = hidpi ? (logicalW * 2) : reqW;
        unsigned int maxH = hidpi ? (logicalH * 2) : reqH;

        SLVirtualDisplayDescriptor *desc = [[descClass alloc] init];
        desc.queue = dispatch_get_main_queue();
        desc.name = @"ScreenLink Tablet";
        desc.maxPixelsWide = maxW;
        desc.maxPixelsHigh = maxH;
        desc.sizeInMillimeters = CGSizeMake(254.0, 159.0); // ~11.8" tablet physical geometry
        desc.vendorID = 0x534C;
        desc.productID = 0x0002;
        desc.serialNum = 0x0001;

        SLVirtualDisplay *display = [[displayClass alloc] initWithDescriptor:desc];
        if (!display) {
            return NULL;
        }

        SLVirtualDisplaySettings *settings = [[settingsClass alloc] init];
        settings.hiDPI = hidpi ? 1 : 0;

        NSMutableArray *modeList = [NSMutableArray array];
        if (hidpi) {
            id m2x = [[modeClass alloc] initWithWidth:maxW height:maxH refreshRate:rate];
            id m1x = [[modeClass alloc] initWithWidth:logicalW height:logicalH refreshRate:rate];
            if (m2x) [modeList addObject:m2x];
            if (m1x) [modeList addObject:m1x];
        }
        id mNative = [[modeClass alloc] initWithWidth:reqW height:reqH refreshRate:rate];
        if (mNative) [modeList addObject:mNative];
        settings.modes = modeList;

        if (![display applySettings:settings]) {
            return NULL;
        }

        CGDirectDisplayID vid = display.displayID;
        if (vid == 0) {
            return NULL;
        }

        // Wait briefly for WindowServer to register the display modes.
        CGDisplayModeRef targetMode = NULL;
        for (int tries = 0; !targetMode && tries < 20; tries++) {
            [NSThread sleepForTimeInterval:0.05];
            targetMode = sl_find_matching_mode(vid, logicalW, logicalH, hidpi);
        }

        // Ensure Extended (non-mirrored) topology placed immediately to the right of main display.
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
