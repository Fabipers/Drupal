#ifndef SCREENLINK_CVIRTUALDISPLAY_H
#define SCREENLINK_CVIRTUALDISPLAY_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Creates a macOS CoreGraphics virtual display positioned immediately to the right
/// of the primary screen in Extended (non-mirrored) topology.
/// Returns an opaque retained ObjC pointer (must be released on main thread via `sl_destroy_virtual_display`),
/// or NULL if `CGVirtualDisplay` is unavailable.
void *sl_create_virtual_display(
    uint32_t width,
    uint32_t height,
    double fps,
    bool hidpi,
    uint32_t *out_display_id
);

/// Releases a virtual display created by `sl_create_virtual_display`.
void sl_destroy_virtual_display(void *handle);

/// Returns true if `CGVirtualDisplay` classes exist in CoreGraphics on this macOS version.
bool sl_is_virtual_display_supported(void);

/// Checks if Accessibility (CGEventPost) permission is granted.
bool sl_check_accessibility(void);

/// Checks Accessibility permission and triggers the macOS system prompt if not yet granted.
bool sl_request_accessibility(void);

#ifdef __cplusplus
}
#endif

#endif
