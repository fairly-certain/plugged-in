#ifndef PLUGGED_IN_FFI_H
#define PLUGGED_IN_FFI_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Touch action constants matching `plugged_in_ffi::TOUCH_ACTION_*`.
enum {
    PLUGGED_IN_TOUCH_DOWN = 0,
    PLUGGED_IN_TOUCH_UP = 1,
    PLUGGED_IN_TOUCH_MOVE = 2,
    PLUGGED_IN_TOUCH_CANCEL = 3,
};

/// Zero-copy frame callback delivered from `plugged-in-session`'s hardware decode thread.
///
/// `iosurface_retained` is a +1 CoreFoundation-retained `IOSurfaceRef`. The receiver MUST take
/// ownership and release it (e.g. Swift `Unmanaged<IOSurfaceRef>.fromOpaque(ptr).takeRetainedValue()`).
typedef void (*plugged_in_ios_frame_cb)(
    void *ctx,
    uint32_t frame_id,
    uint32_t width,
    uint32_t height,
    void *iosurface_retained
);

void *plugged_in_ios_start_viewer(
    uint16_t listen_port,
    const char *dial_host,
    const char *trace_path,
    plugged_in_ios_frame_cb frame_cb,
    void *cb_ctx
);

void plugged_in_ios_frame_presented(
    void *handle,
    uint32_t frame_id,
    double ca_presented_time_secs
);

void plugged_in_ios_send_touch(
    void *handle,
    int32_t action,
    float norm_x,
    float norm_y,
    uint64_t ts_us
);

void plugged_in_ios_force_keyframe(void *handle);

void plugged_in_ios_release_all_keys(void *handle);

void plugged_in_ios_dump_flight_recorder(
    void *handle,
    const char *path,
    const char *reason
);

char *plugged_in_ios_get_stats_json(void *handle);

void plugged_in_ios_free_string(char *ptr);

void plugged_in_ios_stop_viewer(void *handle);

#ifdef __cplusplus
}
#endif

#endif /* PLUGGED_IN_FFI_H */
