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
    PLUGGED_IN_TOUCH_POINTER_DOWN = 5,
    PLUGGED_IN_TOUCH_POINTER_UP = 6,
};

/// Touch gesture mapping modes (`0 = Direct`, `1 = Trackpad`).
enum {
    PLUGGED_IN_TOUCH_MODE_DIRECT = 0,
    PLUGGED_IN_TOUCH_MODE_TRACKPAD = 1,
};

/// Continuous scroll gesture phases.
enum {
    PLUGGED_IN_SCROLL_PHASE_BEGAN = 0,
    PLUGGED_IN_SCROLL_PHASE_CHANGED = 1,
    PLUGGED_IN_SCROLL_PHASE_ENDED = 2,
    PLUGGED_IN_SCROLL_PHASE_CANCELLED = 3,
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

/// Separated 120 Hz `PICR` cursor callback delivered from `VO` control leg.
typedef void (*plugged_in_ios_cursor_cb)(
    void *ctx,
    uint8_t visible,
    float norm_x,
    float norm_y,
    uint16_t shape_kind,
    float hotspot_x,
    float hotspot_y,
    float scale
);

void *plugged_in_ios_prepare_pinned_viewer_for_direction(
    int32_t direction_code,
    char **ready_json_out
);

void *plugged_in_ios_prepare_pinned_viewer(char **ready_json_out);

void plugged_in_ios_cancel_prepared_pinned_viewer(void *prepared);

void *plugged_in_ios_start_pinned_viewer(
    void *prepared,
    const char *grant_json,
    const char *trace_path,
    const char *flight_path,
    plugged_in_ios_frame_cb frame_cb,
    void *cb_ctx
);

void *plugged_in_ios_start_viewer(
    uint16_t listen_port,
    const char *dial_host,
    const char *trace_path,
    plugged_in_ios_frame_cb frame_cb,
    void *cb_ctx
);

void plugged_in_ios_set_cursor_callback(
    void *handle,
    plugged_in_ios_cursor_cb cursor_cb,
    void *cb_ctx
);

void plugged_in_ios_frame_presented(
    void *handle,
    uint32_t frame_id,
    double ca_presented_time_secs
);

void plugged_in_ios_frame_overwritten(
    void *handle,
    uint32_t frame_id
);

void plugged_in_ios_set_touch_mode(
    void *handle,
    int32_t mode
);

void plugged_in_ios_send_touch(
    void *handle,
    int32_t action,
    float norm_x,
    float norm_y,
    uint64_t ts_us
);

void plugged_in_ios_send_pointer_move(
    void *handle,
    float norm_x,
    float norm_y,
    uint64_t ts_us
);

void plugged_in_ios_send_mouse_button(
    void *handle,
    uint16_t button,
    uint8_t pressed,
    uint64_t ts_us
);

void plugged_in_ios_send_scroll(
    void *handle,
    float dx_px,
    float dy_px,
    int32_t phase,
    uint64_t ts_us
);

void plugged_in_ios_send_key(
    void *handle,
    uint16_t hid_usage,
    uint8_t pressed,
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
