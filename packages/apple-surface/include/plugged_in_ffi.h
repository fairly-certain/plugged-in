#ifndef PLUGGED_IN_FFI_H
#define PLUGGED_IN_FFI_H

#include <stddef.h>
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

/// Zero-copy frame callback carrying the active primary `stream_gen` for static tile fencing.
///
/// Ownership contract matches `plugged_in_ios_frame_cb`.
typedef void (*plugged_in_ios_frame_with_gen_cb)(
    void *ctx,
    uint32_t frame_id,
    uint32_t stream_gen,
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

/// Explicit multi-monitor / HiDPI display geometry callback delivered from `VO` control leg.
typedef void (*plugged_in_ios_display_geometry_cb)(
    void *ctx,
    uint32_t display_id,
    uint32_t generation,
    uint32_t logical_w,
    uint32_t logical_h,
    uint32_t scale_milli,
    uint32_t encoded_w,
    uint32_t encoded_h
);

/// Secondary Portal layout update callback delivered from `VO` control leg (`MAGIC_PRCT`).
///
/// Returns non-zero (`1`) iff a live handler accepted the update; the viewer only transmits
/// `MAGIC_PRCA` after acceptance.
typedef int32_t (*plugged_in_ios_portal_rect_cb)(
    void *ctx,
    uint8_t stream_id,
    float norm_x,
    float norm_y,
    float norm_w,
    float norm_h,
    int32_t z_order,
    uint8_t visible,
    uint32_t generation
);

/// Zero-reencode 1st-generation Portal HEVC access unit callback delivered from `VI` (`MAGIC_PVID`).
///
/// Buffer pointers are borrowed strictly for the duration of the callback. Non-keyframe frames
/// pass NULL pointers and 0 lengths for parameter sets.
typedef void (*plugged_in_ios_portal_frame_cb)(
    void *ctx,
    uint8_t stream_id,
    uint32_t frame_id,
    uint32_t width,
    uint32_t height,
    uint8_t is_keyframe,
    const uint8_t *vps_ptr,
    uintptr_t vps_len,
    const uint8_t *sps_ptr,
    uintptr_t sps_len,
    const uint8_t *pps_ptr,
    uintptr_t pps_len,
    const uint8_t *hvcc_ptr,
    uintptr_t hvcc_len
);

/// Lossless RGBA8 static dirty-tile callback delivered from `VI` (`MAGIC_RTIL`).
///
/// `rgba_ptr` is borrowed strictly for the duration of the callback; callers must copy any bytes
/// retained past return.
typedef void (*plugged_in_ios_static_tile_cb)(
    void *ctx,
    uint32_t frame_id,
    uint32_t stream_gen,
    uint16_t tile_x,
    uint16_t tile_y,
    uint16_t tile_w,
    uint16_t tile_h,
    const uint8_t *rgba_ptr,
    size_t rgba_len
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

void plugged_in_ios_set_frame_with_gen_callback(
    void *handle,
    plugged_in_ios_frame_with_gen_cb cb,
    void *cb_ctx
);

void plugged_in_ios_set_cursor_callback(
    void *handle,
    plugged_in_ios_cursor_cb cursor_cb,
    void *cb_ctx
);

void plugged_in_ios_set_display_geometry_callback(
    void *handle,
    plugged_in_ios_display_geometry_cb cb,
    void *cb_ctx
);

void plugged_in_ios_set_portal_rect_callback(
    void *handle,
    plugged_in_ios_portal_rect_cb cb,
    void *cb_ctx
);

void plugged_in_ios_set_portal_frame_callback(
    void *handle,
    plugged_in_ios_portal_frame_cb cb,
    void *cb_ctx
);

void plugged_in_ios_set_static_tile_callback(
    void *handle,
    plugged_in_ios_static_tile_cb cb,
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

uint8_t plugged_in_ios_supports_text_commit(void *handle);

uint8_t plugged_in_ios_send_text_commit(
    void *handle,
    const uint8_t *utf8_ptr,
    uintptr_t utf8_len
);

void plugged_in_ios_cancel_text_commits(void *handle);

void plugged_in_ios_force_keyframe(void *handle);

int32_t plugged_in_ios_request_portal_keyframe(
    void *handle,
    uint8_t stream_id,
    uint32_t stream_gen
);

void plugged_in_ios_notify_portal_decode_state(
    void *handle,
    uint8_t stream_id,
    uint8_t state
);

void plugged_in_ios_release_all_keys(void *handle);

void plugged_in_ios_dump_flight_recorder(
    void *handle,
    const char *path,
    const char *reason
);

char *plugged_in_ios_get_stats_json(void *handle);

void plugged_in_ios_free_string(char *ptr);

/* ---- Wave 6: 3-tier WAN HUD, stress engine, flight-recorder bundle ---- */

/* Companion carrier tier codes (`CarrierTier::to_code`). `IrohRelay` while
 * `CappedRecovery`-clamped is reported as `PLUGGED_IN_CARRIER_IROH_RELAY | 0x80`. */
#define PLUGGED_IN_CARRIER_DIRECT_LAN 0
#define PLUGGED_IN_CARRIER_TAILSCALE_DIRECT 1
#define PLUGGED_IN_CARRIER_TAILSCALE_RELAY 2
#define PLUGGED_IN_CARRIER_IROH_DIRECT 3
#define PLUGGED_IN_CARRIER_IROH_RELAY 4
#define PLUGGED_IN_CARRIER_IDLE 5
#define PLUGGED_IN_CARRIER_UNAVAILABLE 6
#define PLUGGED_IN_CARRIER_CAPPED_RECOVERY_FLAG 0x80

/* NWPathMonitor network kinds for plugged_in_ios_notify_network_change. */
#define PLUGGED_IN_NETWORK_WIFI 0
#define PLUGGED_IN_NETWORK_CELLULAR 1
#define PLUGGED_IN_NETWORK_ETHERNET 2
#define PLUGGED_IN_NETWORK_OFFLINE 3

/* Forward an NWPathMonitor transition: rebinds the pinned viewer's QUIC endpoints and, when
 * Tier 3 is active, its iroh rig at once. interface_name may be NULL (e.g. "en0"). */
void plugged_in_ios_notify_network_change(void *handle, int32_t kind, const char *interface_name);

/* Live carrier tier code of the viewer link (null handle -> UNAVAILABLE). */
uint8_t plugged_in_ios_get_carrier_tier(void *handle);

/* 1 while relayed over HTTPS/TCP and clamped ("Relayed · Low-Bandwidth" pill). */
uint8_t plugged_in_ios_is_relayed_low_bandwidth(void *handle);

/* WAN HUD JSON: tier, pill, stress state, latest 10 Hz waterfall sample.
 * Free with plugged_in_ios_free_string. */
char *plugged_in_ios_get_wan_hud_json(void *handle);

/* Start a stress preset: "path_roam", "netem_loss_2pct", "abr_keyframe_sweep".
 * Returns 1 for a known preset (the host applies it only with diagnostics_stress). */
uint8_t plugged_in_ios_stress_start(void *handle, const char *preset);

/* Stop any running stress preset locally and on the host. */
void plugged_in_ios_stress_stop(void *handle);

/* Ratchet-compatible flight-recorder bundle JSON (benchmarks/SCHEMA.md schema_version 1).
 * Free with plugged_in_ios_free_string. */
char *plugged_in_ios_export_flight_recorder_bundle_json(void *handle);

/* ---- Phase 1D-1: Viewer audio playback controls ---- */

/* Sound state codes matching `plugged_in_session::audio::SoundState`. */
#define PLUGGED_IN_SOUND_STATE_OFF 0
#define PLUGGED_IN_SOUND_STATE_WAITING 1
#define PLUGGED_IN_SOUND_STATE_RECEIVING 2
#define PLUGGED_IN_SOUND_STATE_MUTED 3
#define PLUGGED_IN_SOUND_STATE_STOPPED 4
#define PLUGGED_IN_SOUND_STATE_AWAITING_HOST 5
#define PLUGGED_IN_SOUND_STATE_TIMED_OUT 6
#define PLUGGED_IN_SOUND_STATE_UNAVAILABLE 7
#define PLUGGED_IN_SOUND_STATE_OUTPUT_FAILED 8
#define PLUGGED_IN_SOUND_STATE_CAPTURE_FAILED 9
#define PLUGGED_IN_SOUND_STATE_INTERRUPTED 10

/* Current sound state code (`PLUGGED_IN_SOUND_STATE_*`; null/legacy -> UNAVAILABLE). */
int32_t plugged_in_ios_get_sound_state(void *handle);

/* Mute (`muted != 0`) or unmute (`muted == 0`) local viewer audio. Returns 1 if forwarded. */
uint8_t plugged_in_ios_set_audio_muted(void *handle, uint8_t muted);

/* Cancel a pending viewer sound request. Returns 1 if forwarded. */
uint8_t plugged_in_ios_cancel_sound_request(void *handle);

/* ---- Phase 4A-2: Quality presets, uplink microphone, uplink camera ---- */

/* Quality preset codes matching `plugged_in_protocol::QualityPreset`. */
#define PLUGGED_IN_QUALITY_PRESET_AUTO 0
#define PLUGGED_IN_QUALITY_PRESET_CRISP_TEXT 1
#define PLUGGED_IN_QUALITY_PRESET_LOW_LATENCY_MOTION 2

/* Uplink microphone state codes. */
#define PLUGGED_IN_MIC_STATE_OFF 0
#define PLUGGED_IN_MIC_STATE_AWAITING_HOST 1
#define PLUGGED_IN_MIC_STATE_LIVE 2
#define PLUGGED_IN_MIC_STATE_MUTED 3
#define PLUGGED_IN_MIC_STATE_UNAVAILABLE 4
#define PLUGGED_IN_MIC_STATE_CAPTURE_FAILED 5

/* Uplink camera state codes. */
#define PLUGGED_IN_CAMERA_STATE_OFF 0
#define PLUGGED_IN_CAMERA_STATE_AWAITING_HOST 1
#define PLUGGED_IN_CAMERA_STATE_LIVE 2
#define PLUGGED_IN_CAMERA_STATE_MUTED 3
#define PLUGGED_IN_CAMERA_STATE_UNAVAILABLE 4
#define PLUGGED_IN_CAMERA_STATE_CAPTURE_FAILED 5

/* Uplink camera lens facing codes. */
#define PLUGGED_IN_CAMERA_FACING_FRONT 0
#define PLUGGED_IN_CAMERA_FACING_BACK 1

/* Current quality preset (`PLUGGED_IN_QUALITY_PRESET_*`; null/legacy -> AUTO). */
int32_t plugged_in_ios_get_quality_preset(void *handle);

/* Set live quality preset. Returns 1 if valid and forwarded to a pinned session. */
uint8_t plugged_in_ios_set_quality_preset(void *handle, int32_t preset_code);

/* Current uplink mic state (`PLUGGED_IN_MIC_STATE_*`; null/legacy -> UNAVAILABLE). */
int32_t plugged_in_ios_get_mic_state(void *handle);

/* Enable (`enabled != 0`) or disable local mic uplink. Returns 1 if accepted. */
uint8_t plugged_in_ios_set_mic_enabled(void *handle, uint8_t enabled);

/* Current uplink camera state (`PLUGGED_IN_CAMERA_STATE_*`; null/legacy -> UNAVAILABLE). */
int32_t plugged_in_ios_get_camera_state(void *handle);

/* Returns 1 ONLY when local camera is enabled AND an active host grant exists (`LIVE`). */
uint8_t plugged_in_ios_camera_capture_wanted(void *handle);

/* Current uplink camera facing (`PLUGGED_IN_CAMERA_FACING_*`; null/legacy -> FRONT). */
int32_t plugged_in_ios_get_camera_facing(void *handle);

/* Enable (`enabled != 0`) or disable local camera uplink. Returns 1 if accepted. */
uint8_t plugged_in_ios_set_camera_enabled(void *handle, uint8_t enabled);

/* Flip local camera facing (Front <-> Back) and drop active encoder. Returns 1 if accepted. */
uint8_t plugged_in_ios_flip_camera(void *handle);

/* Current process-monotonic timestamp in microseconds (matches capture_ts_us clock domain). */
uint64_t plugged_in_ios_monotonic_us(void);

/* Submit one bi-planar NV12 camera frame for hardware H.264 uplink encoding.
 * Fast-returns 0 before copying if disabled, muted, unrequested, revoked, or wrong facing.
 * `capture_ts_us` MUST be a non-zero timestamp from `plugged_in_ios_monotonic_us()`. */
uint8_t plugged_in_ios_push_camera_nv12(
    void *handle,
    const uint8_t *y_ptr,
    uintptr_t y_len,
    const uint8_t *uv_ptr,
    uintptr_t uv_len,
    int32_t width,
    int32_t height,
    int32_t y_stride,
    int32_t uv_stride,
    int32_t facing_code,
    int32_t rotation_deg,
    uint64_t capture_ts_us
);

/* ---- Mobile Viewport Zoom & Unified Multi-Touch Arbitration ---- */

#define PLUGGED_IN_VIEWPORT_FLAG_ZOOMED (1u << 0)
#define PLUGGED_IN_VIEWPORT_FLAG_NEEDS_TICK (1u << 1)
#define PLUGGED_IN_VIEWPORT_FLAG_HAPTIC (1u << 2)
#define PLUGGED_IN_VIEWPORT_FLAG_PREDICTED_CURSOR (1u << 3)
#define PLUGGED_IN_VIEWPORT_FLAG_TRANSFORM_CHANGED (1u << 4)
#define PLUGGED_IN_VIEWPORT_FLAG_PINCH_ACTIVE (1u << 5)
#define PLUGGED_IN_VIEWPORT_FLAG_REMOTE_POINTER_CLICK (1u << 6)
#define PLUGGED_IN_VIEWPORT_FLAG_CONTINUOUS_TICK (1u << 7)

typedef struct {
    float origin_x;
    float origin_y;
    float content_w;
    float content_h;
    float fit_w;
    float fit_h;
    float zoom;
    float max_zoom;
    float cursor_norm_x;
    float cursor_norm_y;
    uint32_t flags;
} PluggedInViewportState;

typedef struct {
    uint32_t id;
    float x_pt;
    float y_pt;
    int32_t phase;
} PluggedInTouchFramePoint;

void *plugged_in_ios_viewport_create(int32_t mode);
void plugged_in_ios_viewport_destroy(void *vp);
void plugged_in_ios_viewport_set_layout(
    void *vp,
    float view_w,
    float view_h,
    float inset_top,
    float inset_bottom,
    float inset_left,
    float inset_right,
    PluggedInViewportState *out
);
void plugged_in_ios_viewport_set_video_size(
    void *vp,
    uint32_t video_w,
    uint32_t video_h,
    PluggedInViewportState *out
);
void plugged_in_ios_viewport_set_display_geometry(
    void *vp,
    uint32_t display_id,
    uint32_t generation,
    uint32_t logical_w,
    uint32_t logical_h,
    uint32_t scale_milli,
    uint32_t encoded_w,
    uint32_t encoded_h,
    PluggedInViewportState *out
);
void plugged_in_ios_viewport_reset_display_session(void *vp);
void plugged_in_ios_viewport_set_reduce_motion(
    void *vp,
    uint8_t reduce_motion,
    PluggedInViewportState *out
);
void plugged_in_ios_viewport_set_mode(
    void *vp,
    void *session_handle,
    int32_t mode,
    uint64_t ts_us,
    PluggedInViewportState *out
);
void plugged_in_ios_viewport_sync_cursor(
    void *vp,
    float norm_x,
    float norm_y,
    PluggedInViewportState *out
);
void plugged_in_ios_viewport_touch_frame(
    void *vp,
    void *session_handle,
    const PluggedInTouchFramePoint *points,
    uint32_t count,
    uint64_t ts_us,
    PluggedInViewportState *out
);
void plugged_in_ios_viewport_tick(
    void *vp,
    void *session_handle,
    uint64_t ts_us,
    PluggedInViewportState *out
);
void plugged_in_ios_viewport_toggle_zoom(
    void *vp,
    uint64_t ts_us,
    PluggedInViewportState *out
);
void plugged_in_ios_viewport_reset_fit(
    void *vp,
    uint64_t ts_us,
    PluggedInViewportState *out
);
void plugged_in_ios_viewport_zoom_by(
    void *vp,
    float factor,
    uint64_t ts_us,
    PluggedInViewportState *out
);
void plugged_in_ios_viewport_pan_by(
    void *vp,
    float dx_pt,
    float dy_pt,
    PluggedInViewportState *out
);
void plugged_in_ios_viewport_cancel(
    void *vp,
    void *session_handle,
    uint64_t ts_us,
    PluggedInViewportState *out
);
void plugged_in_ios_viewport_get(
    void *vp,
    PluggedInViewportState *out
);

/* Probe hardware-accelerated Apple VideoToolbox HEVC decode chroma capabilities (`P010` /
 * `P444_8`) without permitting CPU fallback. Returns a NUL-terminated JSON string matching
 * `VideoChromaCapabilities` (free with `plugged_in_ios_free_string`), or NULL on error. */
char *plugged_in_ios_probe_hevc_decode_chroma_json(void);

void plugged_in_ios_stop_viewer(void *handle);

#ifdef __cplusplus
}
#endif

#endif /* PLUGGED_IN_FFI_H */
