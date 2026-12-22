package dev.pluggedin.surface;

import android.util.Log;
import android.view.Surface;
import java.nio.ByteBuffer;

/**
 * Public Java/Kotlin JNI bridge to {@code libplugged_in_ffi.so}
 * ({@code crates/plugged-in-ffi/src/android.rs}).
 */
public final class PluggedInNativeBridge {
    private static final String TAG = "PluggedInSurface";
    private static final boolean LOADED;
    private static final String LOAD_ERROR;

    public static final int TOUCH_MODE_DIRECT = 0;
    public static final int TOUCH_MODE_TRACKPAD = 1;

    public static final int SCROLL_PHASE_BEGAN = 0;
    public static final int SCROLL_PHASE_CHANGED = 1;
    public static final int SCROLL_PHASE_ENDED = 2;
    public static final int SCROLL_PHASE_CANCELLED = 3;

    public static final int DIRECTION_VIEWER_DIALS_HOST = 0;
    public static final int DIRECTION_HOST_DIALS_VIEWER = 1;

    /** Companion carrier tier codes ({@code CarrierTier::to_code}). */
    public static final int CARRIER_DIRECT_LAN = 0;
    public static final int CARRIER_TAILSCALE_DIRECT = 1;
    public static final int CARRIER_TAILSCALE_RELAY = 2;
    public static final int CARRIER_IROH_DIRECT = 3;
    public static final int CARRIER_IROH_RELAY = 4;
    public static final int CARRIER_IDLE = 5;
    public static final int CARRIER_UNAVAILABLE = 6;
    /** Set on {@link #CARRIER_IROH_RELAY} while {@code CappedRecovery} clamps media. */
    public static final int CARRIER_CAPPED_RECOVERY_FLAG = 0x80;

    /** Network kinds accepted by {@link #notifyNetworkChange(long, int, String)}. */
    public static final int NETWORK_WIFI = 0;
    public static final int NETWORK_CELLULAR = 1;
    public static final int NETWORK_ETHERNET = 2;
    public static final int NETWORK_OFFLINE = 3;

    /** Viewer audio state codes matching {@code plugged_in_session::audio::SoundState}. */
    public static final int SOUND_STATE_OFF = 0;
    public static final int SOUND_STATE_WAITING = 1;
    public static final int SOUND_STATE_RECEIVING = 2;
    public static final int SOUND_STATE_MUTED = 3;
    public static final int SOUND_STATE_STOPPED = 4;
    public static final int SOUND_STATE_AWAITING_HOST = 5;
    public static final int SOUND_STATE_TIMED_OUT = 6;
    public static final int SOUND_STATE_UNAVAILABLE = 7;
    public static final int SOUND_STATE_OUTPUT_FAILED = 8;
    public static final int SOUND_STATE_CAPTURE_FAILED = 9;
    public static final int SOUND_STATE_INTERRUPTED = 10;

    /** Live quality preset codes matching {@code plugged_in_protocol::QualityPreset}. */
    public static final int QUALITY_PRESET_AUTO = 0;
    public static final int QUALITY_PRESET_CRISP_TEXT = 1;
    public static final int QUALITY_PRESET_LOW_LATENCY_MOTION = 2;

    /** Uplink microphone state codes. */
    public static final int MIC_STATE_OFF = 0;
    public static final int MIC_STATE_AWAITING_HOST = 1;
    public static final int MIC_STATE_LIVE = 2;
    public static final int MIC_STATE_MUTED = 3;
    public static final int MIC_STATE_UNAVAILABLE = 4;
    public static final int MIC_STATE_CAPTURE_FAILED = 5;

    /** Uplink camera state codes. */
    public static final int CAMERA_STATE_OFF = 0;
    public static final int CAMERA_STATE_AWAITING_HOST = 1;
    public static final int CAMERA_STATE_LIVE = 2;
    public static final int CAMERA_STATE_MUTED = 3;
    public static final int CAMERA_STATE_UNAVAILABLE = 4;
    public static final int CAMERA_STATE_CAPTURE_FAILED = 5;

    /** Uplink camera lens facing codes. */
    public static final int CAMERA_FACING_FRONT = 0;
    public static final int CAMERA_FACING_BACK = 1;

    /** Viewport state flags matching {@code plugged_in_core::viewport::VIEWPORT_FLAG_*}. */
    public static final int VIEWPORT_FLAG_ZOOMED = 1 << 0;
    public static final int VIEWPORT_FLAG_NEEDS_TICK = 1 << 1;
    public static final int VIEWPORT_FLAG_HAPTIC = 1 << 2;
    public static final int VIEWPORT_FLAG_PREDICTED_CURSOR = 1 << 3;
    public static final int VIEWPORT_FLAG_TRANSFORM_CHANGED = 1 << 4;
    public static final int VIEWPORT_FLAG_PINCH_ACTIVE = 1 << 5;
    public static final int VIEWPORT_FLAG_REMOTE_POINTER_CLICK = 1 << 6;
    public static final int VIEWPORT_FLAG_CONTINUOUS_TICK = 1 << 7;

    /** Number of floats packed into the JNI viewport snapshot output array. */
    public static final int VIEWPORT_STATE_FLOAT_LEN = 11;

    /** Stress presets accepted by {@link #stressStart(long, String)}. */
    public static final String STRESS_PATH_ROAM = "path_roam";
    public static final String STRESS_NETEM_LOSS_2PCT = "netem_loss_2pct";
    public static final String STRESS_ABR_KEYFRAME_SWEEP = "abr_keyframe_sweep";

    static {
        boolean ok = false;
        String err = null;
        try {
            System.loadLibrary("plugged_in_ffi");
            ok = true;
            Log.i(TAG, "loaded native library libplugged_in_ffi.so successfully");
        } catch (UnsatisfiedLinkError e) {
            err = e.toString();
            Log.e(TAG, "failed to load libplugged_in_ffi.so", e);
        }
        LOADED = ok;
        LOAD_ERROR = err;
    }

    private PluggedInNativeBridge() {}

    public static boolean isLoaded() {
        return LOADED;
    }

    public static String getLoadError() {
        return LOAD_ERROR;
    }

    public static long preparePinnedViewer() {
        return LOADED ? nativePreparePinnedViewer() : 0L;
    }

    public static long preparePinnedViewerForDirection(int directionCode) {
        return LOADED ? nativePreparePinnedViewerForDirection(directionCode) : 0L;
    }

    public static String getPreparedReadyJson(long preparedHandle) {
        if (!LOADED || preparedHandle == 0L) {
            return "";
        }
        return nativeGetPreparedReadyJson(preparedHandle);
    }

    public static void cancelPreparedPinnedViewer(long preparedHandle) {
        if (LOADED && preparedHandle != 0L) {
            nativeCancelPreparedPinnedViewer(preparedHandle);
        }
    }

    public static long startPinnedViewer(
            long preparedHandle,
            Surface surface,
            String grantJson,
            String tracePath,
            String flightPath) {
        if (!LOADED || preparedHandle == 0L) {
            return 0L;
        }
        return nativeStartPinnedViewer(preparedHandle, surface, grantJson, tracePath, flightPath);
    }

    public static long startViewer(
            Surface surface,
            int listenPort,
            String dialHost,
            String tracePath,
            String flightPath) {
        if (!LOADED) {
            return 0L;
        }
        return nativeStartViewer(surface, listenPort, dialHost, tracePath, flightPath);
    }

    public static void updateSurface(long handle, Surface surface) {
        if (LOADED && handle != 0L) {
            nativeUpdateSurface(handle, surface);
        }
    }

    public static void notifyVsync(long handle, int frameId, long frameTimeNanos) {
        if (LOADED && handle != 0L) {
            nativeNotifyVsync(handle, frameId, frameTimeNanos);
        }
    }

    public static boolean waitPendingVsync(long handle) {
        return LOADED && handle != 0L && nativeWaitPendingVsync(handle);
    }

    public static void setTouchMode(long handle, int mode) {
        if (LOADED && handle != 0L) {
            nativeSetTouchMode(handle, mode);
        }
    }

    public static void sendTouch(long handle, int action, float normX, float normY, long tsUs) {
        if (LOADED && handle != 0L) {
            nativeSendTouch(handle, action, normX, normY, tsUs);
        }
    }

    public static void sendPointerMove(long handle, float normX, float normY, long tsUs) {
        if (LOADED && handle != 0L) {
            nativeSendPointerMove(handle, normX, normY, tsUs);
        }
    }

    public static void sendMouseButton(long handle, int button, boolean pressed, long tsUs) {
        if (LOADED && handle != 0L) {
            nativeSendMouseButton(handle, button, pressed, tsUs);
        }
    }

    public static void sendScroll(long handle, float dxPx, float dyPx, int phase, long tsUs) {
        if (LOADED && handle != 0L) {
            nativeSendScroll(handle, dxPx, dyPx, phase, tsUs);
        }
    }

    public static boolean sendKey(long handle, int androidKeyCode, boolean pressed, long tsUs) {
        return LOADED && handle != 0L && nativeSendKey(handle, androidKeyCode, pressed, tsUs);
    }

    public static void sendKeyHid(long handle, int hidUsage, boolean pressed, long tsUs) {
        if (LOADED && handle != 0L) {
            nativeSendKeyHid(handle, hidUsage, pressed, tsUs);
        }
    }

    public static void releaseAll(long handle) {
        if (LOADED && handle != 0L) {
            nativeReleaseAll(handle);
        }
    }

    public static void forceKeyframe(long handle) {
        if (LOADED && handle != 0L) {
            nativeForceKeyframe(handle);
        }
    }

    public static long getCursorPacked(long handle) {
        return (LOADED && handle != 0L) ? nativeGetPackedCursor(handle) : 0L;
    }

    public static long getVideoSizePacked(long handle) {
        return (LOADED && handle != 0L) ? nativeGetVideoSizePacked(handle) : 0L;
    }

    public static long viewportCreate(int mode) {
        return LOADED ? nativeViewportCreate(mode) : 0L;
    }

    public static void viewportDestroy(long vp) {
        if (LOADED && vp != 0L) {
            nativeViewportDestroy(vp);
        }
    }

    public static void viewportSetLayout(
            long vp,
            float viewW,
            float viewH,
            float insetTop,
            float insetBottom,
            float insetLeft,
            float insetRight,
            float[] outState) {
        if (LOADED && vp != 0L && outState != null && outState.length >= VIEWPORT_STATE_FLOAT_LEN) {
            nativeViewportSetLayout(vp, viewW, viewH, insetTop, insetBottom, insetLeft, insetRight, outState);
        }
    }

    public static void viewportSetVideoSize(long vp, int videoW, int videoH, float[] outState) {
        if (LOADED && vp != 0L && outState != null && outState.length >= VIEWPORT_STATE_FLOAT_LEN) {
            nativeViewportSetVideoSize(vp, videoW, videoH, outState);
        }
    }

    public static void viewportResetDisplaySession(long vp) {
        if (LOADED && vp != 0L) {
            nativeViewportResetDisplaySession(vp);
        }
    }

    public static void viewportSetReduceMotion(long vp, boolean reduceMotion, float[] outState) {
        if (LOADED && vp != 0L && outState != null && outState.length >= VIEWPORT_STATE_FLOAT_LEN) {
            nativeViewportSetReduceMotion(vp, reduceMotion, outState);
        }
    }

    public static void viewportSetMode(
            long vp, long sessionHandle, int mode, long tsUs, float[] outState) {
        if (LOADED && vp != 0L && outState != null && outState.length >= VIEWPORT_STATE_FLOAT_LEN) {
            nativeViewportSetMode(vp, sessionHandle, mode, tsUs, outState);
        }
    }

    public static void viewportSyncCursor(long vp, float normX, float normY, float[] outState) {
        if (LOADED && vp != 0L && outState != null && outState.length >= VIEWPORT_STATE_FLOAT_LEN) {
            nativeViewportSyncCursor(vp, normX, normY, outState);
        }
    }

    public static void viewportTouchFrame(
            long vp,
            long sessionHandle,
            int[] ids,
            float[] xs,
            float[] ys,
            int[] phases,
            int count,
            long tsUs,
            float[] outState) {
        if (LOADED && vp != 0L && outState != null && outState.length >= VIEWPORT_STATE_FLOAT_LEN) {
            nativeViewportTouchFrame(vp, sessionHandle, ids, xs, ys, phases, count, tsUs, outState);
        }
    }

    public static void viewportTick(long vp, long sessionHandle, long tsUs, float[] outState) {
        if (LOADED && vp != 0L && outState != null && outState.length >= VIEWPORT_STATE_FLOAT_LEN) {
            nativeViewportTick(vp, sessionHandle, tsUs, outState);
        }
    }

    public static void viewportToggleZoom(long vp, long tsUs, float[] outState) {
        if (LOADED && vp != 0L && outState != null && outState.length >= VIEWPORT_STATE_FLOAT_LEN) {
            nativeViewportToggleZoom(vp, tsUs, outState);
        }
    }

    public static void viewportResetFit(long vp, long tsUs, float[] outState) {
        if (LOADED && vp != 0L && outState != null && outState.length >= VIEWPORT_STATE_FLOAT_LEN) {
            nativeViewportResetFit(vp, tsUs, outState);
        }
    }

    public static void viewportZoomBy(long vp, float factor, long tsUs, float[] outState) {
        if (LOADED && vp != 0L && outState != null && outState.length >= VIEWPORT_STATE_FLOAT_LEN) {
            nativeViewportZoomBy(vp, factor, tsUs, outState);
        }
    }

    public static void viewportPanBy(long vp, float dxPt, float dyPt, float[] outState) {
        if (LOADED && vp != 0L && outState != null && outState.length >= VIEWPORT_STATE_FLOAT_LEN) {
            nativeViewportPanBy(vp, dxPt, dyPt, outState);
        }
    }

    public static void viewportCancel(long vp, long sessionHandle, long tsUs, float[] outState) {
        if (LOADED && vp != 0L && outState != null && outState.length >= VIEWPORT_STATE_FLOAT_LEN) {
            nativeViewportCancel(vp, sessionHandle, tsUs, outState);
        }
    }

    public static void viewportGet(long vp, float[] outState) {
        if (LOADED && vp != 0L && outState != null && outState.length >= VIEWPORT_STATE_FLOAT_LEN) {
            nativeViewportGet(vp, outState);
        }
    }

    public static void dumpFlightRecorder(long handle, String path, String reason) {
        if (LOADED && handle != 0L) {
            nativeDumpFlightRecorder(handle, path, reason);
        }
    }

    public static String getStatsJson(long handle) {
        if (!LOADED || handle == 0L) {
            return "{\"status\":\"stopped\"}";
        }
        return nativeGetStatsJson(handle);
    }

    public static void stopViewer(long handle) {
        if (LOADED && handle != 0L) {
            nativeStopViewer(handle);
        }
    }

    /**
     * Forward a {@code ConnectivityManager.NetworkCallback} transition ({@code NETWORK_*}) so the
     * pinned viewer rebinds its QUIC endpoints and, when Tier 3 is active, its iroh rig at once.
     */
    public static void notifyNetworkChange(long handle, int kind, String networkId) {
        if (LOADED) {
            nativeNotifyNetworkChange(handle, kind, networkId);
        }
    }

    /** Live carrier tier code (see {@code CARRIER_*}); {@link #CARRIER_UNAVAILABLE} when stopped. */
    public static int getCarrierTier(long handle) {
        return LOADED ? nativeGetCarrierTier(handle) : CARRIER_UNAVAILABLE;
    }

    /** {@code true} while relayed over HTTPS/TCP and clamped ("Relayed · Low-Bandwidth"). */
    public static boolean isRelayedLowBandwidth(long handle) {
        return LOADED && nativeIsRelayedLowBandwidth(handle);
    }

    /** WAN HUD JSON: tier, pill, stress state, latest 10 Hz waterfall sample. */
    public static String getWanHudJson(long handle) {
        return LOADED ? nativeGetWanHudJson(handle) : "{}";
    }

    /** Start a stress preset; the host applies it only with {@code diagnostics_stress}. */
    public static boolean stressStart(long handle, String preset) {
        return LOADED && preset != null && nativeStressStart(handle, preset);
    }

    /** Stop any running stress preset locally and on the host. */
    public static void stressStop(long handle) {
        if (LOADED) {
            nativeStressStop(handle);
        }
    }

    /** Ratchet-compatible flight-recorder bundle JSON ({@code benchmarks/SCHEMA.md}). */
    public static String exportFlightRecorderBundleJson(long handle) {
        return LOADED ? nativeExportFlightRecorderBundleJson(handle) : "{}";
    }

    /** Current viewer sound state code ({@code SOUND_STATE_*}); UNAVAILABLE when stopped/legacy. */
    public static int getSoundState(long handle) {
        return LOADED ? nativeGetSoundState(handle) : SOUND_STATE_UNAVAILABLE;
    }

    /** Mute or unmute local viewer audio playback. Returns {@code true} if forwarded. */
    public static boolean setAudioMuted(long handle, boolean muted) {
        return LOADED && handle != 0L && nativeSetAudioMuted(handle, muted);
    }

    /** Cancel a pending viewer sound request. Returns {@code true} if forwarded. */
    public static boolean cancelSoundRequest(long handle) {
        return LOADED && handle != 0L && nativeCancelSoundRequest(handle);
    }

    /** Current viewer quality preset code ({@code QUALITY_PRESET_*}). */
    public static int getQualityPreset(long handle) {
        return (LOADED && handle != 0L) ? nativeGetQualityPreset(handle) : QUALITY_PRESET_AUTO;
    }

    /** Set live quality preset ({@code QUALITY_PRESET_*}). Returns {@code true} if forwarded. */
    public static boolean setQualityPreset(long handle, int presetCode) {
        return LOADED && handle != 0L && nativeSetQualityPreset(handle, presetCode);
    }

    /** Current uplink microphone state code ({@code MIC_STATE_*}). */
    public static int getMicState(long handle) {
        return (LOADED && handle != 0L) ? nativeGetMicState(handle) : MIC_STATE_UNAVAILABLE;
    }

    /** Enable or disable local viewer microphone uplink. */
    public static boolean setMicEnabled(long handle, boolean enabled) {
        return LOADED && handle != 0L && nativeSetMicEnabled(handle, enabled);
    }

    /** Current uplink camera state code ({@code CAMERA_STATE_*}). */
    public static int getCameraState(long handle) {
        return (LOADED && handle != 0L) ? nativeGetCameraState(handle) : CAMERA_STATE_UNAVAILABLE;
    }

    /** Returns {@code true} ONLY when local camera is enabled AND an active host grant exists. */
    public static boolean isCameraCaptureWanted(long handle) {
        return LOADED && handle != 0L && nativeIsCameraCaptureWanted(handle);
    }

    /** Current uplink camera lens facing code ({@code CAMERA_FACING_*}). */
    public static int getCameraFacing(long handle) {
        return (LOADED && handle != 0L) ? nativeGetCameraFacing(handle) : CAMERA_FACING_FRONT;
    }

    /** Enable or disable local viewer camera uplink. */
    public static boolean setCameraEnabled(long handle, boolean enabled) {
        return LOADED && handle != 0L && nativeSetCameraEnabled(handle, enabled);
    }

    /** Flip local uplink camera lens facing ({@code Front <-> Back}) and drop active encoder. */
    public static boolean flipCamera(long handle) {
        return LOADED && handle != 0L && nativeFlipCamera(handle);
    }

    /** Current process-monotonic timestamp in microseconds (matches camera {@code captureTsUs}). */
    public static long monotonicUs() {
        return LOADED ? nativeMonotonicUs() : 0L;
    }

    /** Submit one NV12 camera frame backed by Java {@code byte[]} planes.
     * {@code captureTsUs} must be a non-zero timestamp from {@link #monotonicUs()}. */
    public static boolean pushCameraNv12(
            long handle,
            byte[] y,
            byte[] uv,
            int width,
            int height,
            int yStride,
            int uvStride,
            int facing,
            int rotationDeg,
            long captureTsUs) {
        return LOADED
                && handle != 0L
                && y != null
                && uv != null
                && captureTsUs > 0L
                && nativePushCameraNv12(
                        handle, y, uv, width, height, yStride, uvStride, facing, rotationDeg, captureTsUs);
    }

    /** Submit one NV12 camera frame backed by direct {@link ByteBuffer} planes.
     * Respects each buffer's {@code position()} and {@code limit()} via zero-copy slices.
     * {@code captureTsUs} must be a non-zero timestamp from {@link #monotonicUs()}. */
    public static boolean pushCameraNv12Direct(
            long handle,
            ByteBuffer y,
            ByteBuffer uv,
            int width,
            int height,
            int yStride,
            int uvStride,
            int facing,
            int rotationDeg,
            long captureTsUs) {
        if (!LOADED
                || handle == 0L
                || y == null
                || uv == null
                || !y.isDirect()
                || !uv.isDirect()
                || captureTsUs <= 0L) {
            return false;
        }
        ByteBuffer ySlice = y.slice();
        ByteBuffer uvSlice = uv.slice();
        return nativePushCameraNv12Direct(
                handle,
                ySlice,
                ySlice.remaining(),
                uvSlice,
                uvSlice.remaining(),
                width,
                height,
                yStride,
                uvStride,
                facing,
                rotationDeg,
                captureTsUs);
    }

    /**
     * Returns {@code true} when the connected host has negotiated reliable UTF-8 text commit
     * support for this session.
     */
    public static native boolean supportsTextCommit(long handle);

    /**
     * Submit a reliable UTF-8 text commit to the connected host. Returns {@code true} if queued.
     */
    public static native boolean sendTextCommit(long handle, String utf8Text);

    /** Cancel any pending reliable UTF-8 text commits for the given session handle. */
    public static native void cancelTextCommits(long handle);

    /**
     * Query the latest host-advertised display geometry into a 7-element {@code int[]} buffer:
     * {@code [displayId, generation, logicalW, logicalH, scaleMilli, encodedW, encodedH]}.
     *
     * @return {@code true} if the host has advertised a {@code DisplayGeometryData}.
     */
    public static native boolean getDisplayGeometry(long handle, int[] outGeom7);

    /**
     * Update the native viewport engine with explicit multi-monitor / HiDPI display geometry and
     * write the resulting snapshot into {@code outState}.
     */
    public static native void viewportSetDisplayGeometry(
            long vpHandle,
            int displayId,
            int generation,
            int logicalW,
            int logicalH,
            int scaleMilli,
            int encodedW,
            int encodedH,
            float[] outState);

    private static native long nativePreparePinnedViewer();

    private static native long nativePreparePinnedViewerForDirection(int directionCode);

    private static native String nativeGetPreparedReadyJson(long preparedHandle);

    private static native void nativeCancelPreparedPinnedViewer(long preparedHandle);

    private static native long nativeStartPinnedViewer(
            long preparedHandle,
            Surface surface,
            String grantJson,
            String tracePath,
            String flightPath);

    private static native long nativeStartViewer(
            Surface surface,
            int listenPort,
            String dialHost,
            String tracePath,
            String flightPath);

    private static native void nativeUpdateSurface(long handle, Surface surface);

    private static native void nativeNotifyVsync(long handle, int frameId, long presentTsUs);

    private static native boolean nativeWaitPendingVsync(long handle);

    private static native void nativeSetTouchMode(long handle, int mode);

    private static native void nativeSendTouch(
            long handle,
            int action,
            float normX,
            float normY,
            long tsUs);

    private static native void nativeSendPointerMove(
            long handle,
            float normX,
            float normY,
            long tsUs);

    private static native void nativeSendMouseButton(
            long handle,
            int button,
            boolean pressed,
            long tsUs);

    private static native void nativeSendScroll(
            long handle,
            float dxPx,
            float dyPx,
            int phase,
            long tsUs);

    private static native boolean nativeSendKey(
            long handle,
            int androidKeyCode,
            boolean pressed,
            long tsUs);

    private static native void nativeSendKeyHid(
            long handle,
            int hidUsage,
            boolean pressed,
            long tsUs);

    private static native void nativeReleaseAll(long handle);

    private static native void nativeForceKeyframe(long handle);

    private static native long nativeGetPackedCursor(long handle);

    private static native long nativeGetVideoSizePacked(long handle);

    private static native long nativeViewportCreate(int mode);

    private static native void nativeViewportDestroy(long vp);

    private static native void nativeViewportSetLayout(
            long vp,
            float viewW,
            float viewH,
            float insetTop,
            float insetBottom,
            float insetLeft,
            float insetRight,
            float[] outState);

    private static native void nativeViewportSetVideoSize(
            long vp, int videoW, int videoH, float[] outState);

    private static native void nativeViewportResetDisplaySession(long vp);

    private static native void nativeViewportSetReduceMotion(
            long vp, boolean reduceMotion, float[] outState);

    private static native void nativeViewportSetMode(
            long vp, long sessionHandle, int mode, long tsUs, float[] outState);

    private static native void nativeViewportSyncCursor(
            long vp, float normX, float normY, float[] outState);

    private static native void nativeViewportTouchFrame(
            long vp,
            long sessionHandle,
            int[] ids,
            float[] xs,
            float[] ys,
            int[] phases,
            int count,
            long tsUs,
            float[] outState);

    private static native void nativeViewportTick(
            long vp, long sessionHandle, long tsUs, float[] outState);

    private static native void nativeViewportToggleZoom(long vp, long tsUs, float[] outState);

    private static native void nativeViewportResetFit(long vp, long tsUs, float[] outState);

    private static native void nativeViewportZoomBy(
            long vp, float factor, long tsUs, float[] outState);

    private static native void nativeViewportPanBy(
            long vp, float dxPt, float dyPt, float[] outState);

    private static native void nativeViewportCancel(
            long vp, long sessionHandle, long tsUs, float[] outState);

    private static native void nativeViewportGet(long vp, float[] outState);

    private static native void nativeDumpFlightRecorder(long handle, String path, String reason);

    private static native String nativeGetStatsJson(long handle);

    private static native void nativeStopViewer(long handle);

    private static native void nativeNotifyNetworkChange(long handle, int kind, String networkId);

    private static native int nativeGetCarrierTier(long handle);

    private static native boolean nativeIsRelayedLowBandwidth(long handle);

    private static native String nativeGetWanHudJson(long handle);

    private static native boolean nativeStressStart(long handle, String preset);

    private static native void nativeStressStop(long handle);

    private static native String nativeExportFlightRecorderBundleJson(long handle);

    private static native int nativeGetSoundState(long handle);

    private static native boolean nativeSetAudioMuted(long handle, boolean muted);

    private static native boolean nativeCancelSoundRequest(long handle);

    private static native int nativeGetQualityPreset(long handle);

    private static native boolean nativeSetQualityPreset(long handle, int presetCode);

    private static native int nativeGetMicState(long handle);

    private static native boolean nativeSetMicEnabled(long handle, boolean enabled);

    private static native int nativeGetCameraState(long handle);

    private static native boolean nativeIsCameraCaptureWanted(long handle);

    private static native int nativeGetCameraFacing(long handle);

    private static native boolean nativeSetCameraEnabled(long handle, boolean enabled);

    private static native boolean nativeFlipCamera(long handle);

    private static native long nativeMonotonicUs();

    private static native boolean nativePushCameraNv12(
            long handle,
            byte[] y,
            byte[] uv,
            int width,
            int height,
            int yStride,
            int uvStride,
            int facing,
            int rotationDeg,
            long captureTsUs);

    private static native boolean nativePushCameraNv12Direct(
            long handle,
            ByteBuffer y,
            int yLen,
            ByteBuffer uv,
            int uvLen,
            int width,
            int height,
            int yStride,
            int uvStride,
            int facing,
            int rotationDeg,
            long captureTsUs);
}
