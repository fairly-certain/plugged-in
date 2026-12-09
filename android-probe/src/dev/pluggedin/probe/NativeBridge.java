package dev.pluggedin.probe;

import android.util.Log;
import android.view.Surface;

/**
 * JNI bridge to {@code libplugged_in_ffi.so} ({@code crates/plugged-in-ffi/src/android.rs}).
 */
public final class NativeBridge {
    private static final String TAG = "PluggedInProbe";
    private static final boolean LOADED;
    private static final String LOAD_ERROR;

    public static final int TOUCH_MODE_DIRECT = 0;
    public static final int TOUCH_MODE_TRACKPAD = 1;

    public static final int SCROLL_PHASE_BEGAN = 0;
    public static final int SCROLL_PHASE_CHANGED = 1;
    public static final int SCROLL_PHASE_ENDED = 2;
    public static final int SCROLL_PHASE_CANCELLED = 3;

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

    private NativeBridge() {}

    public static boolean isLoaded() {
        return LOADED;
    }

    public static String getLoadError() {
        return LOAD_ERROR;
    }

    public static native long nativePreparePinnedViewer();

    public static native String nativeGetPreparedReadyJson(long preparedHandle);

    public static native void nativeCancelPreparedPinnedViewer(long preparedHandle);

    public static native long nativeStartPinnedViewer(
            long preparedHandle,
            Surface surface,
            String grantJson,
            String tracePath,
            String flightPath);

    public static native long nativeStartViewer(
            Surface surface,
            int listenPort,
            String dialHost,
            String tracePath,
            String flightPath);

    public static native void nativeUpdateSurface(long handle, Surface surface);

    public static native void nativeNotifyVsync(long handle, int frameId, long presentTsUs);

    public static native boolean nativeWaitPendingVsync(long handle);

    public static native void nativeSetTouchMode(long handle, int mode);

    public static native void nativeSendTouch(
            long handle,
            int action,
            float normX,
            float normY,
            long tsUs);

    public static native void nativeSendPointerMove(
            long handle,
            float normX,
            float normY,
            long tsUs);

    public static native void nativeSendMouseButton(
            long handle,
            int button,
            boolean pressed,
            long tsUs);

    public static native void nativeSendScroll(
            long handle,
            float dxPx,
            float dyPx,
            int phase,
            long tsUs);

    public static native boolean nativeSendKey(
            long handle,
            int androidKeyCode,
            boolean pressed,
            long tsUs);

    public static native long nativeGetPackedCursor(long handle);

    public static native void nativeDumpFlightRecorder(long handle, String path, String reason);

    public static native String nativeGetStatsJson(long handle);

    public static native void nativeStopViewer(long handle);
}
