package dev.pluggedin.surface;

import android.util.Log;
import android.view.Surface;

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

    private static native void nativeDumpFlightRecorder(long handle, String path, String reason);

    private static native String nativeGetStatsJson(long handle);

    private static native void nativeStopViewer(long handle);
}
