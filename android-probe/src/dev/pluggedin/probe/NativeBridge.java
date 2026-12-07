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

    public static native long nativeStartViewer(
            Surface surface,
            int listenPort,
            String dialHost,
            String tracePath,
            String flightPath);

    public static native void nativeUpdateSurface(long handle, Surface surface);

    public static native void nativeNotifyVsync(long handle, int frameId, long presentTsUs);

    public static native void nativeSendTouch(
            long handle,
            int action,
            float normX,
            float normY,
            long tsUs);

    public static native void nativeDumpFlightRecorder(long handle, String path, String reason);

    public static native String nativeGetStatsJson(long handle);

    public static native void nativeStopViewer(long handle);
}
