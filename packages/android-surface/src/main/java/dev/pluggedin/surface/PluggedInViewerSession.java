package dev.pluggedin.surface;

import android.util.Log;
import android.view.Surface;

/**
 * High-level Android viewer session controller binding {@link PluggedInNativeBridge} to a
 * {@link PluggedInSurfaceView} so any Android View or Jetpack Compose app can embed a zero-copy
 * 120 Hz Seat v2 mutually-pinned remote display in a few lines of code.
 */
public final class PluggedInViewerSession implements AutoCloseable {
    private static final String TAG = "PluggedInSurface";

    /**
     * Prepared Seat v2 mutually-pinned viewer endpoints awaiting a {@code ViewerSessionGrant}.
     */
    public static final class PreparedPinnedSession {
        private long preparedHandle;
        private final String readyJson;

        PreparedPinnedSession(long preparedHandle, String readyJson) {
            this.preparedHandle = preparedHandle;
            this.readyJson = readyJson != null ? readyJson : "";
        }

        public String getReadyJson() {
            return readyJson;
        }

        synchronized long takeHandle() {
            long h = preparedHandle;
            preparedHandle = 0L;
            return h;
        }

        public synchronized void cancel() {
            if (preparedHandle != 0L) {
                PluggedInNativeBridge.cancelPreparedPinnedViewer(preparedHandle);
                preparedHandle = 0L;
            }
        }
    }

    private final Object lifecycleLock = new Object();
    private volatile PluggedInSurfaceView surfaceView;
    private volatile long nativeHandle = 0L;
    private volatile int touchMode = PluggedInNativeBridge.TOUCH_MODE_DIRECT;

    public PluggedInViewerSession() {}

    public PluggedInViewerSession(PluggedInSurfaceView surfaceView) {
        attachSurfaceView(surfaceView);
    }

    public void attachSurfaceView(PluggedInSurfaceView view) {
        synchronized (lifecycleLock) {
            if (this.surfaceView != null && this.surfaceView != view) {
                this.surfaceView.detachNativeHandle();
            }
            this.surfaceView = view;
            if (view != null) {
                view.setTouchMode(touchMode);
                long h = nativeHandle;
                if (h != 0L) {
                    view.attachNativeHandle(h, null);
                }
            }
        }
    }

    public boolean isRunning() {
        return nativeHandle != 0L;
    }

    public int getTouchMode() {
        return touchMode;
    }

    public boolean isTrackpadMode() {
        return touchMode == PluggedInNativeBridge.TOUCH_MODE_TRACKPAD;
    }

    public void setTouchMode(int mode) {
        int normalized = (mode == PluggedInNativeBridge.TOUCH_MODE_TRACKPAD)
                ? PluggedInNativeBridge.TOUCH_MODE_TRACKPAD
                : PluggedInNativeBridge.TOUCH_MODE_DIRECT;
        this.touchMode = normalized;
        PluggedInSurfaceView view = this.surfaceView;
        if (view != null) {
            view.setTouchMode(normalized);
        } else {
            long h = nativeHandle;
            if (h != 0L) {
                PluggedInNativeBridge.setTouchMode(h, normalized);
            }
        }
    }

    public PreparedPinnedSession preparePinnedViewer() {
        return preparePinnedViewer(PluggedInNativeBridge.DIRECTION_VIEWER_DIALS_HOST);
    }

    public PreparedPinnedSession preparePinnedViewer(int directionCode) {
        if (!PluggedInNativeBridge.isLoaded()) {
            return null;
        }
        long prepared = PluggedInNativeBridge.preparePinnedViewerForDirection(directionCode);
        if (prepared == 0L) {
            return null;
        }
        String readyJson = PluggedInNativeBridge.getPreparedReadyJson(prepared);
        return new PreparedPinnedSession(prepared, readyJson);
    }

    /**
     * Start a Seat v2 mutually-pinned session consuming {@code prepared} and attaching the
     * hardware {@code AMediaCodec} output to the attached {@link PluggedInSurfaceView}.
     */
    public boolean startPinnedViewer(
            PreparedPinnedSession prepared,
            String grantJson,
            String tracePath,
            String flightPath) {
        if (prepared == null || grantJson == null || grantJson.isEmpty()) {
            return false;
        }
        long preparedHandle = prepared.takeHandle();
        if (preparedHandle == 0L) {
            return false;
        }
        stop();

        PluggedInSurfaceView view = this.surfaceView;
        Surface surface = (view != null) ? view.getCurrentSurface() : null;
        long h = PluggedInNativeBridge.startPinnedViewer(
                preparedHandle,
                surface,
                grantJson,
                tracePath != null ? tracePath : "",
                flightPath != null ? flightPath : "");

        synchronized (lifecycleLock) {
            nativeHandle = h;
            if (h != 0L) {
                PluggedInNativeBridge.setTouchMode(h, touchMode);
                if (view != null) {
                    view.attachNativeHandle(h, surface);
                }
            }
        }
        Log.i(TAG, "startPinnedViewer handle=0x" + Long.toHexString(h));
        return h != 0L;
    }

    /**
     * Start a legacy unpinned LAN viewer session.
     */
    public boolean startUnpinnedViewer(
            int listenPort,
            String dialHost,
            String tracePath,
            String flightPath) {
        stop();

        PluggedInSurfaceView view = this.surfaceView;
        Surface surface = (view != null) ? view.getCurrentSurface() : null;
        long h = PluggedInNativeBridge.startViewer(
                surface,
                listenPort,
                dialHost != null ? dialHost : "",
                tracePath != null ? tracePath : "",
                flightPath != null ? flightPath : "");

        synchronized (lifecycleLock) {
            nativeHandle = h;
            if (h != 0L) {
                PluggedInNativeBridge.setTouchMode(h, touchMode);
                if (view != null) {
                    view.attachNativeHandle(h, surface);
                }
            }
        }
        Log.i(TAG, "startUnpinnedViewer handle=0x" + Long.toHexString(h));
        return h != 0L;
    }

    public void releaseAllInputs() {
        long h = nativeHandle;
        if (h != 0L) {
            PluggedInNativeBridge.releaseAll(h);
        }
    }

    public void forceKeyframe() {
        long h = nativeHandle;
        if (h != 0L) {
            PluggedInNativeBridge.forceKeyframe(h);
        }
    }

    public void sendKeyHid(int hidUsage, boolean pressed) {
        long h = nativeHandle;
        if (h != 0L) {
            PluggedInNativeBridge.sendKeyHid(h, hidUsage, pressed, 0L);
        }
    }

    public String getStatsJson() {
        return PluggedInNativeBridge.getStatsJson(nativeHandle);
    }

    /**
     * Forward an OS {@code ConnectivityManager.NetworkCallback} transition ({@code NETWORK_*}) so
     * the pinned viewer rebinds its QUIC endpoints and active Tier 3 iroh rig immediately.
     */
    public void notifyNetworkChange(int kind, String networkId) {
        long h = nativeHandle;
        if (h != 0L) {
            PluggedInNativeBridge.notifyNetworkChange(h, kind, networkId != null ? networkId : "");
        }
    }

    /** Live carrier tier code ({@code PluggedInNativeBridge.CARRIER_*}). */
    public int getCarrierTier() {
        return PluggedInNativeBridge.getCarrierTier(nativeHandle);
    }

    /** {@code true} while the "Relayed · Low-Bandwidth" pill should be shown. */
    public boolean isRelayedLowBandwidth() {
        return PluggedInNativeBridge.isRelayedLowBandwidth(nativeHandle);
    }

    /** WAN HUD JSON (tier, pill, stress state, latest 10 Hz waterfall sample). */
    public String getWanHudJson() {
        return PluggedInNativeBridge.getWanHudJson(nativeHandle);
    }

    /** Start a stress preset ({@code path_roam}, {@code netem_loss_2pct}, {@code abr_keyframe_sweep}). */
    public boolean startStress(String preset) {
        return PluggedInNativeBridge.stressStart(nativeHandle, preset);
    }

    /** Stop any running stress preset. */
    public void stopStress() {
        PluggedInNativeBridge.stressStop(nativeHandle);
    }

    /** Export the ratchet-compatible flight-recorder bundle JSON. */
    public String exportFlightRecorderBundleJson() {
        return PluggedInNativeBridge.exportFlightRecorderBundleJson(nativeHandle);
    }

    public void dumpFlightRecorder(String path, String reason) {
        long h = nativeHandle;
        if (h != 0L) {
            PluggedInNativeBridge.dumpFlightRecorder(h, path, reason);
        }
    }

    public void stop() {
        long h;
        PluggedInSurfaceView view;
        synchronized (lifecycleLock) {
            h = nativeHandle;
            nativeHandle = 0L;
            view = this.surfaceView;
        }
        if (view != null) {
            view.detachNativeHandle();
        }
        if (h != 0L) {
            PluggedInNativeBridge.stopViewer(h);
        }
    }

    @Override
    public void close() {
        stop();
        PluggedInSurfaceView view = this.surfaceView;
        if (view != null) {
            view.release();
        }
    }
}
