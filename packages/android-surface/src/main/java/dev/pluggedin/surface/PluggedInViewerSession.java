package dev.pluggedin.surface;

import android.util.Log;
import android.view.Surface;
import java.nio.ByteBuffer;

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
    private int inFlightCount = 0;
    private long sessionGeneration = 0L;
    private boolean isStopping = true;
    private volatile int touchMode = PluggedInNativeBridge.TOUCH_MODE_DIRECT;

    @FunctionalInterface
    interface HandleFunction<T> {
        T apply(long handle);
    }

    @FunctionalInterface
    interface HandleConsumer {
        void accept(long handle);
    }

    <T> T withActiveHandle(HandleFunction<T> body, T fallback) {
        final long h;
        synchronized (lifecycleLock) {
            if (isStopping || nativeHandle == 0L) {
                return fallback;
            }
            h = nativeHandle;
            inFlightCount++;
        }
        try {
            return body.apply(h);
        } finally {
            synchronized (lifecycleLock) {
                inFlightCount--;
                if (inFlightCount == 0) {
                    lifecycleLock.notifyAll();
                }
            }
        }
    }

    void withActiveHandle(HandleConsumer body) {
        withActiveHandle(h -> {
            body.accept(h);
            return null;
        }, null);
    }

    <T> T withActiveHandleIfGeneration(long expectedGen, HandleFunction<T> body, T fallback) {
        final long h;
        synchronized (lifecycleLock) {
            if (expectedGen == 0L
                    || isStopping
                    || nativeHandle == 0L
                    || sessionGeneration != expectedGen) {
                return fallback;
            }
            h = nativeHandle;
            inFlightCount++;
        }
        try {
            return body.apply(h);
        } finally {
            synchronized (lifecycleLock) {
                inFlightCount--;
                if (inFlightCount == 0) {
                    lifecycleLock.notifyAll();
                }
            }
        }
    }

    void withActiveHandleIfGeneration(long expectedGen, HandleConsumer body) {
        withActiveHandleIfGeneration(expectedGen, h -> {
            body.accept(h);
            return null;
        }, null);
    }

    /**
     * Invoke {@code body} with the active native handle (held under {@code inFlightCount}) when
     * {@code expectedGen} matches the live session, or with {@code 0L} when stopped/disconnected
     * so local viewport zoom/pan continues seamlessly across reconnects.
     */
    void withOptionalActiveHandleIfGeneration(long expectedGen, HandleConsumer body) {
        final long h;
        synchronized (lifecycleLock) {
            if (expectedGen != 0L
                    && !isStopping
                    && nativeHandle != 0L
                    && sessionGeneration == expectedGen) {
                h = nativeHandle;
                inFlightCount++;
            } else {
                h = 0L;
            }
        }
        try {
            body.accept(h);
        } finally {
            if (h != 0L) {
                synchronized (lifecycleLock) {
                    inFlightCount--;
                    if (inFlightCount == 0) {
                        lifecycleLock.notifyAll();
                    }
                }
            }
        }
    }

    /**
     * Wait for a pending vsync wakeup on the session matching {@code expectedGen}.
     * Does not hold {@code inFlightCount} because {@code nativeWaitPendingVsync} blocks on a
     * registry-owned {@code Arc<VsyncNotify>} without dereferencing the raw handle pointer and
     * is woken by {@code nativeStopViewer}.
     */
    boolean waitPendingVsync(long expectedGen) {
        final long h;
        synchronized (lifecycleLock) {
            if (expectedGen == 0L
                    || isStopping
                    || nativeHandle == 0L
                    || sessionGeneration != expectedGen) {
                return false;
            }
            h = nativeHandle;
        }
        return PluggedInNativeBridge.waitPendingVsync(h);
    }

    public PluggedInViewerSession() {}

    public PluggedInViewerSession(PluggedInSurfaceView surfaceView) {
        attachSurfaceView(surfaceView);
    }

    public void attachSurfaceView(PluggedInSurfaceView view) {
        final PluggedInSurfaceView oldView;
        final long gen;
        final boolean active;
        final int mode;
        synchronized (lifecycleLock) {
            oldView = this.surfaceView;
            this.surfaceView = view;
            mode = this.touchMode;
            active = !isStopping && nativeHandle != 0L;
            gen = active ? sessionGeneration : 0L;
        }
        if (oldView != null && oldView != view) {
            oldView.detachSession();
        }
        if (view != null) {
            view.setTouchMode(mode);
            if (active && gen != 0L) {
                view.attachSession(this, gen, null);
            }
        }
    }

    public boolean isRunning() {
        synchronized (lifecycleLock) {
            return !isStopping && nativeHandle != 0L;
        }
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
            withActiveHandle(h -> PluggedInNativeBridge.setTouchMode(h, normalized));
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

        final long gen;
        final int mode;
        synchronized (lifecycleLock) {
            nativeHandle = h;
            isStopping = (h == 0L);
            if (h != 0L) {
                sessionGeneration++;
                gen = sessionGeneration;
            } else {
                gen = 0L;
            }
            mode = touchMode;
        }
        if (h != 0L) {
            withActiveHandleIfGeneration(gen, handle -> PluggedInNativeBridge.setTouchMode(handle, mode));
            if (view != null) {
                view.attachSession(this, gen, surface);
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

        final long gen;
        final int mode;
        synchronized (lifecycleLock) {
            nativeHandle = h;
            isStopping = (h == 0L);
            if (h != 0L) {
                sessionGeneration++;
                gen = sessionGeneration;
            } else {
                gen = 0L;
            }
            mode = touchMode;
        }
        if (h != 0L) {
            withActiveHandleIfGeneration(gen, handle -> PluggedInNativeBridge.setTouchMode(handle, mode));
            if (view != null) {
                view.attachSession(this, gen, surface);
            }
        }
        Log.i(TAG, "startUnpinnedViewer handle=0x" + Long.toHexString(h));
        return h != 0L;
    }

    public void releaseAllInputs() {
        withActiveHandle(PluggedInNativeBridge::releaseAll);
    }

    public void forceKeyframe() {
        withActiveHandle(PluggedInNativeBridge::forceKeyframe);
    }

    public void sendKeyHid(int hidUsage, boolean pressed) {
        withActiveHandle(h -> PluggedInNativeBridge.sendKeyHid(h, hidUsage, pressed, 0L));
    }

    /**
     * Returns {@code true} when the active session has negotiated reliable UTF-8 text commit
     * support with the host.
     */
    public boolean supportsTextCommit() {
        if (!PluggedInNativeBridge.isLoaded()) {
            return false;
        }
        return withActiveHandle(PluggedInNativeBridge::supportsTextCommit, false);
    }

    /**
     * Submit a reliable UTF-8 text commit to the active host session. Returns {@code false} if
     * {@code utf8Text} is {@code null}/empty, the native library is not loaded, or no session
     * handle is active.
     */
    public boolean sendTextCommit(String utf8Text) {
        if (!PluggedInNativeBridge.isLoaded() || utf8Text == null || utf8Text.isEmpty()) {
            return false;
        }
        return withActiveHandle(
                h -> PluggedInNativeBridge.sendTextCommit(h, utf8Text),
                false);
    }

    /** Cancel any pending reliable UTF-8 text commits on the active session. */
    public void cancelPendingTextCommits() {
        if (!PluggedInNativeBridge.isLoaded()) {
            return;
        }
        withActiveHandle(PluggedInNativeBridge::cancelTextCommits);
    }

    public String getStatsJson() {
        return withActiveHandle(PluggedInNativeBridge::getStatsJson, "{\"status\":\"stopped\"}");
    }

    /**
     * Forward an OS {@code ConnectivityManager.NetworkCallback} transition ({@code NETWORK_*}) so
     * the pinned viewer rebinds its QUIC endpoints and active Tier 3 iroh rig immediately.
     */
    public void notifyNetworkChange(int kind, String networkId) {
        String safeId = networkId != null ? networkId : "";
        withActiveHandle(h -> PluggedInNativeBridge.notifyNetworkChange(h, kind, safeId));
    }

    /** Live carrier tier code ({@code PluggedInNativeBridge.CARRIER_*}). */
    public int getCarrierTier() {
        return withActiveHandle(
                PluggedInNativeBridge::getCarrierTier,
                PluggedInNativeBridge.CARRIER_UNAVAILABLE);
    }

    /** {@code true} while the "Relayed · Low-Bandwidth" pill should be shown. */
    public boolean isRelayedLowBandwidth() {
        return withActiveHandle(PluggedInNativeBridge::isRelayedLowBandwidth, false);
    }

    /** WAN HUD JSON (tier, pill, stress state, latest 10 Hz waterfall sample). */
    public String getWanHudJson() {
        return withActiveHandle(PluggedInNativeBridge::getWanHudJson, "{}");
    }

    /** Start a stress preset ({@code path_roam}, {@code netem_loss_2pct}, {@code abr_keyframe_sweep}). */
    public boolean startStress(String preset) {
        return withActiveHandle(h -> PluggedInNativeBridge.stressStart(h, preset), false);
    }

    /** Stop any running stress preset. */
    public void stopStress() {
        withActiveHandle(PluggedInNativeBridge::stressStop);
    }

    /** Export the ratchet-compatible flight-recorder bundle JSON. */
    public String exportFlightRecorderBundleJson() {
        return withActiveHandle(PluggedInNativeBridge::exportFlightRecorderBundleJson, "{}");
    }

    /** Current viewer audio playback state code ({@code PluggedInNativeBridge.SOUND_STATE_*}). */
    public int getSoundState() {
        return withActiveHandle(
                PluggedInNativeBridge::getSoundState,
                PluggedInNativeBridge.SOUND_STATE_UNAVAILABLE);
    }

    /** Mute or unmute local viewer audio playback. Returns {@code true} if forwarded. */
    public boolean setAudioMuted(boolean muted) {
        return withActiveHandle(h -> PluggedInNativeBridge.setAudioMuted(h, muted), false);
    }

    /** Cancel a pending viewer sound request. Returns {@code true} if forwarded. */
    public boolean cancelSoundRequest() {
        return withActiveHandle(PluggedInNativeBridge::cancelSoundRequest, false);
    }

    /** Current viewer quality preset code ({@code PluggedInNativeBridge.QUALITY_PRESET_*}). */
    public int getQualityPreset() {
        return withActiveHandle(
                PluggedInNativeBridge::getQualityPreset,
                PluggedInNativeBridge.QUALITY_PRESET_AUTO);
    }

    /** Set live quality preset ({@code PluggedInNativeBridge.QUALITY_PRESET_*}). */
    public boolean setQualityPreset(int preset) {
        return withActiveHandle(h -> PluggedInNativeBridge.setQualityPreset(h, preset), false);
    }

    /** Current uplink microphone state code ({@code PluggedInNativeBridge.MIC_STATE_*}). */
    public int getMicState() {
        return withActiveHandle(
                PluggedInNativeBridge::getMicState,
                PluggedInNativeBridge.MIC_STATE_UNAVAILABLE);
    }

    /** Enable or disable local viewer microphone uplink. */
    public boolean setMicEnabled(boolean enabled) {
        return withActiveHandle(h -> PluggedInNativeBridge.setMicEnabled(h, enabled), false);
    }

    /** Current uplink camera state code ({@code PluggedInNativeBridge.CAMERA_STATE_*}). */
    public int getCameraState() {
        return withActiveHandle(
                PluggedInNativeBridge::getCameraState,
                PluggedInNativeBridge.CAMERA_STATE_UNAVAILABLE);
    }

    /** Returns {@code true} ONLY when local camera is enabled and an active host grant exists. */
    public boolean isCameraCaptureWanted() {
        return withActiveHandle(PluggedInNativeBridge::isCameraCaptureWanted, false);
    }

    /** Current uplink camera lens facing code ({@code PluggedInNativeBridge.CAMERA_FACING_*}). */
    public int getCameraFacing() {
        return withActiveHandle(
                PluggedInNativeBridge::getCameraFacing,
                PluggedInNativeBridge.CAMERA_FACING_FRONT);
    }

    /** Enable or disable local viewer camera uplink. */
    public boolean setCameraEnabled(boolean enabled) {
        return withActiveHandle(h -> PluggedInNativeBridge.setCameraEnabled(h, enabled), false);
    }

    /** Flip local uplink camera lens facing ({@code Front <-> Back}) and drop active encoder. */
    public boolean flipCamera() {
        return withActiveHandle(PluggedInNativeBridge::flipCamera, false);
    }

    /** Current process-monotonic timestamp in microseconds (matches camera {@code captureTsUs}). */
    public static long monotonicUs() {
        return PluggedInNativeBridge.monotonicUs();
    }

    /** Submit one NV12 camera frame backed by Java {@code byte[]} planes. */
    public boolean pushCameraNv12(
            byte[] y,
            byte[] uv,
            int width,
            int height,
            int yStride,
            int uvStride,
            int facing,
            int rotationDeg,
            long captureTsUs) {
        if (y == null || uv == null) {
            return false;
        }
        return withActiveHandle(
                h -> PluggedInNativeBridge.pushCameraNv12(
                        h, y, uv, width, height, yStride, uvStride, facing, rotationDeg, captureTsUs),
                false);
    }

    /** Submit one NV12 camera frame backed by direct {@link ByteBuffer} planes. */
    public boolean pushCameraNv12Direct(
            ByteBuffer y,
            ByteBuffer uv,
            int width,
            int height,
            int yStride,
            int uvStride,
            int facing,
            int rotationDeg,
            long captureTsUs) {
        if (y == null || uv == null) {
            return false;
        }
        return withActiveHandle(
                h -> PluggedInNativeBridge.pushCameraNv12Direct(
                        h, y, uv, width, height, yStride, uvStride, facing, rotationDeg, captureTsUs),
                false);
    }

    public void dumpFlightRecorder(String path, String reason) {
        withActiveHandle(h -> PluggedInNativeBridge.dumpFlightRecorder(h, path, reason));
    }

    public void stop() {
        final long h;
        final PluggedInSurfaceView view;
        synchronized (lifecycleLock) {
            isStopping = true;
            view = this.surfaceView;
        }
        if (view != null) {
            view.detachSession();
        }
        synchronized (lifecycleLock) {
            boolean interrupted = false;
            while (inFlightCount > 0) {
                try {
                    lifecycleLock.wait();
                } catch (InterruptedException e) {
                    interrupted = true;
                }
            }
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
            h = nativeHandle;
            nativeHandle = 0L;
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
