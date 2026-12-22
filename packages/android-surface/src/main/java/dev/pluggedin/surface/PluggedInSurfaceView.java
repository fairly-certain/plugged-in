package dev.pluggedin.surface;

import android.app.Activity;
import android.content.Context;
import android.content.ContextWrapper;
import android.graphics.Color;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.Process;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.AttributeSet;
import android.util.Log;
import android.view.Choreographer;
import android.view.Display;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.Surface;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.FrameLayout;

import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Self-contained embeddable Android remote-display surface widget encapsulating:
 * <ul>
 *   <li>Zero-copy {@link SurfaceView} laid out at aspect-fit size with pivot {@code (0, 0)} and
 *       transformed purely via {@link View#setScaleX}/{@link View#setScaleY}/
 *       {@link View#setTranslationX}/{@link View#setTranslationY} so pinch/pan never triggers
 *       {@code surfaceChanged} or {@code AMediaCodec_setOutputSurface} churn,</li>
 *   <li>Live video dimension polling so non-16:9 desktops (16:10, ultrawide, portrait) render at
 *       their exact aspect ratio without stretching,</li>
 *   <li>Unified Rust {@code ViewportTouchEngine} handle surviving reconnects, processing atomic
 *       historical touch frames in logical dp,</li>
 *   <li>Automatic 120 Hz {@link Surface#setFrameRate(float, int)} + {@code preferredDisplayModeId}
 *       helper ({@link #applyPreferredHighRefreshRate(Window)}),</li>
 *   <li>Dedicated on-demand {@link Choreographer} {@link HandlerThread} reporting true display
 *       vsync timestamps back to {@code plugged-in-session},</li>
 *   <li>Hardware-accelerated {@link PluggedInCursorOverlayView} synchronised with both {@code PICR}
 *       and live viewport transforms.</li>
 * </ul>
 */
public final class PluggedInSurfaceView extends FrameLayout implements SurfaceHolder.Callback {
    private static final String TAG = "PluggedInSurface";
    private static final int MAX_TOUCH_FINGERS = 5;

    /** Listener notified on the UI thread whenever viewport zoom or active-pinch state changes. */
    public interface OnViewportChangeListener {
        void onViewportChanged(float zoom, boolean zoomed, boolean pinching);
    }

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final Object surfaceWaitLock = new Object();
    private final AtomicBoolean vsyncScheduled = new AtomicBoolean(false);

    private final SurfaceView surfaceView;
    private final PluggedInCursorOverlayView cursorView;
    private final float density;

    // Reusable UI-thread scratch buffers (zero heap allocations on 120 Hz touch hot path).
    private final float[] vpState = new float[PluggedInNativeBridge.VIEWPORT_STATE_FLOAT_LEN];
    private final int[] touchIds = new int[MAX_TOUCH_FINGERS];
    private final float[] touchXs = new float[MAX_TOUCH_FINGERS];
    private final float[] touchYs = new float[MAX_TOUCH_FINGERS];
    private final int[] touchPhases = new int[MAX_TOUCH_FINGERS];
    private final float[] normScratch = new float[2];

    private HandlerThread vsyncThread;
    private Handler vsyncHandler;

    private volatile Surface currentSurface;
    private Surface lastNotifiedSurface;
    private volatile PluggedInViewerSession session;
    private volatile long sessionGeneration = 0L;

    private long viewportHandle = 0L;
    private boolean viewportTickScheduled = false;

    private int videoWidth = 0;
    private int videoHeight = 0;
    private long lastPackedVideoSize = 0L;
    private long lastPackedCursor = 0L;
    private boolean cursorVisible = false;
    private float remoteCursorNormX = 0.5f;
    private float remoteCursorNormY = 0.5f;
    private int remoteCursorShape = 1;

    private float insetTopDp = 0f;
    private float insetBottomDp = 0f;
    private float insetLeftDp = 0f;
    private float insetRightDp = 0f;

    private float appliedOriginXPx = 0f;
    private float appliedOriginYPx = 0f;
    private float appliedContentWPx = 0f;
    private float appliedContentHPx = 0f;
    private float appliedZoom = 1f;
    private boolean lastNotifiedZoomed = false;
    private boolean lastNotifiedPinching = false;
    private float lastNotifiedZoom = 1f;
    private OnViewportChangeListener viewportListener;

    private int touchMode = PluggedInNativeBridge.TOUCH_MODE_DIRECT;

    private final Choreographer.FrameCallback vsyncCallback = new Choreographer.FrameCallback() {
        @Override
        public void doFrame(long frameTimeNanos) {
            vsyncScheduled.set(false);
            PluggedInViewerSession s = session;
            long gen = sessionGeneration;
            if (s != null && gen != 0L && PluggedInNativeBridge.isLoaded()) {
                s.withActiveHandleIfGeneration(gen, h -> {
                    PluggedInNativeBridge.notifyVsync(h, 0, frameTimeNanos);
                    long packedSize = PluggedInNativeBridge.getVideoSizePacked(h);
                    if (packedSize != 0L && packedSize != lastPackedVideoSize) {
                        lastPackedVideoSize = packedSize;
                        final int vw = PluggedInViewportMath.unpackVideoWidth(packedSize);
                        final int vh = PluggedInViewportMath.unpackVideoHeight(packedSize);
                        if (vw > 0 && vh > 0) {
                            mainHandler.post(() -> setVideoSize(vw, vh));
                        }
                    }
                    long packed = PluggedInNativeBridge.getCursorPacked(h);
                    if (packed != lastPackedCursor) {
                        lastPackedCursor = packed;
                        final long cursorBits = packed;
                        mainHandler.post(() -> applyRemoteCursorUpdate(cursorBits));
                    }
                });
            }
        }
    };

    private final Choreographer.FrameCallback viewportTickCallback = new Choreographer.FrameCallback() {
        @Override
        public void doFrame(long frameTimeNanos) {
            viewportTickScheduled = false;
            if (viewportHandle == 0L) {
                return;
            }
            // Match MotionEvent.getEventTime() clock domain (`SystemClock.uptimeMillis()`).
            final long tsUs = currentTimestampUs();
            withOptionalSessionHandle(h ->
                    PluggedInNativeBridge.viewportTick(viewportHandle, h, tsUs, vpState));
            applyViewportSnapshot();
        }
    };

    public PluggedInSurfaceView(Context context) {
        this(context, null, 0);
    }

    public PluggedInSurfaceView(Context context, AttributeSet attrs) {
        this(context, attrs, 0);
    }

    public PluggedInSurfaceView(Context context, AttributeSet attrs, int defStyleAttr) {
        super(context, attrs, defStyleAttr);
        this.density = Math.max(0.5f, context.getResources().getDisplayMetrics().density);
        setBackgroundColor(Color.BLACK);
        setClipChildren(true);
        setClipToPadding(true);
        setFocusable(true);
        setFocusableInTouchMode(true);

        surfaceView = new SurfaceView(context);
        surfaceView.setPivotX(0f);
        surfaceView.setPivotY(0f);
        surfaceView.getHolder().addCallback(this);
        addView(surfaceView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
                Gravity.TOP | Gravity.START));

        cursorView = new PluggedInCursorOverlayView(context);
        int cursorPx = cursorView.getCursorSizePx();
        addView(cursorView, new FrameLayout.LayoutParams(cursorPx, cursorPx));

        // Attach touch and generic motion listeners on the container (NOT surfaceView) to avoid
        // coordinate feedback loops while panning/scaling and to make the letterbox usable as a
        // trackpad.
        setOnTouchListener(this::handleContainerTouch);
        setOnGenericMotionListener(this::handleGenericMotion);

        viewportHandle = PluggedInNativeBridge.viewportCreate(touchMode);
        if (viewportHandle != 0L) {
            PluggedInNativeBridge.viewportSetReduceMotion(
                    viewportHandle, isSystemReduceMotionEnabled(context), vpState);
        }

        addOnLayoutChangeListener((v, l, t, r, b, ol, ot, or_, ob) -> {
            pushLayoutToViewport();
        });
    }

    private static boolean isSystemReduceMotionEnabled(Context context) {
        try {
            float scale = Settings.Global.getFloat(
                    context.getContentResolver(),
                    Settings.Global.ANIMATOR_DURATION_SCALE,
                    1.0f);
            return scale <= 0.0f;
        } catch (Throwable ignored) {
            return false;
        }
    }

    /**
     * Opt the hosting {@link Window} into the highest refresh rate display mode matching the
     * active physical resolution (e.g. 120 Hz on Motorola Edge / Pixel Pro / Galaxy S).
     */
    public static void applyPreferredHighRefreshRate(Window window) {
        if (window == null) {
            return;
        }
        Display display = window.getContext().getDisplay();
        if (display == null) {
            return;
        }
        Display.Mode active = display.getMode();
        if (active == null) {
            return;
        }
        Display.Mode best = active;
        for (Display.Mode mode : display.getSupportedModes()) {
            if (mode.getPhysicalWidth() == active.getPhysicalWidth()
                    && mode.getPhysicalHeight() == active.getPhysicalHeight()
                    && mode.getRefreshRate() > best.getRefreshRate()) {
                best = mode;
            }
        }
        WindowManager.LayoutParams lp = window.getAttributes();
        if (lp.preferredDisplayModeId != best.getModeId()) {
            lp.preferredDisplayModeId = best.getModeId();
            window.setAttributes(lp);
            Log.i(TAG, "opted into display mode id=" + best.getModeId()
                    + " " + best.getPhysicalWidth() + "x" + best.getPhysicalHeight()
                    + " @" + best.getRefreshRate() + "Hz (was mode=" + active.getModeId()
                    + " @" + active.getRefreshRate() + "Hz)");
        }
    }

    private static Activity findActivity(Context context) {
        Context cur = context;
        while (cur instanceof ContextWrapper) {
            if (cur instanceof Activity) {
                return (Activity) cur;
            }
            cur = ((ContextWrapper) cur).getBaseContext();
        }
        return null;
    }

    @Override
    protected void onAttachedToWindow() {
        super.onAttachedToWindow();
        Activity activity = findActivity(getContext());
        if (activity != null) {
            applyPreferredHighRefreshRate(activity.getWindow());
        }
        pushLayoutToViewport();
    }

    @Override
    protected void onDetachedFromWindow() {
        stopViewportTick();
        super.onDetachedFromWindow();
    }

    /** Register a UI listener for zoom/pinch state updates (toolbar label + transient badge). */
    public void setOnViewportChangeListener(OnViewportChangeListener listener) {
        this.viewportListener = listener;
        if (listener != null) {
            listener.onViewportChanged(appliedZoom, appliedZoom > 1.001f, lastNotifiedPinching);
        }
    }

    /**
     * Report safe-area, toolbar, Code Keys, and IME insets in pixels so viewport clamping always
     * allows pulling every remote desktop edge clear of overlay bars.
     */
    public void setViewportInsetsPx(int topPx, int bottomPx, int leftPx, int rightPx) {
        float t = PluggedInViewportMath.pxToDp(Math.max(0, topPx), density);
        float b = PluggedInViewportMath.pxToDp(Math.max(0, bottomPx), density);
        float l = PluggedInViewportMath.pxToDp(Math.max(0, leftPx), density);
        float r = PluggedInViewportMath.pxToDp(Math.max(0, rightPx), density);
        if (Math.abs(t - insetTopDp) < 0.25f
                && Math.abs(b - insetBottomDp) < 0.25f
                && Math.abs(l - insetLeftDp) < 0.25f
                && Math.abs(r - insetRightDp) < 0.25f) {
            return;
        }
        insetTopDp = t;
        insetBottomDp = b;
        insetLeftDp = l;
        insetRightDp = r;
        pushLayoutToViewport();
    }

    /** Toggle between aspect-fit ({@code 1.0x}) and the user's last zoom level (default {@code 2.0x}). */
    public void toggleZoom() {
        if (viewportHandle == 0L) {
            return;
        }
        PluggedInNativeBridge.viewportToggleZoom(viewportHandle, currentTimestampUs(), vpState);
        applyViewportSnapshot();
    }

    /** Reset zoom cleanly to aspect-fit ({@code 1.0x}). */
    public void resetZoom() {
        if (viewportHandle == 0L) {
            return;
        }
        PluggedInNativeBridge.viewportResetFit(viewportHandle, currentTimestampUs(), vpState);
        applyViewportSnapshot();
    }

    /** Programmatic multiplicative zoom (for TalkBack / keyboard shortcuts). */
    public void zoomBy(float factor) {
        if (viewportHandle == 0L) {
            return;
        }
        PluggedInNativeBridge.viewportZoomBy(viewportHandle, factor, currentTimestampUs(), vpState);
        applyViewportSnapshot();
    }

    /** Programmatic pan in pixels (for accessibility actions). */
    public void panByPx(float dxPx, float dyPx) {
        if (viewportHandle == 0L) {
            return;
        }
        PluggedInNativeBridge.viewportPanBy(
                viewportHandle,
                PluggedInViewportMath.pxToDp(dxPx, density),
                PluggedInViewportMath.pxToDp(dyPx, density),
                vpState);
        applyViewportSnapshot();
    }

    /** Cancel any active touch gesture and release held buttons/scroll cleanly. */
    public void cancelViewportGesture() {
        if (viewportHandle == 0L) {
            return;
        }
        final long tsUs = currentTimestampUs();
        withOptionalSessionHandle(h ->
                PluggedInNativeBridge.viewportCancel(viewportHandle, h, tsUs, vpState));
        applyViewportSnapshot();
    }

    public float getZoomScale() {
        return appliedZoom;
    }

    public boolean isZoomed() {
        return appliedZoom > 1.001f;
    }

    /**
     * Update the target decoded video dimensions (safe to call from any thread).
     */
    public void setVideoSize(int width, int height) {
        if (width <= 0 || height <= 0) {
            return;
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            if (width != videoWidth || height != videoHeight) {
                videoWidth = width;
                videoHeight = height;
                if (viewportHandle != 0L) {
                    PluggedInNativeBridge.viewportSetVideoSize(viewportHandle, width, height, vpState);
                    applyViewportSnapshot();
                } else {
                    updateSurfaceFitLayoutFallback(width, height);
                }
            }
        } else {
            mainHandler.post(() -> setVideoSize(width, height));
        }
    }

    public Surface getCurrentSurface() {
        synchronized (surfaceWaitLock) {
            if (currentSurface == null) {
                Surface s = surfaceView.getHolder().getSurface();
                if (s != null && s.isValid()) {
                    currentSurface = s;
                }
            }
            return currentSurface;
        }
    }

    /**
     * Block up to {@code timeoutMs} until the underlying {@link SurfaceView} surface is valid.
     */
    public Surface waitForSurface(long timeoutMs) {
        long deadline = System.currentTimeMillis() + Math.max(0L, timeoutMs);
        synchronized (surfaceWaitLock) {
            while (currentSurface == null) {
                Surface s = surfaceView.getHolder().getSurface();
                if (s != null && s.isValid()) {
                    currentSurface = s;
                    break;
                }
                long rem = deadline - System.currentTimeMillis();
                if (rem <= 0L) {
                    break;
                }
                try {
                    surfaceWaitLock.wait(Math.min(rem, 100L));
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
            return currentSurface;
        }
    }

    public int getTouchMode() {
        return touchMode;
    }

    public boolean isTrackpadMode() {
        return touchMode == PluggedInNativeBridge.TOUCH_MODE_TRACKPAD;
    }

    public void setTouchMode(int mode) {
        final int normalized = (mode == PluggedInNativeBridge.TOUCH_MODE_TRACKPAD)
                ? PluggedInNativeBridge.TOUCH_MODE_TRACKPAD
                : PluggedInNativeBridge.TOUCH_MODE_DIRECT;
        this.touchMode = normalized;
        PluggedInViewerSession s = session;
        long gen = sessionGeneration;
        if (s != null && gen != 0L) {
            s.withActiveHandleIfGeneration(gen, h -> PluggedInNativeBridge.setTouchMode(h, normalized));
        }
        if (viewportHandle != 0L) {
            final long tsUs = currentTimestampUs();
            withOptionalSessionHandle(h ->
                    PluggedInNativeBridge.viewportSetMode(viewportHandle, h, normalized, tsUs, vpState));
            applyViewportSnapshot();
        }
    }

    /**
     * Bind an active {@link PluggedInViewerSession} generation to this surface view so all JNI
     * calls run strictly inside the session's active-handle teardown gate.
     */
    void attachSession(PluggedInViewerSession newSession, long generation, Surface initialSurface) {
        detachSession();
        if (newSession == null || generation == 0L) {
            return;
        }
        synchronized (surfaceWaitLock) {
            lastNotifiedSurface = initialSurface;
        }
        session = newSession;
        sessionGeneration = generation;
        lastPackedCursor = 0L;
        lastPackedVideoSize = 0L;
        final int mode = touchMode;
        newSession.withActiveHandleIfGeneration(
                generation,
                h -> PluggedInNativeBridge.setTouchMode(h, mode));

        final Surface activeSurface = getCurrentSurface();
        if (activeSurface != null && activeSurface.isValid() && activeSurface != initialSurface) {
            synchronized (surfaceWaitLock) {
                lastNotifiedSurface = activeSurface;
            }
            newSession.withActiveHandleIfGeneration(
                    generation,
                    h -> PluggedInNativeBridge.updateSurface(h, activeSurface));
        }

        vsyncScheduled.set(false);
        startVsyncWaiterThread(newSession, generation);
    }

    /**
     * Detach the current viewer session without destroying the view's vsync thread or viewport.
     */
    void detachSession() {
        cancelViewportGesture();
        session = null;
        sessionGeneration = 0L;
        vsyncScheduled.set(false);
        synchronized (surfaceWaitLock) {
            lastNotifiedSurface = null;
        }
        Handler vh = vsyncHandler;
        if (vh != null) {
            vh.post(() -> Choreographer.getInstance().removeFrameCallback(vsyncCallback));
        }
        mainHandler.post(() -> {
            lastPackedCursor = 0L;
            lastPackedVideoSize = 0L;
            cursorVisible = false;
            cursorView.hide();
        });
    }

    /**
     * Release the background {@link Choreographer} {@link HandlerThread} and native viewport handle
     * (call from Activity {@code onDestroy}).
     */
    public void release() {
        detachSession();
        stopViewportTick();
        if (viewportHandle != 0L) {
            PluggedInNativeBridge.viewportDestroy(viewportHandle);
            viewportHandle = 0L;
        }
        HandlerThread t = vsyncThread;
        vsyncThread = null;
        vsyncHandler = null;
        if (t != null) {
            t.quitSafely();
        }
    }

    /**
     * Forward a hardware keyboard {@link KeyEvent} to the attached session (returns {@code true}
     * if mapped to a USB HID Usage Page {@code 0x07} keycode).
     */
    public boolean handleKeyEvent(KeyEvent event) {
        PluggedInViewerSession s = session;
        long gen = sessionGeneration;
        if (s != null && gen != 0L && event != null) {
            int action = event.getAction();
            if (action == KeyEvent.ACTION_DOWN || action == KeyEvent.ACTION_UP) {
                final boolean pressed = (action == KeyEvent.ACTION_DOWN);
                final int keyCode = event.getKeyCode();
                return Boolean.TRUE.equals(s.withActiveHandleIfGeneration(
                        gen,
                        h -> PluggedInNativeBridge.sendKey(h, keyCode, pressed, 0L),
                        Boolean.FALSE));
            }
        }
        return false;
    }

    @Override
    public boolean dispatchKeyEvent(KeyEvent event) {
        if (handleKeyEvent(event)) {
            return true;
        }
        return super.dispatchKeyEvent(event);
    }

    @Override
    public void surfaceCreated(SurfaceHolder holder) {
        Surface s = holder.getSurface();
        if (s != null && s.isValid()) {
            try {
                s.setFrameRate(120f, Surface.FRAME_RATE_COMPATIBILITY_DEFAULT);
            } catch (Exception e) {
                Log.w(TAG, "setFrameRate(120) failed: " + e.getMessage());
            }
        }
        boolean shouldNotify = false;
        PluggedInViewerSession activeSession = session;
        long gen = sessionGeneration;
        synchronized (surfaceWaitLock) {
            currentSurface = s;
            surfaceWaitLock.notifyAll();
            if (activeSession != null && gen != 0L && s != lastNotifiedSurface) {
                lastNotifiedSurface = s;
                shouldNotify = true;
            }
        }
        Log.i(TAG, "SurfaceView surfaceCreated (120Hz opt-in)");
        if (shouldNotify) {
            activeSession.withActiveHandleIfGeneration(
                    gen,
                    h -> PluggedInNativeBridge.updateSurface(h, s));
        }
    }

    @Override
    public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {
        Surface s = holder.getSurface();
        if (s != null && s.isValid()) {
            try {
                s.setFrameRate(120f, Surface.FRAME_RATE_COMPATIBILITY_DEFAULT);
            } catch (Exception ignored) {
            }
        }
        boolean shouldNotify = false;
        PluggedInViewerSession activeSession = session;
        long gen = sessionGeneration;
        synchronized (surfaceWaitLock) {
            currentSurface = s;
            surfaceWaitLock.notifyAll();
            // Avoid redundant `AMediaCodec_setOutputSurface` reconfigures when only layout bounds changed.
            if (activeSession != null && gen != 0L && s != lastNotifiedSurface) {
                lastNotifiedSurface = s;
                shouldNotify = true;
            }
        }
        Log.i(TAG, "SurfaceView surfaceChanged " + width + "x" + height + " fmt=" + format);
        if (shouldNotify) {
            activeSession.withActiveHandleIfGeneration(
                    gen,
                    h -> PluggedInNativeBridge.updateSurface(h, s));
        }
    }

    @Override
    public void surfaceDestroyed(SurfaceHolder holder) {
        synchronized (surfaceWaitLock) {
            currentSurface = null;
            lastNotifiedSurface = null;
        }
        Log.i(TAG, "SurfaceView surfaceDestroyed");
        PluggedInViewerSession activeSession = session;
        long gen = sessionGeneration;
        if (activeSession != null && gen != 0L) {
            activeSession.withActiveHandleIfGeneration(
                    gen,
                    h -> PluggedInNativeBridge.updateSurface(h, null));
        }
    }

    private void withOptionalSessionHandle(PluggedInViewerSession.HandleConsumer body) {
        PluggedInViewerSession s = session;
        long gen = sessionGeneration;
        if (s != null && gen != 0L) {
            s.withOptionalActiveHandleIfGeneration(gen, body);
        } else {
            body.accept(0L);
        }
    }

    private static long currentTimestampUs() {
        return SystemClock.uptimeMillis() * 1000L;
    }

    private void pushLayoutToViewport() {
        int containerW = getWidth();
        int containerH = getHeight();
        if (containerW <= 0 || containerH <= 0) {
            return;
        }
        if (viewportHandle != 0L) {
            PluggedInNativeBridge.viewportSetLayout(
                    viewportHandle,
                    PluggedInViewportMath.pxToDp(containerW, density),
                    PluggedInViewportMath.pxToDp(containerH, density),
                    insetTopDp,
                    insetBottomDp,
                    insetLeftDp,
                    insetRightDp,
                    vpState);
            applyViewportSnapshot();
        } else if (videoWidth > 0 && videoHeight > 0) {
            updateSurfaceFitLayoutFallback(videoWidth, videoHeight);
        }
    }

    private void applyViewportSnapshot() {
        float fitWPx = PluggedInViewportMath.dpToPx(vpState[PluggedInViewportMath.IDX_FIT_W], density);
        float fitHPx = PluggedInViewportMath.dpToPx(vpState[PluggedInViewportMath.IDX_FIT_H], density);
        float originXPx = PluggedInViewportMath.dpToPx(vpState[PluggedInViewportMath.IDX_ORIGIN_X], density);
        float originYPx = PluggedInViewportMath.dpToPx(vpState[PluggedInViewportMath.IDX_ORIGIN_Y], density);
        float contentWPx = PluggedInViewportMath.dpToPx(vpState[PluggedInViewportMath.IDX_CONTENT_W], density);
        float contentHPx = PluggedInViewportMath.dpToPx(vpState[PluggedInViewportMath.IDX_CONTENT_H], density);
        float zoom = Math.max(1f, vpState[PluggedInViewportMath.IDX_ZOOM]);
        int flags = PluggedInViewportMath.unpackFlags(vpState);

        if (fitWPx >= 1f && fitHPx >= 1f) {
            int targetFitW = Math.max(1, Math.round(fitWPx));
            int targetFitH = Math.max(1, Math.round(fitHPx));
            FrameLayout.LayoutParams lp = (FrameLayout.LayoutParams) surfaceView.getLayoutParams();
            // Resize LayoutParams ONLY when base aspect-fit size changes (rotation / aspect change),
            // NEVER during pinch/pan zoom!
            if (lp.width != targetFitW || lp.height != targetFitH
                    || lp.gravity != (Gravity.TOP | Gravity.START)) {
                lp.width = targetFitW;
                lp.height = targetFitH;
                lp.gravity = Gravity.TOP | Gravity.START;
                surfaceView.setLayoutParams(lp);
            }

            float scaleX = contentWPx / (float) targetFitW;
            float scaleY = contentHPx / (float) targetFitH;
            surfaceView.setPivotX(0f);
            surfaceView.setPivotY(0f);
            surfaceView.setScaleX(scaleX);
            surfaceView.setScaleY(scaleY);
            surfaceView.setTranslationX(originXPx);
            surfaceView.setTranslationY(originYPx);

            appliedOriginXPx = originXPx;
            appliedOriginYPx = originYPx;
            appliedContentWPx = contentWPx;
            appliedContentHPx = contentHPx;
            appliedZoom = zoom;
        }

        if ((flags & PluggedInNativeBridge.VIEWPORT_FLAG_HAPTIC) != 0) {
            performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
        }

        boolean needsTick = (flags & PluggedInNativeBridge.VIEWPORT_FLAG_NEEDS_TICK) != 0;
        if (needsTick) {
            scheduleViewportTickIfNeeded();
        } else {
            stopViewportTick();
        }

        refreshCursorOverlay(flags);

        boolean zoomed = (flags & PluggedInNativeBridge.VIEWPORT_FLAG_ZOOMED) != 0;
        boolean pinching = (flags & PluggedInNativeBridge.VIEWPORT_FLAG_PINCH_ACTIVE) != 0;
        if (viewportListener != null
                && (Math.abs(zoom - lastNotifiedZoom) > 0.005f
                        || zoomed != lastNotifiedZoomed
                        || pinching != lastNotifiedPinching)) {
            lastNotifiedZoom = zoom;
            lastNotifiedZoomed = zoomed;
            lastNotifiedPinching = pinching;
            viewportListener.onViewportChanged(zoom, zoomed, pinching);
        }
    }

    private void scheduleViewportTickIfNeeded() {
        if (!viewportTickScheduled && isAttachedToWindow()) {
            viewportTickScheduled = true;
            Choreographer.getInstance().postFrameCallback(viewportTickCallback);
        }
    }

    private void stopViewportTick() {
        if (viewportTickScheduled) {
            viewportTickScheduled = false;
            Choreographer.getInstance().removeFrameCallback(viewportTickCallback);
        }
    }

    private void applyRemoteCursorUpdate(long packed) {
        cursorVisible = ((packed >>> 40) & 1L) != 0L;
        if (cursorVisible) {
            int xQ16 = (int) (packed & 0xFFFFL);
            int yQ16 = (int) ((packed >>> 16) & 0xFFFFL);
            remoteCursorShape = (int) ((packed >>> 32) & 0xFFL);
            remoteCursorNormX = xQ16 / 65535.0f;
            remoteCursorNormY = yQ16 / 65535.0f;
            if (viewportHandle != 0L) {
                PluggedInNativeBridge.viewportSyncCursor(
                        viewportHandle, remoteCursorNormX, remoteCursorNormY, vpState);
            }
        }
        refreshCursorOverlay(PluggedInViewportMath.unpackFlags(vpState));
    }

    private void refreshCursorOverlay(int flags) {
        if (!cursorVisible) {
            cursorView.hide();
            return;
        }
        float left = appliedContentWPx > 0f ? appliedOriginXPx : surfaceView.getX();
        float top = appliedContentHPx > 0f ? appliedOriginYPx : surfaceView.getY();
        float w = appliedContentWPx > 0f ? appliedContentWPx : surfaceView.getWidth();
        float h = appliedContentHPx > 0f ? appliedContentHPx : surfaceView.getHeight();
        boolean usePredicted = (flags & PluggedInNativeBridge.VIEWPORT_FLAG_PREDICTED_CURSOR) != 0;
        float nx = usePredicted ? vpState[PluggedInViewportMath.IDX_CURSOR_NORM_X] : remoteCursorNormX;
        float ny = usePredicted ? vpState[PluggedInViewportMath.IDX_CURSOR_NORM_Y] : remoteCursorNormY;
        cursorView.updatePosition(nx, ny, remoteCursorShape, left, top, w, h, getWidth(), getHeight());
    }

    private synchronized void ensureVsyncThread() {
        if (vsyncThread != null && vsyncThread.isAlive()) {
            return;
        }
        vsyncThread = new HandlerThread("plugged-in-choreo", Process.THREAD_PRIORITY_DISPLAY);
        vsyncThread.start();
        vsyncHandler = new Handler(vsyncThread.getLooper());
    }

    private void startVsyncWaiterThread(
            final PluggedInViewerSession targetSession,
            final long generation) {
        ensureVsyncThread();
        final Handler vh = vsyncHandler;
        Thread waiter = new Thread(() -> {
            while (session == targetSession
                    && sessionGeneration == generation
                    && targetSession.waitPendingVsync(generation)) {
                if (vsyncScheduled.compareAndSet(false, true)) {
                    vh.post(() -> {
                        if (session == targetSession && sessionGeneration == generation) {
                            Choreographer.getInstance().postFrameCallback(vsyncCallback);
                        } else {
                            vsyncScheduled.set(false);
                        }
                    });
                }
            }
        }, "plugged-in-vsync-waiter");
        waiter.setDaemon(true);
        waiter.start();
    }

    private void updateSurfaceFitLayoutFallback(int videoW, int videoH) {
        int containerW = getWidth();
        int containerH = getHeight();
        if (containerW <= 0 || containerH <= 0 || videoW <= 0 || videoH <= 0) {
            return;
        }
        double containerAspect = (double) containerW / (double) containerH;
        double videoAspect = (double) videoW / (double) videoH;
        int fitW;
        int fitH;
        if (videoAspect > containerAspect) {
            fitW = containerW;
            fitH = Math.max(1, (int) Math.round(containerW / videoAspect));
        } else {
            fitH = containerH;
            fitW = Math.max(1, (int) Math.round(containerH * videoAspect));
        }
        FrameLayout.LayoutParams lp = (FrameLayout.LayoutParams) surfaceView.getLayoutParams();
        if (lp.width != fitW || lp.height != fitH || lp.gravity != (Gravity.TOP | Gravity.START)) {
            lp.width = fitW;
            lp.height = fitH;
            lp.gravity = Gravity.TOP | Gravity.START;
            surfaceView.setLayoutParams(lp);
        }
        float ox = (containerW - fitW) * 0.5f;
        float oy = (containerH - fitH) * 0.5f;
        surfaceView.setTranslationX(ox);
        surfaceView.setTranslationY(oy);
        surfaceView.setScaleX(1f);
        surfaceView.setScaleY(1f);
        appliedOriginXPx = ox;
        appliedOriginYPx = oy;
        appliedContentWPx = fitW;
        appliedContentHPx = fitH;
    }

    private boolean mapContainerPointToNorm(float xPx, float yPx) {
        float left = appliedContentWPx > 0f ? appliedOriginXPx : surfaceView.getX();
        float top = appliedContentHPx > 0f ? appliedOriginYPx : surfaceView.getY();
        float w = appliedContentWPx > 0f ? appliedContentWPx : surfaceView.getWidth();
        float h = appliedContentHPx > 0f ? appliedContentHPx : surfaceView.getHeight();
        return PluggedInViewportMath.inverseMapPixelToNorm(xPx, yPx, left, top, w, h, normScratch);
    }

    private boolean handleGenericMotion(View view, MotionEvent event) {
        PluggedInViewerSession s = session;
        long gen = sessionGeneration;
        if (s == null || gen == 0L || !PluggedInNativeBridge.isLoaded()) {
            return false;
        }
        final int action = event.getActionMasked();
        if (action == MotionEvent.ACTION_HOVER_MOVE || action == MotionEvent.ACTION_HOVER_ENTER) {
            return Boolean.TRUE.equals(s.withActiveHandleIfGeneration(gen, h -> {
                int history = event.getHistorySize();
                for (int k = 0; k < history; k++) {
                    if (mapContainerPointToNorm(event.getHistoricalX(0, k), event.getHistoricalY(0, k))) {
                        PluggedInNativeBridge.sendPointerMove(
                                h, normScratch[0], normScratch[1], event.getHistoricalEventTime(k) * 1000L);
                    }
                }
                if (mapContainerPointToNorm(event.getX(), event.getY())) {
                    PluggedInNativeBridge.sendPointerMove(
                            h, normScratch[0], normScratch[1], event.getEventTime() * 1000L);
                }
                return Boolean.TRUE;
            }, Boolean.FALSE));
        }
        if (action == MotionEvent.ACTION_SCROLL) {
            final float vScroll = event.getAxisValue(MotionEvent.AXIS_VSCROLL) * 48f;
            final float hScroll = event.getAxisValue(MotionEvent.AXIS_HSCROLL) * 48f;
            return Boolean.TRUE.equals(s.withActiveHandleIfGeneration(gen, h -> {
                PluggedInNativeBridge.sendScroll(
                        h, hScroll, vScroll, PluggedInNativeBridge.SCROLL_PHASE_CHANGED,
                        event.getEventTime() * 1000L);
                return Boolean.TRUE;
            }, Boolean.FALSE));
        }
        if (action == MotionEvent.ACTION_BUTTON_PRESS || action == MotionEvent.ACTION_BUTTON_RELEASE) {
            final boolean pressed = (action == MotionEvent.ACTION_BUTTON_PRESS);
            final int btn = event.getActionButton();
            final int wireBtn = (btn == MotionEvent.BUTTON_SECONDARY) ? 1
                    : (btn == MotionEvent.BUTTON_TERTIARY) ? 2 : 0;
            return Boolean.TRUE.equals(s.withActiveHandleIfGeneration(gen, h -> {
                if (mapContainerPointToNorm(event.getX(), event.getY())) {
                    PluggedInNativeBridge.sendPointerMove(
                            h, normScratch[0], normScratch[1], event.getEventTime() * 1000L);
                }
                PluggedInNativeBridge.sendMouseButton(h, wireBtn, pressed, event.getEventTime() * 1000L);
                return Boolean.TRUE;
            }, Boolean.FALSE));
        }
        return false;
    }

    private boolean handleContainerTouch(View view, MotionEvent event) {
        view.requestUnbufferedDispatch(event);
        if (!PluggedInNativeBridge.isLoaded()) {
            return true;
        }

        // Physical mouse drag/press arrives via both ACTION_BUTTON_PRESS (generic motion) and
        // onTouch (TOOL_TYPE_MOUSE). Forward pointer movement only here so clicks are never doubled,
        // and release held inputs cleanly on ACTION_CANCEL.
        if (event.getPointerCount() > 0 && event.getToolType(0) == MotionEvent.TOOL_TYPE_MOUSE) {
            PluggedInViewerSession s = session;
            long gen = sessionGeneration;
            int mouseAction = event.getActionMasked();
            if (s != null && gen != 0L) {
                if (mouseAction == MotionEvent.ACTION_MOVE) {
                    s.withActiveHandleIfGeneration(gen, h -> {
                        if (mapContainerPointToNorm(event.getX(), event.getY())) {
                            PluggedInNativeBridge.sendPointerMove(
                                    h, normScratch[0], normScratch[1], event.getEventTime() * 1000L);
                        }
                    });
                } else if (mouseAction == MotionEvent.ACTION_CANCEL) {
                    s.withActiveHandleIfGeneration(gen, PluggedInNativeBridge::releaseAll);
                }
            }
            return true;
        }

        if (viewportHandle == 0L) {
            return true;
        }

        final int action = event.getActionMasked();
        if (action == MotionEvent.ACTION_CANCEL) {
            touchIds[0] = 0;
            touchXs[0] = 0f;
            touchYs[0] = 0f;
            touchPhases[0] = MotionEvent.ACTION_CANCEL;
            final long tsUs = event.getEventTime() * 1000L;
            withOptionalSessionHandle(h -> PluggedInNativeBridge.viewportTouchFrame(
                    viewportHandle, h, touchIds, touchXs, touchYs, touchPhases, 1, tsUs, vpState));
            applyViewportSnapshot();
            return true;
        }

        final int pointerCount = Math.min(event.getPointerCount(), MAX_TOUCH_FINGERS);
        if (pointerCount <= 0) {
            return true;
        }

        if (action == MotionEvent.ACTION_MOVE) {
            final int historySize = event.getHistorySize();
            for (int hist = 0; hist < historySize; hist++) {
                for (int i = 0; i < pointerCount; i++) {
                    touchIds[i] = event.getPointerId(i) & 0xFFFF;
                    touchXs[i] = PluggedInViewportMath.pxToDp(event.getHistoricalX(i, hist), density);
                    touchYs[i] = PluggedInViewportMath.pxToDp(event.getHistoricalY(i, hist), density);
                    touchPhases[i] = MotionEvent.ACTION_MOVE;
                }
                final long histTsUs = event.getHistoricalEventTime(hist) * 1000L;
                withOptionalSessionHandle(h -> PluggedInNativeBridge.viewportTouchFrame(
                        viewportHandle, h, touchIds, touchXs, touchYs, touchPhases,
                        pointerCount, histTsUs, vpState));
            }
            for (int i = 0; i < pointerCount; i++) {
                touchIds[i] = event.getPointerId(i) & 0xFFFF;
                touchXs[i] = PluggedInViewportMath.pxToDp(event.getX(i), density);
                touchYs[i] = PluggedInViewportMath.pxToDp(event.getY(i), density);
                touchPhases[i] = MotionEvent.ACTION_MOVE;
            }
            final long tsUs = event.getEventTime() * 1000L;
            withOptionalSessionHandle(h -> PluggedInNativeBridge.viewportTouchFrame(
                    viewportHandle, h, touchIds, touchXs, touchYs, touchPhases,
                    pointerCount, tsUs, vpState));
            applyViewportSnapshot();
            return true;
        }

        final int actionIndex = event.getActionIndex();
        for (int i = 0; i < pointerCount; i++) {
            touchIds[i] = event.getPointerId(i) & 0xFFFF;
            touchXs[i] = PluggedInViewportMath.pxToDp(event.getX(i), density);
            touchYs[i] = PluggedInViewportMath.pxToDp(event.getY(i), density);
            touchPhases[i] = (i == actionIndex) ? action : MotionEvent.ACTION_MOVE;
        }
        final long tsUs = event.getEventTime() * 1000L;
        withOptionalSessionHandle(h -> PluggedInNativeBridge.viewportTouchFrame(
                viewportHandle, h, touchIds, touchXs, touchYs, touchPhases,
                pointerCount, tsUs, vpState));
        applyViewportSnapshot();
        return true;
    }
}
