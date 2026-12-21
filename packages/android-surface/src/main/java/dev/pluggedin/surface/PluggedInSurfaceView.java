package dev.pluggedin.surface;

import android.app.Activity;
import android.content.Context;
import android.content.ContextWrapper;
import android.graphics.Color;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.Process;
import android.util.AttributeSet;
import android.util.Log;
import android.view.Choreographer;
import android.view.Display;
import android.view.Gravity;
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
 *   <li>Aspect-fit 16:9/dynamic zero-copy {@link SurfaceView} layout with redundant
 *       {@code surfaceChanged} guard (no unnecessary {@code AMediaCodec_setOutputSurface} churn),</li>
 *   <li>Automatic 120 Hz {@link Surface#setFrameRate(float, int)} + {@code preferredDisplayModeId}
 *       helper ({@link #applyPreferredHighRefreshRate(Window)}),</li>
 *   <li>Dedicated on-demand {@link Choreographer} {@link HandlerThread} reporting true display
 *       vsync timestamps back to {@code plugged-in-session},</li>
 *   <li>Hardware-accelerated {@link PluggedInCursorOverlayView} driven lock-free at 120 Hz,</li>
 *   <li>Unbuffered multi-touch + historical {@link MotionEvent} batching, Direct/Trackpad modes,
 *       mouse/stylus hover &amp; scroll, and hardware {@link KeyEvent} forwarding.</li>
 * </ul>
 */
public final class PluggedInSurfaceView extends FrameLayout implements SurfaceHolder.Callback {
    private static final String TAG = "PluggedInSurface";

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final Object surfaceWaitLock = new Object();
    private final AtomicBoolean vsyncScheduled = new AtomicBoolean(false);

    private final SurfaceView surfaceView;
    private final PluggedInCursorOverlayView cursorView;

    private HandlerThread vsyncThread;
    private Handler vsyncHandler;

    private volatile Surface currentSurface;
    private Surface lastNotifiedSurface;
    private volatile PluggedInViewerSession session;
    private volatile long sessionGeneration = 0L;
    private int videoWidth = 1920;
    private int videoHeight = 1080;
    private long lastPackedCursor = 0L;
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
                    long packed = PluggedInNativeBridge.getCursorPacked(h);
                    if (packed != lastPackedCursor) {
                        lastPackedCursor = packed;
                        final long cursorBits = packed;
                        mainHandler.post(() -> applyCursorOverlay(cursorBits));
                    }
                });
            }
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
        setBackgroundColor(Color.BLACK);
        setFocusable(true);
        setFocusableInTouchMode(true);

        surfaceView = new SurfaceView(context);
        surfaceView.getHolder().addCallback(this);
        surfaceView.setOnTouchListener(this::handleSurfaceTouch);
        surfaceView.setOnGenericMotionListener(this::handleGenericMotion);
        addView(surfaceView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
                Gravity.CENTER));

        cursorView = new PluggedInCursorOverlayView(context);
        int cursorPx = cursorView.getCursorSizePx();
        addView(cursorView, new FrameLayout.LayoutParams(cursorPx, cursorPx));

        addOnLayoutChangeListener((v, l, t, r, b, ol, ot, or_, ob) -> {
            if (videoWidth > 0 && videoHeight > 0) {
                updateSurfaceAspectFit(videoWidth, videoHeight);
            }
        });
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
    }

    /**
     * Update the target aspect-fit video dimensions (safe to call from any thread).
     */
    public void setVideoSize(int width, int height) {
        if (width <= 0 || height <= 0) {
            return;
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            if (width != videoWidth || height != videoHeight) {
                videoWidth = width;
                videoHeight = height;
                updateSurfaceAspectFit(width, height);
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
     * Detach the current viewer session without destroying the view's vsync thread.
     */
    void detachSession() {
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
            cursorView.hide();
        });
    }

    /**
     * Release the background {@link Choreographer} {@link HandlerThread} (call from Activity
     * {@code onDestroy}).
     */
    public void release() {
        detachSession();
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

    private void applyCursorOverlay(long packed) {
        cursorView.updateFromPacked(
                packed,
                surfaceView.getX(),
                surfaceView.getY(),
                surfaceView.getWidth(),
                surfaceView.getHeight());
    }

    private void updateSurfaceAspectFit(int videoW, int videoH) {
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
        if (lp.width != fitW || lp.height != fitH || lp.gravity != Gravity.CENTER) {
            lp.width = fitW;
            lp.height = fitH;
            lp.gravity = Gravity.CENTER;
            surfaceView.setLayoutParams(lp);
        }
    }

    private boolean handleGenericMotion(View view, MotionEvent event) {
        PluggedInViewerSession s = session;
        long gen = sessionGeneration;
        if (s == null || gen == 0L || !PluggedInNativeBridge.isLoaded()) {
            return false;
        }
        final int w = view.getWidth();
        final int hPx = view.getHeight();
        if (w <= 0 || hPx <= 0) {
            return false;
        }
        final int action = event.getActionMasked();
        if (action == MotionEvent.ACTION_HOVER_MOVE || action == MotionEvent.ACTION_HOVER_ENTER) {
            return Boolean.TRUE.equals(s.withActiveHandleIfGeneration(gen, h -> {
                int history = event.getHistorySize();
                for (int k = 0; k < history; k++) {
                    float hx = event.getHistoricalX(0, k) / (float) w;
                    float hy = event.getHistoricalY(0, k) / (float) hPx;
                    PluggedInNativeBridge.sendPointerMove(h, hx, hy, 0L);
                }
                PluggedInNativeBridge.sendPointerMove(h, event.getX() / (float) w, event.getY() / (float) hPx, 0L);
                return Boolean.TRUE;
            }, Boolean.FALSE));
        }
        if (action == MotionEvent.ACTION_SCROLL) {
            final float vScroll = event.getAxisValue(MotionEvent.AXIS_VSCROLL) * 48f;
            final float hScroll = event.getAxisValue(MotionEvent.AXIS_HSCROLL) * 48f;
            return Boolean.TRUE.equals(s.withActiveHandleIfGeneration(gen, h -> {
                PluggedInNativeBridge.sendScroll(h, hScroll, vScroll, PluggedInNativeBridge.SCROLL_PHASE_CHANGED, 0L);
                return Boolean.TRUE;
            }, Boolean.FALSE));
        }
        if (action == MotionEvent.ACTION_BUTTON_PRESS || action == MotionEvent.ACTION_BUTTON_RELEASE) {
            final boolean pressed = (action == MotionEvent.ACTION_BUTTON_PRESS);
            final int btn = event.getActionButton();
            final int wireBtn = (btn == MotionEvent.BUTTON_SECONDARY) ? 1
                    : (btn == MotionEvent.BUTTON_TERTIARY) ? 2 : 0;
            return Boolean.TRUE.equals(s.withActiveHandleIfGeneration(gen, h -> {
                PluggedInNativeBridge.sendMouseButton(h, wireBtn, pressed, 0L);
                return Boolean.TRUE;
            }, Boolean.FALSE));
        }
        return false;
    }

    private boolean handleSurfaceTouch(View view, MotionEvent event) {
        view.requestUnbufferedDispatch(event);
        PluggedInViewerSession s = session;
        long gen = sessionGeneration;
        if (s == null || gen == 0L || !PluggedInNativeBridge.isLoaded()) {
            return true;
        }
        final int w = view.getWidth();
        final int hPx = view.getHeight();
        if (w <= 0 || hPx <= 0) {
            return true;
        }
        final int action = event.getActionMasked();
        s.withActiveHandleIfGeneration(gen, h -> {
            if (action == MotionEvent.ACTION_MOVE) {
                int pointerCount = event.getPointerCount();
                int historySize = event.getHistorySize();
                for (int hist = 0; hist < historySize; hist++) {
                    for (int i = 0; i < pointerCount; i++) {
                        int pid = event.getPointerId(i) & 0xFFFF;
                        float normX = event.getHistoricalX(i, hist) / (float) w;
                        float normY = event.getHistoricalY(i, hist) / (float) hPx;
                        PluggedInNativeBridge.sendTouch(h, action | (pid << 8), normX, normY, 0L);
                    }
                }
                for (int i = 0; i < pointerCount; i++) {
                    int pid = event.getPointerId(i) & 0xFFFF;
                    float normX = event.getX(i) / (float) w;
                    float normY = event.getY(i) / (float) hPx;
                    PluggedInNativeBridge.sendTouch(h, action | (pid << 8), normX, normY, 0L);
                }
            } else if (action == MotionEvent.ACTION_CANCEL) {
                PluggedInNativeBridge.sendTouch(h, action, 0f, 0f, 0L);
            } else {
                int idx = event.getActionIndex();
                int pid = event.getPointerId(idx) & 0xFFFF;
                float normX = event.getX(idx) / (float) w;
                float normY = event.getY(idx) / (float) hPx;
                PluggedInNativeBridge.sendTouch(h, action | (pid << 8), normX, normY, 0L);
            }
        });
        return true;
    }
}
