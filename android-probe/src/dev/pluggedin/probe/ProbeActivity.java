package dev.pluggedin.probe;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.PowerManager;
import android.os.Process;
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
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.widget.TextView;

import org.json.JSONObject;

import java.util.concurrent.atomic.AtomicBoolean;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/**
 * Minimal thin Android probe activity hosting a full-screen zero-copy {@link SurfaceView},
 * translucent monospace HUD overlay, unbuffered touch forwarding, Choreographer Vsync
 * feedback, and headless ADB intent launch parameters (legacy unpinned + Seat v2 pinned)
 * for automated agentic benchmarks.
 */
public final class ProbeActivity extends Activity implements SurfaceHolder.Callback {
    private static final String TAG = "PluggedInProbe";
    private static final long HUD_INTERVAL_MS = 250L;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final Object surfaceWaitLock = new Object();

    private HandlerThread vsyncThread;
    private Handler vsyncHandler;
    private FrameLayout rootLayout;
    private SurfaceView surfaceView;
    private CursorOverlayView cursorView;
    private TextView hudView;
    private TextView modeButton;
    private volatile Surface currentSurface;
    private Surface lastNotifiedSurface;
    private int lastVideoWidth = 1920;
    private int lastVideoHeight = 1080;
    private long lastPackedCursor = 0L;
    private boolean trackpadMode = false;
    private final AtomicBoolean vsyncScheduled = new AtomicBoolean(false);

    private volatile long nativeHandle = 0L;
    private int listenPort = 24940;
    private String dialHost = "";
    private boolean wifiLockEnabled = true;
    private String traceOut = "";
    private String flightOut = "";
    private int durationSecs = 0;
    private boolean pinnedBench = false;
    private String rendezvousAddr = "";
    private String grantJsonExtra = "";
    private String grantFileExtra = "";
    private long hudTickCount = 0L;

    private Socket benchSocket;
    private BufferedWriter benchWriter;
    private volatile boolean benchStopping = false;

    private final Choreographer.FrameCallback vsyncCallback = new Choreographer.FrameCallback() {
        @Override
        public void doFrame(long frameTimeNanos) {
            vsyncScheduled.set(false);
            long h = nativeHandle;
            if (h != 0L && NativeBridge.isLoaded()) {
                NativeBridge.nativeNotifyVsync(h, 0, frameTimeNanos);
                long packed = NativeBridge.nativeGetPackedCursor(h);
                if (packed != lastPackedCursor) {
                    lastPackedCursor = packed;
                    final long cursorBits = packed;
                    mainHandler.post(() -> applyCursorOverlay(cursorBits));
                }
            }
        }
    };

    private void applyCursorOverlay(long packed) {
        if (cursorView == null || surfaceView == null) {
            return;
        }
        cursorView.updateFromPacked(
                packed,
                surfaceView.getX(),
                surfaceView.getY(),
                surfaceView.getWidth(),
                surfaceView.getHeight());
    }

    private void ensureVsyncThread() {
        if (vsyncThread != null && vsyncThread.isAlive()) {
            return;
        }
        vsyncThread = new HandlerThread("plugged-in-choreo", Process.THREAD_PRIORITY_DISPLAY);
        vsyncThread.start();
        vsyncHandler = new Handler(vsyncThread.getLooper());
    }

    private void startVsyncWaiterThread(final long handle) {
        ensureVsyncThread();
        final Handler vh = vsyncHandler;
        Thread waiter = new Thread(() -> {
            while (nativeHandle == handle && NativeBridge.nativeWaitPendingVsync(handle)) {
                if (vsyncScheduled.compareAndSet(false, true)) {
                    vh.post(() -> {
                        if (nativeHandle == handle) {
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

    @Override
    public void onAttachedToWindow() {
        super.onAttachedToWindow();
        optIntoMaxDisplayRefreshRate();
    }

    private void optIntoMaxDisplayRefreshRate() {
        Display display = getDisplay();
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
        WindowManager.LayoutParams lp = getWindow().getAttributes();
        if (lp.preferredDisplayModeId != best.getModeId()) {
            lp.preferredDisplayModeId = best.getModeId();
            getWindow().setAttributes(lp);
            Log.i(TAG, "opted into display mode id=" + best.getModeId()
                    + " " + best.getPhysicalWidth() + "x" + best.getPhysicalHeight()
                    + " @" + best.getRefreshRate() + "Hz (was mode=" + active.getModeId()
                    + " @" + active.getRefreshRate() + "Hz)");
        }
    }

    private void updateSurfaceAspectFit(int videoW, int videoH) {
        if (rootLayout == null || surfaceView == null || videoW <= 0 || videoH <= 0) {
            return;
        }
        int containerW = rootLayout.getWidth();
        int containerH = rootLayout.getHeight();
        if (containerW <= 0 || containerH <= 0) {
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

    private final Runnable hudPoller = new Runnable() {
        @Override
        public void run() {
            refreshHud();
            mainHandler.postDelayed(this, HUD_INTERVAL_MS);
        }
    };

    private final Runnable autoStopper = new Runnable() {
        @Override
        public void run() {
            finalizeBenchmarkSession();
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setShowWhenLocked(true);
        setTurnScreenOn(true);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        optIntoMaxDisplayRefreshRate();

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.BLACK);
        rootLayout = root;

        surfaceView = new SurfaceView(this);
        surfaceView.getHolder().addCallback(this);
        surfaceView.setOnTouchListener(this::handleSurfaceTouch);
        surfaceView.setOnGenericMotionListener(this::handleGenericMotion);
        root.addView(surfaceView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
                Gravity.CENTER));

        cursorView = new CursorOverlayView(this);
        int cursorPx = cursorView.getCursorSizePx();
        root.addView(cursorView, new FrameLayout.LayoutParams(cursorPx, cursorPx));

        root.addOnLayoutChangeListener((v, l, t, r, b, ol, ot, or_, ob) -> {
            if (lastVideoWidth > 0 && lastVideoHeight > 0) {
                updateSurfaceAspectFit(lastVideoWidth, lastVideoHeight);
            }
        });

        hudView = new TextView(this);
        hudView.setTypeface(Typeface.MONOSPACE);
        hudView.setTextSize(11f);
        hudView.setTextColor(Color.rgb(0, 255, 136));
        hudView.setBackgroundColor(Color.argb(168, 0, 0, 0));
        int pad = (int) (10 * getResources().getDisplayMetrics().density);
        hudView.setPadding(pad, pad, pad, pad);
        hudView.setText("Plugged-In Probe initializing...");
        FrameLayout.LayoutParams hudLp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.TOP | Gravity.START);
        hudLp.setMargins(pad, pad, pad, pad);
        root.addView(hudView, hudLp);

        modeButton = new TextView(this);
        modeButton.setTypeface(Typeface.MONOSPACE);
        modeButton.setTextSize(11f);
        modeButton.setTextColor(Color.WHITE);
        modeButton.setBackgroundColor(Color.argb(180, 20, 24, 30));
        modeButton.setPadding(pad, pad / 2, pad, pad / 2);
        modeButton.setText("MODE: DIRECT");
        modeButton.setOnClickListener(v -> toggleTouchMode());
        FrameLayout.LayoutParams modeLp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.TOP | Gravity.END);
        modeLp.setMargins(pad, pad, pad, pad);
        root.addView(modeButton, modeLp);

        setContentView(root);
        applyLaunchIntent(getIntent());
        startProbeSession();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        stopProbeSession();
        applyLaunchIntent(intent);
        startProbeSession();
    }

    @Override
    protected void onDestroy() {
        stopProbeSession();
        if (vsyncThread != null) {
            vsyncThread.quitSafely();
            vsyncThread = null;
            vsyncHandler = null;
        }
        super.onDestroy();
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
        synchronized (surfaceWaitLock) {
            currentSurface = s;
            surfaceWaitLock.notifyAll();
        }
        Log.i(TAG, "SurfaceView surfaceCreated (120Hz opt-in)");
        long h = nativeHandle;
        if (h != 0L && NativeBridge.isLoaded() && s != lastNotifiedSurface) {
            lastNotifiedSurface = s;
            NativeBridge.nativeUpdateSurface(h, s);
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
        synchronized (surfaceWaitLock) {
            currentSurface = s;
            surfaceWaitLock.notifyAll();
        }
        Log.i(TAG, "SurfaceView surfaceChanged " + width + "x" + height + " fmt=" + format);
        long h = nativeHandle;
        // Avoid redundant `AMediaCodec_setOutputSurface` reconfigures when only layout bounds changed.
        if (h != 0L && NativeBridge.isLoaded() && s != lastNotifiedSurface) {
            lastNotifiedSurface = s;
            NativeBridge.nativeUpdateSurface(h, s);
        }
    }

    @Override
    public void surfaceDestroyed(SurfaceHolder holder) {
        synchronized (surfaceWaitLock) {
            currentSurface = null;
            lastNotifiedSurface = null;
        }
        Log.i(TAG, "SurfaceView surfaceDestroyed");
        long h = nativeHandle;
        if (h != 0L && NativeBridge.isLoaded()) {
            NativeBridge.nativeUpdateSurface(h, null);
        }
    }

    private void toggleTouchMode() {
        trackpadMode = !trackpadMode;
        if (modeButton != null) {
            modeButton.setText(trackpadMode ? "MODE: TRACKPAD" : "MODE: DIRECT");
            modeButton.setTextColor(trackpadMode ? Color.CYAN : Color.WHITE);
        }
        long h = nativeHandle;
        if (h != 0L && NativeBridge.isLoaded()) {
            NativeBridge.nativeSetTouchMode(
                    h,
                    trackpadMode ? NativeBridge.TOUCH_MODE_TRACKPAD : NativeBridge.TOUCH_MODE_DIRECT);
        }
    }

    @Override
    public boolean dispatchKeyEvent(KeyEvent event) {
        long h = nativeHandle;
        if (h != 0L && NativeBridge.isLoaded()) {
            int action = event.getAction();
            if (action == KeyEvent.ACTION_DOWN || action == KeyEvent.ACTION_UP) {
                boolean pressed = (action == KeyEvent.ACTION_DOWN);
                if (NativeBridge.nativeSendKey(h, event.getKeyCode(), pressed, 0L)) {
                    return true;
                }
            }
        }
        return super.dispatchKeyEvent(event);
    }

    private boolean handleGenericMotion(View view, MotionEvent event) {
        long h = nativeHandle;
        if (h == 0L || !NativeBridge.isLoaded()) {
            return false;
        }
        int w = view.getWidth();
        int hPx = view.getHeight();
        if (w <= 0 || hPx <= 0) {
            return false;
        }
        int action = event.getActionMasked();
        if (action == MotionEvent.ACTION_HOVER_MOVE || action == MotionEvent.ACTION_HOVER_ENTER) {
            int history = event.getHistorySize();
            for (int k = 0; k < history; k++) {
                float hx = event.getHistoricalX(0, k) / (float) w;
                float hy = event.getHistoricalY(0, k) / (float) hPx;
                NativeBridge.nativeSendPointerMove(h, hx, hy, 0L);
            }
            NativeBridge.nativeSendPointerMove(h, event.getX() / (float) w, event.getY() / (float) hPx, 0L);
            return true;
        }
        if (action == MotionEvent.ACTION_SCROLL) {
            float vScroll = event.getAxisValue(MotionEvent.AXIS_VSCROLL) * 48f;
            float hScroll = event.getAxisValue(MotionEvent.AXIS_HSCROLL) * 48f;
            NativeBridge.nativeSendScroll(h, hScroll, vScroll, NativeBridge.SCROLL_PHASE_CHANGED, 0L);
            return true;
        }
        if (action == MotionEvent.ACTION_BUTTON_PRESS || action == MotionEvent.ACTION_BUTTON_RELEASE) {
            boolean pressed = (action == MotionEvent.ACTION_BUTTON_PRESS);
            int btn = event.getActionButton();
            int wireBtn = (btn == MotionEvent.BUTTON_SECONDARY) ? 1
                    : (btn == MotionEvent.BUTTON_TERTIARY) ? 2 : 0;
            NativeBridge.nativeSendMouseButton(h, wireBtn, pressed, 0L);
            return true;
        }
        return false;
    }

    private boolean handleSurfaceTouch(View view, MotionEvent event) {
        view.requestUnbufferedDispatch(event);
        long h = nativeHandle;
        if (h == 0L || !NativeBridge.isLoaded()) {
            return true;
        }
        int w = view.getWidth();
        int hPx = view.getHeight();
        if (w <= 0 || hPx <= 0) {
            return true;
        }
        int action = event.getActionMasked();
        if (action == MotionEvent.ACTION_MOVE) {
            int pointerCount = event.getPointerCount();
            int historySize = event.getHistorySize();
            for (int hist = 0; hist < historySize; hist++) {
                for (int i = 0; i < pointerCount; i++) {
                    int pid = event.getPointerId(i) & 0xFFFF;
                    float normX = event.getHistoricalX(i, hist) / (float) w;
                    float normY = event.getHistoricalY(i, hist) / (float) hPx;
                    NativeBridge.nativeSendTouch(h, action | (pid << 8), normX, normY, 0L);
                }
            }
            for (int i = 0; i < pointerCount; i++) {
                int pid = event.getPointerId(i) & 0xFFFF;
                float normX = event.getX(i) / (float) w;
                float normY = event.getY(i) / (float) hPx;
                NativeBridge.nativeSendTouch(h, action | (pid << 8), normX, normY, 0L);
            }
        } else if (action == MotionEvent.ACTION_CANCEL) {
            NativeBridge.nativeSendTouch(h, action, 0f, 0f, 0L);
        } else {
            int idx = event.getActionIndex();
            int pid = event.getPointerId(idx) & 0xFFFF;
            float normX = event.getX(idx) / (float) w;
            float normY = event.getY(idx) / (float) hPx;
            NativeBridge.nativeSendTouch(h, action | (pid << 8), normX, normY, 0L);
        }
        return true;
    }

    private File resolveWritableFile(String raw, String defaultName) {
        File extDir = getExternalFilesDir(null);
        if (extDir == null) {
            extDir = getFilesDir();
        }
        if (raw == null || raw.trim().isEmpty()) {
            return new File(extDir, defaultName);
        }
        String trimmed = raw.trim();
        if (trimmed.startsWith("/")) {
            return new File(trimmed);
        }
        return new File(extDir, trimmed);
    }

    private static void writeTextFile(File file, String content) {
        try {
            File parent = file.getParentFile();
            if (parent != null && !parent.exists()) {
                parent.mkdirs();
            }
            try (FileOutputStream fos = new FileOutputStream(file)) {
                fos.write(content.getBytes(StandardCharsets.UTF_8));
                fos.flush();
            }
        } catch (Exception e) {
            Log.w(TAG, "failed to write " + file.getAbsolutePath() + ": " + e.getMessage());
        }
    }

    private static String readTextFile(File file) {
        try (FileInputStream fis = new FileInputStream(file);
             BufferedReader br = new BufferedReader(new InputStreamReader(fis, StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line);
            }
            return sb.toString().trim();
        } catch (Exception e) {
            return "";
        }
    }

    private void applyLaunchIntent(Intent intent) {
        if (intent == null) {
            return;
        }
        listenPort = intent.getIntExtra("listen_port", 24940);
        String dial = intent.getStringExtra("dial_host");
        dialHost = dial != null ? dial.trim() : "";
        wifiLockEnabled = intent.getBooleanExtra("wifi_lock", true);
        String trace = intent.getStringExtra("trace_out");
        traceOut = trace != null ? trace.trim() : "";
        String flight = intent.getStringExtra("flight_out");
        flightOut = flight != null ? flight.trim() : "";
        durationSecs = intent.getIntExtra("duration_s", 0);
        pinnedBench = intent.getBooleanExtra("pinned_bench", false);
        String rdv = intent.getStringExtra("rendezvous");
        rendezvousAddr = rdv != null ? rdv.trim() : "";
        String gj = intent.getStringExtra("grant_json");
        grantJsonExtra = gj != null ? gj.trim() : "";
        String gf = intent.getStringExtra("grant_file");
        grantFileExtra = gf != null ? gf.trim() : "";

        Log.i(TAG, "launch config: pinned_bench=" + pinnedBench
                + " rendezvous='" + rendezvousAddr + "'"
                + " listen_port=" + listenPort
                + " dial_host='" + dialHost + "'"
                + " wifi_lock=" + wifiLockEnabled
                + " trace_out='" + traceOut + "'"
                + " flight_out='" + flightOut + "'"
                + " duration_s=" + durationSecs);
    }

    private void startProbeSession() {
        benchStopping = false;
        Intent svc = new Intent(this, ProbeForegroundService.class);
        svc.putExtra(ProbeForegroundService.EXTRA_WIFI_LOCK, wifiLockEnabled);
        startForegroundService(svc);

        if (!NativeBridge.isLoaded()) {
            hudView.setText("NATIVE LOAD ERROR:\n" + NativeBridge.getLoadError());
            return;
        }

        if (pinnedBench) {
            startPinnedBenchSession();
            return;
        }

        if (currentSurface == null && surfaceView != null) {
            Surface s = surfaceView.getHolder().getSurface();
            if (s != null && s.isValid()) {
                currentSurface = s;
            }
        }

        nativeHandle = NativeBridge.nativeStartViewer(
                currentSurface,
                listenPort,
                dialHost,
                traceOut,
                flightOut);
        hudTickCount = 0L;

        Log.i(TAG, "nativeStartViewer returned handle=0x" + Long.toHexString(nativeHandle));

        Choreographer.getInstance().removeFrameCallback(vsyncCallback);
        vsyncScheduled.set(false);
        if (nativeHandle != 0L) {
            startVsyncWaiterThread(nativeHandle);
        }

        mainHandler.removeCallbacks(hudPoller);
        mainHandler.post(hudPoller);

        mainHandler.removeCallbacks(autoStopper);
        if (durationSecs > 0) {
            mainHandler.postDelayed(autoStopper, durationSecs * 1000L);
        }
    }

    private Surface waitForSurface(long timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        synchronized (surfaceWaitLock) {
            while (currentSurface == null) {
                if (surfaceView != null) {
                    Surface s = surfaceView.getHolder().getSurface();
                    if (s != null && s.isValid()) {
                        currentSurface = s;
                        break;
                    }
                }
                long rem = deadline - System.currentTimeMillis();
                if (rem <= 0) {
                    break;
                }
                try {
                    surfaceWaitLock.wait(Math.min(rem, 100L));
                } catch (InterruptedException ignored) {
                    break;
                }
            }
            return currentSurface;
        }
    }

    private void startPinnedBenchSession() {
        final File traceFile = resolveWritableFile(traceOut, "viewer.trace.jsonl");
        final String resolvedTrace = traceFile.getAbsolutePath();
        final String resolvedFlight = flightOut.isEmpty()
                ? ""
                : resolveWritableFile(flightOut, "viewer.flight.jsonl").getAbsolutePath();
        final File readyFile = resolveWritableFile("", "pinned_ready.json");
        final File finalStatsFile = resolveWritableFile("", "final_stats.json");
        if (traceFile.exists()) {
            traceFile.delete();
        }
        if (finalStatsFile.exists()) {
            finalStatsFile.delete();
        }
        if (readyFile.exists()) {
            readyFile.delete();
        }

        Thread t = new Thread(() -> {
            Surface surf = waitForSurface(3000L);
            Log.i(TAG, "pinned bench surface ready=" + (surf != null && surf.isValid()));

            long prepared = NativeBridge.nativePreparePinnedViewer();
            if (prepared == 0L) {
                Log.e(TAG, "nativePreparePinnedViewer failed");
                mainHandler.post(() -> hudView.setText("ERROR: nativePreparePinnedViewer failed"));
                return;
            }
            String readyJson = NativeBridge.nativeGetPreparedReadyJson(prepared);
            writeTextFile(readyFile, readyJson + "\n");
            Log.i(TAG, "PINNED_READY " + readyJson);

            String grantJson = grantJsonExtra;
            Socket sock = null;
            BufferedWriter writer = null;

            if (grantJson.isEmpty() && !rendezvousAddr.isEmpty()) {
                int colon = rendezvousAddr.lastIndexOf(':');
                if (colon > 0) {
                    String host = rendezvousAddr.substring(0, colon);
                    int port = Integer.parseInt(rendezvousAddr.substring(colon + 1));
                    for (int attempt = 0; attempt < 25; attempt++) {
                        try {
                            Socket s = new Socket();
                            s.connect(new InetSocketAddress(host, port), 3000);
                            s.setSoTimeout(20000);
                            sock = s;
                            break;
                        } catch (Exception e) {
                            try {
                                Thread.sleep(150);
                            } catch (InterruptedException ignored) {
                                break;
                            }
                        }
                    }
                    if (sock != null) {
                        try {
                            writer = new BufferedWriter(new OutputStreamWriter(
                                    sock.getOutputStream(), StandardCharsets.UTF_8));
                            BufferedReader reader = new BufferedReader(new InputStreamReader(
                                    sock.getInputStream(), StandardCharsets.UTF_8));
                            writer.write("PINNED_READY " + readyJson + "\n");
                            writer.flush();
                            String line = reader.readLine();
                            if (line != null) {
                                grantJson = line.trim();
                            }
                        } catch (Exception e) {
                            Log.e(TAG, "rendezvous exchange failed: " + e.getMessage());
                        }
                    }
                }
            } else if (grantJson.isEmpty() && !grantFileExtra.isEmpty()) {
                File gf = resolveWritableFile(grantFileExtra, "grant.json");
                long deadline = System.currentTimeMillis() + 20000L;
                while (System.currentTimeMillis() < deadline) {
                    if (gf.exists() && gf.length() > 10) {
                        grantJson = readTextFile(gf);
                        if (!grantJson.isEmpty()) {
                            break;
                        }
                    }
                    try {
                        Thread.sleep(100);
                    } catch (InterruptedException ignored) {
                        break;
                    }
                }
            }

            if (grantJson == null || grantJson.isEmpty()) {
                NativeBridge.nativeCancelPreparedPinnedViewer(prepared);
                closeQuietly(sock);
                Log.e(TAG, "pinned bench timed out waiting for grant");
                mainHandler.post(() -> hudView.setText("ERROR: timed out waiting for grant"));
                return;
            }

            long h = NativeBridge.nativeStartPinnedViewer(
                    prepared,
                    surf,
                    grantJson,
                    resolvedTrace,
                    resolvedFlight);
            lastNotifiedSurface = surf;
            nativeHandle = h;
            benchSocket = sock;
            benchWriter = writer;
            hudTickCount = 0L;
            Log.i(TAG, "nativeStartPinnedViewer returned handle=0x" + Long.toHexString(h));

            mainHandler.post(() -> {
                Choreographer.getInstance().removeFrameCallback(vsyncCallback);
                vsyncScheduled.set(false);
                if (nativeHandle != 0L) {
                    startVsyncWaiterThread(nativeHandle);
                }
                mainHandler.removeCallbacks(hudPoller);
                mainHandler.post(hudPoller);
                mainHandler.removeCallbacks(autoStopper);
                if (durationSecs > 0) {
                    mainHandler.postDelayed(autoStopper, durationSecs * 1000L);
                }
            });
        }, "plugged-in-pinned-bench");
        t.start();
    }

    private void finalizeBenchmarkSession() {
        if (benchStopping) {
            return;
        }
        benchStopping = true;
        Log.i(TAG, "duration_s=" + durationSecs + " elapsed; finalizing probe session");

        final Socket sock = benchSocket;
        final BufferedWriter writer = benchWriter;
        benchSocket = null;
        benchWriter = null;

        Thread finisher = new Thread(() -> {
            String finalStats = "{\"status\":\"stopped\"}";
            long h = nativeHandle;
            if (h != 0L && NativeBridge.isLoaded()) {
                finalStats = NativeBridge.nativeGetStatsJson(h);
                Log.i(TAG, "FINAL_STATS " + finalStats);
                if (flightOut != null && !flightOut.isEmpty()) {
                    NativeBridge.nativeDumpFlightRecorder(
                            h,
                            resolveWritableFile(flightOut, "viewer.flight.jsonl").getAbsolutePath(),
                            "duration_complete");
                }
            }
            // Stop viewer + join decode thread + emit SessionMeta + flush viewer.trace.jsonl!
            stopProbeSession();

            writeTextFile(resolveWritableFile("", "final_stats.json"), finalStats + "\n");
            if (writer != null) {
                try {
                    writer.write("DONE " + finalStats + "\n");
                    writer.flush();
                } catch (Exception e) {
                    Log.w(TAG, "failed sending DONE over rendezvous: " + e.getMessage());
                }
            }
            closeQuietly(sock);
        }, "plugged-in-bench-finish");
        finisher.start();
    }

    private static void closeQuietly(Socket sock) {
        if (sock != null) {
            try {
                sock.close();
            } catch (Exception ignored) {
            }
        }
    }

    private void stopProbeSession() {
        if (vsyncHandler != null) {
            vsyncHandler.post(() -> Choreographer.getInstance().removeFrameCallback(vsyncCallback));
        }
        vsyncScheduled.set(false);
        mainHandler.post(() -> {
            mainHandler.removeCallbacks(hudPoller);
            mainHandler.removeCallbacks(autoStopper);
        });
        long h = nativeHandle;
        nativeHandle = 0L;
        lastNotifiedSurface = null;
        if (h != 0L && NativeBridge.isLoaded()) {
            NativeBridge.nativeStopViewer(h);
        }
        closeQuietly(benchSocket);
        benchSocket = null;
        benchWriter = null;
        stopService(new Intent(this, ProbeForegroundService.class));
    }

    private void refreshHud() {
        long h = nativeHandle;
        if (h == 0L || !NativeBridge.isLoaded()) {
            return;
        }
        String json = NativeBridge.nativeGetStatsJson(h);
        String thermal = thermalStatusLabel();
        boolean lockHeld = ProbeForegroundService.isWifiLockHeld();
        String wifiInfo = ProbeForegroundService.getWifiSummary();

        try {
            JSONObject obj = new JSONObject(json);
            String status = obj.optString("status", "unknown");
            double fps = obj.optDouble("fps", 0.0);
            double mbps = obj.optDouble("bitrate_mbps", 0.0);
            double decMs = obj.optDouble("decode_ms", 0.0);
            double rttMs = obj.optDouble("rtt_ms", 0.0);
            long frames = obj.optLong("frames_rendered", 0L);
            boolean zc = obj.optBoolean("zero_copy", false);
            String backend = obj.optString("backend", "mediacodec-hevc");
            int w = obj.optInt("width", 0);
            int hPx = obj.optInt("height", 0);
            if (w > 0 && hPx > 0 && (w != lastVideoWidth || hPx != lastVideoHeight)) {
                lastVideoWidth = w;
                lastVideoHeight = hPx;
                updateSurfaceAspectFit(w, hPx);
            }
            String notice = obj.optString("notice", "");
            boolean isPinned = obj.optBoolean("pinned", false);

            StringBuilder sb = new StringBuilder(256);
            sb.append("PLUGGED-IN ANDROID PROBE [").append(status.toUpperCase())
                    .append(isPinned ? " PINNED" : "").append("]\n");
            sb.append(String.format(
                    "FPS: %.1f | DEC: %.2fms | RTT: %.2fms | %.2f Mbps\n",
                    fps, decMs, rttMs, mbps));
            sb.append("RES: ").append(w).append("x").append(hPx)
                    .append(" | FRAMES: ").append(frames)
                    .append(" | ZC: ").append(zc ? "YES" : "NO").append('\n');
            sb.append("DEC: ").append(backend).append('\n');
            sb.append("WIFI_LOCK: ").append(lockHeld ? "LOW_LATENCY" : "OFF")
                    .append(" | ").append(wifiInfo).append('\n');
            sb.append("THERMAL: ").append(thermal)
                    .append(" | PORT: ").append(listenPort);
            if (!dialHost.isEmpty()) {
                sb.append(" -> ").append(dialHost);
            }
            if (!notice.isEmpty() && !"null".equals(notice)) {
                sb.append("\nNOTE: ").append(notice);
            }
            hudView.setText(sb.toString());
        } catch (Exception e) {
            hudView.setText("HUD parse error: " + e.getMessage() + "\n" + json);
        }

        hudTickCount++;
        if (hudTickCount == 1 || hudTickCount % 8 == 0) {
            Log.i(TAG, "STATS thermal=" + thermal + " wifi_lock=" + lockHeld + " " + json);
        }
    }

    private String thermalStatusLabel() {
        PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
        if (pm == null) {
            return "UNKNOWN";
        }
        switch (pm.getCurrentThermalStatus()) {
            case PowerManager.THERMAL_STATUS_NONE:
                return "NONE";
            case PowerManager.THERMAL_STATUS_LIGHT:
                return "LIGHT";
            case PowerManager.THERMAL_STATUS_MODERATE:
                return "MODERATE";
            case PowerManager.THERMAL_STATUS_SEVERE:
                return "SEVERE";
            case PowerManager.THERMAL_STATUS_CRITICAL:
                return "CRITICAL";
            case PowerManager.THERMAL_STATUS_EMERGENCY:
                return "EMERGENCY";
            case PowerManager.THERMAL_STATUS_SHUTDOWN:
                return "SHUTDOWN";
            default:
                return "CODE_" + pm.getCurrentThermalStatus();
        }
    }
}
