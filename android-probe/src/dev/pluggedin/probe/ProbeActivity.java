package dev.pluggedin.probe;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.util.Log;
import android.view.Choreographer;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.Surface;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.widget.TextView;

import org.json.JSONObject;

/**
 * Minimal thin Android probe activity hosting a full-screen zero-copy {@link SurfaceView},
 * translucent monospace HUD overlay, unbuffered touch forwarding, Choreographer Vsync
 * feedback, and headless ADB intent launch parameters for automated agentic benchmarks.
 */
public final class ProbeActivity extends Activity implements SurfaceHolder.Callback {
    private static final String TAG = "PluggedInProbe";
    private static final long HUD_INTERVAL_MS = 250L;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());

    private SurfaceView surfaceView;
    private TextView hudView;
    private Surface currentSurface;

    private long nativeHandle = 0L;
    private int listenPort = 24940;
    private String dialHost = "";
    private boolean wifiLockEnabled = true;
    private String traceOut = "";
    private String flightOut = "";
    private int durationSecs = 0;
    private long hudTickCount = 0L;

    private final Choreographer.FrameCallback vsyncCallback = new Choreographer.FrameCallback() {
        @Override
        public void doFrame(long frameTimeNanos) {
            if (nativeHandle != 0L && NativeBridge.isLoaded()) {
                NativeBridge.nativeNotifyVsync(nativeHandle, 0, frameTimeNanos);
                Choreographer.getInstance().postFrameCallback(this);
            }
        }
    };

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
            Log.i(TAG, "duration_s=" + durationSecs + " elapsed; finalizing probe session");
            if (nativeHandle != 0L) {
                String finalStats = NativeBridge.nativeGetStatsJson(nativeHandle);
                Log.i(TAG, "FINAL_STATS " + finalStats);
                if (flightOut != null && !flightOut.isEmpty()) {
                    NativeBridge.nativeDumpFlightRecorder(nativeHandle, flightOut, "duration_complete");
                }
            }
            stopProbeSession();
            finish();
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.BLACK);

        surfaceView = new SurfaceView(this);
        surfaceView.getHolder().addCallback(this);
        surfaceView.setOnTouchListener(this::handleSurfaceTouch);
        root.addView(surfaceView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT));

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
        super.onDestroy();
    }

    @Override
    public void surfaceCreated(SurfaceHolder holder) {
        currentSurface = holder.getSurface();
        Log.i(TAG, "SurfaceView surfaceCreated");
        if (nativeHandle != 0L && NativeBridge.isLoaded()) {
            NativeBridge.nativeUpdateSurface(nativeHandle, currentSurface);
        }
    }

    @Override
    public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {
        currentSurface = holder.getSurface();
        Log.i(TAG, "SurfaceView surfaceChanged " + width + "x" + height + " fmt=" + format);
        if (nativeHandle != 0L && NativeBridge.isLoaded()) {
            NativeBridge.nativeUpdateSurface(nativeHandle, currentSurface);
        }
    }

    @Override
    public void surfaceDestroyed(SurfaceHolder holder) {
        currentSurface = null;
        Log.i(TAG, "SurfaceView surfaceDestroyed");
        if (nativeHandle != 0L && NativeBridge.isLoaded()) {
            NativeBridge.nativeUpdateSurface(nativeHandle, null);
        }
    }

    private boolean handleSurfaceTouch(View view, MotionEvent event) {
        view.requestUnbufferedDispatch(event);
        if (nativeHandle == 0L || !NativeBridge.isLoaded()) {
            return true;
        }
        int w = view.getWidth();
        int h = view.getHeight();
        if (w <= 0 || h <= 0) {
            return true;
        }
        int action = event.getActionMasked();
        if (action == MotionEvent.ACTION_MOVE) {
            int pointerCount = event.getPointerCount();
            for (int i = 0; i < pointerCount; i++) {
                int pid = event.getPointerId(i) & 0xFFFF;
                float normX = event.getX(i) / (float) w;
                float normY = event.getY(i) / (float) h;
                NativeBridge.nativeSendTouch(nativeHandle, action | (pid << 8), normX, normY, 0L);
            }
        } else if (action == MotionEvent.ACTION_CANCEL) {
            NativeBridge.nativeSendTouch(nativeHandle, action, 0f, 0f, 0L);
        } else {
            int idx = event.getActionIndex();
            int pid = event.getPointerId(idx) & 0xFFFF;
            float normX = event.getX(idx) / (float) w;
            float normY = event.getY(idx) / (float) h;
            NativeBridge.nativeSendTouch(nativeHandle, action | (pid << 8), normX, normY, 0L);
        }
        return true;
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

        Log.i(TAG, "launch config: listen_port=" + listenPort
                + " dial_host='" + dialHost + "'"
                + " wifi_lock=" + wifiLockEnabled
                + " trace_out='" + traceOut + "'"
                + " flight_out='" + flightOut + "'"
                + " duration_s=" + durationSecs);
    }

    private void startProbeSession() {
        Intent svc = new Intent(this, ProbeForegroundService.class);
        svc.putExtra(ProbeForegroundService.EXTRA_WIFI_LOCK, wifiLockEnabled);
        startForegroundService(svc);

        if (!NativeBridge.isLoaded()) {
            hudView.setText("NATIVE LOAD ERROR:\n" + NativeBridge.getLoadError());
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
        if (nativeHandle != 0L) {
            Choreographer.getInstance().postFrameCallback(vsyncCallback);
        }

        mainHandler.removeCallbacks(hudPoller);
        mainHandler.post(hudPoller);

        mainHandler.removeCallbacks(autoStopper);
        if (durationSecs > 0) {
            mainHandler.postDelayed(autoStopper, durationSecs * 1000L);
        }
    }

    private void stopProbeSession() {
        Choreographer.getInstance().removeFrameCallback(vsyncCallback);
        mainHandler.removeCallbacks(hudPoller);
        mainHandler.removeCallbacks(autoStopper);
        if (nativeHandle != 0L && NativeBridge.isLoaded()) {
            long h = nativeHandle;
            nativeHandle = 0L;
            NativeBridge.nativeStopViewer(h);
        }
        stopService(new Intent(this, ProbeForegroundService.class));
    }

    private void refreshHud() {
        if (nativeHandle == 0L || !NativeBridge.isLoaded()) {
            return;
        }
        String json = NativeBridge.nativeGetStatsJson(nativeHandle);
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
            int h = obj.optInt("height", 0);
            String notice = obj.optString("notice", "");

            StringBuilder sb = new StringBuilder(256);
            sb.append("PLUGGED-IN ANDROID PROBE [").append(status.toUpperCase()).append("]\n");
            sb.append(String.format(
                    "FPS: %.1f | DEC: %.2fms | RTT: %.2fms | %.2f Mbps\n",
                    fps, decMs, rttMs, mbps));
            sb.append("RES: ").append(w).append("x").append(h)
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
