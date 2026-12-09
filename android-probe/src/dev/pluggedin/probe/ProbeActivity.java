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
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.Surface;
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.widget.TextView;

import dev.pluggedin.surface.PluggedInNativeBridge;
import dev.pluggedin.surface.PluggedInSurfaceView;
import dev.pluggedin.surface.PluggedInViewerSession;

import org.json.JSONObject;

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
 * Thin Android probe consumer activity embedding {@link PluggedInSurfaceView} and
 * {@link PluggedInViewerSession} from {@code dev.pluggedin.surface}, plus a monospace HUD overlay
 * and headless ADB intent launch parameters (legacy unpinned + Seat v2 pinned) for automated
 * physical-device benchmarks.
 */
public final class ProbeActivity extends Activity {
    private static final String TAG = "PluggedInProbe";
    private static final long HUD_INTERVAL_MS = 250L;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final PluggedInViewerSession session = new PluggedInViewerSession();

    private PluggedInSurfaceView surfaceView;
    private TextView hudView;
    private TextView modeButton;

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

    private final Runnable hudPoller = new Runnable() {
        @Override
        public void run() {
            refreshHud();
            mainHandler.postDelayed(this, HUD_INTERVAL_MS);
        }
    };

    private final Runnable autoStopper = this::finalizeBenchmarkSession;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setShowWhenLocked(true);
        setTurnScreenOn(true);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        PluggedInSurfaceView.applyPreferredHighRefreshRate(getWindow());

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.BLACK);

        surfaceView = new PluggedInSurfaceView(this);
        session.attachSurfaceView(surfaceView);
        root.addView(surfaceView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT));

        int pad = (int) (10 * getResources().getDisplayMetrics().density);

        hudView = new TextView(this);
        hudView.setTypeface(Typeface.MONOSPACE);
        hudView.setTextSize(11f);
        hudView.setTextColor(Color.rgb(0, 255, 136));
        hudView.setBackgroundColor(Color.argb(168, 0, 0, 0));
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
    public void onAttachedToWindow() {
        super.onAttachedToWindow();
        PluggedInSurfaceView.applyPreferredHighRefreshRate(getWindow());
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
    protected void onPause() {
        super.onPause();
        session.releaseAllInputs();
    }

    @Override
    protected void onDestroy() {
        stopProbeSession();
        session.close();
        super.onDestroy();
    }

    @Override
    public boolean dispatchKeyEvent(KeyEvent event) {
        if (surfaceView != null && surfaceView.handleKeyEvent(event)) {
            return true;
        }
        return super.dispatchKeyEvent(event);
    }

    private void toggleTouchMode() {
        boolean nextTrackpad = !session.isTrackpadMode();
        session.setTouchMode(nextTrackpad
                ? PluggedInNativeBridge.TOUCH_MODE_TRACKPAD
                : PluggedInNativeBridge.TOUCH_MODE_DIRECT);
        if (modeButton != null) {
            modeButton.setText(nextTrackpad ? "MODE: TRACKPAD" : "MODE: DIRECT");
            modeButton.setTextColor(nextTrackpad ? Color.CYAN : Color.WHITE);
        }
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

        if (!PluggedInNativeBridge.isLoaded()) {
            hudView.setText("NATIVE LOAD ERROR:\n" + PluggedInNativeBridge.getLoadError());
            return;
        }

        if (pinnedBench) {
            startPinnedBenchSession();
            return;
        }

        session.startUnpinnedViewer(listenPort, dialHost, traceOut, flightOut);
        hudTickCount = 0L;

        mainHandler.removeCallbacks(hudPoller);
        mainHandler.post(hudPoller);

        mainHandler.removeCallbacks(autoStopper);
        if (durationSecs > 0) {
            mainHandler.postDelayed(autoStopper, durationSecs * 1000L);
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
            Surface surf = surfaceView.waitForSurface(3000L);
            Log.i(TAG, "pinned bench surface ready=" + (surf != null && surf.isValid()));

            PluggedInViewerSession.PreparedPinnedSession prepared = session.preparePinnedViewer();
            if (prepared == null) {
                Log.e(TAG, "preparePinnedViewer failed");
                mainHandler.post(() -> hudView.setText("ERROR: preparePinnedViewer failed"));
                return;
            }
            String readyJson = prepared.getReadyJson();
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
                prepared.cancel();
                closeQuietly(sock);
                Log.e(TAG, "pinned bench timed out waiting for grant");
                mainHandler.post(() -> hudView.setText("ERROR: timed out waiting for grant"));
                return;
            }

            boolean started = session.startPinnedViewer(
                    prepared,
                    grantJson,
                    resolvedTrace,
                    resolvedFlight);
            benchSocket = sock;
            benchWriter = writer;
            hudTickCount = 0L;
            Log.i(TAG, "startPinnedViewer started=" + started);

            mainHandler.post(() -> {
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
            if (session.isRunning()) {
                finalStats = session.getStatsJson();
                Log.i(TAG, "FINAL_STATS " + finalStats);
                if (flightOut != null && !flightOut.isEmpty()) {
                    session.dumpFlightRecorder(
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
        mainHandler.post(() -> {
            mainHandler.removeCallbacks(hudPoller);
            mainHandler.removeCallbacks(autoStopper);
        });
        session.stop();
        closeQuietly(benchSocket);
        benchSocket = null;
        benchWriter = null;
        stopService(new Intent(this, ProbeForegroundService.class));
    }

    private void refreshHud() {
        if (!session.isRunning()) {
            return;
        }
        String json = session.getStatsJson();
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
            if (w > 0 && hPx > 0) {
                surfaceView.setVideoSize(w, hPx);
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
