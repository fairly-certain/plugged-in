package dev.pluggedin.surface;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.view.Choreographer;
import android.view.MotionEvent;
import android.view.View;

import org.json.JSONObject;

/**
 * Lightweight, toggleable WAN HUD overlay for a {@link PluggedInViewerSession}:
 * <ul>
 *   <li>carrier tier label and the <b>"Relayed · Low-Bandwidth"</b> pill while the link is
 *       relayed over HTTPS/TCP ({@code CappedRecovery}: {@code <= 1.5 Mbps}, {@code <= 30 fps});</li>
 *   <li>10 Hz stacked latency waterfall (wire RTT / decode / present-to-vsync), last ~10 s;</li>
 *   <li>tap targets: cycle stress preset, run/stop stress, export the flight-recorder bundle.</li>
 * </ul>
 *
 * Polls the native HUD JSON at 10 Hz via {@link Choreographer} only while attached and visible.
 */
public final class PluggedInHudOverlayView extends View {
    /** Receives the exported {@code SCHEMA.md} flight-recorder bundle JSON. */
    public interface ExportListener {
        void onFlightRecorderBundle(String json);
    }

    private static final int HISTORY = 100;
    private static final long POLL_INTERVAL_NS = 100_000_000L;
    private static final String[] PRESETS = {
        PluggedInNativeBridge.STRESS_PATH_ROAM,
        PluggedInNativeBridge.STRESS_NETEM_LOSS_2PCT,
        PluggedInNativeBridge.STRESS_ABR_KEYFRAME_SWEEP,
    };

    private final Paint textPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint pillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint bgPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint barPaint = new Paint();
    private final RectF rect = new RectF();
    private final float dp;

    private final int[] wireUs = new int[HISTORY];
    private final int[] decodeUs = new int[HISTORY];
    private final int[] presentUs = new int[HISTORY];
    private final boolean[] relayed = new boolean[HISTORY];
    private int count = 0;
    private int head = 0;
    private long lastSampleTs = -1L;

    private PluggedInViewerSession session;
    private ExportListener exportListener;
    private String tierLabel = "Unavailable";
    private String pillLabel = null;
    private boolean stressArmed = false;
    private String stressStage = "idle";
    private int presetIndex = 0;
    private boolean expanded = true;
    private long lastPollNs = 0L;

    private final Choreographer.FrameCallback frameCallback = new Choreographer.FrameCallback() {
        @Override
        public void doFrame(long frameTimeNanos) {
            if (!isAttachedToWindow() || getVisibility() != VISIBLE) {
                return;
            }
            if (frameTimeNanos - lastPollNs >= POLL_INTERVAL_NS) {
                lastPollNs = frameTimeNanos;
                poll();
            }
            Choreographer.getInstance().postFrameCallback(this);
        }
    };

    public PluggedInHudOverlayView(Context context) {
        super(context);
        this.dp = context.getResources().getDisplayMetrics().density;
        textPaint.setColor(Color.WHITE);
        textPaint.setTextSize(11f * dp);
        pillPaint.setColor(Color.argb(220, 230, 120, 20));
        bgPaint.setColor(Color.argb(150, 0, 0, 0));
        setContentDescription("Plugged-In network HUD");
    }

    public void setSession(PluggedInViewerSession session) {
        this.session = session;
    }

    public void setExportListener(ExportListener listener) {
        this.exportListener = listener;
    }

    public void setExpanded(boolean expanded) {
        this.expanded = expanded;
        invalidate();
    }

    @Override
    protected void onAttachedToWindow() {
        super.onAttachedToWindow();
        Choreographer.getInstance().postFrameCallback(frameCallback);
    }

    @Override
    protected void onDetachedFromWindow() {
        Choreographer.getInstance().removeFrameCallback(frameCallback);
        super.onDetachedFromWindow();
    }

    private static String tierLabelFor(int code) {
        switch (code & 0x7F) {
            case PluggedInNativeBridge.CARRIER_DIRECT_LAN: return "Direct LAN";
            case PluggedInNativeBridge.CARRIER_TAILSCALE_DIRECT: return "Tailscale Direct";
            case PluggedInNativeBridge.CARRIER_TAILSCALE_RELAY: return "Tailscale Relay";
            case PluggedInNativeBridge.CARRIER_IROH_DIRECT: return "Iroh Direct";
            case PluggedInNativeBridge.CARRIER_IROH_RELAY: return "Iroh Relay";
            case PluggedInNativeBridge.CARRIER_IDLE: return "Idle";
            default: return "Unavailable";
        }
    }

    private void poll() {
        PluggedInViewerSession s = session;
        if (s == null) {
            return;
        }
        try {
            JSONObject hud = new JSONObject(s.getWanHudJson());
            tierLabel = tierLabelFor(hud.optInt("carrier_tier_code", PluggedInNativeBridge.CARRIER_UNAVAILABLE));
            pillLabel = hud.optBoolean("is_relayed_low_bandwidth", false)
                    ? hud.optString("pill_label", "Relayed · Low-Bandwidth")
                    : null;
            JSONObject stress = hud.optJSONObject("stress");
            stressArmed = stress != null && stress.optBoolean("armed", false);
            stressStage = stress != null ? stress.optString("stage", "idle") : "idle";
            JSONObject wf = hud.optJSONObject("waterfall");
            if (wf != null) {
                long ts = wf.optLong("ts_us", -1L);
                if (ts != lastSampleTs) {
                    lastSampleTs = ts;
                    wireUs[head] = wf.optInt("wire_rtt_us", 0);
                    decodeUs[head] = wf.optInt("decode_us", 0);
                    presentUs[head] = wf.optInt("present_to_vsync_us", 0);
                    relayed[head] = wf.optBoolean("relayed_low_bandwidth", false);
                    head = (head + 1) % HISTORY;
                    count = Math.min(count + 1, HISTORY);
                }
            }
        } catch (Exception ignored) {
            // Malformed / empty HUD JSON (session stopping): keep the last frame.
        }
        invalidate();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        float pad = 6f * dp;
        float lineH = 15f * dp;
        float width = getWidth();
        float height = expanded ? 64f * dp + 3 * lineH + 3 * pad : lineH + 2 * pad;
        rect.set(0, 0, width, height);
        canvas.drawRoundRect(rect, 10f * dp, 10f * dp, bgPaint);

        float y = pad + 11f * dp;
        canvas.drawText(tierLabel, pad, y, textPaint);
        if (pillLabel != null) {
            float x = pad + textPaint.measureText(tierLabel) + 8f * dp;
            float w = textPaint.measureText(pillLabel) + 12f * dp;
            rect.set(x, y - 11f * dp, x + w, y + 3f * dp);
            canvas.drawRoundRect(rect, 7f * dp, 7f * dp, pillPaint);
            canvas.drawText(pillLabel, x + 6f * dp, y, textPaint);
        }
        if (!expanded) {
            return;
        }

        float chartTop = pad + lineH + pad;
        float chartH = 64f * dp;
        float maxUs = 16_667f;
        for (int i = 0; i < count; i++) {
            int idx = (head - count + i + HISTORY) % HISTORY;
            maxUs = Math.max(maxUs, wireUs[idx] + decodeUs[idx] + presentUs[idx]);
        }
        float barW = Math.max((width - 2 * pad) / HISTORY, 1f);
        for (int i = 0; i < count; i++) {
            int idx = (head - count + i + HISTORY) % HISTORY;
            float x = pad + i * barW;
            float base = chartTop + chartH;
            int alpha = relayed[idx] ? 140 : 255;
            base = drawSeg(canvas, x, base, barW, wireUs[idx], maxUs, chartH, Color.argb(alpha, 70, 130, 255));
            base = drawSeg(canvas, x, base, barW, decodeUs[idx], maxUs, chartH, Color.argb(alpha, 70, 200, 110));
            drawSeg(canvas, x, base, barW, presentUs[idx], maxUs, chartH, Color.argb(alpha, 170, 90, 220));
        }

        float controlsY = chartTop + chartH + pad + 11f * dp;
        String stage = stressArmed ? "stress: " + stressStage : "stress: off";
        canvas.drawText(stage, pad, controlsY, textPaint);
        float third = (width - 2 * pad) / 3f;
        float rowY = controlsY + lineH;
        canvas.drawText("[" + PRESETS[presetIndex] + "]", pad, rowY, textPaint);
        canvas.drawText(stressArmed ? "[Stop]" : "[Run]", pad + third, rowY, textPaint);
        canvas.drawText("[Export]", pad + 2 * third, rowY, textPaint);
    }

    private float drawSeg(Canvas c, float x, float base, float w, int us, float maxUs, float h, int color) {
        if (us <= 0) {
            return base;
        }
        float segH = (us / maxUs) * h;
        barPaint.setColor(color);
        c.drawRect(x, base - segH, x + Math.max(w - 1f, 1f), base, barPaint);
        return base - segH;
    }

    @Override
    public boolean onTouchEvent(MotionEvent event) {
        if (event.getActionMasked() != MotionEvent.ACTION_UP) {
            return true;
        }
        float pad = 6f * dp;
        float lineH = 15f * dp;
        if (event.getY() < pad + lineH + pad) {
            setExpanded(!expanded);
            return true;
        }
        if (!expanded || session == null) {
            return true;
        }
        float rowTop = pad + lineH + pad + 64f * dp + pad + lineH;
        if (event.getY() < rowTop - 4f * dp) {
            return true;
        }
        float third = (getWidth() - 2 * pad) / 3f;
        if (event.getX() < pad + third) {
            presetIndex = (presetIndex + 1) % PRESETS.length;
        } else if (event.getX() < pad + 2 * third) {
            if (stressArmed) {
                session.stopStress();
            } else {
                session.startStress(PRESETS[presetIndex]);
            }
        } else if (exportListener != null) {
            exportListener.onFlightRecorderBundle(session.exportFlightRecorderBundleJson());
        }
        poll();
        return true;
    }
}
