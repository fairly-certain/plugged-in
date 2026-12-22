package dev.pluggedin.surface;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.view.View;

/**
 * Hardware-accelerated separated 120 Hz {@code PICR} cursor overlay view.
 *
 * Positioned purely via RenderThread {@link #setTranslationX} / {@link #setTranslationY} so
 * cursor motion never triggers a layout pass or CPU bitmap redraw.
 */
public final class PluggedInCursorOverlayView extends View {
    private static final int SHAPE_IBEAM = 2;
    private static final int SHAPE_CROSSHAIR = 6;

    private final Paint fillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint strokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path arrowPath = new Path();
    private final float dp;

    private int shapeKind = 1;

    public PluggedInCursorOverlayView(Context context) {
        super(context);
        this.dp = context.getResources().getDisplayMetrics().density;
        // Keep cursor overlay strictly physical left-to-right regardless of app RTL settings.
        setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        setLayerType(View.LAYER_TYPE_HARDWARE, null);
        setClickable(false);
        setFocusable(false);
        setVisibility(View.GONE);

        fillPaint.setStyle(Paint.Style.FILL);
        fillPaint.setColor(Color.WHITE);

        strokePaint.setStyle(Paint.Style.STROKE);
        strokePaint.setColor(Color.BLACK);
        strokePaint.setStrokeWidth(1.6f * dp);
        strokePaint.setStrokeJoin(Paint.Join.ROUND);
        strokePaint.setStrokeCap(Paint.Cap.ROUND);

        buildArrowPath();
    }

    private void buildArrowPath() {
        arrowPath.reset();
        float ox = 2f * dp;
        float oy = 2f * dp;
        arrowPath.moveTo(ox, oy);
        arrowPath.lineTo(ox, oy + 18f * dp);
        arrowPath.lineTo(ox + 4.5f * dp, oy + 14f * dp);
        arrowPath.lineTo(ox + 8f * dp, oy + 21f * dp);
        arrowPath.lineTo(ox + 10.8f * dp, oy + 19.6f * dp);
        arrowPath.lineTo(ox + 7.4f * dp, oy + 12.8f * dp);
        arrowPath.lineTo(ox + 13.5f * dp, oy + 12.8f * dp);
        arrowPath.close();
    }

    public int getCursorSizePx() {
        return Math.max(1, (int) Math.ceil(28f * dp));
    }

    public float getHotspotOffsetPx() {
        return 2f * dp;
    }

    public void hide() {
        if (getVisibility() != View.GONE) {
            setVisibility(View.GONE);
        }
    }

    public void updateFromPacked(long packed, float surfaceLeft, float surfaceTop, float surfaceW, float surfaceH) {
        boolean visible = ((packed >>> 40) & 1L) != 0L;
        if (!visible || surfaceW <= 0f || surfaceH <= 0f) {
            hide();
            return;
        }
        int xQ16 = (int) (packed & 0xFFFFL);
        int yQ16 = (int) ((packed >>> 16) & 0xFFFFL);
        int nextShape = (int) ((packed >>> 32) & 0xFFL);

        float normX = xQ16 / 65535.0f;
        float normY = yQ16 / 65535.0f;
        updatePosition(normX, normY, nextShape, surfaceLeft, surfaceTop, surfaceW, surfaceH, -1f, -1f);
    }

    /**
     * Position the constant-screen-size cursor overlay using explicit normalized desktop
     * coordinates (either host {@code PICR} or local predicted cursor) and the active zoomed/panned
     * video rectangle in container pixels. Hides cleanly when outside the visible container bounds.
     */
    public void updatePosition(
            float normX,
            float normY,
            int nextShape,
            float contentLeftPx,
            float contentTopPx,
            float contentWPx,
            float contentHPx,
            float containerWPx,
            float containerHPx) {
        if (contentWPx <= 0f || contentHPx <= 0f) {
            hide();
            return;
        }
        float clampedX = Math.max(0f, Math.min(1f, normX));
        float clampedY = Math.max(0f, Math.min(1f, normY));
        float screenX = contentLeftPx + clampedX * contentWPx;
        float screenY = contentTopPx + clampedY * contentHPx;

        if (containerWPx > 0f && containerHPx > 0f) {
            float margin = getCursorSizePx();
            if (screenX < -margin || screenX > containerWPx + margin
                    || screenY < -margin || screenY > containerHPx + margin) {
                hide();
                return;
            }
        }

        float offset = (nextShape == SHAPE_IBEAM || nextShape == SHAPE_CROSSHAIR)
                ? (getCursorSizePx() * 0.5f)
                : getHotspotOffsetPx();

        setTranslationX(screenX - offset);
        setTranslationY(screenY - offset);
        if (nextShape != shapeKind) {
            shapeKind = nextShape;
            invalidate();
        }
        if (getVisibility() != View.VISIBLE) {
            setVisibility(View.VISIBLE);
        }
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float cx = getWidth() * 0.5f;
        float cy = getHeight() * 0.5f;
        if (shapeKind == SHAPE_IBEAM) {
            float halfH = 9f * dp;
            float halfW = 4f * dp;
            canvas.drawLine(cx - halfW, cy - halfH, cx + halfW, cy - halfH, strokePaint);
            canvas.drawLine(cx, cy - halfH, cx, cy + halfH, strokePaint);
            canvas.drawLine(cx - halfW, cy + halfH, cx + halfW, cy + halfH, strokePaint);
            canvas.drawLine(cx, cy - halfH, cx, cy + halfH, fillPaint);
        } else if (shapeKind == SHAPE_CROSSHAIR) {
            float arm = 8f * dp;
            canvas.drawLine(cx - arm, cy, cx + arm, cy, strokePaint);
            canvas.drawLine(cx, cy - arm, cx, cy + arm, strokePaint);
            canvas.drawLine(cx - arm, cy, cx + arm, cy, fillPaint);
            canvas.drawLine(cx, cy - arm, cx, cy + arm, fillPaint);
        } else {
            canvas.drawPath(arrowPath, fillPaint);
            canvas.drawPath(arrowPath, strokePaint);
        }
    }
}
