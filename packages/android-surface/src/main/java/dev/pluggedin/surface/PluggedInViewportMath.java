package dev.pluggedin.surface;

/**
 * Pure-JVM viewport snapshot & coordinate helper shared by {@link PluggedInSurfaceView} and unit
 * tests (zero Android SDK dependencies so it runs directly on host JVM).
 */
public final class PluggedInViewportMath {
    public static final int IDX_ORIGIN_X = 0;
    public static final int IDX_ORIGIN_Y = 1;
    public static final int IDX_CONTENT_W = 2;
    public static final int IDX_CONTENT_H = 3;
    public static final int IDX_FIT_W = 4;
    public static final int IDX_FIT_H = 5;
    public static final int IDX_ZOOM = 6;
    public static final int IDX_MAX_ZOOM = 7;
    public static final int IDX_CURSOR_NORM_X = 8;
    public static final int IDX_CURSOR_NORM_Y = 9;
    public static final int IDX_FLAGS_BITS = 10;

    private PluggedInViewportMath() {}

    /** Extract the integer bitmask of {@code VIEWPORT_FLAG_*} packed into slot 10. */
    public static int unpackFlags(float[] state) {
        if (state == null || state.length <= IDX_FLAGS_BITS) {
            return 0;
        }
        return Float.floatToRawIntBits(state[IDX_FLAGS_BITS]);
    }

    /** Accumulate masked one-shot viewport flags across batched historical touch samples. */
    public static int accumulateOneShotFlags(int accumulatedFlags, int currentFlags, int oneShotMask) {
        return accumulatedFlags | (currentFlags & oneShotMask);
    }

    /**
     * {@code true} when a packed cursor word carries valid remote cursor coordinates
     * (bit 41 {@code PACKED_BIT_HAS_POSITION} or bit 40 {@code PACKED_BIT_VISIBLE} set).
     * Keeps hidden-without-position updates (such as {@code CursorUpdate::embedded_in_video(seq)})
     * from feeding stale {@code (0, 0)} coordinates into Trackpad anchoring.
     */
    public static boolean hasValidCursorSnapshot(long packed) {
        return ((packed >>> 41) & 1L) != 0L || ((packed >>> 40) & 1L) != 0L;
    }

    /** {@code true} when the packed cursor word requests drawing the local cursor overlay. */
    public static boolean isCursorOverlayVisible(long packed) {
        return ((packed >>> 40) & 1L) != 0L;
    }

    /**
     * Gate remote mouse button events against the mapped video content rectangle: accept PRESS only
     * inside the video rect, and always allow RELEASE for previously accepted buttons even when
     * released outside (never emitting a stray release for a letterbox press).
     */
    public static boolean shouldForwardMouseButton(
            boolean pressed, int wireButton, boolean insideVideoRect, int heldButtonMask) {
        if (wireButton < 0 || wireButton >= 16) {
            return false;
        }
        if (pressed) {
            return insideVideoRect;
        }
        int bit = 1 << wireButton;
        return (heldButtonMask & bit) != 0;
    }

    /** Return the updated held mouse button bitmask after deciding whether to forward an event. */
    public static int nextHeldMouseButtonMask(
            boolean pressed, int wireButton, boolean forwarded, int heldButtonMask) {
        if (!forwarded || wireButton < 0 || wireButton >= 16) {
            return heldButtonMask;
        }
        int bit = 1 << wireButton;
        return pressed ? (heldButtonMask | bit) : (heldButtonMask & ~bit);
    }

    /** Extract decoded video width from packed {@code (width << 32) | height}. */
    public static int unpackVideoWidth(long packed) {
        return (int) ((packed >>> 32) & 0xFFFF_FFFFL);
    }

    /** Extract decoded video height from packed {@code (width << 32) | height}. */
    public static int unpackVideoHeight(long packed) {
        return (int) (packed & 0xFFFF_FFFFL);
    }

    /** Pack {@code (width, height)} matching {@code plugged_in_ffi::viewport::pack_video_size}. */
    public static long packVideoSize(int width, int height) {
        return (((long) width & 0xFFFF_FFFFL) << 32) | ((long) height & 0xFFFF_FFFFL);
    }

    /**
     * Map a container pixel coordinate {@code (xPx, yPx)} into normalized remote desktop
     * coordinates {@code [0, 1]} through the active zoomed/panned content rectangle in pixels.
     *
     * @return {@code true} if the point lies inside the video content rect (writes {@code outNorm[0..1]});
     *         {@code false} if outside (letterbox) or invalid content rect.
     */
    public static boolean inverseMapPixelToNorm(
            float xPx,
            float yPx,
            float originXPx,
            float originYPx,
            float contentWPx,
            float contentHPx,
            float[] outNorm) {
        if (outNorm == null || outNorm.length < 2 || contentWPx <= 0.5f || contentHPx <= 0.5f) {
            return false;
        }
        if (xPx < originXPx || xPx > originXPx + contentWPx
                || yPx < originYPx || yPx > originYPx + contentHPx) {
            return false;
        }
        float nx = (xPx - originXPx) / contentWPx;
        float ny = (yPx - originYPx) / contentHPx;
        outNorm[0] = Math.max(0f, Math.min(1f, nx));
        outNorm[1] = Math.max(0f, Math.min(1f, ny));
        return true;
    }

    /** Convert pixels to logical dp safely (guards against zero/negative density). */
    public static float pxToDp(float px, float density) {
        return px / (density > 0f ? density : 1f);
    }

    /** Convert logical dp to pixels safely. */
    public static float dpToPx(float dp, float density) {
        return dp * (density > 0f ? density : 1f);
    }
}
