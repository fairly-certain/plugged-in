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
