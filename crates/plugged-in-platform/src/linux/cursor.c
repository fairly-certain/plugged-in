// Public PipeWire stream and SPA metadata APIs. No video pixel planes are mapped;
// inline SPA_META_Cursor bitmaps are bounds-checked and hashed for shape matching.
// All functions and callbacks run on one worker, without PW_STREAM_FLAG_RT_PROCESS.
#include <pipewire/pipewire.h>
#include <spa/param/video/format-utils.h>
#include <spa/param/video/raw.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#define PI_CURSOR_MAX_DIM 512u
#define PI_FNV1A_OFFSET UINT64_C(0xcbf29ce484222325)
#define PI_FNV1A_PRIME UINT64_C(0x100000001b3)

struct cursor_sample {
    uint32_t width, height, id;
    int32_t x, y, hotspot_x, hotspot_y;
    uint32_t visible;
    uint64_t bitmap_hash;
    uint32_t bitmap_serial;
};

struct observer {
    struct pw_main_loop *loop;
    struct pw_context *context;
    struct pw_core *core;
    struct pw_stream *stream;
    struct spa_hook hook;
    struct cursor_sample sample;
    int status;
};

static void state_changed(void *data, enum pw_stream_state old,
                          enum pw_stream_state state, const char *error) {
    (void)old;
    (void)error;
    struct observer *o = data;
    if (state == PW_STREAM_STATE_ERROR || state == PW_STREAM_STATE_UNCONNECTED)
        o->status = -1;
}

static void format_changed(void *data, uint32_t id, const struct spa_pod *param) {
    struct observer *o = data;
    if (id != SPA_PARAM_Format || !param) return;
    struct spa_video_info_raw info = {0};
    if (spa_format_video_raw_parse(param, &info) < 0 ||
        !info.size.width || !info.size.height) {
        o->status = -1;
        return;
    }
    o->sample.width = info.size.width;
    o->sample.height = info.size.height;
    uint8_t bytes[512];
    struct spa_pod_builder b = SPA_POD_BUILDER_INIT(bytes, sizeof(bytes));
    // The producer can require a fixed size (e.g. GNOME uses 384x384).
    const int size = sizeof(struct spa_meta_cursor) + sizeof(struct spa_meta_bitmap) + 4 * 512 * 512;
    const struct spa_pod *meta = spa_pod_builder_add_object(&b,
        SPA_TYPE_OBJECT_ParamMeta, SPA_PARAM_Meta,
        SPA_PARAM_META_type, SPA_POD_Id(SPA_META_Cursor),
        SPA_PARAM_META_size, SPA_POD_CHOICE_RANGE_Int(
            size, (int)sizeof(struct spa_meta_cursor), size));
    const struct spa_pod *params[2] = {meta};
    uint32_t count = 1;
    if (info.flags & SPA_VIDEO_FLAG_MODIFIER) {
        params[count++] = spa_pod_builder_add_object(&b,
            SPA_TYPE_OBJECT_ParamBuffers, SPA_PARAM_Buffers,
            SPA_PARAM_BUFFERS_dataType, SPA_POD_CHOICE_FLAGS_Int(1 << SPA_DATA_DmaBuf));
    }
    if (!meta || !params[count - 1] || pw_stream_update_params(o->stream, params, count) < 0)
        o->status = -1;
}

static inline uint64_t fnv1a_bytes(uint64_t h, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        h ^= (uint64_t)p[i];
        h *= PI_FNV1A_PRIME;
    }
    return h;
}

static inline uint64_t fnv1a_u32_le(uint64_t h, uint32_t v) {
    uint8_t b[4] = {
        (uint8_t)(v & 0xffu),
        (uint8_t)((v >> 8) & 0xffu),
        (uint8_t)((v >> 16) & 0xffu),
        (uint8_t)((v >> 24) & 0xffu),
    };
    return fnv1a_bytes(h, b, sizeof(b));
}

static int pi_cursor_format_supported(uint32_t format) {
    switch (format) {
    case SPA_VIDEO_FORMAT_BGRA:
    case SPA_VIDEO_FORMAT_RGBA:
    case SPA_VIDEO_FORMAT_ARGB:
    case SPA_VIDEO_FORMAT_ABGR:
    case SPA_VIDEO_FORMAT_BGRx:
    case SPA_VIDEO_FORMAT_RGBx:
        return 1;
    default:
        return 0;
    }
}

static uint64_t pi_cursor_hash_bitmap(
    const uint8_t *pixels,
    uint32_t format,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    int32_t hotspot_x,
    int32_t hotspot_y
) {
    uint64_t h = PI_FNV1A_OFFSET;
    h = fnv1a_u32_le(h, width);
    h = fnv1a_u32_le(h, height);
    h = fnv1a_u32_le(h, (uint32_t)hotspot_x);
    h = fnv1a_u32_le(h, (uint32_t)hotspot_y);

    for (uint32_t y = 0; y < height; ++y) {
        const uint8_t *row = pixels + (size_t)y * (size_t)stride;
        for (uint32_t x = 0; x < width; ++x) {
            const uint8_t *s = row + (size_t)x * 4u;
            uint8_t b = 0, g = 0, r = 0, a = 0;
            switch (format) {
            case SPA_VIDEO_FORMAT_BGRA:
                b = s[0]; g = s[1]; r = s[2]; a = s[3];
                break;
            case SPA_VIDEO_FORMAT_RGBA:
                r = s[0]; g = s[1]; b = s[2]; a = s[3];
                break;
            case SPA_VIDEO_FORMAT_ARGB:
                a = s[0]; r = s[1]; g = s[2]; b = s[3];
                break;
            case SPA_VIDEO_FORMAT_ABGR:
                a = s[0]; b = s[1]; g = s[2]; r = s[3];
                break;
            case SPA_VIDEO_FORMAT_BGRx:
                b = s[0]; g = s[1]; r = s[2]; a = 0xffu;
                break;
            case SPA_VIDEO_FORMAT_RGBx:
                r = s[0]; g = s[1]; b = s[2]; a = 0xffu;
                break;
            default:
                break;
            }
            uint8_t px[4];
            if (a == 0u) {
                px[0] = 0u;
                px[1] = 0u;
                px[2] = 0u;
                px[3] = 0u;
            } else {
                px[0] = b;
                px[1] = g;
                px[2] = r;
                px[3] = a;
            }
            h = fnv1a_bytes(h, px, sizeof(px));
        }
    }
    return h;
}

// Validates headers and hashes inline cursor bitmaps when present. Return 0 for
// stale or malformed updates, leaving the previous position, visibility, hotspot
// and bitmap hash intact.
int pi_cursor_update(struct cursor_sample *sample, const void *data, uint32_t size) {
    struct spa_meta_cursor c;
    if (!sample || !data || size < sizeof(c)) return 0;
    memcpy(&c, data, sizeof(c));
    if (!c.id) return 0;

    struct cursor_sample next = *sample;
    int bitmap_updated = 0;
    if (c.id != next.id) {
        next.visible = 1u;
        next.hotspot_x = next.hotspot_y = 0;
        next.bitmap_hash = 0;
        bitmap_updated = 1;
    }
    next.id = c.id;
    next.x = c.position.x;
    next.y = c.position.y;
    if (c.bitmap_offset) {
        struct spa_meta_bitmap bitmap;
        if (c.bitmap_offset < sizeof(c) || c.bitmap_offset > size ||
            size - c.bitmap_offset < sizeof(bitmap)) return 0;
        memcpy(&bitmap, (const uint8_t *)data + c.bitmap_offset, sizeof(bitmap));
        if (bitmap.format) {
            if (bitmap.offset && (bitmap.offset < sizeof(bitmap) ||
                bitmap.offset >= size - c.bitmap_offset)) return 0;
            next.visible = (bitmap.offset && bitmap.size.width && bitmap.size.height) ? 1u : 0u;
            next.hotspot_x = c.hotspot.x;
            next.hotspot_y = c.hotspot.y;
            if (next.visible == 1u) {
                if (pi_cursor_format_supported(bitmap.format)) {
                    if (bitmap.size.width > PI_CURSOR_MAX_DIM ||
                        bitmap.size.height > PI_CURSOR_MAX_DIM) return 0;
                    uint64_t row_bytes = (uint64_t)bitmap.size.width * 4ULL;
                    if (bitmap.stride < 0 ||
                        (uint64_t)(uint32_t)bitmap.stride < row_bytes) return 0;
                    uint64_t pixel_offset =
                        (uint64_t)c.bitmap_offset + (uint64_t)bitmap.offset;
                    uint64_t needed =
                        (uint64_t)(bitmap.size.height - 1u) * (uint64_t)(uint32_t)bitmap.stride +
                        row_bytes;
                    if (pixel_offset > (uint64_t)size ||
                        needed > (uint64_t)size - pixel_offset) return 0;
                    next.bitmap_hash = pi_cursor_hash_bitmap(
                        (const uint8_t *)data + (size_t)pixel_offset,
                        bitmap.format,
                        bitmap.size.width,
                        bitmap.size.height,
                        (uint32_t)bitmap.stride,
                        c.hotspot.x,
                        c.hotspot.y
                    );
                } else {
                    next.bitmap_hash = 0;
                }
            } else {
                next.bitmap_hash = 0;
            }
            bitmap_updated = 1;
        }
    }
    if (bitmap_updated) next.bitmap_serial += 1u;
    *sample = next;
    return 1;
}

static void process(void *data) {
    struct observer *o = data;
    struct pw_buffer *buf = pw_stream_dequeue_buffer(o->stream);
    if (!buf) return;
    const struct spa_meta *m = spa_buffer_find_meta(buf->buffer, SPA_META_Cursor);
    if (!m || !m->data || m->size < sizeof(struct spa_meta_cursor)) {
        o->status = -1;
    } else if (o->status >= 0 && pi_cursor_update(&o->sample, m->data, m->size)) {
        o->status = 1;
    }
    if (pw_stream_queue_buffer(o->stream, buf) < 0) o->status = -1;
}

static const struct pw_stream_events events = {
    .version = PW_VERSION_STREAM_EVENTS,
    .state_changed = state_changed,
    .param_changed = format_changed,
    .process = process,
};

void pi_cursor_destroy(struct observer *o) {
    if (o->stream) pw_stream_destroy(o->stream);
    if (o->core) pw_core_disconnect(o->core);
    if (o->context) pw_context_destroy(o->context);
    if (o->loop) pw_main_loop_destroy(o->loop);
    free(o);
    pw_deinit();
}

// Takes ownership of fd on every path. The portal grants this connection
// independently of the connection used by the video encoder.
struct observer *pi_cursor_open(int fd, uint32_t node) {
    pw_init(NULL, NULL);
    struct observer *o = calloc(1, sizeof(*o));
    if (!o) { close(fd); pw_deinit(); return NULL; }
    o->loop = pw_main_loop_new(NULL);
    if (!o->loop) goto fail;
    o->context = pw_context_new(pw_main_loop_get_loop(o->loop), NULL, 0);
    if (!o->context) goto fail;
    o->core = pw_context_connect_fd(o->context, fd, NULL, 0);
    fd = -1;
    if (!o->core) goto fail;
    o->stream = pw_stream_new(o->core, "Plugged In cursor", NULL);
    if (!o->stream) goto fail;
    pw_stream_add_listener(o->stream, &o->hook, &events, o);
    uint8_t bytes[512];
    struct spa_pod_builder b = SPA_POD_BUILDER_INIT(bytes, sizeof(bytes));
    // The first link can fix the format of the entire graph. Accept any
    // producer modifier because this reader never imports a pixel plane.
    const struct spa_pod *formats[2];
    formats[0] = spa_pod_builder_add_object(&b,
        SPA_TYPE_OBJECT_Format, SPA_PARAM_EnumFormat,
        SPA_FORMAT_mediaType, SPA_POD_Id(SPA_MEDIA_TYPE_video),
        SPA_FORMAT_mediaSubtype, SPA_POD_Id(SPA_MEDIA_SUBTYPE_raw),
        SPA_FORMAT_VIDEO_modifier, SPA_POD_CHOICE_RANGE_Long(INT64_C(0), INT64_MIN, INT64_MAX));
    struct spa_pod_prop *modifier = formats[0] ? (struct spa_pod_prop *)
        spa_pod_find_prop(formats[0], NULL, SPA_FORMAT_VIDEO_modifier) : NULL;
    if (!modifier) goto fail;
    modifier->flags = SPA_POD_PROP_FLAG_MANDATORY | SPA_POD_PROP_FLAG_DONT_FIXATE;
    formats[1] = spa_pod_builder_add_object(&b,
        SPA_TYPE_OBJECT_Format, SPA_PARAM_EnumFormat,
        SPA_FORMAT_mediaType, SPA_POD_Id(SPA_MEDIA_TYPE_video),
        SPA_FORMAT_mediaSubtype, SPA_POD_Id(SPA_MEDIA_SUBTYPE_raw));
    if (!formats[1] || pw_stream_connect(o->stream, PW_DIRECTION_INPUT, node,
        PW_STREAM_FLAG_AUTOCONNECT | PW_STREAM_FLAG_DONT_RECONNECT,
        formats, 2) < 0) goto fail;
    return o;
fail:
    if (fd >= 0) close(fd);
    pi_cursor_destroy(o);
    return NULL;
}

int pi_cursor_read(struct observer *o, struct cursor_sample *out) {
    struct pw_loop *loop = pw_main_loop_get_loop(o->loop);
    pw_loop_enter(loop);
    int rc = pw_loop_iterate(loop, 20);
    pw_loop_leave(loop);
    if (rc < 0 && rc != -EINTR) return -1;
    if (o->status == 1) {
        *out = o->sample;
        o->status = 0;
        return 1;
    }
    return o->status;
}
