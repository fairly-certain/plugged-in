// Public PipeWire stream and SPA metadata APIs. No pixel planes are mapped.
// All functions and callbacks run on one worker, without PW_STREAM_FLAG_RT_PROCESS.
#include <pipewire/pipewire.h>
#include <spa/param/video/format-utils.h>
#include <unistd.h>

struct cursor_sample {
    uint32_t width, height, id;
    int32_t x, y, hotspot_x, hotspot_y;
    uint32_t visible;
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

// Consumes only headers. Return 0 for stale or malformed updates, leaving
// the previous position, visibility and hotspot intact.
int pi_cursor_update(struct cursor_sample *sample, const void *data, uint32_t size) {
    struct spa_meta_cursor c;
    if (!data || size < sizeof(c)) return 0;
    memcpy(&c, data, sizeof(c));
    if (!c.id) return 0;

    struct cursor_sample next = *sample;
    if (c.id != next.id) {
        next.visible = 1;
        next.hotspot_x = next.hotspot_y = 0;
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
            next.visible = bitmap.offset && bitmap.size.width && bitmap.size.height;
            next.hotspot_x = c.hotspot.x;
            next.hotspot_y = c.hotspot.y;
        }
    }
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
