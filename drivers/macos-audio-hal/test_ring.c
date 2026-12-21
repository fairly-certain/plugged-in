#include "plugged_in_hal_ring.h"

#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static void fill_const(float *buf, uint32_t n, float val) {
    for (uint32_t i = 0U; i < n; ++i) {
        buf[i] = val;
    }
}

static bool all_equal(const float *buf, uint32_t n, float val) {
    for (uint32_t i = 0U; i < n; ++i) {
        if (buf[i] != val) {
            return false;
        }
    }
    return true;
}

static void test_push_pop_coherence(void) {
    PluggedInHalRing ring;
    plugged_in_hal_ring_init(&ring);

    float in_buf[512];
    float out_buf[512];
    for (uint32_t i = 0U; i < 512U; ++i) {
        in_buf[i] = (float)((int)i - 256) / 256.0f;
    }

    const uint64_t t0 = 100000000ULL;
    plugged_in_hal_ring_write(&ring, in_buf, 240U, t0);
    plugged_in_hal_ring_write(&ring, in_buf + 240U, 272U, t0 + 1000000ULL);

    fill_const(out_buf, 512U, 9.0f);
    assert(plugged_in_hal_ring_read(&ring, out_buf, 200U, t0 + 2000000ULL) == 200U);
    for (uint32_t i = 0U; i < 200U; ++i) {
        assert(out_buf[i] == in_buf[i]);
    }

    fill_const(out_buf, 512U, 9.0f);
    assert(plugged_in_hal_ring_read(&ring, out_buf, 400U, t0 + 3000000ULL) == 312U);
    for (uint32_t i = 0U; i < 312U; ++i) {
        assert(out_buf[i] == in_buf[200U + i]);
    }
    assert(all_equal(out_buf + 312U, 88U, 0.0f));
}

static void test_deadman_exact_boundary(void) {
    PluggedInHalRing ring;
    plugged_in_hal_ring_init(&ring);

    float tone[240];
    float out[240];
    fill_const(tone, 240U, 0.5f);

    const uint64_t t0 = 5000000000ULL;
    const uint64_t burst_span_ns = (239ULL * 1000000000ULL) / PLUGGED_IN_HAL_SAMPLE_RATE;

    plugged_in_hal_ring_write(&ring, tone, 240U, t0);
    fill_const(out, 240U, 9.0f);
    assert(
        plugged_in_hal_ring_read(
            &ring, out, 240U, t0 + PLUGGED_IN_HAL_DEADMAN_NS - 1ULL - burst_span_ns) == 240U);
    assert(all_equal(out, 240U, 0.5f));

    /* At t0 + DEADMAN_NS - 1 ns, only the newest sample (stamped at t0) is < 40 ms old. */
    plugged_in_hal_ring_write(&ring, tone, 240U, t0);
    fill_const(out, 240U, 9.0f);
    assert(plugged_in_hal_ring_read(&ring, out, 240U, t0 + PLUGGED_IN_HAL_DEADMAN_NS - 1ULL) == 1U);
    assert(out[0] == 0.5f);
    assert(all_equal(out + 1, 239U, 0.0f));

    plugged_in_hal_ring_write(&ring, tone, 240U, t0);
    fill_const(out, 240U, 9.0f);
    assert(plugged_in_hal_ring_read(&ring, out, 240U, t0 + PLUGGED_IN_HAL_DEADMAN_NS) == 0U);
    assert(all_equal(out, 240U, 0.0f));

    /* Even if queried with an earlier timestamp later, drained stale audio cannot replay. */
    fill_const(out, 240U, 9.0f);
    assert(plugged_in_hal_ring_read(&ring, out, 240U, t0 + 1000ULL) == 0U);
    assert(all_equal(out, 240U, 0.0f));
}

/* Finding #3 regression: silent writes pushed after a stale tone must never keep
 * the original tone alive past the 40 ms deadman. */
static void test_silent_writes_do_not_revive_stale_tone(void) {
    PluggedInHalRing ring;
    plugged_in_hal_ring_init(&ring);

    float tone[240];
    float silence[240];
    float out[240];
    fill_const(tone, 240U, 0.5f);
    fill_const(silence, 240U, 0.0f);

    plugged_in_hal_ring_write(&ring, tone, 240U, 0ULL);
    for (uint64_t step = 1ULL; step <= 20ULL; ++step) {
        plugged_in_hal_ring_write(&ring, silence, 240U, step * 5000000ULL);
    }

    const uint64_t read_now = 100000000ULL;
    uint32_t total_read = 0U;
    for (;;) {
        fill_const(out, 240U, 9.0f);
        const uint32_t got = plugged_in_hal_ring_read(&ring, out, 240U, read_now);
        assert(all_equal(out, 240U, 0.0f));
        total_read += got;
        if (got == 0U) {
            break;
        }
    }
    assert(total_read > 0U);
}

/* Finding #7 regression: a fresh write after a stale write is read cleanly
 * without being drained by a stale ring-wide timestamp. */
static void test_fresh_write_after_stale_not_drained(void) {
    PluggedInHalRing ring;
    plugged_in_hal_ring_init(&ring);

    float stale[240];
    float fresh[240];
    float out[240];
    fill_const(stale, 240U, 0.25f);
    fill_const(fresh, 240U, 0.75f);

    plugged_in_hal_ring_write(&ring, stale, 240U, 0ULL);
    plugged_in_hal_ring_write(&ring, fresh, 240U, 50000000ULL);

    fill_const(out, 240U, 9.0f);
    assert(plugged_in_hal_ring_read(&ring, out, 240U, 50000000ULL) == 240U);
    assert(all_equal(out, 240U, 0.75f));

    fill_const(out, 240U, 9.0f);
    assert(plugged_in_hal_ring_read(&ring, out, 240U, 50000000ULL) == 0U);
    assert(all_equal(out, 240U, 0.0f));
}

static void test_push_after_deadman_discards_stale(void) {
    PluggedInHalRing ring;
    plugged_in_hal_ring_init(&ring);

    float stale_a[240];
    float fresh_b[240];
    float out[240];
    fill_const(stale_a, 240U, 0.25f);
    fill_const(fresh_b, 240U, 0.75f);

    const uint64_t t0 = 1000000ULL;
    plugged_in_hal_ring_write(&ring, stale_a, 240U, t0);
    plugged_in_hal_ring_write(&ring, fresh_b, 240U, t0 + PLUGGED_IN_HAL_DEADMAN_NS + 10000000ULL);

    fill_const(out, 240U, 9.0f);
    assert(plugged_in_hal_ring_read(&ring, out, 240U, t0 + PLUGGED_IN_HAL_DEADMAN_NS + 10000000ULL) == 240U);
    assert(all_equal(out, 240U, 0.75f));

    fill_const(out, 240U, 9.0f);
    assert(plugged_in_hal_ring_read(&ring, out, 240U, t0 + PLUGGED_IN_HAL_DEADMAN_NS + 10000000ULL) == 0U);
    assert(all_equal(out, 240U, 0.0f));
}

static void test_timestamp_zero_and_sentinel(void) {
    PluggedInHalRing ring;
    plugged_in_hal_ring_init(&ring);

    float tone_a[240];
    float tone_b[240];
    float out[240];
    fill_const(tone_a, 240U, 0.125f);
    fill_const(tone_b, 240U, 0.375f);

    plugged_in_hal_ring_write(&ring, tone_a, 240U, 0ULL);
    fill_const(out, 240U, 9.0f);
    assert(plugged_in_hal_ring_read(&ring, out, 240U, PLUGGED_IN_HAL_DEADMAN_NS - 1ULL) == 240U);
    assert(all_equal(out, 240U, 0.125f));

    plugged_in_hal_ring_write(&ring, tone_a, 240U, 0ULL);
    fill_const(out, 240U, 9.0f);
    assert(plugged_in_hal_ring_read(&ring, out, 240U, PLUGGED_IN_HAL_DEADMAN_NS) == 0U);
    assert(all_equal(out, 240U, 0.0f));

    plugged_in_hal_ring_write(&ring, tone_a, 240U, 0ULL);
    plugged_in_hal_ring_write(&ring, tone_b, 240U, PLUGGED_IN_HAL_DEADMAN_NS);
    fill_const(out, 240U, 9.0f);
    assert(plugged_in_hal_ring_read(&ring, out, 240U, PLUGGED_IN_HAL_DEADMAN_NS) == 240U);
    assert(all_equal(out, 240U, 0.375f));

    /* UINT64_MAX must be clamped so it cannot alias NO_TS. */
    plugged_in_hal_ring_write(&ring, tone_b, 240U, PLUGGED_IN_HAL_NO_TS);
    fill_const(out, 240U, 9.0f);
    assert(plugged_in_hal_ring_read(&ring, out, 240U, PLUGGED_IN_HAL_NO_TS - 1ULL) == 240U);
    assert(all_equal(out, 240U, 0.375f));
}

static void test_clear_discards_pre_clear_audio(void) {
    PluggedInHalRing ring;
    plugged_in_hal_ring_init(&ring);

    float pre[240];
    float post[240];
    float out[240];
    fill_const(pre, 240U, -0.5f);
    fill_const(post, 240U, 0.625f);

    const uint64_t t0 = 20000000ULL;
    plugged_in_hal_ring_write(&ring, pre, 240U, t0);
    plugged_in_hal_ring_clear(&ring);

    fill_const(out, 240U, 9.0f);
    assert(plugged_in_hal_ring_read(&ring, out, 240U, t0) == 0U);
    assert(all_equal(out, 240U, 0.0f));

    /* Clear with NO intermediate read before post-clear write. */
    plugged_in_hal_ring_write(&ring, pre, 240U, t0 + 1000ULL);
    plugged_in_hal_ring_clear(&ring);
    plugged_in_hal_ring_write(&ring, post, 240U, t0 + 2000ULL);

    fill_const(out, 240U, 9.0f);
    assert(plugged_in_hal_ring_read(&ring, out, 240U, t0 + 2000ULL) == 240U);
    assert(all_equal(out, 240U, 0.625f));
    assert(plugged_in_hal_ring_read(&ring, out, 240U, t0 + 2000ULL) == 0U);
    assert(all_equal(out, 240U, 0.0f));
}

static void test_overflow_drop_oldest(void) {
    PluggedInHalRing ring;
    plugged_in_hal_ring_init(&ring);

    const uint32_t total = PLUGGED_IN_HAL_RING_CAPACITY + 500U;
    float *src = (float *)malloc((size_t)total * sizeof(float));
    assert(src != NULL);
    for (uint32_t i = 0U; i < total; ++i) {
        src[i] = (float)(i + 1U);
    }

    const uint64_t t0 = 30000000ULL;
    /* Write in chunks so ring wraps and exceeds logical capacity. */
    for (uint32_t off = 0U; off < total; off += 256U) {
        const uint32_t chunk = (total - off < 256U) ? (total - off) : 256U;
        plugged_in_hal_ring_write(&ring, src + off, chunk, t0 + (uint64_t)off);
    }

    float *out = (float *)malloc((size_t)PLUGGED_IN_HAL_RING_CAPACITY * sizeof(float));
    assert(out != NULL);
    const uint32_t got = plugged_in_hal_ring_read(
        &ring, out, PLUGGED_IN_HAL_RING_CAPACITY, t0 + (uint64_t)total);
    assert(got == PLUGGED_IN_HAL_RING_CAPACITY);
    for (uint32_t i = 0U; i < PLUGGED_IN_HAL_RING_CAPACITY; ++i) {
        assert(out[i] == (float)(500U + i + 1U));
    }

    /* Single oversized write keeps only the newest PLUGGED_IN_HAL_RING_CAPACITY samples. */
    plugged_in_hal_ring_write(&ring, src, total, t0 + 99999ULL);
    const uint32_t got2 = plugged_in_hal_ring_read(
        &ring, out, PLUGGED_IN_HAL_RING_CAPACITY, t0 + 99999ULL);
    assert(got2 == PLUGGED_IN_HAL_RING_CAPACITY);
    for (uint32_t i = 0U; i < PLUGGED_IN_HAL_RING_CAPACITY; ++i) {
        assert(out[i] == (float)(500U + i + 1U));
    }

    free(out);
    free(src);
}

typedef struct StressCtx {
    PluggedInHalRing *ring;
    _Atomic bool stop_pre;
    _Atomic bool after_clear;
    _Atomic bool stop_all;
    uint64_t base_ts;
} StressCtx;

static const float SENTINEL_PRE = 0.25f;
static const float SENTINEL_POST = -0.75f;

static void *stress_writer(void *arg) {
    StressCtx *ctx = (StressCtx *)arg;
    float pre[240];
    fill_const(pre, 240U, SENTINEL_PRE);
    uint64_t step = 0ULL;
    while (!atomic_load_explicit(&ctx->stop_pre, memory_order_acquire)) {
        plugged_in_hal_ring_write(ctx->ring, pre, 240U, ctx->base_ts + step);
        step += 100ULL;
    }
    return NULL;
}

static void *stress_clearer(void *arg) {
    StressCtx *ctx = (StressCtx *)arg;
    while (!atomic_load_explicit(&ctx->stop_pre, memory_order_acquire)) {
        plugged_in_hal_ring_clear(ctx->ring);
        sched_yield();
    }
    return NULL;
}

static void *stress_reader(void *arg) {
    StressCtx *ctx = (StressCtx *)arg;
    float buf[240];
    while (!atomic_load_explicit(&ctx->stop_all, memory_order_acquire)) {
        const bool cleared = atomic_load_explicit(&ctx->after_clear, memory_order_acquire);
        const uint32_t n = plugged_in_hal_ring_read(ctx->ring, buf, 240U, ctx->base_ts + 500000ULL);
        for (uint32_t i = 0U; i < n; ++i) {
            assert(!isnan(buf[i]));
            if (cleared) {
                assert(buf[i] == SENTINEL_POST);
            } else {
                assert(buf[i] == SENTINEL_PRE || buf[i] == SENTINEL_POST);
            }
        }
        for (uint32_t i = n; i < 240U; ++i) {
            assert(buf[i] == 0.0f);
        }
    }
    return NULL;
}

static void test_multithreaded_stress(void) {
    for (uint32_t round = 0U; round < 32U; ++round) {
        PluggedInHalRing ring;
        plugged_in_hal_ring_init(&ring);

        StressCtx ctx;
        ctx.ring = &ring;
        atomic_init(&ctx.stop_pre, false);
        atomic_init(&ctx.after_clear, false);
        atomic_init(&ctx.stop_all, false);
        ctx.base_ts = ((uint64_t)round + 1ULL) * 10000000ULL;

        pthread_t tw, tc, tr;
        assert(pthread_create(&tw, NULL, stress_writer, &ctx) == 0);
        assert(pthread_create(&tc, NULL, stress_clearer, &ctx) == 0);
        assert(pthread_create(&tr, NULL, stress_reader, &ctx) == 0);

        for (volatile int spin = 0; spin < 200000; ++spin) {
        }
        atomic_store_explicit(&ctx.stop_pre, true, memory_order_release);
        assert(pthread_join(tw, NULL) == 0);
        assert(pthread_join(tc, NULL) == 0);

        plugged_in_hal_ring_clear(&ring);
        atomic_store_explicit(&ctx.after_clear, true, memory_order_release);

        float post[240];
        fill_const(post, 240U, SENTINEL_POST);
        for (uint32_t j = 0U; j < 24U; ++j) {
            plugged_in_hal_ring_write(&ring, post, 240U, ctx.base_ts + 500000ULL + (uint64_t)j);
        }
        for (volatile int spin = 0; spin < 50000; ++spin) {
        }
        atomic_store_explicit(&ctx.stop_all, true, memory_order_release);
        assert(pthread_join(tr, NULL) == 0);
    }
}

int main(void) {
    test_push_pop_coherence();
    test_deadman_exact_boundary();
    test_silent_writes_do_not_revive_stale_tone();
    test_fresh_write_after_stale_not_drained();
    test_push_after_deadman_discards_stale();
    test_timestamp_zero_and_sentinel();
    test_clear_discards_pre_clear_audio();
    test_overflow_drop_oldest();
    test_multithreaded_stress();
    printf("test_ring: all tests passed\n");
    return 0;
}
