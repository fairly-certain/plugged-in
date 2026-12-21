#ifndef PLUGGED_IN_HAL_RING_H
#define PLUGGED_IN_HAL_RING_H

#include <stdatomic.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Backing power-of-two ring capacity in mono 48 kHz Float32 samples (~341.3 ms). */
#define PLUGGED_IN_HAL_RING_SLOTS 16384U
#define PLUGGED_IN_HAL_RING_MASK (PLUGGED_IN_HAL_RING_SLOTS - 1U)

/* Logical maximum queued depth in mono 48 kHz Float32 samples (~170.7 ms).
 * Kept at half of PLUGGED_IN_HAL_RING_SLOTS so concurrent RT reads have a full
 * wraparound safety margin against producer overwrites. */
#define PLUGGED_IN_HAL_RING_CAPACITY 8192U

#define PLUGGED_IN_HAL_SAMPLE_RATE 48000ULL

/* Hard privacy deadman: 40 ms in nanoseconds. */
#define PLUGGED_IN_HAL_DEADMAN_NS 40000000ULL

/* Sentinel indicating no fresh audio has been written or the slot was cleared. */
#define PLUGGED_IN_HAL_NO_TS UINT64_MAX

typedef struct PluggedInHalRing {
    _Atomic uint32_t slots[PLUGGED_IN_HAL_RING_SLOTS];
    _Atomic uint64_t slot_ns[PLUGGED_IN_HAL_RING_SLOTS];
    _Atomic uint64_t read_idx;
    _Atomic uint64_t write_start;
    _Atomic uint64_t write_end;
    _Atomic uint64_t clear_floor;
} PluggedInHalRing;

static inline uint32_t plugged_in_hal_f32_to_bits(float v) {
    uint32_t bits = 0U;
    memcpy(&bits, &v, sizeof(bits));
    return bits;
}

static inline float plugged_in_hal_bits_to_f32(uint32_t bits) {
    float v = 0.0f;
    memcpy(&v, &bits, sizeof(v));
    return v;
}

static inline uint64_t plugged_in_hal_clamp_ts(uint64_t now_ns) {
    return (now_ns == PLUGGED_IN_HAL_NO_TS) ? (PLUGGED_IN_HAL_NO_TS - 1ULL) : now_ns;
}

static inline uint64_t plugged_in_hal_elapsed_ns(uint64_t now_ns, uint64_t prev_ns) {
    return (now_ns >= prev_ns) ? (now_ns - prev_ns) : 0ULL;
}

static inline void plugged_in_hal_ring_raise_clear_floor(PluggedInHalRing *r, uint64_t target) {
    uint64_t cur = atomic_load_explicit(&r->clear_floor, memory_order_acquire);
    while (cur < target) {
        if (atomic_compare_exchange_weak_explicit(
                &r->clear_floor,
                &cur,
                target,
                memory_order_acq_rel,
                memory_order_acquire)) {
            break;
        }
    }
}

static inline void plugged_in_hal_ring_init(PluggedInHalRing *r) {
    if (!r) {
        return;
    }
    for (uint32_t i = 0U; i < PLUGGED_IN_HAL_RING_SLOTS; ++i) {
        atomic_init(&r->slots[i], 0U);
        atomic_init(&r->slot_ns[i], PLUGGED_IN_HAL_NO_TS);
    }
    atomic_init(&r->read_idx, 0ULL);
    atomic_init(&r->write_start, 0ULL);
    atomic_init(&r->write_end, 0ULL);
    atomic_init(&r->clear_floor, 0ULL);
}

/* Synchronously invalidate all buffered samples and trip the silence gate.
 * Zero allocations, zero mutexes, zero syscalls. */
static inline void plugged_in_hal_ring_clear(PluggedInHalRing *r) {
    if (!r) {
        return;
    }
    uint64_t ws = atomic_load_explicit(&r->write_start, memory_order_acquire);
    plugged_in_hal_ring_raise_clear_floor(r, ws);
}

/* Single-producer real-time write of mono Float32 samples.
 * Per-slot timestamps are published atomically inside the two-phase
 * write_start/write_end window so concurrent reads never observe mismatched
 * sample data and age metadata or replay stale audio after silent writes.
 * Zero allocations, zero mutexes, zero syscalls. */
static inline void plugged_in_hal_ring_write(
    PluggedInHalRing *r,
    const float *samples,
    uint32_t count,
    uint64_t now_ns) {
    if (!r || !samples || count == 0U) {
        return;
    }

    const uint64_t clamped_now = plugged_in_hal_clamp_ts(now_ns);
    const uint64_t ws = atomic_load_explicit(&r->write_start, memory_order_relaxed);

    /* Keep at most the newest PLUGGED_IN_HAL_RING_CAPACITY samples. */
    const float *src = samples;
    uint32_t n = count;
    if (n > PLUGGED_IN_HAL_RING_CAPACITY) {
        src += (n - PLUGGED_IN_HAL_RING_CAPACITY);
        n = PLUGGED_IN_HAL_RING_CAPACITY;
    }

    const uint64_t next_ws = ws + (uint64_t)n;

    /* Phase 1: publish write_start before touching any slot or slot_ns so a
     * concurrent reader can detect wraparound overlap with our write window.
     * SeqCst fence pairs with the reader's SeqCst fence to prevent reordering
     * on weak memory architectures (ARM64). */
    atomic_store_explicit(&r->write_start, next_ws, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);

    for (uint32_t i = 0U; i < n; ++i) {
        const uint32_t idx = (uint32_t)((ws + (uint64_t)i) & (uint64_t)PLUGGED_IN_HAL_RING_MASK);
        const uint64_t offset_ns =
            ((uint64_t)(n - 1U - i) * 1000000000ULL) / PLUGGED_IN_HAL_SAMPLE_RATE;
        const uint64_t sample_ns =
            plugged_in_hal_clamp_ts((clamped_now > offset_ns) ? (clamped_now - offset_ns) : 0ULL);
        atomic_store_explicit(&r->slots[idx], plugged_in_hal_f32_to_bits(src[i]), memory_order_relaxed);
        atomic_store_explicit(&r->slot_ns[idx], sample_ns, memory_order_relaxed);
    }

    /* Phase 2: publish completed slots and per-slot timestamps via write_end. */
    atomic_store_explicit(&r->write_end, next_ws, memory_order_release);
}

/* Single-consumer lock-free real-time read of mono Float32 samples.
 * Skips cleared and per-sample expired slots (>= 40 ms old), outputs pure 0.0f
 * for any remaining frames, and retries on concurrent wraparound or clear().
 * Returns the number of live samples copied. Zero allocations, zero mutexes, zero syscalls. */
static inline uint32_t plugged_in_hal_ring_read(
    PluggedInHalRing *r,
    float *out,
    uint32_t count,
    uint64_t now_ns) {
    if (!out || count == 0U) {
        return 0U;
    }
    if (!r) {
        memset(out, 0, (size_t)count * sizeof(float));
        return 0U;
    }

    const uint64_t clamped_now = plugged_in_hal_clamp_ts(now_ns);
    uint64_t ridx = atomic_load_explicit(&r->read_idx, memory_order_relaxed);

    for (int attempt = 0; attempt < 4; ++attempt) {
        const uint64_t we = atomic_load_explicit(&r->write_end, memory_order_acquire);
        const uint64_t cf = atomic_load_explicit(&r->clear_floor, memory_order_acquire);

        if (ridx < cf) {
            ridx = cf;
        }
        if (we > ridx && (we - ridx) > PLUGGED_IN_HAL_RING_CAPACITY) {
            ridx = we - PLUGGED_IN_HAL_RING_CAPACITY;
        }

        /* Advance past any leading cleared or expired samples (>= 40 ms old). */
        uint64_t scan = ridx;
        while (scan < we) {
            const uint32_t idx = (uint32_t)(scan & (uint64_t)PLUGGED_IN_HAL_RING_MASK);
            const uint64_t ts = atomic_load_explicit(&r->slot_ns[idx], memory_order_relaxed);
            if (ts != PLUGGED_IN_HAL_NO_TS &&
                plugged_in_hal_elapsed_ns(clamped_now, ts) < PLUGGED_IN_HAL_DEADMAN_NS) {
                break;
            }
            scan += 1ULL;
        }

        /* Verify producer did not wrap around or clear() while scanning leading slots. */
        atomic_thread_fence(memory_order_seq_cst);
        const uint64_t ws_mid = atomic_load_explicit(&r->write_start, memory_order_acquire);
        const uint64_t cf_mid = atomic_load_explicit(&r->clear_floor, memory_order_acquire);
        if ((ws_mid > ridx && (ws_mid - ridx) > PLUGGED_IN_HAL_RING_SLOTS) || cf_mid > ridx) {
            uint64_t skip_to = (ws_mid > PLUGGED_IN_HAL_RING_CAPACITY)
                                   ? (ws_mid - PLUGGED_IN_HAL_RING_CAPACITY)
                                   : 0ULL;
            if (cf_mid > skip_to) {
                skip_to = cf_mid;
            }
            if (skip_to > ridx) {
                ridx = skip_to;
            }
            continue;
        }

        ridx = scan;
        if (ridx >= we) {
            atomic_store_explicit(&r->read_idx, ridx, memory_order_release);
            memset(out, 0, (size_t)count * sizeof(float));
            return 0U;
        }

        const uint64_t avail = we - ridx;
        const uint32_t max_take = (avail < (uint64_t)count) ? (uint32_t)avail : count;
        uint32_t taken = 0U;

        for (uint32_t i = 0U; i < max_take; ++i) {
            const uint32_t idx =
                (uint32_t)((ridx + (uint64_t)i) & (uint64_t)PLUGGED_IN_HAL_RING_MASK);
            const uint64_t ts = atomic_load_explicit(&r->slot_ns[idx], memory_order_relaxed);
            if (ts == PLUGGED_IN_HAL_NO_TS ||
                plugged_in_hal_elapsed_ns(clamped_now, ts) >= PLUGGED_IN_HAL_DEADMAN_NS) {
                break;
            }
            const uint32_t bits = atomic_load_explicit(&r->slots[idx], memory_order_relaxed);
            out[i] = plugged_in_hal_bits_to_f32(bits);
            taken += 1U;
        }

        /* Post-read validation: retry on torn wraparound overwrites or concurrent clear(). */
        atomic_thread_fence(memory_order_seq_cst);
        const uint64_t ws_after = atomic_load_explicit(&r->write_start, memory_order_acquire);
        const uint64_t cf_after = atomic_load_explicit(&r->clear_floor, memory_order_acquire);
        if ((ws_after > ridx && (ws_after - ridx) > PLUGGED_IN_HAL_RING_SLOTS) ||
            cf_after > ridx) {
            uint64_t skip_to = (ws_after > PLUGGED_IN_HAL_RING_CAPACITY)
                                   ? (ws_after - PLUGGED_IN_HAL_RING_CAPACITY)
                                   : 0ULL;
            if (cf_after > skip_to) {
                skip_to = cf_after;
            }
            if (skip_to > ridx) {
                ridx = skip_to;
            }
            continue;
        }

        if (taken < count) {
            memset(out + taken, 0, (size_t)(count - taken) * sizeof(float));
        }
        atomic_store_explicit(&r->read_idx, ridx + (uint64_t)taken, memory_order_release);
        return taken;
    }

    atomic_store_explicit(&r->read_idx, ridx, memory_order_release);
    memset(out, 0, (size_t)count * sizeof(float));
    return 0U;
}

#ifdef __cplusplus
}
#endif

#endif /* PLUGGED_IN_HAL_RING_H */
