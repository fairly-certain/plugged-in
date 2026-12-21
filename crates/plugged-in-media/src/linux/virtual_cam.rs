//! Zero-root Linux PipeWire native virtual camera (`Video/Source`: `"Plugged-In Camera"`).
//!
//! Runtime-loads `libpipewire-0.3.so.0` via `libloading` with zero compile-time `-dev`
//! headers, zero root privileges, and automatic node disappearance on process exit or
//! `SIGKILL`.
//!
//! ABI constants and struct layouts were verified directly against the installed
//! `/usr/include/pipewire-0.3/pipewire/stream.h` and `/usr/include/spa-0.2/spa/*` headers:
//! - `PW_VERSION_STREAM_EVENTS = 2`, `sizeof(pw_stream_events) = 96`
//! - `sizeof(pw_buffer) = 40`, `sizeof(spa_buffer) = 24`, `sizeof(spa_data) = 40`, `sizeof(spa_chunk) = 16`
//! - `SPA_VIDEO_FORMAT_NV12 = 23`, `PW_DIRECTION_OUTPUT = 1`, `PW_ID_ANY = u32::MAX`
//!
//! Privacy / fail-closed deadman:
//! - [`VirtualCamFrameSlot`] is a wait-free triple-buffered NV12 slot for the PipeWire
//!   `process` callback with `origin_ts_us`, `clear_gen`, `revoked` flag, and a hard
//!   `<= 250 ms` privacy deadman outputting pure BT.709 video-range black NV12
//!   (`Y = 16`, `UV = 128`) whenever expired, cleared, or revoked.

use crate::camera::CAMERA_MAX_AGE_US;
use libloading::Library;
use std::cell::UnsafeCell;
use std::ffi::{CString, c_char, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once, OnceLock, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const VIRTUAL_CAM_NODE_NAME: &str = "PluggedInCamera";
pub const VIRTUAL_CAM_DESCRIPTION: &str = "Plugged-In Camera";
pub const DEFAULT_CAM_WIDTH: u32 = 1280;
pub const DEFAULT_CAM_HEIGHT: u32 = 720;
pub const DEFAULT_CAM_FPS: u32 = 30;
pub const VIRTUAL_CAM_DEADMAN_US: u64 = CAMERA_MAX_AGE_US;

pub const BT709_BLACK_Y: u8 = 16;
pub const BT709_BLACK_UV: u8 = 128;

// Verified PipeWire / SPA constants from system headers.
const PW_VERSION_STREAM_EVENTS: u32 = 2;
const PW_DIRECTION_OUTPUT: u32 = 1;
const PW_ID_ANY: u32 = u32::MAX;
const PW_STREAM_FLAG_MAP_BUFFERS: u32 = 4;
const PW_STREAM_FLAG_DRIVER: u32 = 8;

const PW_STREAM_STATE_ERROR: i32 = -1;
const PW_STREAM_STATE_STREAMING: i32 = 3;

const SPA_DATA_MEM_PTR: u32 = 1;
const SPA_DATA_MEM_FD: u32 = 2;

const SPA_TYPE_ID: u32 = 3;
const SPA_TYPE_INT: u32 = 4;
const SPA_TYPE_RECTANGLE: u32 = 10;
const SPA_TYPE_FRACTION: u32 = 11;
const SPA_TYPE_OBJECT: u32 = 15;
const SPA_TYPE_CHOICE: u32 = 19;

const SPA_CHOICE_RANGE: u32 = 1;
const SPA_CHOICE_FLAGS: u32 = 4;

const SPA_TYPE_OBJECT_FORMAT: u32 = 262_147;
const SPA_TYPE_OBJECT_PARAM_BUFFERS: u32 = 262_148;
const SPA_PARAM_ENUM_FORMAT: u32 = 3;
const SPA_PARAM_BUFFERS: u32 = 5;

const SPA_PARAM_BUFFERS_BUFFERS: u32 = 1;
const SPA_PARAM_BUFFERS_BLOCKS: u32 = 2;
const SPA_PARAM_BUFFERS_SIZE: u32 = 3;
const SPA_PARAM_BUFFERS_STRIDE: u32 = 4;
const SPA_PARAM_BUFFERS_ALIGN: u32 = 5;
const SPA_PARAM_BUFFERS_DATA_TYPE: u32 = 6;

const SPA_MEDIA_TYPE_VIDEO: u32 = 2;
const SPA_MEDIA_SUBTYPE_RAW: u32 = 1;
const SPA_VIDEO_FORMAT_NV12: u32 = 23;

const SPA_FORMAT_MEDIA_TYPE: u32 = 1;
const SPA_FORMAT_MEDIA_SUBTYPE: u32 = 2;
const SPA_FORMAT_VIDEO_FORMAT: u32 = 131_073;
const SPA_FORMAT_VIDEO_SIZE: u32 = 131_075;
const SPA_FORMAT_VIDEO_FRAMERATE: u32 = 131_076;
const SPA_FORMAT_VIDEO_COLOR_RANGE: u32 = 131_084;
const SPA_FORMAT_VIDEO_COLOR_MATRIX: u32 = 131_085;
const SPA_FORMAT_VIDEO_TRANSFER_FUNCTION: u32 = 131_086;
const SPA_FORMAT_VIDEO_COLOR_PRIMARIES: u32 = 131_087;

const SPA_VIDEO_COLOR_RANGE_16_235: u32 = 2;
const SPA_VIDEO_COLOR_MATRIX_BT709: u32 = 3;
const SPA_VIDEO_TRANSFER_BT709: u32 = 5;
const SPA_VIDEO_COLOR_PRIMARIES_BT709: u32 = 1;

const MAX_SLOT_WIDTH: usize = 1920;
const MAX_SLOT_HEIGHT: usize = 1080;
const MAX_SLOT_NV12_BYTES: usize = MAX_SLOT_WIDTH * MAX_SLOT_HEIGHT * 3 / 2;
const NO_SLOT: usize = 3;
const SLOT_COUNT: usize = 3;

static CAM_NONCE: AtomicU64 = AtomicU64::new(1);

// --- Triple-buffered wait-free NV12 frame slot ---

struct SlotFrame {
    width: usize,
    height: usize,
    y_stride: usize,
    uv_stride: usize,
    origin_ts_us: u64,
    slot_gen: u64,
    data: Vec<u8>,
}

impl SlotFrame {
    fn new_empty() -> Self {
        Self {
            width: 0,
            height: 0,
            y_stride: 0,
            uv_stride: 0,
            origin_ts_us: 0,
            slot_gen: 0,
            data: Vec::new(),
        }
    }
}

/// Fill an NV12 destination buffer with pure BT.709 video-range black (`Y=16`, `UV=128`).
pub fn fill_nv12_bt709_black(dst: &mut [u8], width: u32, height: u32, stride: usize) {
    let h = height as usize;
    let w = width as usize;
    let y_bytes = stride.saturating_mul(h);
    let uv_h = h.div_ceil(2);
    let uv_bytes = stride.saturating_mul(uv_h);
    if y_bytes.saturating_add(uv_bytes) > dst.len() {
        dst.fill(BT709_BLACK_Y);
        return;
    }
    if stride == w {
        dst[..y_bytes].fill(BT709_BLACK_Y);
        dst[y_bytes..y_bytes + uv_bytes].fill(BT709_BLACK_UV);
    } else {
        for row in 0..h {
            let start = row * stride;
            dst[start..start + w].fill(BT709_BLACK_Y);
        }
        for row in 0..uv_h {
            let start = y_bytes + row * stride;
            dst[start..start + w].fill(BT709_BLACK_UV);
        }
    }
}

/// Copy an NV12 source frame into a destination NV12 buffer, centering smaller frames or
/// center-cropping larger frames, padding uncovered regions with BT.709 black (`Y=16`, `UV=128`).
#[allow(clippy::too_many_arguments)]
fn copy_nv12_centered(
    src_y: &[u8],
    src_uv: &[u8],
    src_w: usize,
    src_h: usize,
    src_y_stride: usize,
    src_uv_stride: usize,
    dst: &mut [u8],
    dst_w: usize,
    dst_h: usize,
    dst_stride: usize,
) {
    let dst_y_bytes = dst_stride * dst_h;
    let dst_uv_h = dst_h / 2;
    let copy_w = src_w.min(dst_w) & !1;
    let copy_h = src_h.min(dst_h) & !1;
    if copy_w != dst_w || copy_h != dst_h {
        fill_nv12_bt709_black(dst, dst_w as u32, dst_h as u32, dst_stride);
    }
    let src_x0 = (src_w.saturating_sub(copy_w) / 2) & !1;
    let src_y0 = (src_h.saturating_sub(copy_h) / 2) & !1;
    let dst_x0 = (dst_w.saturating_sub(copy_w) / 2) & !1;
    let dst_y0 = (dst_h.saturating_sub(copy_h) / 2) & !1;

    for row in 0..copy_h {
        let s = (src_y0 + row) * src_y_stride + src_x0;
        let d = (dst_y0 + row) * dst_stride + dst_x0;
        dst[d..d + copy_w].copy_from_slice(&src_y[s..s + copy_w]);
    }
    let copy_uv_h = (copy_h / 2).min(dst_uv_h);
    let src_uv_y0 = src_y0 / 2;
    let dst_uv_y0 = dst_y0 / 2;
    for row in 0..copy_uv_h {
        let s = (src_uv_y0 + row) * src_uv_stride + src_x0;
        let d = dst_y_bytes + (dst_uv_y0 + row) * dst_stride + dst_x0;
        dst[d..d + copy_w].copy_from_slice(&src_uv[s..s + copy_w]);
    }
}

/// Wait-free triple-buffered NV12 frame slot shared between the decode worker and the
/// PipeWire `process` callback.
///
/// Guarantees:
/// - The PipeWire `process` callback never takes a mutex or allocates.
/// - `clear()` and `revoke()` atomically bump `clear_gen` so in-flight frames are rejected
///   and any concurrent copy is immediately overwritten with BT.709 black (`Y=16`, `UV=128`).
/// - Frames older than [`VIRTUAL_CAM_DEADMAN_US`] (`250 ms`) always read out as BT.709 black.
pub struct VirtualCamFrameSlot {
    slots: [UnsafeCell<SlotFrame>; SLOT_COUNT],
    /// Packed `(slot_idx & 0b11) | (valid << 2) | (seq << 3)`.
    published: AtomicUsize,
    /// Slot index currently read by the single active reader (`0..=2` or `NO_SLOT`).
    reading_slot: AtomicUsize,
    /// Single-reader lease preventing concurrent `&self` readers from racing on `reading_slot`.
    reader_busy: AtomicBool,
    /// Serialises producers only (never acquired by the PipeWire callback).
    writer_mu: Mutex<()>,
    clear_gen: AtomicU64,
    revoked: AtomicBool,
}

// SAFETY: `reader_busy` ensures at most one active reader touches `reading_slot` or reads any
// `SlotFrame`, and `writer_mu` serialises writers. With 3 slots and `SeqCst` coordination on
// `published` and `reading_slot`, the writer always selects a slot distinct from both
// `published` and `reading_slot`.
unsafe impl Send for VirtualCamFrameSlot {}
// SAFETY: See `Send` invariant above.
unsafe impl Sync for VirtualCamFrameSlot {}

impl Default for VirtualCamFrameSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualCamFrameSlot {
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: [
                UnsafeCell::new(SlotFrame::new_empty()),
                UnsafeCell::new(SlotFrame::new_empty()),
                UnsafeCell::new(SlotFrame::new_empty()),
            ],
            published: AtomicUsize::new(NO_SLOT),
            reading_slot: AtomicUsize::new(NO_SLOT),
            reader_busy: AtomicBool::new(false),
            writer_mu: Mutex::new(()),
            clear_gen: AtomicU64::new(1),
            revoked: AtomicBool::new(false),
        }
    }

    #[inline]
    #[must_use]
    pub fn clear_gen(&self) -> u64 {
        self.clear_gen.load(Ordering::Acquire)
    }

    #[inline]
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    /// Immediately invalidate all buffered frames and advance `clear_gen`.
    pub fn clear(&self) {
        self.clear_gen.fetch_add(1, Ordering::AcqRel);
        let prev = self.published.load(Ordering::Acquire);
        let next_seq = (prev >> 3).wrapping_add(1);
        self.published
            .store(NO_SLOT | (next_seq << 3), Ordering::Release);
    }

    /// Permanently revoke this slot and blank all future reads to BT.709 black.
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
        self.clear();
    }

    /// Publish an NV12 frame only if not revoked, `clear_gen == expected_gen`, and
    /// `now_us - origin_ts_us < VIRTUAL_CAM_DEADMAN_US`.
    #[allow(clippy::too_many_arguments)]
    pub fn push_nv12_at_origin_if_gen(
        &self,
        y_plane: &[u8],
        uv_plane: &[u8],
        width: u32,
        height: u32,
        y_stride: u32,
        uv_stride: u32,
        origin_ts_us: u64,
        expected_gen: u64,
        now_us: u64,
    ) -> bool {
        if width == 0
            || height == 0
            || !width.is_multiple_of(2)
            || !height.is_multiple_of(2)
            || width as usize > MAX_SLOT_WIDTH
            || height as usize > MAX_SLOT_HEIGHT
        {
            return false;
        }
        let w = width as usize;
        let h = height as usize;
        let ys = y_stride as usize;
        let uvs = uv_stride as usize;
        if ys < w || uvs < w {
            return false;
        }
        let y_need = ys.saturating_mul(h);
        let uv_need = uvs.saturating_mul(h / 2);
        if y_plane.len() < y_need || uv_plane.len() < uv_need {
            return false;
        }
        if y_need.saturating_add(uv_need) > MAX_SLOT_NV12_BYTES {
            return false;
        }
        if self.revoked.load(Ordering::Acquire)
            || self.clear_gen.load(Ordering::Acquire) != expected_gen
            || origin_ts_us > now_us
            || now_us.saturating_sub(origin_ts_us) >= VIRTUAL_CAM_DEADMAN_US
        {
            return false;
        }

        let _guard = self
            .writer_mu
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.revoked.load(Ordering::Acquire)
            || self.clear_gen.load(Ordering::Acquire) != expected_gen
        {
            return false;
        }
        let pub_val = self.published.load(Ordering::SeqCst);
        let pub_slot = pub_val & 0b11;
        let read_slot = self.reading_slot.load(Ordering::SeqCst);
        let write_slot = (0..SLOT_COUNT)
            .find(|&idx| idx != pub_slot && idx != read_slot)
            .expect("3 slots guarantees one unused slot");

        // SAFETY: `writer_mu` guarantees exclusive writer access, and `write_slot` is
        // neither `pub_slot` nor `read_slot` (and `SeqCst` orders against the reader's
        // `reading_slot` store + `published` re-read).
        let slot = unsafe { &mut *self.slots[write_slot].get() };
        let compact_y = w * h;
        let compact_uv = w * (h / 2);
        let total = compact_y + compact_uv;
        if slot.data.len() != total {
            slot.data.resize(total, BT709_BLACK_Y);
        }
        for row in 0..h {
            let s = row * ys;
            let d = row * w;
            slot.data[d..d + w].copy_from_slice(&y_plane[s..s + w]);
        }
        for row in 0..(h / 2) {
            let s = row * uvs;
            let d = compact_y + row * w;
            slot.data[d..d + w].copy_from_slice(&uv_plane[s..s + w]);
        }
        slot.width = w;
        slot.height = h;
        slot.y_stride = w;
        slot.uv_stride = w;
        slot.origin_ts_us = origin_ts_us;
        slot.slot_gen = expected_gen;

        if self.revoked.load(Ordering::Acquire)
            || self.clear_gen.load(Ordering::Acquire) != expected_gen
        {
            return false;
        }
        let next_seq = (pub_val >> 3).wrapping_add(1);
        self.published
            .store(write_slot | (1 << 2) | (next_seq << 3), Ordering::Release);
        true
    }

    /// Wait-free read into an NV12 destination buffer. Always outputs pure BT.709 video-range
    /// black (`Y=16`, `UV=128`) when empty, expired (`>= 250 ms`), cleared, revoked, or under
    /// concurrent reader contention. Returns `true` when a live non-black frame was written.
    pub fn read_into_nv12(
        &self,
        dst: &mut [u8],
        dst_w: u32,
        dst_h: u32,
        dst_stride: usize,
        now_us: u64,
    ) -> bool {
        self.read_into_nv12_with_origin(dst, dst_w, dst_h, dst_stride, now_us)
            .is_some()
    }

    /// Wait-free read into an NV12 destination buffer, returning `Some(origin_ts_us)` when a
    /// live non-black frame was written so callers can recheck the deadman immediately before
    /// handing the buffer to PipeWire.
    pub fn read_into_nv12_with_origin(
        &self,
        dst: &mut [u8],
        dst_w: u32,
        dst_h: u32,
        dst_stride: usize,
        now_us: u64,
    ) -> Option<(u64, u64)> {
        if self
            .reader_busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            fill_nv12_bt709_black(dst, dst_w, dst_h, dst_stride);
            return None;
        }
        struct ReaderLease<'a>(&'a VirtualCamFrameSlot);
        impl Drop for ReaderLease<'_> {
            fn drop(&mut self) {
                self.0.reading_slot.store(NO_SLOT, Ordering::Release);
                self.0.reader_busy.store(false, Ordering::Release);
            }
        }
        let reader_lease = ReaderLease(self);

        if self.revoked.load(Ordering::Acquire) {
            drop(reader_lease);
            fill_nv12_bt709_black(dst, dst_w, dst_h, dst_stride);
            return None;
        }
        let gen_before = self.clear_gen.load(Ordering::Acquire);
        let mut chosen = NO_SLOT;
        for _ in 0..4 {
            let pub_val = self.published.load(Ordering::SeqCst);
            let valid = (pub_val & (1 << 2)) != 0;
            let idx = pub_val & 0b11;
            if !valid || idx >= SLOT_COUNT {
                drop(reader_lease);
                fill_nv12_bt709_black(dst, dst_w, dst_h, dst_stride);
                return None;
            }
            self.reading_slot.store(idx, Ordering::SeqCst);
            if self.published.load(Ordering::SeqCst) == pub_val {
                chosen = idx;
                break;
            }
        }
        if chosen >= SLOT_COUNT {
            drop(reader_lease);
            fill_nv12_bt709_black(dst, dst_w, dst_h, dst_stride);
            return None;
        }

        // SAFETY: `reader_busy` guarantees exclusive reader ownership, and
        // `reading_slot == chosen` is fenced with `SeqCst` and confirmed against `published`,
        // preventing the writer from reclaiming `chosen` until `reader_lease` drops.
        let slot = unsafe { &*self.slots[chosen].get() };
        let origin_ts_us = slot.origin_ts_us;
        let live = !self.revoked.load(Ordering::Acquire)
            && slot.slot_gen == gen_before
            && slot.width > 0
            && slot.height > 0
            && origin_ts_us <= now_us
            && now_us.saturating_sub(origin_ts_us) < VIRTUAL_CAM_DEADMAN_US
            && dst_stride >= dst_w as usize
            && dst.len() >= dst_stride * (dst_h as usize + (dst_h as usize).div_ceil(2));

        if live {
            let y_len = slot.y_stride * slot.height;
            copy_nv12_centered(
                &slot.data[..y_len],
                &slot.data[y_len..],
                slot.width,
                slot.height,
                slot.y_stride,
                slot.uv_stride,
                dst,
                dst_w as usize,
                dst_h as usize,
                dst_stride,
            );
        }
        drop(reader_lease);

        if !live
            || self.revoked.load(Ordering::Acquire)
            || self.clear_gen.load(Ordering::Acquire) != gen_before
        {
            fill_nv12_bt709_black(dst, dst_w, dst_h, dst_stride);
            return None;
        }
        Some((origin_ts_us, gen_before))
    }
}

// --- Verified PipeWire 0.3 / SPA 0.2 ABI bindings ---

#[repr(C)]
struct SpaDictItem {
    key: *const c_char,
    value: *const c_char,
}

#[repr(C)]
struct SpaDict {
    flags: u32,
    n_items: u32,
    items: *const SpaDictItem,
}

#[repr(C)]
struct SpaList {
    next: *mut SpaList,
    prev: *mut SpaList,
}

#[repr(C)]
struct SpaHook {
    link: SpaList,
    funcs: *const c_void,
    data: *mut c_void,
    removed: Option<unsafe extern "C" fn(*mut SpaHook)>,
    priv_ptr: *mut c_void,
}

#[repr(C)]
struct SpaChunk {
    offset: u32,
    size: u32,
    stride: i32,
    flags: i32,
}

#[repr(C)]
struct SpaData {
    data_type: u32,
    flags: u32,
    fd: i64,
    mapoffset: u32,
    maxsize: u32,
    data: *mut c_void,
    chunk: *mut SpaChunk,
}

#[repr(C)]
struct SpaBuffer {
    n_metas: u32,
    n_datas: u32,
    metas: *mut c_void,
    datas: *mut SpaData,
}

#[repr(C)]
struct PwBuffer {
    buffer: *mut SpaBuffer,
    user_data: *mut c_void,
    size: u64,
    requested: u64,
    time: u64,
}

#[repr(C)]
struct PwStreamEvents {
    version: u32,
    destroy: Option<unsafe extern "C" fn(*mut c_void)>,
    state_changed: Option<unsafe extern "C" fn(*mut c_void, i32, i32, *const c_char)>,
    control_info: Option<unsafe extern "C" fn(*mut c_void, u32, *const c_void)>,
    io_changed: Option<unsafe extern "C" fn(*mut c_void, u32, *mut c_void, u32)>,
    param_changed: Option<unsafe extern "C" fn(*mut c_void, u32, *const c_void)>,
    add_buffer: Option<unsafe extern "C" fn(*mut c_void, *mut PwBuffer)>,
    remove_buffer: Option<unsafe extern "C" fn(*mut c_void, *mut PwBuffer)>,
    process: Option<unsafe extern "C" fn(*mut c_void)>,
    drained: Option<unsafe extern "C" fn(*mut c_void)>,
    command: Option<unsafe extern "C" fn(*mut c_void, *const c_void)>,
    trigger_done: Option<unsafe extern "C" fn(*mut c_void)>,
}

const _: () = {
    assert!(std::mem::size_of::<SpaDictItem>() == 16);
    assert!(std::mem::size_of::<SpaDict>() == 16);
    assert!(std::mem::size_of::<SpaList>() == 16);
    assert!(std::mem::size_of::<SpaHook>() == 48);
    assert!(std::mem::size_of::<SpaChunk>() == 16);
    assert!(std::mem::size_of::<SpaData>() == 40);
    assert!(std::mem::size_of::<SpaBuffer>() == 24);
    assert!(std::mem::size_of::<PwBuffer>() == 40);
    assert!(std::mem::size_of::<PwStreamEvents>() == 96);
};

enum PwThreadLoop {}
enum PwLoop {}
enum PwProperties {}
enum PwStream {}

type PwInitFn = unsafe extern "C" fn(*mut i32, *mut *mut *mut c_char);
type PwThreadLoopNewFn = unsafe extern "C" fn(*const c_char, *const SpaDict) -> *mut PwThreadLoop;
type PwThreadLoopDestroyFn = unsafe extern "C" fn(*mut PwThreadLoop);
type PwThreadLoopGetLoopFn = unsafe extern "C" fn(*mut PwThreadLoop) -> *mut PwLoop;
type PwThreadLoopStartFn = unsafe extern "C" fn(*mut PwThreadLoop) -> i32;
type PwThreadLoopStopFn = unsafe extern "C" fn(*mut PwThreadLoop);
type PwThreadLoopLockFn = unsafe extern "C" fn(*mut PwThreadLoop);
type PwThreadLoopUnlockFn = unsafe extern "C" fn(*mut PwThreadLoop);

type PwPropertiesNewDictFn = unsafe extern "C" fn(*const SpaDict) -> *mut PwProperties;
type PwStreamNewSimpleFn = unsafe extern "C" fn(
    *mut PwLoop,
    *const c_char,
    *mut PwProperties,
    *const PwStreamEvents,
    *mut c_void,
) -> *mut PwStream;
type PwStreamDestroyFn = unsafe extern "C" fn(*mut PwStream);
type PwStreamConnectFn =
    unsafe extern "C" fn(*mut PwStream, u32, u32, u32, *mut *const c_void, u32) -> i32;
type PwStreamDisconnectFn = unsafe extern "C" fn(*mut PwStream) -> i32;
type PwStreamDequeueBufferFn = unsafe extern "C" fn(*mut PwStream) -> *mut PwBuffer;
type PwStreamQueueBufferFn = unsafe extern "C" fn(*mut PwStream, *mut PwBuffer) -> i32;
type PwStreamIsDrivingFn = unsafe extern "C" fn(*mut PwStream) -> bool;
type PwStreamTriggerProcessFn = unsafe extern "C" fn(*mut PwStream) -> i32;
type PwStreamGetNodeIdFn = unsafe extern "C" fn(*mut PwStream) -> u32;

struct PipeWireApi {
    pw_init: PwInitFn,
    thread_loop_new: PwThreadLoopNewFn,
    thread_loop_destroy: PwThreadLoopDestroyFn,
    thread_loop_get_loop: PwThreadLoopGetLoopFn,
    thread_loop_start: PwThreadLoopStartFn,
    thread_loop_stop: PwThreadLoopStopFn,
    thread_loop_lock: PwThreadLoopLockFn,
    thread_loop_unlock: PwThreadLoopUnlockFn,
    properties_new_dict: PwPropertiesNewDictFn,
    stream_new_simple: PwStreamNewSimpleFn,
    stream_destroy: PwStreamDestroyFn,
    stream_connect: PwStreamConnectFn,
    stream_disconnect: PwStreamDisconnectFn,
    stream_dequeue_buffer: PwStreamDequeueBufferFn,
    stream_queue_buffer: PwStreamQueueBufferFn,
    stream_is_driving: PwStreamIsDrivingFn,
    stream_trigger_process: PwStreamTriggerProcessFn,
    stream_get_node_id: PwStreamGetNodeIdFn,
}

impl PipeWireApi {
    fn get() -> Result<&'static Self, String> {
        static API: OnceLock<Result<PipeWireApi, String>> = OnceLock::new();
        static INIT: Once = Once::new();
        let res = API.get_or_init(|| {
            // SAFETY: Load system PipeWire library once and keep it resident because `pw_init`
            // installs process-global state.
            let lib = unsafe { Library::new("libpipewire-0.3.so.0") }
                .map_err(|e| format!("libpipewire-0.3.so.0 unavailable: {e}"))?;
            let lib = Box::leak(Box::new(lib));
            let err = |e: libloading::Error| format!("libpipewire symbol unavailable: {e}");
            // SAFETY: Function pointer signatures match `/usr/include/pipewire-0.3/pipewire/*.h`.
            // `lib` is leaked for the lifetime of the process.
            let api = unsafe {
                PipeWireApi {
                    pw_init: *lib.get(b"pw_init\0").map_err(err)?,
                    thread_loop_new: *lib.get(b"pw_thread_loop_new\0").map_err(err)?,
                    thread_loop_destroy: *lib.get(b"pw_thread_loop_destroy\0").map_err(err)?,
                    thread_loop_get_loop: *lib.get(b"pw_thread_loop_get_loop\0").map_err(err)?,
                    thread_loop_start: *lib.get(b"pw_thread_loop_start\0").map_err(err)?,
                    thread_loop_stop: *lib.get(b"pw_thread_loop_stop\0").map_err(err)?,
                    thread_loop_lock: *lib.get(b"pw_thread_loop_lock\0").map_err(err)?,
                    thread_loop_unlock: *lib.get(b"pw_thread_loop_unlock\0").map_err(err)?,
                    properties_new_dict: *lib.get(b"pw_properties_new_dict\0").map_err(err)?,
                    stream_new_simple: *lib.get(b"pw_stream_new_simple\0").map_err(err)?,
                    stream_destroy: *lib.get(b"pw_stream_destroy\0").map_err(err)?,
                    stream_connect: *lib.get(b"pw_stream_connect\0").map_err(err)?,
                    stream_disconnect: *lib.get(b"pw_stream_disconnect\0").map_err(err)?,
                    stream_dequeue_buffer: *lib.get(b"pw_stream_dequeue_buffer\0").map_err(err)?,
                    stream_queue_buffer: *lib.get(b"pw_stream_queue_buffer\0").map_err(err)?,
                    stream_is_driving: *lib.get(b"pw_stream_is_driving\0").map_err(err)?,
                    stream_trigger_process: *lib
                        .get(b"pw_stream_trigger_process\0")
                        .map_err(err)?,
                    stream_get_node_id: *lib.get(b"pw_stream_get_node_id\0").map_err(err)?,
                }
            };
            INIT.call_once(|| {
                // SAFETY: Calling `pw_init(NULL, NULL)` once per process is the documented API.
                unsafe { (api.pw_init)(ptr::null_mut(), ptr::null_mut()) };
            });
            Ok(api)
        });
        res.as_ref().map_err(Clone::clone)
    }
}

#[repr(C, align(8))]
struct AlignedPod<const N: usize>([u32; N]);

/// Build the exact verified `SPA_PARAM_EnumFormat` NV12 BT.709 video-range pod (264 bytes).
fn build_nv12_format_pod(width: u32, height: u32, fps: u32) -> AlignedPod<66> {
    AlignedPod([
        256,
        SPA_TYPE_OBJECT,
        SPA_TYPE_OBJECT_FORMAT,
        SPA_PARAM_ENUM_FORMAT,
        // mediaType = video
        SPA_FORMAT_MEDIA_TYPE,
        0,
        4,
        SPA_TYPE_ID,
        SPA_MEDIA_TYPE_VIDEO,
        0,
        // mediaSubtype = raw
        SPA_FORMAT_MEDIA_SUBTYPE,
        0,
        4,
        SPA_TYPE_ID,
        SPA_MEDIA_SUBTYPE_RAW,
        0,
        // format = NV12
        SPA_FORMAT_VIDEO_FORMAT,
        0,
        4,
        SPA_TYPE_ID,
        SPA_VIDEO_FORMAT_NV12,
        0,
        // size = Rectangle(width, height)
        SPA_FORMAT_VIDEO_SIZE,
        0,
        8,
        SPA_TYPE_RECTANGLE,
        width,
        height,
        // framerate = Range(default=fps/1, min=1/1, max=60/1)
        SPA_FORMAT_VIDEO_FRAMERATE,
        0,
        40,
        SPA_TYPE_CHOICE,
        SPA_CHOICE_RANGE,
        0,
        8,
        SPA_TYPE_FRACTION,
        fps,
        1,
        1,
        1,
        60,
        1,
        // colorRange = 16_235
        SPA_FORMAT_VIDEO_COLOR_RANGE,
        0,
        4,
        SPA_TYPE_ID,
        SPA_VIDEO_COLOR_RANGE_16_235,
        0,
        // colorMatrix = BT709
        SPA_FORMAT_VIDEO_COLOR_MATRIX,
        0,
        4,
        SPA_TYPE_ID,
        SPA_VIDEO_COLOR_MATRIX_BT709,
        0,
        // transferFunction = BT709
        SPA_FORMAT_VIDEO_TRANSFER_FUNCTION,
        0,
        4,
        SPA_TYPE_ID,
        SPA_VIDEO_TRANSFER_BT709,
        0,
        // colorPrimaries = BT709
        SPA_FORMAT_VIDEO_COLOR_PRIMARIES,
        0,
        4,
        SPA_TYPE_ID,
        SPA_VIDEO_COLOR_PRIMARIES_BT709,
        0,
    ])
}

/// Build the exact verified `SPA_PARAM_Buffers` pod (200 bytes) for NV12 frames.
fn build_buffer_param_pod(width: u32, height: u32) -> AlignedPod<50> {
    let size = width * height * 3 / 2;
    let data_types = (1u32 << SPA_DATA_MEM_PTR) | (1u32 << SPA_DATA_MEM_FD);
    AlignedPod([
        192,
        SPA_TYPE_OBJECT,
        SPA_TYPE_OBJECT_PARAM_BUFFERS,
        SPA_PARAM_BUFFERS,
        // buffers = Range(4, 2, 8)
        SPA_PARAM_BUFFERS_BUFFERS,
        0,
        28,
        SPA_TYPE_CHOICE,
        SPA_CHOICE_RANGE,
        0,
        4,
        SPA_TYPE_INT,
        4,
        2,
        8,
        0,
        // blocks = 1
        SPA_PARAM_BUFFERS_BLOCKS,
        0,
        4,
        SPA_TYPE_INT,
        1,
        0,
        // size
        SPA_PARAM_BUFFERS_SIZE,
        0,
        4,
        SPA_TYPE_INT,
        size,
        0,
        // stride
        SPA_PARAM_BUFFERS_STRIDE,
        0,
        4,
        SPA_TYPE_INT,
        width,
        0,
        // align
        SPA_PARAM_BUFFERS_ALIGN,
        0,
        4,
        SPA_TYPE_INT,
        16,
        0,
        // dataType = Flags(MemPtr | MemFd)
        SPA_PARAM_BUFFERS_DATA_TYPE,
        0,
        20,
        SPA_TYPE_CHOICE,
        SPA_CHOICE_FLAGS,
        0,
        4,
        SPA_TYPE_INT,
        data_types,
        0,
    ])
}

struct StreamCallbackState {
    api: &'static PipeWireApi,
    stream: AtomicUsize,
    slot: Arc<VirtualCamFrameSlot>,
    width: u32,
    height: u32,
    stream_state: AtomicI32,
    failed: AtomicBool,
}

unsafe extern "C" fn on_state_changed(
    userdata: *mut c_void,
    _old: i32,
    state: i32,
    _error: *const c_char,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if userdata.is_null() {
            return;
        }
        // SAFETY: `userdata` is owned by `VirtualCam` until after `pw_thread_loop_stop`
        // and `pw_stream_destroy` complete.
        let st = unsafe { &*userdata.cast::<StreamCallbackState>() };
        st.stream_state.store(state, Ordering::Release);
        if state == PW_STREAM_STATE_ERROR {
            st.failed.store(true, Ordering::Release);
        }
    }));
}

unsafe extern "C" fn on_process(userdata: *mut c_void) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if userdata.is_null() {
            return;
        }
        // SAFETY: `userdata` is owned by `VirtualCam` until after `pw_thread_loop_stop`
        // and `pw_stream_destroy` complete.
        let st = unsafe { &*userdata.cast::<StreamCallbackState>() };
        let stream_ptr = st.stream.load(Ordering::Acquire) as *mut PwStream;
        if stream_ptr.is_null() {
            return;
        }
        // SAFETY: `stream_ptr` is the live connected `pw_stream` for this callback.
        let pw_buf = unsafe { (st.api.stream_dequeue_buffer)(stream_ptr) };
        if pw_buf.is_null() {
            return;
        }
        // SAFETY: `pw_buf` was returned non-null by `pw_stream_dequeue_buffer`.
        let spa_buf = unsafe { (*pw_buf).buffer };
        if !spa_buf.is_null() {
            // SAFETY: `spa_buf` was checked non-null above.
            let (n_datas, datas) = unsafe { ((*spa_buf).n_datas, (*spa_buf).datas) };
            if n_datas >= 1 && !datas.is_null() {
                // SAFETY: `datas` has at least `n_datas >= 1` valid `SpaData` entries.
                let d = unsafe { &mut *datas };
                let stride = st.width as usize;
                let frame_bytes = stride * (st.height as usize) * 3 / 2;
                if !d.data.is_null() && (d.maxsize as usize) >= frame_bytes {
                    // SAFETY: PipeWire mapped `[d.data, d.data + d.maxsize)` for exclusive write
                    // between `dequeue_buffer` and `queue_buffer`.
                    let dst =
                        unsafe { std::slice::from_raw_parts_mut(d.data.cast::<u8>(), frame_bytes) };
                    let now_us = crate::now_monotonic_us();
                    let copied_origin = st
                        .slot
                        .read_into_nv12_with_origin(dst, st.width, st.height, stride, now_us);
                    if !d.chunk.is_null() {
                        // SAFETY: `d.chunk` is owned by the dequeued `spa_buffer`.
                        let chunk = unsafe { &mut *d.chunk };
                        chunk.offset = 0;
                        chunk.size = frame_bytes as u32;
                        chunk.stride = st.width as i32;
                        chunk.flags = 0;
                    }
                    // Recheck the 250 ms privacy deadman, clear_gen, and revocation immediately
                    // before queuing the buffer to PipeWire in case the copy outlasted the budget
                    // or a mute/flip cleared the slot after copy completion.
                    if let Some((origin_us, read_clear_gen)) = copied_origin {
                        let queue_us = crate::now_monotonic_us();
                        if st.slot.is_revoked()
                            || st.slot.clear_gen() != read_clear_gen
                            || origin_us > queue_us
                            || queue_us.saturating_sub(origin_us) >= VIRTUAL_CAM_DEADMAN_US
                        {
                            fill_nv12_bt709_black(dst, st.width, st.height, stride);
                        }
                    }
                }
            }
        }
        // SAFETY: Always return the dequeued buffer to PipeWire.
        unsafe {
            let _ = (st.api.stream_queue_buffer)(stream_ptr, pw_buf);
        }
    }));
}

static STREAM_EVENTS: PwStreamEvents = PwStreamEvents {
    version: PW_VERSION_STREAM_EVENTS,
    destroy: None,
    state_changed: Some(on_state_changed),
    control_info: None,
    io_changed: None,
    param_changed: None,
    add_buffer: None,
    remove_buffer: None,
    process: Some(on_process),
    drained: None,
    command: None,
    trigger_done: None,
};

/// Active zero-root Linux PipeWire native virtual camera (`"Plugged-In Camera"`).
///
/// Dropping or calling [`Self::revoke`] immediately revokes the [`VirtualCamFrameSlot`],
/// stops the driver thread, disconnects and destroys the PipeWire stream so the OS camera
/// node disappears cleanly.
pub struct VirtualCam {
    api: &'static PipeWireApi,
    thread_loop: *mut PwThreadLoop,
    stream: *mut PwStream,
    cb_state: *mut StreamCallbackState,
    slot: Arc<VirtualCamFrameSlot>,
    driver_stop_tx: Option<mpsc::Sender<()>>,
    driver_thread: Option<JoinHandle<()>>,
    source_node_name: String,
    node_id: u32,
    loop_started: bool,
    stream_connected: bool,
    revoked: bool,
}

// SAFETY: Exclusively owned by the camera worker thread; PipeWire callbacks synchronise via
// `pw_thread_loop_lock` and wait-free `VirtualCamFrameSlot` atomics.
unsafe impl Send for VirtualCam {}

impl VirtualCam {
    /// Publish `"Plugged-In Camera"` (`Video/Source`, `media.role=Camera`, NV12 `1280x720@30fps`)
    /// directly via `libpipewire-0.3.so.0`.
    pub fn open() -> Result<Self, String> {
        Self::open_with_format(DEFAULT_CAM_WIDTH, DEFAULT_CAM_HEIGHT, DEFAULT_CAM_FPS)
    }

    /// Publish `"Plugged-In Camera"` with explicit NV12 dimensions and nominal framerate.
    pub fn open_with_format(width: u32, height: u32, fps: u32) -> Result<Self, String> {
        if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(format!(
                "invalid virtual camera dimensions {width}x{height}"
            ));
        }
        let fps = fps.clamp(1, 60);
        let api = PipeWireApi::get()?;

        let pid = std::process::id();
        let nonce = CAM_NONCE.fetch_add(1, Ordering::Relaxed);
        let source_node_name = format!("{VIRTUAL_CAM_NODE_NAME}-{pid}-{nonce}");
        let loop_name = CString::new(format!("plugged-in-cam-{pid}-{nonce}"))
            .map_err(|_| "invalid loop name".to_owned())?;
        let node_name_c =
            CString::new(source_node_name.as_str()).map_err(|_| "invalid node name".to_owned())?;
        let desc_c =
            CString::new(VIRTUAL_CAM_DESCRIPTION).map_err(|_| "invalid description".to_owned())?;

        let slot = Arc::new(VirtualCamFrameSlot::new());
        let cb_state = Box::into_raw(Box::new(StreamCallbackState {
            api,
            stream: AtomicUsize::new(0),
            slot: Arc::clone(&slot),
            width,
            height,
            stream_state: AtomicI32::new(0),
            failed: AtomicBool::new(false),
        }));

        let mut cam = Self {
            api,
            thread_loop: ptr::null_mut(),
            stream: ptr::null_mut(),
            cb_state,
            slot,
            driver_stop_tx: None,
            driver_thread: None,
            source_node_name,
            node_id: PW_ID_ANY,
            loop_started: false,
            stream_connected: false,
            revoked: false,
        };

        // SAFETY: Strict PipeWire lifecycle; any early error runs `Drop` in reverse order.
        unsafe {
            cam.thread_loop = (api.thread_loop_new)(loop_name.as_ptr(), ptr::null());
            if cam.thread_loop.is_null() {
                return Err("pw_thread_loop_new failed".into());
            }
            let pw_loop = (api.thread_loop_get_loop)(cam.thread_loop);
            if pw_loop.is_null() {
                return Err("pw_thread_loop_get_loop returned null".into());
            }

            let items = [
                SpaDictItem {
                    key: c"media.type".as_ptr(),
                    value: c"Video".as_ptr(),
                },
                SpaDictItem {
                    key: c"media.category".as_ptr(),
                    value: c"Source".as_ptr(),
                },
                SpaDictItem {
                    key: c"media.class".as_ptr(),
                    value: c"Video/Source".as_ptr(),
                },
                SpaDictItem {
                    key: c"media.role".as_ptr(),
                    value: c"Camera".as_ptr(),
                },
                SpaDictItem {
                    key: c"node.name".as_ptr(),
                    value: node_name_c.as_ptr(),
                },
                SpaDictItem {
                    key: c"node.description".as_ptr(),
                    value: desc_c.as_ptr(),
                },
                SpaDictItem {
                    key: c"node.virtual".as_ptr(),
                    value: c"true".as_ptr(),
                },
                SpaDictItem {
                    key: c"node.driver".as_ptr(),
                    value: c"true".as_ptr(),
                },
            ];
            let dict = SpaDict {
                flags: 0,
                n_items: items.len() as u32,
                items: items.as_ptr(),
            };
            if (api.thread_loop_start)(cam.thread_loop) < 0 {
                return Err("pw_thread_loop_start failed".into());
            }
            cam.loop_started = true;

            (api.thread_loop_lock)(cam.thread_loop);
            let props = (api.properties_new_dict)(&dict);
            if props.is_null() {
                (api.thread_loop_unlock)(cam.thread_loop);
                return Err("pw_properties_new_dict failed".into());
            }

            cam.stream = (api.stream_new_simple)(
                pw_loop,
                desc_c.as_ptr(),
                props,
                &STREAM_EVENTS,
                cam.cb_state.cast(),
            );
            if cam.stream.is_null() {
                (api.thread_loop_unlock)(cam.thread_loop);
                return Err("pw_stream_new_simple failed".into());
            }
            (*cam.cb_state)
                .stream
                .store(cam.stream as usize, Ordering::Release);

            let fmt_pod = build_nv12_format_pod(width, height, fps);
            let buf_pod = build_buffer_param_pod(width, height);
            let mut params: [*const c_void; 2] =
                [fmt_pod.0.as_ptr().cast(), buf_pod.0.as_ptr().cast()];

            let rc = (api.stream_connect)(
                cam.stream,
                PW_DIRECTION_OUTPUT,
                PW_ID_ANY,
                PW_STREAM_FLAG_DRIVER | PW_STREAM_FLAG_MAP_BUFFERS,
                params.as_mut_ptr(),
                params.len() as u32,
            );
            (api.thread_loop_unlock)(cam.thread_loop);
            if rc < 0 {
                return Err(format!("pw_stream_connect failed ({rc})"));
            }
            cam.stream_connected = true;

            // Brief wait for PipeWire to assign a node ID (non-fatal if no consumer links yet).
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                (api.thread_loop_lock)(cam.thread_loop);
                let id = (api.stream_get_node_id)(cam.stream);
                let st = (*cam.cb_state).stream_state.load(Ordering::Acquire);
                (api.thread_loop_unlock)(cam.thread_loop);
                if st == PW_STREAM_STATE_ERROR {
                    return Err("PipeWire virtual camera stream entered error state".into());
                }
                if id != PW_ID_ANY {
                    cam.node_id = id;
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }

        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let tl_usize = cam.thread_loop as usize;
        let stream_usize = cam.stream as usize;
        let cb_usize = cam.cb_state as usize;
        let frame_period = Duration::from_micros(1_000_000 / u64::from(fps));
        let driver = thread::Builder::new()
            .name("plugged-in-cam-driver".into())
            .spawn(move || {
                let tl = tl_usize as *mut PwThreadLoop;
                let stream = stream_usize as *mut PwStream;
                let cb = cb_usize as *const StreamCallbackState;
                loop {
                    match stop_rx.recv_timeout(frame_period) {
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            // SAFETY: `driver_thread` is joined in `VirtualCam::revoke`/`Drop`
                            // before `thread_loop`, `stream`, or `cb_state` are destroyed.
                            unsafe {
                                (api.thread_loop_lock)(tl);
                                if (*cb).stream_state.load(Ordering::Acquire)
                                    == PW_STREAM_STATE_STREAMING
                                    && (api.stream_is_driving)(stream)
                                {
                                    let _ = (api.stream_trigger_process)(stream);
                                }
                                (api.thread_loop_unlock)(tl);
                            }
                        }
                    }
                }
            })
            .map_err(|e| format!("failed to spawn virtual camera driver thread: {e}"))?;
        cam.driver_stop_tx = Some(stop_tx);
        cam.driver_thread = Some(driver);

        Ok(cam)
    }

    #[must_use]
    pub fn source_node_name(&self) -> &str {
        &self.source_node_name
    }

    #[must_use]
    pub fn node_id(&self) -> u32 {
        self.node_id
    }

    #[must_use]
    pub fn slot(&self) -> Arc<VirtualCamFrameSlot> {
        Arc::clone(&self.slot)
    }

    pub fn check_healthy(&self) -> Result<(), String> {
        if self.revoked {
            return Err("virtual camera revoked".into());
        }
        if self.cb_state.is_null() {
            return Err("virtual camera state unavailable".into());
        }
        // SAFETY: `cb_state` remains live until `Drop`.
        let st = unsafe { &*self.cb_state };
        if st.failed.load(Ordering::Acquire) {
            return Err("PipeWire virtual camera stream failed".into());
        }
        Ok(())
    }

    /// Push a fresh NV12 frame into the slot only if `clear_gen == expected_gen` and within
    /// the `250 ms` privacy deadman.
    #[allow(clippy::too_many_arguments)]
    pub fn push_nv12_at_origin_if_gen(
        &self,
        y_plane: &[u8],
        uv_plane: &[u8],
        width: u32,
        height: u32,
        y_stride: u32,
        uv_stride: u32,
        origin_ts_us: u64,
        expected_gen: u64,
    ) -> bool {
        self.slot.push_nv12_at_origin_if_gen(
            y_plane,
            uv_plane,
            width,
            height,
            y_stride,
            uv_stride,
            origin_ts_us,
            expected_gen,
            crate::now_monotonic_us(),
        )
    }

    /// Immediately revoke the frame slot, stop the driver, disconnect and destroy the node.
    pub fn revoke(&mut self) {
        if self.revoked {
            return;
        }
        self.revoked = true;
        self.slot.revoke();
        if let Some(tx) = self.driver_stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.driver_thread.take() {
            let _ = handle.join();
        }
        // SAFETY: `driver_thread` has joined; stop the PipeWire loop WITHOUT holding the lock
        // before disconnecting/destroying `stream`, `thread_loop`, and freeing `cb_state`.
        unsafe {
            if self.loop_started && !self.thread_loop.is_null() {
                (self.api.thread_loop_stop)(self.thread_loop);
                self.loop_started = false;
            }
            if !self.stream.is_null() {
                if self.stream_connected {
                    let _ = (self.api.stream_disconnect)(self.stream);
                    self.stream_connected = false;
                }
                (self.api.stream_destroy)(self.stream);
                self.stream = ptr::null_mut();
            }
            if !self.thread_loop.is_null() {
                (self.api.thread_loop_destroy)(self.thread_loop);
                self.thread_loop = ptr::null_mut();
            }
            if !self.cb_state.is_null() {
                drop(Box::from_raw(self.cb_state));
                self.cb_state = ptr::null_mut();
            }
        }
    }
}

impl Drop for VirtualCam {
    fn drop(&mut self) {
        self.revoke();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_slot_deadman_clear_gen_and_revoke_output_bt709_black() {
        let slot = VirtualCamFrameSlot::new();
        let w = 16u32;
        let h = 16u32;
        let stride = w as usize;
        let mut dst = vec![0xAAu8; stride * h as usize * 3 / 2];

        // Empty slot -> pure BT.709 black (Y=16, UV=128).
        assert!(!slot.read_into_nv12(&mut dst, w, h, stride, 1000));
        assert!(
            dst[..stride * h as usize]
                .iter()
                .all(|&b| b == BT709_BLACK_Y)
        );
        assert!(
            dst[stride * h as usize..]
                .iter()
                .all(|&b| b == BT709_BLACK_UV)
        );

        let g0 = slot.clear_gen();
        let y = vec![200u8; (w * h) as usize];
        let uv = vec![50u8; (w * h / 2) as usize];
        assert!(slot.push_nv12_at_origin_if_gen(&y, &uv, w, h, w, w, 1000, g0, 1010));

        // Fresh frame (< 250 ms) reads out live pixels.
        assert!(slot.read_into_nv12(&mut dst, w, h, stride, 1000 + VIRTUAL_CAM_DEADMAN_US - 1));
        assert!(dst[..stride * h as usize].iter().all(|&b| b == 200));
        assert!(dst[stride * h as usize..].iter().all(|&b| b == 50));

        // At exactly 250 ms deadman expires -> pure BT.709 black.
        assert!(!slot.read_into_nv12(&mut dst, w, h, stride, 1000 + VIRTUAL_CAM_DEADMAN_US));
        assert!(
            dst[..stride * h as usize]
                .iter()
                .all(|&b| b == BT709_BLACK_Y)
        );
        assert!(
            dst[stride * h as usize..]
                .iter()
                .all(|&b| b == BT709_BLACK_UV)
        );

        // clear() advances clear_gen and rejects stale-gen pushes.
        slot.clear();
        assert_ne!(slot.clear_gen(), g0);
        assert!(!slot.push_nv12_at_origin_if_gen(&y, &uv, w, h, w, w, 2000, g0, 2005));
        let g1 = slot.clear_gen();
        assert!(slot.push_nv12_at_origin_if_gen(&y, &uv, w, h, w, w, 2000, g1, 2005));
        assert!(slot.read_into_nv12(&mut dst, w, h, stride, 2010));

        // revoke() permanently blanks.
        slot.revoke();
        assert!(slot.is_revoked());
        let g2 = slot.clear_gen();
        assert!(!slot.push_nv12_at_origin_if_gen(&y, &uv, w, h, w, w, 3000, g2, 3005));
        assert!(!slot.read_into_nv12(&mut dst, w, h, stride, 3010));
        assert!(
            dst[..stride * h as usize]
                .iter()
                .all(|&b| b == BT709_BLACK_Y)
        );
        assert!(
            dst[stride * h as usize..]
                .iter()
                .all(|&b| b == BT709_BLACK_UV)
        );
    }

    #[test]
    fn frame_slot_centers_smaller_nv12_with_bt709_black_borders() {
        let slot = VirtualCamFrameSlot::new();
        let g0 = slot.clear_gen();
        let y = vec![180u8; 4 * 4];
        let uv = vec![200u8; 4 * 2];
        assert!(slot.push_nv12_at_origin_if_gen(&y, &uv, 4, 4, 4, 4, 100, g0, 110));
        let mut dst = vec![0u8; 8 * 8 * 3 / 2];
        assert!(slot.read_into_nv12(&mut dst, 8, 8, 8, 120));
        // Top border row is BT.709 black Y=16.
        assert!(dst[0..8].iter().all(|&b| b == BT709_BLACK_Y));
        // Centered pixel (row 2, col 2) is 180.
        assert_eq!(dst[2 * 8 + 2], 180);
    }

    #[test]
    fn frame_slot_concurrent_readers_and_writer_are_sound_and_tear_free() {
        let slot = Arc::new(VirtualCamFrameSlot::new());
        let g0 = slot.clear_gen();
        let w = 32u32;
        let h = 16u32;
        let stride = w as usize;
        let y_len = stride * h as usize;

        // Deterministic contention fallback: while `reader_busy` is held, a concurrent reader
        // outputs BT.709 black and leaves `reading_slot` untouched.
        let y_init = vec![64u8; y_len];
        let uv_init = vec![65u8; y_len / 2];
        assert!(slot.push_nv12_at_origin_if_gen(&y_init, &uv_init, w, h, w, w, 100, g0, 110));
        slot.reading_slot.store(1, Ordering::Release);
        slot.reader_busy.store(true, Ordering::Release);
        let mut contend_buf = vec![0xFFu8; y_len * 3 / 2];
        assert!(!slot.read_into_nv12(&mut contend_buf, w, h, stride, 120));
        assert_eq!(slot.reading_slot.load(Ordering::Acquire), 1);
        assert!(contend_buf[..y_len].iter().all(|&b| b == BT709_BLACK_Y));
        assert!(contend_buf[y_len..].iter().all(|&b| b == BT709_BLACK_UV));
        slot.reading_slot.store(NO_SLOT, Ordering::Release);
        slot.reader_busy.store(false, Ordering::Release);

        // Multi-threaded stress: 1 writer + 2 concurrent readers.
        let stop = Arc::new(AtomicBool::new(false));
        let live_reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fallback_reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let writer_slot = Arc::clone(&slot);
        let writer_stop = Arc::clone(&stop);
        let writer = thread::spawn(move || {
            for i in 0u32..4000 {
                let tag = (i % 200) as u8 + 20;
                let y = vec![tag; y_len];
                let uv = vec![tag.wrapping_add(1); y_len / 2];
                let _ =
                    writer_slot.push_nv12_at_origin_if_gen(&y, &uv, w, h, w, w, 1_000, g0, 1_010);
            }
            writer_stop.store(true, Ordering::Release);
        });

        let mut readers = Vec::new();
        for _ in 0..2 {
            let r_slot = Arc::clone(&slot);
            let r_stop = Arc::clone(&stop);
            let r_live = Arc::clone(&live_reads);
            let r_fallback = Arc::clone(&fallback_reads);
            readers.push(thread::spawn(move || {
                let mut buf = vec![0u8; y_len * 3 / 2];
                let mut reads = 0usize;
                while !r_stop.load(Ordering::Acquire) || reads < 200 {
                    let is_live = r_slot.read_into_nv12(&mut buf, w, h, stride, 1_020);
                    if is_live {
                        let tag = buf[0];
                        assert!(
                            buf[..y_len].iter().all(|&b| b == tag),
                            "torn Y plane observed"
                        );
                        assert!(
                            buf[y_len..].iter().all(|&b| b == tag.wrapping_add(1)),
                            "torn UV plane observed"
                        );
                        r_live.fetch_add(1, Ordering::Relaxed);
                    } else {
                        assert!(buf[..y_len].iter().all(|&b| b == BT709_BLACK_Y));
                        assert!(buf[y_len..].iter().all(|&b| b == BT709_BLACK_UV));
                        r_fallback.fetch_add(1, Ordering::Relaxed);
                    }
                    reads += 1;
                }
            }));
        }

        writer.join().expect("writer panicked");
        for r in readers {
            r.join().expect("reader panicked");
        }
        assert!(live_reads.load(Ordering::Relaxed) > 0);
        assert_eq!(slot.reading_slot.load(Ordering::Acquire), NO_SLOT);
        assert!(!slot.reader_busy.load(Ordering::Acquire));
    }

    #[test]
    fn live_pipewire_virtual_camera_publishes_and_tears_down() {
        let runtime = std::env::var_os("XDG_RUNTIME_DIR");
        let has_pw = runtime
            .as_ref()
            .is_some_and(|dir| std::path::Path::new(dir).join("pipewire-0").exists());
        if !has_pw {
            eprintln!("skipping live PipeWire virtual camera test (no pipewire-0 socket)");
            return;
        }
        let mut cam = VirtualCam::open().expect("open live PipeWire virtual camera");
        assert!(cam.source_node_name().starts_with(VIRTUAL_CAM_NODE_NAME));
        assert_ne!(cam.node_id(), PW_ID_ANY);
        cam.check_healthy().unwrap();
        let name = cam.source_node_name().to_owned();

        // Confirm node appears in pw-cli dump when pw-cli is installed.
        if let Ok(out) = std::process::Command::new("pw-cli")
            .args(["list-objects", "Node"])
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                text.contains(&name),
                "expected PipeWire node {name} in pw-cli output"
            );
            assert!(
                text.contains(VIRTUAL_CAM_DESCRIPTION),
                "expected description {VIRTUAL_CAM_DESCRIPTION} in pw-cli output"
            );
        }

        cam.revoke();
        assert!(cam.check_healthy().is_err());

        // Confirm node disappears after revoke.
        if let Ok(out) = std::process::Command::new("pw-cli")
            .args(["list-objects", "Node"])
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                !text.contains(&name),
                "expected PipeWire node {name} to disappear after revoke"
            );
        }
    }
}
