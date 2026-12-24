//! Phase 3B/3D zero-reencode HEVC portal frame tap, forwarding helpers, and direct input bypass.
//!
//! Keeps `VO` (control/input) and `VI` (media) strictly isolated on separate transport legs:
//! - Tapped 1st-generation [`EncodedFrame`]s flow hop-to-hop over `VI` as `MAGIC_PVID` slices
//!   with zero re-encoding.
//! - Portal-targeted `PIIN`/`PIFN`/`PITX` events route directly to the target portal's upstream
//!   `VO` leg without calling the primary host's [`plugged_in_platform::InputInjector`].
//! - All [`PortalInputRouter`] hit-testing and routing decisions are stack `Copy` values with zero
//!   heap allocations.

use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use plugged_in_media::{
    EncodedFrame, SliceConfig, VIDEO_SLICE_HDR_LEN, VIDEO_SLICE_MAGIC, slice_encoded_frame,
};
use plugged_in_protocol::{
    ControlMessage, INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, InputTarget,
    KEY_STATE_SNAPSHOT_DATAGRAM_LEN, KeyStateSnapshot, MAGIC_PRCT, MAGIC_PVID,
    PORTAL_STREAM_ID_MAX, PORTAL_STREAM_ID_MIN, PortalInputRouter, PortalRect, PortalRouteDecision,
    PressedKeys, TextCommitAckData, decode_portal_keyframe_request,
};
use plugged_in_transport::TransportSession;
use tokio::sync::Notify;

use crate::{MAGIC_PITX, TAILSCALE_SAFE_MAX_DGRAM};

/// Exact byte length of the `PVID` portal media prefix: `MAGIC_PVID(4) + stream_id(1)`.
pub const PORTAL_VIDEO_PREFIX_LEN: usize = 5;

/// High bit set on the `PVID` stream-id byte when followed by a 4-byte LE portal generation.
pub const PORTAL_VIDEO_GEN_FLAG: u8 = 0x80;

/// Exact byte length of a generation-tagged `PVID` portal media prefix:
/// `MAGIC_PVID(4) + (stream_id | 0x80)(1) + portal_gen_le(4)`.
pub const PORTAL_VIDEO_GEN_PREFIX_LEN: usize = 9;

/// Minimum length of a valid untagged `PVID` datagram:
/// `PVID(4) + stream_id(1) + PIVD(4) + >=1`.
const MIN_PORTAL_VIDEO_DGRAM_LEN: usize = PORTAL_VIDEO_PREFIX_LEN + VIDEO_SLICE_MAGIC.len() + 1;

/// Minimum length of a valid generation-tagged `PVID` datagram:
/// `PVID(4) + (stream_id | 0x80)(1) + portal_gen(4) + PIVD(4) + >=1`.
const MIN_PORTAL_VIDEO_GEN_DGRAM_LEN: usize =
    PORTAL_VIDEO_GEN_PREFIX_LEN + VIDEO_SLICE_MAGIC.len() + 1;

/// Fixed slot table size indexed directly by `stream_id` (`0` unused, valid IDs `1..=15`).
const PORTAL_SLOT_COUNT: usize = PORTAL_STREAM_ID_MAX as usize + 1;

/// Fixed ring size binding `PITX(seq)` retries to the original destination target so focus
/// switches never split-brain a retried text commit across primary and portal hosts.
const PORTAL_TEXT_OWNER_RING_LEN: usize = 256;

/// 4-byte magic prefix for viewer-to-host portal relay-suspension signalling (`VO`).
///
/// Wire format: `MAGIC_PRSP(4) + suspended(1) + seq_le(8)` (13 bytes, `1 <= seq <= PRSP_MAX_SEQ`,
/// `suspended <= 1`).
/// Legacy peers ignore unknown `VO` datagrams cleanly.
pub(crate) const MAGIC_PRSP: [u8; 4] = *b"PRSP";

/// 4-byte magic prefix for host-to-viewer acknowledgement of a sequenced `MAGIC_PRSP` (`VO`).
///
/// Wire format: `MAGIC_PRSA(4) + suspended(1) + seq_le(8)` (13 bytes, `1 <= seq <= PRSP_MAX_SEQ`,
/// `suspended <= 1`).
pub(crate) const MAGIC_PRSA: [u8; 4] = *b"PRSA";

/// Fixed wire length of `MAGIC_PRSP` and `MAGIC_PRSA` datagrams.
pub(crate) const PRSP_DATAGRAM_LEN: usize = 13;

/// Maximum valid `MAGIC_PRSP` / `MAGIC_PRSA` sequence number (reserves bit 63 so packed
/// `(seq << 1) | suspended` state can never alias a lower sequence).
pub(crate) const PRSP_MAX_SEQ: u64 = (1u64 << 63) - 1;

fn encode_prsp_tagged(magic: [u8; 4], suspended: bool, seq: u64) -> [u8; PRSP_DATAGRAM_LEN] {
    let mut out = [0u8; PRSP_DATAGRAM_LEN];
    out[0..4].copy_from_slice(&magic);
    out[4] = u8::from(suspended);
    out[5..13].copy_from_slice(&seq.to_le_bytes());
    out
}

fn decode_prsp_tagged(magic: [u8; 4], dgram: &[u8]) -> Option<(bool, u64)> {
    if dgram.len() != PRSP_DATAGRAM_LEN || dgram[0..4] != magic {
        return None;
    }
    let flag = dgram[4];
    if flag > 1 {
        return None;
    }
    let seq = u64::from_le_bytes(dgram[5..13].try_into().ok()?);
    if seq == 0 || seq > PRSP_MAX_SEQ {
        return None;
    }
    Some((flag != 0, seq))
}

/// Encode a sequenced 13-byte `MAGIC_PRSP` datagram (`seq` must be in `1..=PRSP_MAX_SEQ`).
pub(crate) fn encode_portal_relay_suspend(suspended: bool, seq: u64) -> [u8; PRSP_DATAGRAM_LEN] {
    debug_assert!(
        seq > 0 && seq <= PRSP_MAX_SEQ,
        "PRSP seq must be in 1..=PRSP_MAX_SEQ"
    );
    encode_prsp_tagged(MAGIC_PRSP, suspended, seq)
}

/// Decode a sequenced 13-byte `MAGIC_PRSP` datagram, rejecting `seq == 0`, `seq > PRSP_MAX_SEQ`,
/// and flags `> 1`.
pub(crate) fn decode_portal_relay_suspend(dgram: &[u8]) -> Option<(bool, u64)> {
    decode_prsp_tagged(MAGIC_PRSP, dgram)
}

/// Encode a sequenced 13-byte `MAGIC_PRSA` acknowledgement datagram (`seq` must be in
/// `1..=PRSP_MAX_SEQ`).
pub(crate) fn encode_portal_relay_suspend_ack(
    suspended: bool,
    seq: u64,
) -> [u8; PRSP_DATAGRAM_LEN] {
    debug_assert!(
        seq > 0 && seq <= PRSP_MAX_SEQ,
        "PRSA seq must be in 1..=PRSP_MAX_SEQ"
    );
    encode_prsp_tagged(MAGIC_PRSA, suspended, seq)
}

/// Decode a sequenced 13-byte `MAGIC_PRSA` acknowledgement datagram, rejecting `seq == 0`,
/// `seq > PRSP_MAX_SEQ`, and flags `> 1`.
pub(crate) fn decode_portal_relay_suspend_ack(dgram: &[u8]) -> Option<(bool, u64)> {
    decode_prsp_tagged(MAGIC_PRSA, dgram)
}

/// Production host-side attachment wiring a zero-reencode HEVC portal into
/// [`crate::run_pinned_host_streamer`].
pub struct PortalHostAttachment {
    /// Portal stream identifier in `1..=15`.
    pub stream_id: u8,
    /// Tapped 1st-generation [`EncodedFrame`] source (also signalled on `MAGIC_PKFR`).
    pub frame_tap: Arc<PortalFrameTap>,
    /// Optional direct-input bypass bridge routing portal `PIIN`/`PIFN`/`PITX` straight to the
    /// portal's upstream `VO` leg without touching the host's `InputInjector`.
    pub input_bridge: Option<PortalDirectInputBridge>,
    /// Optional watch receiver delivering the initial and live [`PortalRect`] updates.
    pub rect_rx: Option<tokio::sync::watch::Receiver<Option<PortalRect>>>,
    /// Optional receiver for genuine upstream portal `PTXA` confirmations.
    ///
    /// When absent, portal-routed `PITX` commits never synthesize `PTXA` locally (fail closed).
    pub text_ack_rx: Option<tokio::sync::mpsc::UnboundedReceiver<TextCommitAckData>>,
    /// Outer viewer's advertised [`plugged_in_protocol::VideoChromaCapabilities`] (`None` = legacy
    /// NV12-only viewer). Checked dynamically against `frame_tap.source_chroma()` so late
    /// `P444_8` / `P010` chroma publication after attachment immediately retires incompatible
    /// portals (R44 M5).
    pub viewer_video_chroma: Option<plugged_in_protocol::VideoChromaCapabilities>,
}

impl PortalHostAttachment {
    /// Configure the outer viewer's advertised [`plugged_in_protocol::VideoChromaCapabilities`]
    /// for dynamic portal chroma enforcement (R44 M5).
    #[must_use]
    pub const fn with_viewer_video_chroma(
        mut self,
        viewer_video_chroma: Option<plugged_in_protocol::VideoChromaCapabilities>,
    ) -> Self {
        self.viewer_video_chroma = viewer_video_chroma;
        self
    }
}

impl std::fmt::Debug for PortalHostAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortalHostAttachment")
            .field("stream_id", &self.stream_id)
            .field("has_input_bridge", &self.input_bridge.is_some())
            .field("has_rect_rx", &self.rect_rx.is_some())
            .field("has_text_ack_rx", &self.text_ack_rx.is_some())
            .field("viewer_video_chroma", &self.viewer_video_chroma)
            .finish_non_exhaustive()
    }
}

/// Re-exported wakeup notifier for [`PortalReceiverSink::set_portal_state_wakeup`] so FFI
/// crates can signal asynchronous decode state changes without adding a direct `tokio` dependency.
pub use tokio::sync::Notify as PortalStateNotify;

/// Production viewer-side sink receiving portal layout updates and reassembled 1st-generation
/// [`EncodedFrame`]s from [`crate::spawn_pinned_viewer`].
pub trait PortalReceiverSink: Send + Sync {
    /// Returns `true` once the receiver has live handlers installed and is ready to advertise
    /// `MAGIC_PRTL` and accept `MAGIC_PRCT` layout updates.
    fn is_ready(&self) -> bool {
        true
    }
    /// Returns `true` when `stream_id` at `generation` is ready for host-side input routing
    /// (for example after at least one portal frame has decoded cleanly).
    ///
    /// When `false` for an accepted visible rect, the viewer still accepts `MAGIC_PVID` video and
    /// transmits `MAGIC_PKFR`, while deferring `MAGIC_PRCA` until this becomes `true`.
    fn portal_input_ready(&self, _stream_id: u8, _generation: u32) -> bool {
        true
    }
    /// Returns `true` when `stream_id` has hit a terminal decode failure so the viewer loop
    /// immediately tears down local video state and revokes host input routing via
    /// `MAGIC_PRSP(true)`.
    fn portal_stream_failed(&self, _stream_id: u8) -> bool {
        false
    }
    /// Register the viewer loop wakeup notified whenever `portal_input_ready` or
    /// `portal_stream_failed` transitions asynchronously.
    fn set_portal_state_wakeup(&self, _wakeup: Arc<tokio::sync::Notify>) {}
    /// Invoked on the viewer loop when a validated `MAGIC_PRCT` [`PortalRect`] arrives on `VO`.
    ///
    /// Returns `true` iff a live handler accepted the rect (the viewer only transmits
    /// `MAGIC_PRCA` after acceptance and [`Self::portal_input_ready`]).
    fn on_portal_rect(&self, rect: PortalRect, generation: u32) -> bool;
    /// Invoked on the viewer loop when a 1st-generation portal [`EncodedFrame`] completes
    /// reassembly on `VI` (`MAGIC_PVID`).
    fn on_portal_encoded_frame(&self, stream_id: u8, frame: EncodedFrame);
}

/// Wrap a raw `PIVD` video slice datagram with `MAGIC_PVID(4) + stream_id(1)`.
///
/// Returns `None` if `stream_id` is outside `1..=15` or `pivd_slice` does not start with
/// [`VIDEO_SLICE_MAGIC`].
#[must_use]
pub fn wrap_portal_video_slice(stream_id: u8, pivd_slice: &[u8]) -> Option<Bytes> {
    if !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id)
        || !pivd_slice.starts_with(&VIDEO_SLICE_MAGIC)
    {
        return None;
    }
    let mut out = Vec::with_capacity(PORTAL_VIDEO_PREFIX_LEN + pivd_slice.len());
    out.extend_from_slice(&MAGIC_PVID);
    out.push(stream_id);
    out.extend_from_slice(pivd_slice);
    Some(Bytes::from(out))
}

/// Wrap a raw `PIVD` video slice datagram with an optional 4-byte LE portal generation tag.
///
/// Delegates to [`wrap_portal_video_slice`] when `portal_gen == 0`; otherwise emits
/// `MAGIC_PVID(4) + (stream_id | PORTAL_VIDEO_GEN_FLAG)(1) + portal_gen_le(4) + pivd_slice`.
#[must_use]
pub fn wrap_portal_video_slice_with_generation(
    stream_id: u8,
    portal_gen: u32,
    pivd_slice: &[u8],
) -> Option<Bytes> {
    if portal_gen == 0 {
        return wrap_portal_video_slice(stream_id, pivd_slice);
    }
    if !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id)
        || !pivd_slice.starts_with(&VIDEO_SLICE_MAGIC)
    {
        return None;
    }
    let mut out = Vec::with_capacity(PORTAL_VIDEO_GEN_PREFIX_LEN + pivd_slice.len());
    out.extend_from_slice(&MAGIC_PVID);
    out.push(stream_id | PORTAL_VIDEO_GEN_FLAG);
    out.extend_from_slice(&portal_gen.to_le_bytes());
    out.extend_from_slice(pivd_slice);
    Some(Bytes::from(out))
}

/// Unwrap a `MAGIC_PVID` portal video datagram into `(stream_id, portal_gen, pivd_slice)`.
///
/// Accepts both legacy 5-byte untagged headers (`portal_gen == None`) and 9-byte
/// generation-tagged headers (`portal_gen == Some(gen)` with `gen != 0`), validating `stream_id`
/// in `1..=15` and inner [`VIDEO_SLICE_MAGIC`].
#[must_use]
pub fn unwrap_portal_video_slice_with_generation(dgram: &[u8]) -> Option<(u8, Option<u32>, Bytes)> {
    if dgram.len() < MIN_PORTAL_VIDEO_DGRAM_LEN || dgram[0..4] != MAGIC_PVID {
        return None;
    }
    let tag = dgram[4];
    if (tag & PORTAL_VIDEO_GEN_FLAG) != 0 {
        if dgram.len() < MIN_PORTAL_VIDEO_GEN_DGRAM_LEN {
            return None;
        }
        let stream_id = tag & !PORTAL_VIDEO_GEN_FLAG;
        if !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id) {
            return None;
        }
        let portal_gen = u32::from_le_bytes(dgram[5..9].try_into().ok()?);
        if portal_gen == 0 {
            return None;
        }
        let inner = &dgram[PORTAL_VIDEO_GEN_PREFIX_LEN..];
        if !inner.starts_with(&VIDEO_SLICE_MAGIC) {
            return None;
        }
        Some((stream_id, Some(portal_gen), Bytes::copy_from_slice(inner)))
    } else {
        let stream_id = tag;
        if !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id) {
            return None;
        }
        let inner = &dgram[PORTAL_VIDEO_PREFIX_LEN..];
        if !inner.starts_with(&VIDEO_SLICE_MAGIC) {
            return None;
        }
        Some((stream_id, None, Bytes::copy_from_slice(inner)))
    }
}

/// Unwrap a `MAGIC_PVID` portal video datagram into `(stream_id, pivd_slice)`.
///
/// Validates `MAGIC_PVID`, `stream_id` in `1..=15`, optional generation tag (`gen != 0`), and
/// inner [`VIDEO_SLICE_MAGIC`].
#[must_use]
pub fn unwrap_portal_video_slice(dgram: &[u8]) -> Option<(u8, Bytes)> {
    let (stream_id, _portal_gen, inner) = unwrap_portal_video_slice_with_generation(dgram)?;
    Some((stream_id, inner))
}

/// Encode a validated [`PortalRect`] as `MAGIC_PRCT(4) + Postcard(ControlMessage::PortalRect)`.
///
/// Returns `None` if `rect` fails [`PortalRect::is_valid`] or serialization fails.
#[must_use]
pub fn encode_portal_rect_datagram(rect: &PortalRect) -> Option<Bytes> {
    if !rect.is_valid() {
        return None;
    }
    let payload = ControlMessage::PortalRect(*rect).to_bytes().ok()?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&MAGIC_PRCT);
    out.extend_from_slice(&payload);
    Some(Bytes::from(out))
}

/// Decode and validate a `MAGIC_PRCT` portal rect control datagram.
#[must_use]
pub fn decode_portal_rect_datagram(dgram: &[u8]) -> Option<PortalRect> {
    if dgram.len() <= 4 || dgram[0..4] != MAGIC_PRCT {
        return None;
    }
    match ControlMessage::from_bytes(&dgram[4..]).ok()? {
        ControlMessage::PortalRect(rect) if rect.is_valid() => Some(rect),
        _ => None,
    }
}

/// Snapshot of [`PortalFrameTap`] counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortalFrameTapStats {
    pub tapped_frames: u64,
    pub forwarded_frames: u64,
    pub overwritten_frames: u64,
    pub dropped_for_keyframe: u64,
    pub upstream_keyframe_requests: u64,
}

/// Bounded retry cadence for automatic upstream keyframe requests while waiting for recovery.
pub const PORTAL_TAP_KEYFRAME_RETRY_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(150);

#[derive(Default)]
struct TapState {
    pending: Option<(EncodedFrame, u32)>,
    wire_generation: u32,
    closed: bool,
    /// Set when `set_wire_generation(0)` pauses or retires the tap so incoming frames and
    /// upstream keyframe requests stop immediately (R46 M10). Defaults to `false` so standalone
    /// taps that never call `set_wire_generation(0)` remain active.
    paused: bool,
    /// Set when an unread keyframe survived an incoming non-keyframe drop so subsequent P-frames
    /// wait for the requested recovery IDR instead of forwarding a broken reference chain.
    awaiting_keyframe: bool,
    /// Monotonic timestamp of the most recent automatic upstream keyframe request so lost
    /// requests retry on [`PORTAL_TAP_KEYFRAME_RETRY_INTERVAL`] instead of stalling forever.
    last_auto_keyframe_at: Option<std::time::Instant>,
}

/// Thread-safe, non-blocking, latest-wins zero-reencode [`EncodedFrame`] tap placed inside
/// `pinned/viewer.rs` at `reasm_us` before decode submission.
///
/// Keyframes are preserved over arriving non-keyframes while unread: the keyframe stays queued,
/// subsequent P-frames are held back until a fresh IDR arrives, and an upstream keyframe request
/// is raised immediately without blocking video decode or `VI` socket draining.
/// Returns `true` when an outer viewer advertising `viewer_caps` can hardware-decode a
/// zero-reencode portal stream carrying `portal_chroma` (R42 #5).
///
/// - [`NegotiatedChroma::Nv12`] is universally decodable by all viewers (including legacy `None`).
/// - [`NegotiatedChroma::P444_8`] requires explicit `hevc_444_8 == true`.
/// - [`NegotiatedChroma::P010`] requires explicit `hevc_p010_10 == true`.
#[must_use]
pub const fn portal_chroma_compatible_with_viewer(
    portal_chroma: plugged_in_protocol::NegotiatedChroma,
    viewer_caps: Option<plugged_in_protocol::VideoChromaCapabilities>,
) -> bool {
    match portal_chroma {
        plugged_in_protocol::NegotiatedChroma::Nv12 => true,
        plugged_in_protocol::NegotiatedChroma::P444_8 => {
            matches!(viewer_caps, Some(c) if c.hevc_444_8)
        }
        plugged_in_protocol::NegotiatedChroma::P010 => {
            matches!(viewer_caps, Some(c) if c.hevc_p010_10)
        }
    }
}

fn decode_negotiated_chroma_u8(code: u8) -> plugged_in_protocol::NegotiatedChroma {
    match code {
        1 => plugged_in_protocol::NegotiatedChroma::P444_8,
        2 => plugged_in_protocol::NegotiatedChroma::P010,
        _ => plugged_in_protocol::NegotiatedChroma::Nv12,
    }
}

/// Thread-safe, zero-reencode frame tap bridging a nested viewer's reassembled HEVC access units
/// to an outer host streamer's `VI` media forwarding path.
pub struct PortalFrameTap {
    state: Mutex<TapState>,
    notify: Notify,
    closed_flag: AtomicBool,
    closed_tx: tokio::sync::watch::Sender<bool>,
    tapped_frames: AtomicU64,
    forwarded_frames: AtomicU64,
    overwritten_frames: AtomicU64,
    dropped_for_keyframe: AtomicU64,
    upstream_keyframe_requests: AtomicU64,
    upstream_keyframe_flag: AtomicBool,
    /// Upstream negotiated chroma format carried by this tapped HEVC stream (`0 = Nv12`,
    /// `1 = P444_8`, `2 = P010`), checked before exposing the portal to an outer viewer (R42 #5).
    source_chroma: AtomicU8,
    chroma_tx: tokio::sync::watch::Sender<u8>,
    keyframe_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    viewer_wakeup: Mutex<Option<Arc<Notify>>>,
}

impl Default for PortalFrameTap {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for PortalFrameTap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortalFrameTap")
            .field("stats", &self.stats())
            .field("closed", &self.is_closed())
            .field(
                "upstream_keyframe_flag",
                &self.upstream_keyframe_flag.load(Ordering::Acquire),
            )
            .finish_non_exhaustive()
    }
}

impl PortalFrameTap {
    /// Create an open, empty frame tap.
    #[must_use]
    pub fn new() -> Self {
        let (closed_tx, _closed_rx) = tokio::sync::watch::channel(false);
        let (chroma_tx, _chroma_rx) =
            tokio::sync::watch::channel(plugged_in_protocol::NegotiatedChroma::Nv12 as u8);
        Self {
            state: Mutex::new(TapState::default()),
            notify: Notify::new(),
            closed_flag: AtomicBool::new(false),
            closed_tx,
            tapped_frames: AtomicU64::new(0),
            forwarded_frames: AtomicU64::new(0),
            overwritten_frames: AtomicU64::new(0),
            dropped_for_keyframe: AtomicU64::new(0),
            upstream_keyframe_requests: AtomicU64::new(0),
            upstream_keyframe_flag: AtomicBool::new(false),
            source_chroma: AtomicU8::new(plugged_in_protocol::NegotiatedChroma::Nv12 as u8),
            chroma_tx,
            keyframe_hook: Mutex::new(None),
            viewer_wakeup: Mutex::new(None),
        }
    }

    /// Configure the upstream negotiated chroma profile carried by frames tapped through this
    /// portal (defaults to [`plugged_in_protocol::NegotiatedChroma::Nv12`]).
    #[must_use]
    pub fn with_source_chroma(self, chroma: plugged_in_protocol::NegotiatedChroma) -> Self {
        self.set_source_chroma(chroma);
        self
    }

    /// Update the upstream negotiated chroma profile carried by frames tapped through this portal.
    pub fn set_source_chroma(&self, chroma: plugged_in_protocol::NegotiatedChroma) {
        let code = chroma as u8;
        self.source_chroma.store(code, Ordering::Release);
        self.chroma_tx.send_replace(code);
    }

    /// Return the upstream negotiated chroma profile carried by this portal.
    #[must_use]
    pub fn source_chroma(&self) -> plugged_in_protocol::NegotiatedChroma {
        decode_negotiated_chroma_u8(self.source_chroma.load(Ordering::Acquire))
    }

    /// Install an optional callback invoked whenever an upstream keyframe is requested.
    #[must_use]
    pub fn with_keyframe_hook<F>(self, hook: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.set_keyframe_hook(Arc::new(hook));
        self
    }

    /// Replace the optional callback invoked whenever an upstream keyframe is requested.
    pub fn set_keyframe_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self
            .keyframe_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(hook);
    }

    /// Attach the viewer loop's `vack_notify` wakeup without overwriting any caller-installed
    /// keyframe hook.
    pub(crate) fn set_viewer_keyframe_wakeup(&self, notify: Arc<Notify>) {
        *self
            .viewer_wakeup
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(notify);
    }

    /// Update the active portal wire generation for newly tapped frames.
    ///
    /// Live visible layout updates (`prev_gen != 0 && wire_gen != 0`) preserve any queued final
    /// frame intact by re-stamping its wire generation to `wire_gen` so static P-frames are never
    /// evicted on move/resize (R43 M8). Hide and reopen boundaries (`prev_gen == 0 || wire_gen == 0`)
    /// evict any pending frame so pre-hide queued IDRs are never stamped with a reopened generation.
    pub fn set_wire_generation(&self, wire_gen: u32) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let prev_gen = state.wire_generation;
        if wire_gen == 0 {
            state.wire_generation = 0;
            state.paused = true;
            state.awaiting_keyframe = true;
            state.last_auto_keyframe_at = None;
            if state.pending.is_some() {
                state.pending = None;
                self.overwritten_frames.fetch_add(1, Ordering::Relaxed);
            }
            self.upstream_keyframe_flag.store(false, Ordering::Release);
            return;
        }
        state.paused = false;
        if prev_gen != wire_gen {
            state.wire_generation = wire_gen;
            if prev_gen != 0 {
                if let Some((_, ref mut pending_gen)) = state.pending {
                    *pending_gen = wire_gen;
                }
            } else if state.pending.is_some() {
                state.pending = None;
                self.overwritten_frames.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Record a reassembled 1st-generation [`EncodedFrame`] without blocking.
    ///
    /// Never re-encodes the frame; clones the `EncodedFrame` (note: `hvcc_payload` is copied only
    /// as a raw compressed bitstream, orders of magnitude smaller than pixel buffers).
    pub fn tap_frame(&self, frame: &EncodedFrame) {
        let now = std::time::Instant::now();
        let mut request_keyframe = false;
        let mut should_notify = false;
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.closed || state.paused {
                return;
            }
            self.tapped_frames.fetch_add(1, Ordering::Relaxed);

            if frame.is_keyframe {
                state.awaiting_keyframe = false;
                state.last_auto_keyframe_at = None;
                if state.pending.is_some() {
                    self.overwritten_frames.fetch_add(1, Ordering::Relaxed);
                }
                let wire_gen = state.wire_generation;
                state.pending = Some((frame.clone(), wire_gen));
                should_notify = true;
            } else if state.pending.as_ref().is_some_and(|(p, _)| p.is_keyframe) {
                // Keep the unread IDR intact; drop the dependent P-frame and wait for a fresh IDR.
                self.overwritten_frames.fetch_add(1, Ordering::Relaxed);
                self.dropped_for_keyframe.fetch_add(1, Ordering::Relaxed);
                state.awaiting_keyframe = true;
                if state
                    .last_auto_keyframe_at
                    .is_none_or(|t| now.duration_since(t) >= PORTAL_TAP_KEYFRAME_RETRY_INTERVAL)
                {
                    state.last_auto_keyframe_at = Some(now);
                    request_keyframe = true;
                }
            } else if state.awaiting_keyframe {
                // An earlier P-frame was dropped while keeping an unread IDR; hold back further
                // P-frames until the recovery IDR arrives, retrying on a bounded cadence if lost.
                self.overwritten_frames.fetch_add(1, Ordering::Relaxed);
                self.dropped_for_keyframe.fetch_add(1, Ordering::Relaxed);
                if state
                    .last_auto_keyframe_at
                    .is_none_or(|t| now.duration_since(t) >= PORTAL_TAP_KEYFRAME_RETRY_INTERVAL)
                {
                    state.last_auto_keyframe_at = Some(now);
                    request_keyframe = true;
                }
            } else {
                if state.pending.is_some() {
                    self.overwritten_frames.fetch_add(1, Ordering::Relaxed);
                    if state
                        .last_auto_keyframe_at
                        .is_none_or(|t| now.duration_since(t) >= PORTAL_TAP_KEYFRAME_RETRY_INTERVAL)
                    {
                        state.last_auto_keyframe_at = Some(now);
                        request_keyframe = true;
                    }
                }
                let wire_gen = state.wire_generation;
                state.pending = Some((frame.clone(), wire_gen));
                should_notify = true;
            }
        }

        if should_notify {
            self.notify.notify_one();
        }
        if request_keyframe {
            self.request_upstream_keyframe_at(now);
        }
    }

    /// Take the latest pending frame synchronously, returning `None` if empty.
    #[must_use]
    pub fn try_take(&self) -> Option<EncodedFrame> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (frame, _) = state.pending.take()?;
        self.forwarded_frames.fetch_add(1, Ordering::Relaxed);
        Some(frame)
    }

    /// Asynchronously wait for the next tapped frame. Cancel-safe: dropping the future never
    /// discards a queued frame or loses a wakeup.
    ///
    /// Returns `None` once the tap is closed and any final buffered frame has been drained.
    pub async fn recv_next(&self) -> Option<EncodedFrame> {
        self.recv_next_with_generation().await.map(|(f, _)| f)
    }

    /// Asynchronously wait for the next tapped frame along with the portal wire generation that
    /// was active when the frame was enqueued.
    pub async fn recv_next_with_generation(&self) -> Option<(EncodedFrame, u32)> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(entry) = state.pending.take() {
                    self.forwarded_frames.fetch_add(1, Ordering::Relaxed);
                    return Some(entry);
                }
                if state.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    /// Signal the upstream viewer session to emit `VACK(needs_keyframe: true)` immediately.
    ///
    /// Safe to call from any thread or inside `PKFR` handlers; hooks are invoked without holding
    /// the tap state lock.
    pub fn request_upstream_keyframe(&self) {
        self.request_upstream_keyframe_at(std::time::Instant::now());
    }

    fn request_upstream_keyframe_at(&self, now: std::time::Instant) {
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.closed || state.paused {
                return;
            }
            state.last_auto_keyframe_at = Some(now);
            self.upstream_keyframe_flag.store(true, Ordering::Release);
        }
        self.upstream_keyframe_requests
            .fetch_add(1, Ordering::Relaxed);
        self.fire_keyframe_hooks();
    }

    fn fire_keyframe_hooks(&self) {
        let hook = self
            .keyframe_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook();
        }
        let wakeup = self
            .viewer_wakeup
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(wakeup) = wakeup {
            wakeup.notify_one();
        }
    }

    /// Consume and return whether an upstream keyframe request is pending, or retry on
    /// [`PORTAL_TAP_KEYFRAME_RETRY_INTERVAL`] while `awaiting_keyframe` remains latched.
    #[must_use]
    pub fn take_upstream_keyframe_request(&self) -> bool {
        self.take_upstream_keyframe_request_at(std::time::Instant::now())
    }

    /// Deterministic timestamped variant of [`Self::take_upstream_keyframe_request`].
    #[must_use]
    pub fn take_upstream_keyframe_request_at(&self, now: std::time::Instant) -> bool {
        let mut retry = false;
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.closed || state.paused {
                self.upstream_keyframe_flag.store(false, Ordering::Release);
                return false;
            }
            if self.upstream_keyframe_flag.swap(false, Ordering::AcqRel) {
                return true;
            }
            if state.awaiting_keyframe
                && state
                    .last_auto_keyframe_at
                    .is_none_or(|t| now.duration_since(t) >= PORTAL_TAP_KEYFRAME_RETRY_INTERVAL)
            {
                state.last_auto_keyframe_at = Some(now);
                retry = true;
            }
        }
        if retry {
            self.upstream_keyframe_requests
                .fetch_add(1, Ordering::Relaxed);
            self.fire_keyframe_hooks();
        }
        retry
    }

    /// Inspect whether an upstream keyframe request is currently pending.
    #[must_use]
    pub fn has_upstream_keyframe_request(&self) -> bool {
        self.upstream_keyframe_flag.load(Ordering::Acquire)
    }

    /// Close the tap and wake any waiting [`Self::recv_next`] or [`Self::wait_closed`] consumer.
    pub fn close(&self) {
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.closed = true;
            state.awaiting_keyframe = false;
            state.last_auto_keyframe_at = None;
            self.closed_flag.store(true, Ordering::Release);
            self.upstream_keyframe_flag.store(false, Ordering::Release);
        }
        let _ = self.closed_tx.send(true);
        self.notify.notify_waiters();
    }

    /// Returns `true` after [`Self::close`] has been called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed_flag.load(Ordering::Acquire)
    }

    /// Asynchronously resolve as soon as [`Self::close`] has been called (immediately if already
    /// closed). Cancel-safe and independent of any frame-forwarding consumer.
    pub async fn wait_closed(&self) {
        let mut rx = self.closed_tx.subscribe();
        if *rx.borrow_and_update() || self.is_closed() {
            return;
        }
        let _ = rx.wait_for(|&closed| closed).await;
    }

    /// Asynchronously resolve as soon as [`Self::source_chroma`] becomes incompatible with
    /// `viewer_caps` (immediately if already incompatible). Cancel-safe (R44 M5).
    pub async fn wait_chroma_incompatible(
        &self,
        viewer_caps: Option<plugged_in_protocol::VideoChromaCapabilities>,
    ) {
        let mut rx = self.chroma_tx.subscribe();
        if !portal_chroma_compatible_with_viewer(self.source_chroma(), viewer_caps) {
            return;
        }
        let _ = rx
            .wait_for(|&code| {
                !portal_chroma_compatible_with_viewer(
                    decode_negotiated_chroma_u8(code),
                    viewer_caps,
                )
            })
            .await;
    }

    /// Total frames accepted by [`Self::tap_frame`].
    #[must_use]
    pub fn tapped_frames(&self) -> u64 {
        self.tapped_frames.load(Ordering::Relaxed)
    }

    /// Total frames drained via [`Self::recv_next`] or [`Self::try_take`].
    #[must_use]
    pub fn forwarded_frames(&self) -> u64 {
        self.forwarded_frames.load(Ordering::Relaxed)
    }

    /// Total unread frames overwritten or dropped before drain.
    #[must_use]
    pub fn overwritten_frames(&self) -> u64 {
        self.overwritten_frames.load(Ordering::Relaxed)
    }

    /// Total P-frames dropped to preserve an unread keyframe or await a recovery IDR.
    #[must_use]
    pub fn dropped_for_keyframe(&self) -> u64 {
        self.dropped_for_keyframe.load(Ordering::Relaxed)
    }

    /// Total upstream keyframe requests triggered (manual or automatic).
    #[must_use]
    pub fn upstream_keyframe_requests(&self) -> u64 {
        self.upstream_keyframe_requests.load(Ordering::Relaxed)
    }

    /// Atomic snapshot of all tap counters.
    #[must_use]
    pub fn stats(&self) -> PortalFrameTapStats {
        PortalFrameTapStats {
            tapped_frames: self.tapped_frames(),
            forwarded_frames: self.forwarded_frames(),
            overwritten_frames: self.overwritten_frames(),
            dropped_for_keyframe: self.dropped_for_keyframe(),
            upstream_keyframe_requests: self.upstream_keyframe_requests(),
        }
    }
}

const PORTAL_SLICE_YIELD_BURST: usize = 8;
const PORTAL_SLICE_RETRY_MAX: usize = 8;
const PORTAL_SLICE_CONGESTED_SLEEP: std::time::Duration = std::time::Duration::from_micros(250);

fn is_transient_portal_send_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("wouldblock")
        || lower.contains("would block")
        || lower.contains("buffer full")
        || lower.contains("try again")
        || lower.contains("congestion")
        || lower.contains("os error 11")
        || lower.contains("os error 35")
        || lower.contains("os error 55")
        || (!lower.contains("too large") && lower.contains("full"))
}

/// Slice a tapped 1st-generation [`EncodedFrame`] into `MAGIC_PVID` datagrams and send them on
/// `media_session` (`VI`) with zero re-encoding.
///
/// Accounts for the 5-byte `PVID(4) + stream_id(1)` prefix before calling
/// [`slice_encoded_frame`] so datagrams stay strictly within `media_session.max_datagram_size()`.
/// Yields cooperatively every 8 slices and retries transient send-queue pressure up to 8 times so
/// single-threaded Tokio Quinn drivers flush large IDRs cleanly without dropping tail slices.
pub async fn forward_encoded_frame<S: TransportSession>(
    stream_id: u8,
    frame: &EncodedFrame,
    media_session: &S,
    fec_group_size: usize,
) -> Result<usize, String> {
    forward_encoded_frame_cancellable(
        stream_id,
        frame,
        media_session,
        fec_group_size,
        || false,
        std::future::pending::<()>(),
    )
    .await
}

/// Cancellable variant of [`forward_encoded_frame`] that aborts immediately when `should_abort()`
/// returns `true` or `abort_signal` resolves (tap closure, portal hide, or relay clamp entry).
pub async fn forward_encoded_frame_cancellable<S, F, Fut>(
    stream_id: u8,
    frame: &EncodedFrame,
    media_session: &S,
    fec_group_size: usize,
    should_abort: F,
    abort_signal: Fut,
) -> Result<usize, String>
where
    S: TransportSession,
    F: Fn() -> bool,
    Fut: std::future::Future<Output = ()>,
{
    forward_encoded_frame_with_generation_cancellable(
        stream_id,
        frame,
        media_session,
        fec_group_size,
        0,
        should_abort,
        abort_signal,
    )
    .await
}

/// Cancellable variant of [`forward_encoded_frame`] that tags every `MAGIC_PVID` slice with
/// `portal_gen` when non-zero (subtracting [`PORTAL_VIDEO_GEN_PREFIX_LEN`] from the MTU).
pub async fn forward_encoded_frame_with_generation_cancellable<S, F, Fut>(
    stream_id: u8,
    frame: &EncodedFrame,
    media_session: &S,
    fec_group_size: usize,
    portal_gen: u32,
    should_abort: F,
    abort_signal: Fut,
) -> Result<usize, String>
where
    S: TransportSession,
    F: Fn() -> bool,
    Fut: std::future::Future<Output = ()>,
{
    if !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id) {
        return Err(format!(
            "invalid portal stream_id {stream_id} (expected {PORTAL_STREAM_ID_MIN}..={PORTAL_STREAM_ID_MAX})"
        ));
    }
    if should_abort() {
        return Err(format!(
            "portal video forward aborted on stream {stream_id} before send"
        ));
    }
    let raw_limit = media_session
        .max_datagram_size()
        .unwrap_or(TAILSCALE_SAFE_MAX_DGRAM);
    let prefix_len = if portal_gen != 0 {
        PORTAL_VIDEO_GEN_PREFIX_LEN
    } else {
        PORTAL_VIDEO_PREFIX_LEN
    };
    let min_required = prefix_len + VIDEO_SLICE_HDR_LEN + 64;
    if raw_limit < min_required {
        return Err(format!(
            "media MTU {raw_limit} too small for portal video prefix (need >= {min_required})"
        ));
    }
    let inner_max_dgram = raw_limit.saturating_sub(prefix_len);
    let slice_cfg = SliceConfig {
        fec_group_size,
        ..SliceConfig::default()
    };
    let slices = slice_encoded_frame(frame, inner_max_dgram, slice_cfg);
    tokio::pin!(abort_signal);
    let mut sent = 0usize;
    let mut sent_in_burst = 0usize;
    for slice in slices {
        if should_abort() {
            return Err(format!(
                "portal video forward aborted on stream {stream_id} after {sent} slices"
            ));
        }
        let Some(wrapped) = wrap_portal_video_slice_with_generation(stream_id, portal_gen, &slice)
        else {
            return Err(format!(
                "failed to wrap PIVD slice for portal stream {stream_id}"
            ));
        };
        if wrapped.len() > raw_limit {
            return Err(format!(
                "wrapped portal slice ({} B) exceeds media MTU ({raw_limit} B)",
                wrapped.len()
            ));
        }
        let mut wait_attempt = 0usize;
        while media_session.datagram_send_buffer_space() < wrapped.len()
            && wait_attempt < PORTAL_SLICE_RETRY_MAX
        {
            if should_abort() {
                return Err(format!(
                    "portal video forward aborted on stream {stream_id} after {sent} slices"
                ));
            }
            if wait_attempt < 2 {
                tokio::select! {
                    biased;
                    () = &mut abort_signal => {
                        return Err(format!(
                            "portal video forward aborted on stream {stream_id} after {sent} slices"
                        ));
                    }
                    () = tokio::task::yield_now() => {}
                }
            } else {
                tokio::select! {
                    biased;
                    () = &mut abort_signal => {
                        return Err(format!(
                            "portal video forward aborted on stream {stream_id} after {sent} slices"
                        ));
                    }
                    () = tokio::time::sleep(PORTAL_SLICE_CONGESTED_SLEEP) => {}
                }
            }
            wait_attempt += 1;
            sent_in_burst = 0;
        }
        if media_session.datagram_send_buffer_space() < wrapped.len() {
            return Err(format!(
                "portal send buffer exhausted on stream {stream_id} after {sent} slices ({} B available, need {} B)",
                media_session.datagram_send_buffer_space(),
                wrapped.len()
            ));
        }
        let mut send_attempt = 0usize;
        loop {
            if should_abort() {
                return Err(format!(
                    "portal video forward aborted on stream {stream_id} after {sent} slices"
                ));
            }
            match media_session.send_raw_datagram(wrapped.clone()) {
                Ok(()) => break,
                Err(e) => {
                    let msg = e.to_string();
                    let transient = !media_session.is_closed()
                        && (matches!(
                            e,
                            plugged_in_transport::TransportError::Io(ref io)
                                if io.kind() == std::io::ErrorKind::WouldBlock
                        ) || is_transient_portal_send_error(&msg));
                    if transient && send_attempt < PORTAL_SLICE_RETRY_MAX {
                        if send_attempt < 2 {
                            tokio::select! {
                                biased;
                                () = &mut abort_signal => {
                                    return Err(format!(
                                        "portal video forward aborted on stream {stream_id} after {sent} slices"
                                    ));
                                }
                                () = tokio::task::yield_now() => {}
                            }
                        } else {
                            tokio::select! {
                                biased;
                                () = &mut abort_signal => {
                                    return Err(format!(
                                        "portal video forward aborted on stream {stream_id} after {sent} slices"
                                    ));
                                }
                                () = tokio::time::sleep(PORTAL_SLICE_CONGESTED_SLEEP) => {}
                            }
                        }
                        send_attempt += 1;
                        sent_in_burst = 0;
                        continue;
                    }
                    return Err(format!(
                        "failed to send portal video slice on stream {stream_id}: {msg}"
                    ));
                }
            }
        }
        sent += 1;
        sent_in_burst += 1;
        if sent_in_burst >= PORTAL_SLICE_YIELD_BURST {
            tokio::select! {
                biased;
                () = &mut abort_signal => {
                    return Err(format!(
                        "portal video forward aborted on stream {stream_id} after {sent} slices"
                    ));
                }
                () = tokio::task::yield_now() => {}
            }
            sent_in_burst = 0;
        }
    }
    Ok(sent)
}

/// Sink abstraction for a portal's upstream `VO` control/input leg.
///
/// Takes a borrowed byte slice so hot-path `PIIN`/`PIFN`/`PIKS`/`PTXF` forwarding encodes into
/// fixed stack buffers with zero heap allocations.
///
/// Concrete [`TransportSession`] values should be wrapped with [`PooledSessionPortalSink`] (via
/// [`PortalDirectInputBridge::register_session`]) so steady-state forwarding reuses a single
/// pre-allocated `BytesMut` slab instead of heap-allocating per datagram.
pub trait PortalUpstreamSink: Send + Sync {
    /// Send a raw `VO` datagram (`PIIN`, `PIFN`, `PIKS`, `PTXF`, or `PITX`) directly to the portal
    /// host.
    fn send_upstream_vo(&self, dgram: &[u8]) -> Result<(), String>;

    /// Whether the upstream portal host has negotiated `MAGIC_PIKE` (50-byte epoch-tagged
    /// `MAGIC_PIKS`). Defaults to `false` so legacy `3229758` upstream hosts receive exact
    /// 46-byte `PIKS` snapshots until `MAGIC_PIKE` is confirmed on that upstream leg.
    fn supports_piks_epoch(&self) -> bool {
        false
    }

    /// Optional live setter allowing [`PortalDirectInputBridge::set_stream_piks_epoch_supported`]
    /// to update `MAGIC_PIKE` support on sinks registered via
    /// [`PortalDirectInputBridge::register_session`].
    fn set_piks_epoch_supported(&self, _supported: bool) {}
}

const PORTAL_VO_SMALL_SLOT_COUNT: usize = 128;
const PORTAL_VO_SMALL_SLOT_BYTES: usize = 1024;
const PORTAL_VO_LARGE_SLAB_COUNT: usize = 16;
const PORTAL_VO_LARGE_SLAB_BYTES: usize = 4096;

fn preallocated_vo_slot(cap: usize) -> bytes::BytesMut {
    let mut buf = bytes::BytesMut::with_capacity(cap);
    // Promote `BytesMut` from `KIND_VEC` to `KIND_ARC` once at construction so the first
    // `split().freeze()` on every slot performs zero heap allocations.
    buf.extend_from_slice(&[0u8]);
    let _ = buf.split().freeze();
    let _ = buf.try_reclaim(cap);
    buf
}

fn alloc_from_vo_pool(
    slots: &mut [bytes::BytesMut],
    cursor: &mut usize,
    slot_cap: usize,
    dgram: &[u8],
) -> bytes::Bytes {
    let count = slots.len();
    // Pass 1: prefer an unshared (`try_reclaim(slot_cap)`) slot so sparse pinned datagrams in
    // transport queues never pin a large slab or prevent reusing other free slots (R31 M6).
    let mut chosen = None;
    for offset in 0..count {
        let idx = (*cursor + offset) % count;
        if slots[idx].try_reclaim(slot_cap) && slots[idx].capacity() >= dgram.len() {
            chosen = Some(idx);
            break;
        }
    }
    // Pass 2: if every slot currently has a pinned slice, pack into any slot with remaining tail
    // capacity before falling back to heap allocation.
    if chosen.is_none() {
        for offset in 0..count {
            let idx = (*cursor + offset) % count;
            if slots[idx].capacity() >= dgram.len() {
                chosen = Some(idx);
                break;
            }
        }
    }
    let idx = chosen.unwrap_or(*cursor);
    *cursor = (idx + 1) % count;
    let buf = &mut slots[idx];
    if buf.capacity() < dgram.len() {
        buf.reserve(dgram.len().max(slot_cap));
    }
    buf.extend_from_slice(dgram);
    buf.split().freeze()
}

struct PortalVoSlabRing {
    small_slots: Box<[bytes::BytesMut]>,
    small_cursor: usize,
    large_slabs: Box<[bytes::BytesMut]>,
    large_cursor: usize,
}

/// Zero-allocation steady-state [`PortalUpstreamSink`] adapter over any [`TransportSession`].
///
/// Uses a fixed 128-slot ring of independent pre-allocated 1 KiB `BytesMut` buffers for hot
/// `PIIN`/`PIFN`/`PIKS`/`PTXF` datagrams plus a 16-slab 4 KiB ring for larger `PITX` commits,
/// keeping forwarding allocation-free even when dozens of sparse datagrams remain pinned in
/// transport queues or thousands of datagrams burst undrained (R31 M6).
pub struct PooledSessionPortalSink<S> {
    session: S,
    ring: std::sync::Mutex<PortalVoSlabRing>,
    piks_epoch_supported: Arc<AtomicBool>,
}

impl<S: TransportSession> PooledSessionPortalSink<S> {
    /// Wrap `session` with pre-allocated reusable small-slot and large-slab `BytesMut` rings.
    #[must_use]
    pub fn new(session: S) -> Self {
        Self::with_piks_epoch_flag(session, Arc::new(AtomicBool::new(false)))
    }

    /// Wrap `session` sharing a live `MAGIC_PIKE` negotiation flag (e.g. from
    /// [`crate::PinnedViewerHandle::piks_epoch_supported_flag`]).
    #[must_use]
    pub fn with_piks_epoch_flag(session: S, piks_epoch_supported: Arc<AtomicBool>) -> Self {
        Self {
            session,
            ring: std::sync::Mutex::new(PortalVoSlabRing {
                small_slots: (0..PORTAL_VO_SMALL_SLOT_COUNT)
                    .map(|_| preallocated_vo_slot(PORTAL_VO_SMALL_SLOT_BYTES))
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
                small_cursor: 0,
                large_slabs: (0..PORTAL_VO_LARGE_SLAB_COUNT)
                    .map(|_| preallocated_vo_slot(PORTAL_VO_LARGE_SLAB_BYTES))
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
                large_cursor: 0,
            }),
            piks_epoch_supported,
        }
    }

    /// Update whether this upstream portal leg negotiated `MAGIC_PIKE`.
    pub fn set_piks_epoch_supported(&self, supported: bool) {
        self.piks_epoch_supported
            .store(supported, Ordering::Release);
    }

    /// Borrow the underlying [`TransportSession`].
    #[must_use]
    pub const fn session(&self) -> &S {
        &self.session
    }
}

impl<S: TransportSession> PortalUpstreamSink for PooledSessionPortalSink<S> {
    fn supports_piks_epoch(&self) -> bool {
        self.piks_epoch_supported.load(Ordering::Acquire)
    }

    fn set_piks_epoch_supported(&self, supported: bool) {
        self.piks_epoch_supported
            .store(supported, Ordering::Release);
    }

    fn send_upstream_vo(&self, dgram: &[u8]) -> Result<(), String> {
        let bytes = {
            let mut ring = self
                .ring
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let ring = &mut *ring;
            if dgram.len() <= PORTAL_VO_SMALL_SLOT_BYTES {
                alloc_from_vo_pool(
                    &mut ring.small_slots,
                    &mut ring.small_cursor,
                    PORTAL_VO_SMALL_SLOT_BYTES,
                    dgram,
                )
            } else {
                alloc_from_vo_pool(
                    &mut ring.large_slabs,
                    &mut ring.large_cursor,
                    PORTAL_VO_LARGE_SLAB_BYTES,
                    dgram,
                )
            }
        };
        self.session
            .send_raw_datagram(bytes)
            .map_err(|e| format!("upstream portal VO send failed: {e}"))
    }
}

/// Bound destination owner for a `PITX(seq)` commit, tagging portal ownership with the exact
/// registered upstream sink `incarnation` so late ACKs from replaced sinks are rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextCommitOwner {
    /// Committed against the primary host injector.
    PrimaryHost,
    /// Committed against portal `stream_id` while registered at `incarnation`.
    Portal { stream_id: u8, incarnation: u64 },
}

/// Outcome returned by [`PortalDirectInputBridge::route_and_forward_input`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortalDispatchOutcome {
    /// Event was forwarded directly to portal `stream_id`'s upstream `VO` leg.
    /// The primary host's [`plugged_in_platform::InputInjector`] MUST NOT inject this event.
    ForwardedToPortal {
        stream_id: u8,
        /// `true` when focus transitioned away from the primary host, requiring immediate
        /// primary `release_all` so no keys or buttons remain stuck on the primary host.
        release_primary_host: bool,
        new_epoch: u32,
    },
    /// Event belongs on the primary host desktop and should proceed through normal injection.
    InjectOnPrimaryHost { event: InputEvent, new_epoch: u32 },
}

const PORTAL_RECENT_EPOCH_SEQS_LEN: usize = 64;

struct PortalStreamSlot {
    incarnation: u64,
    vo_sink: Option<Arc<dyn PortalUpstreamSink>>,
    tap: Option<Arc<PortalFrameTap>>,
    text_ack_rx: Option<tokio::sync::mpsc::UnboundedReceiver<TextCommitAckData>>,
    last_observed_piks_epoch: bool,
    forwarded_keys: PressedKeys,
    forwarded_buttons: u16,
    snapshot_released_keys: PressedKeys,
    snapshot_released_buttons: u16,
    /// Keys and buttons for which an unreliable `KeyUp` / `MouseButton(up)` datagram was
    /// forwarded upstream since the last `ReleaseAll` / focus leave. Unioned defensively into
    /// targeted upstream releases (never into `exited_*`) so a dropped `KeyUp` before an
    /// ordinary stamped `ReleaseAll` cannot leave a control stuck on legacy `3229758` hosts
    /// (R35 H5).
    unconfirmed_released_keys: PressedKeys,
    unconfirmed_released_buttons: u16,
    forwarded_key_epochs: [u32; 256],
    forwarded_button_epochs: [u32; 16],
    forwarded_key_seqs: [u64; 256],
    forwarded_button_seqs: [u64; 16],
    forwarded_key_up_seqs: [u64; 256],
    forwarded_button_up_seqs: [u64; 16],
    exited_keys: PressedKeys,
    exited_buttons: u16,
    /// Per-key viewer `order_epoch` at the most recent focus exit (`0` for legacy unstamped
    /// viewers), used to re-emit safe exit-epoch targeted releases without stripping `PIKS`
    /// snapshots (R39 H1/H3).
    exited_key_epochs: [u32; 256],
    exited_button_epochs: [u32; 16],
    /// Optional legacy re-emit sequence when `exited_*_epochs` is `0` and the focus exit had a
    /// strictly newer sequence than the press (`exit_seq > press_seq`). `0` otherwise.
    exited_key_reemit_seqs: [u64; 256],
    exited_button_reemit_seqs: [u64; 16],
    last_snapshot_held_keys: PressedKeys,
    last_snapshot_held_buttons: u16,
    last_snapshot_epoch: u32,
    last_snapshot_seq: u64,
    last_piks_dgram: Option<(
        [u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN],
        usize,
    )>,
    active_pinch_start: Option<(u64, u64, u32)>,
    active_swipe_start: Option<(u8, u64, u64, u32)>,
    require_pinch_began: bool,
    require_swipe_began: bool,
    unseq_forwarded_keys: PressedKeys,
    unseq_forwarded_buttons: u16,
    unseq_forwarded_key_us: [u64; 256],
    unseq_forwarded_button_us: [u64; 16],
    remap_upstream_seq: bool,
    next_upstream_seq: u64,
    highest_forwarded_seq: u64,
    last_upstream_discrete_seq: u64,
    highest_forwarded_epoch: u32,
    recent_epoch_seqs: [(u32, u64); PORTAL_RECENT_EPOCH_SEQS_LEN],
    recent_epoch_cursor: usize,
    highest_forwarded_discrete_viewer_seq: u64,
    recent_discrete_viewer_seqs: [(u64, u64); PORTAL_RECENT_EPOCH_SEQS_LEN],
    recent_discrete_viewer_cursor: usize,
    highest_forwarded_any_viewer_seq: u64,
    recent_any_viewer_seqs: [(u64, u64); PORTAL_RECENT_EPOCH_SEQS_LEN],
    recent_any_viewer_cursor: usize,
    /// Per-control `(incoming_seq, exit_epoch, remapped_up_seq)` cache for forwarded
    /// `INPUT_FLAG_FOCUS_EXIT_FENCE` `KeyUp` / `MouseButton(up)` retries when
    /// `remap_upstream_seq` is active, so repeated retries reuse their mapped upstream sequence
    /// (allowing downstream deduplication once delivered while surviving first-copy loss) and
    /// refresh before aging out of the 256-event dedup window (R45 H2).
    forwarded_exit_key_remap: [(u64, u32, u64); 256],
    forwarded_exit_button_remap: [(u64, u32, u64); 16],
}

impl Default for PortalStreamSlot {
    fn default() -> Self {
        Self {
            incarnation: 0,
            vo_sink: None,
            tap: None,
            text_ack_rx: None,
            last_observed_piks_epoch: false,
            forwarded_keys: PressedKeys::EMPTY,
            forwarded_buttons: 0,
            snapshot_released_keys: PressedKeys::EMPTY,
            snapshot_released_buttons: 0,
            unconfirmed_released_keys: PressedKeys::EMPTY,
            unconfirmed_released_buttons: 0,
            forwarded_key_epochs: [0; 256],
            forwarded_button_epochs: [0; 16],
            forwarded_key_seqs: [0; 256],
            forwarded_button_seqs: [0; 16],
            forwarded_key_up_seqs: [0; 256],
            forwarded_button_up_seqs: [0; 16],
            exited_keys: PressedKeys::EMPTY,
            exited_buttons: 0,
            exited_key_epochs: [0; 256],
            exited_button_epochs: [0; 16],
            exited_key_reemit_seqs: [0; 256],
            exited_button_reemit_seqs: [0; 16],
            last_snapshot_held_keys: PressedKeys::EMPTY,
            last_snapshot_held_buttons: 0,
            last_snapshot_epoch: 0,
            last_snapshot_seq: 0,
            last_piks_dgram: None,
            active_pinch_start: None,
            active_swipe_start: None,
            require_pinch_began: false,
            require_swipe_began: false,
            unseq_forwarded_keys: PressedKeys::EMPTY,
            unseq_forwarded_buttons: 0,
            unseq_forwarded_key_us: [0; 256],
            unseq_forwarded_button_us: [0; 16],
            remap_upstream_seq: false,
            next_upstream_seq: 1,
            highest_forwarded_seq: 0,
            last_upstream_discrete_seq: 0,
            highest_forwarded_epoch: 0,
            recent_epoch_seqs: [(0, 0); PORTAL_RECENT_EPOCH_SEQS_LEN],
            recent_epoch_cursor: 0,
            highest_forwarded_discrete_viewer_seq: 0,
            recent_discrete_viewer_seqs: [(0, 0); PORTAL_RECENT_EPOCH_SEQS_LEN],
            recent_discrete_viewer_cursor: 0,
            highest_forwarded_any_viewer_seq: 0,
            recent_any_viewer_seqs: [(0, 0); PORTAL_RECENT_EPOCH_SEQS_LEN],
            recent_any_viewer_cursor: 0,
            forwarded_exit_key_remap: [(0, 0, 0); 256],
            forwarded_exit_button_remap: [(0, 0, 0); 16],
        }
    }
}

#[inline]
fn alloc_upstream_seq_from(next_upstream_seq: &mut u64) -> u64 {
    let s = (*next_upstream_seq).max(1);
    *next_upstream_seq = s.wrapping_add(1).max(1);
    s
}

#[inline]
fn should_exit_cancel_gesture(start_seq: u64, exit_tx_seq: u64) -> bool {
    exit_tx_seq == 0 || start_seq == 0 || crate::seq_le_u64(start_seq, exit_tx_seq)
}

#[inline]
fn should_selective_release_cancel_gesture(
    start_seq: u64,
    start_epoch: u32,
    is_focus_exit: bool,
    has_order_epoch: bool,
    exit_epoch: u32,
    exit_tx_seq: u64,
) -> bool {
    if exit_tx_seq != 0 {
        should_exit_cancel_gesture(start_seq, exit_tx_seq)
    } else if has_order_epoch {
        start_epoch == 0 || (start_epoch.wrapping_sub(exit_epoch) as i32) <= 0
    } else {
        !is_focus_exit || start_seq == 0
    }
}

#[inline]
fn clamp_exit_tx_for_preserved_gestures(exit_tx_upstream: u64, min_up: Option<u64>) -> u64 {
    if let Some(min_up) = min_up
        && min_up > 1
        && (exit_tx_upstream == 0 || !crate::seq_lt_u64(exit_tx_upstream, min_up))
    {
        return min_up.wrapping_sub(1);
    }
    exit_tx_upstream
}

#[inline]
fn record_seq_ring(
    highest: &mut u64,
    ring: &mut [(u64, u64); PORTAL_RECENT_EPOCH_SEQS_LEN],
    cursor: &mut usize,
    viewer_seq: u64,
    up_seq: u64,
) {
    if viewer_seq == 0 || up_seq == 0 {
        return;
    }
    if *highest != 0 && crate::seq_lt_u64(viewer_seq, *highest) {
        return;
    }
    *highest = viewer_seq;
    let prev_idx = (*cursor + PORTAL_RECENT_EPOCH_SEQS_LEN - 1) % PORTAL_RECENT_EPOCH_SEQS_LEN;
    if ring[prev_idx].0 == viewer_seq {
        if crate::seq_lt_u64(ring[prev_idx].1, up_seq) {
            ring[prev_idx].1 = up_seq;
        }
    } else {
        ring[*cursor] = (viewer_seq, up_seq);
        *cursor = (*cursor + 1) % PORTAL_RECENT_EPOCH_SEQS_LEN;
    }
}

impl PortalStreamSlot {
    #[inline]
    fn alloc_upstream_seq(&mut self) -> u64 {
        alloc_upstream_seq_from(&mut self.next_upstream_seq)
    }

    #[inline]
    fn note_sent_seq(&mut self, seq: u64) {
        if seq != 0
            && (self.highest_forwarded_seq == 0
                || crate::seq_lt_u64(self.highest_forwarded_seq, seq))
        {
            self.highest_forwarded_seq = seq;
        }
    }

    /// Highest upstream sequence number emitted on this slot across both pre-remap and remapped
    /// paths so re-registering the same live sink never rewinds below prior sequences (R27 M5).
    #[inline]
    fn highest_emitted_seq(&self) -> u64 {
        let mut hi = self.highest_forwarded_seq;
        if self.remap_upstream_seq {
            let prev_alloc = self.next_upstream_seq.wrapping_sub(1);
            if prev_alloc != 0 && (hi == 0 || crate::seq_lt_u64(hi, prev_alloc)) {
                hi = prev_alloc;
            }
        }
        if self.last_upstream_discrete_seq != 0
            && (hi == 0 || crate::seq_lt_u64(hi, self.last_upstream_discrete_seq))
        {
            hi = self.last_upstream_discrete_seq;
        }
        hi
    }

    #[inline]
    fn ensure_upstream_remap(&mut self) {
        if !self.remap_upstream_seq {
            self.remap_upstream_seq = true;
            self.next_upstream_seq = self.highest_forwarded_seq.wrapping_add(1).max(1);
        }
    }

    /// Record a monotonic `(viewer_seq, up_seq)` binding. Discrete key/button events live in their
    /// own independent ring and watermark so pointer traffic can never evict discrete heartbeat
    /// mappings or block an out-of-order discrete press behind a pointer move (R28 H1).
    #[inline]
    fn record_viewer_seq(&mut self, viewer_seq: u64, up_seq: u64, is_discrete: bool) {
        if is_discrete {
            record_seq_ring(
                &mut self.highest_forwarded_discrete_viewer_seq,
                &mut self.recent_discrete_viewer_seqs,
                &mut self.recent_discrete_viewer_cursor,
                viewer_seq,
                up_seq,
            );
        }
        record_seq_ring(
            &mut self.highest_forwarded_any_viewer_seq,
            &mut self.recent_any_viewer_seqs,
            &mut self.recent_any_viewer_cursor,
            viewer_seq,
            up_seq,
        );
    }

    /// Minimum upstream start sequence among active gestures currently preserved on this slot,
    /// used to prevent a remapped delayed focus-exit transition fence from overshooting a fresher
    /// gesture (R30 M4).
    #[inline]
    fn preserved_gesture_min_up_seq(&self) -> Option<u64> {
        let mut min_up: Option<u64> = None;
        for up in [
            self.active_pinch_start.map(|(_, up, _)| up),
            self.active_swipe_start.map(|(_, _, up, _)| up),
        ]
        .into_iter()
        .flatten()
        {
            if up != 0 && min_up.is_none_or(|cur| crate::seq_lt_u64(up, cur)) {
                min_up = Some(up);
            }
        }
        min_up
    }

    /// Resolve a viewer sequence `viewer_seq` to the highest recorded upstream sequence with
    /// `recorded_viewer_seq <= viewer_seq`.
    ///
    /// When `discrete_only` is `true`, reads only `recent_discrete_viewer_seqs`. Otherwise reads
    /// the monotonic full-stream ring `recent_any_viewer_seqs` FIRST (so an out-of-order delayed
    /// discrete press arriving after a fresh gesture never inflates a focus-exit gesture fence,
    /// R30 M4) and falls back to `recent_discrete_viewer_seqs` only when the full-stream ring has
    /// no entry `<= viewer_seq` (e.g. after 64+ pointer moves).
    #[inline]
    fn upstream_seq_for_viewer_seq(&self, viewer_seq: u64, discrete_only: bool) -> u64 {
        if viewer_seq == 0 {
            return 0;
        }
        let mut best = 0u64;
        if !discrete_only {
            for &(vseq, up_seq) in &self.recent_any_viewer_seqs {
                if vseq != 0
                    && up_seq != 0
                    && crate::seq_le_u64(vseq, viewer_seq)
                    && (best == 0 || crate::seq_lt_u64(best, up_seq))
                {
                    best = up_seq;
                }
            }
            if best != 0 {
                return best;
            }
        }
        for &(vseq, up_seq) in &self.recent_discrete_viewer_seqs {
            if vseq != 0
                && up_seq != 0
                && crate::seq_le_u64(vseq, viewer_seq)
                && (best == 0 || crate::seq_lt_u64(best, up_seq))
            {
                best = up_seq;
            }
        }
        best
    }

    /// Resolve the upstream sequence for a pre-PIKE 46-byte `PIKS` snapshot (`snap_ep == 0`).
    ///
    /// 1. Check whether any recently forwarded unsequenced press is missing from `snap` inside
    ///    [`crate::PRE_PIKE_UNSEQ_REORDER_GUARD_US`]. If so and `mapped` would reach or exceed
    ///    that unsequenced press's remapped upstream sequence (for example when `KeyDown(0/2)`
    ///    arrived before `KeyDown(7/1)`), return `0` so the stale 46-byte snapshot is suppressed
    ///    rather than releasing the fresh unsequenced press (R29).
    /// 2. When `snap.seq` is at or above the newest forwarded discrete viewer sequence and no
    ///    protected unsequenced press is missing, promote to `last_upstream_discrete_seq` so
    ///    valid heartbeats confirming unsequenced presses (or healing lost unsequenced releases
    ///    after the guard window) stay alive instead of going permanently stale (R28 H2).
    fn resolve_legacy_piks_upstream_seq(&mut self, snap: &KeyStateSnapshot, rx_us: u64) -> u64 {
        let mapped = self.upstream_seq_for_viewer_seq(snap.seq, true);
        let mut has_protected_unseq = false;
        let mut mapped_reaches_protected_unseq = false;
        self.unseq_forwarded_keys.for_each_set(|k| {
            if !snap.held_keys.contains(k) {
                let idx = usize::from(k);
                let press_us = self.unseq_forwarded_key_us[idx];
                if rx_us == 0
                    || press_us == 0
                    || rx_us.saturating_sub(press_us) < crate::PRE_PIKE_UNSEQ_REORDER_GUARD_US
                {
                    has_protected_unseq = true;
                    let up_seq = self.forwarded_key_up_seqs[idx];
                    if mapped != 0 && (up_seq == 0 || crate::seq_le_u64(up_seq, mapped)) {
                        mapped_reaches_protected_unseq = true;
                    }
                }
            }
        });
        if self.unseq_forwarded_buttons != 0 {
            for b in 0..16u8 {
                let mask = 1u16 << b;
                if (self.unseq_forwarded_buttons & mask) != 0 && (snap.held_buttons & mask) == 0 {
                    let idx = usize::from(b);
                    let press_us = self.unseq_forwarded_button_us[idx];
                    if rx_us == 0
                        || press_us == 0
                        || rx_us.saturating_sub(press_us) < crate::PRE_PIKE_UNSEQ_REORDER_GUARD_US
                    {
                        has_protected_unseq = true;
                        let up_seq = self.forwarded_button_up_seqs[idx];
                        if mapped != 0 && (up_seq == 0 || crate::seq_le_u64(up_seq, mapped)) {
                            mapped_reaches_protected_unseq = true;
                        }
                    }
                }
            }
        }
        if has_protected_unseq {
            return if mapped_reaches_protected_unseq {
                0
            } else {
                mapped
            };
        }
        let at_or_above_latest_sequenced = snap.seq != 0
            && (self.highest_forwarded_discrete_viewer_seq == 0
                || !crate::seq_lt_u64(snap.seq, self.highest_forwarded_discrete_viewer_seq));
        if at_or_above_latest_sequenced
            && self.last_upstream_discrete_seq != 0
            && (mapped == 0 || crate::seq_lt_u64(mapped, self.last_upstream_discrete_seq))
        {
            for w in 0..4 {
                self.unseq_forwarded_keys.0[w] &= snap.held_keys.0[w];
            }
            self.unseq_forwarded_buttons &= snap.held_buttons;
            return self.last_upstream_discrete_seq;
        }
        if mapped != 0 {
            for w in 0..4 {
                self.unseq_forwarded_keys.0[w] &= snap.held_keys.0[w];
            }
            self.unseq_forwarded_buttons &= snap.held_buttons;
        }
        mapped
    }

    /// Record a remapped upstream discrete sequence and (when `epoch` is non-regressing) bind
    /// `(epoch, up_seq)` in the fixed-size ring so older snapshots never inherit a strictly newer
    /// press's upstream sequence number (R26 H2).
    #[inline]
    fn record_upstream_discrete_seq(&mut self, epoch: u32, up_seq: u64) {
        if up_seq != 0 {
            self.last_upstream_discrete_seq = up_seq;
        }
        if epoch != 0
            && up_seq != 0
            && (self.highest_forwarded_epoch == 0
                || (epoch.wrapping_sub(self.highest_forwarded_epoch) as i32) >= 0)
        {
            self.highest_forwarded_epoch = epoch;
            let prev_idx = (self.recent_epoch_cursor + PORTAL_RECENT_EPOCH_SEQS_LEN - 1)
                % PORTAL_RECENT_EPOCH_SEQS_LEN;
            if self.recent_epoch_seqs[prev_idx].0 == epoch {
                if crate::seq_lt_u64(self.recent_epoch_seqs[prev_idx].1, up_seq) {
                    self.recent_epoch_seqs[prev_idx].1 = up_seq;
                }
            } else {
                self.recent_epoch_seqs[self.recent_epoch_cursor] = (epoch, up_seq);
                self.recent_epoch_cursor =
                    (self.recent_epoch_cursor + 1) % PORTAL_RECENT_EPOCH_SEQS_LEN;
            }
        }
    }

    /// Return the upstream sequence number corresponding to a snapshot at `snap_ep`.
    ///
    /// Current or newer snapshots (`snap_ep >= highest_forwarded_epoch`) use
    /// `last_upstream_discrete_seq`; strictly older snapshots resolve to the highest recorded
    /// upstream sequence with `epoch <= snap_ep` (or `0` when none exists), ensuring older
    /// snapshots never release or fence newer presses on upgraded or legacy `3229758` hosts.
    #[inline]
    fn upstream_seq_for_snapshot_epoch(&self, snap_ep: u32) -> u64 {
        if snap_ep == 0
            || self.highest_forwarded_epoch == 0
            || (snap_ep.wrapping_sub(self.highest_forwarded_epoch) as i32) >= 0
        {
            return self.last_upstream_discrete_seq;
        }
        let mut best = 0u64;
        for &(ep, seq) in &self.recent_epoch_seqs {
            if ep != 0
                && seq != 0
                && (ep.wrapping_sub(snap_ep) as i32) <= 0
                && (best == 0 || crate::seq_lt_u64(best, seq))
            {
                best = seq;
            }
        }
        best
    }

    fn record_exited_controls(&mut self, keys: PressedKeys, btns: u16, exit_epoch: u32) {
        keys.for_each_set(|k| {
            let idx = usize::from(k);
            self.exited_keys.insert(k);
            let eff_ep = if exit_epoch != 0 {
                exit_epoch
            } else {
                let ke = self.forwarded_key_epochs[idx];
                if ke != 0 {
                    ke
                } else {
                    self.last_snapshot_epoch
                }
            };
            if eff_ep != 0
                && (self.exited_key_epochs[idx] == 0
                    || (eff_ep.wrapping_sub(self.exited_key_epochs[idx]) as i32) > 0)
            {
                self.exited_key_epochs[idx] = eff_ep;
            }
        });
        for b in 0..16u8 {
            let mask = 1u16 << b;
            if (btns & mask) != 0 {
                let idx = usize::from(b);
                self.exited_buttons |= mask;
                let eff_ep = if exit_epoch != 0 {
                    exit_epoch
                } else {
                    let be = self.forwarded_button_epochs[idx];
                    if be != 0 {
                        be
                    } else {
                        self.last_snapshot_epoch
                    }
                };
                if eff_ep != 0
                    && (self.exited_button_epochs[idx] == 0
                        || (eff_ep.wrapping_sub(self.exited_button_epochs[idx]) as i32) > 0)
                {
                    self.exited_button_epochs[idx] = eff_ep;
                }
            }
        }
    }

    #[inline]
    fn clear_exited_key(&mut self, k: u8) {
        let idx = usize::from(k);
        self.exited_keys.remove(k);
        self.exited_key_epochs[idx] = 0;
        self.exited_key_reemit_seqs[idx] = 0;
    }

    #[inline]
    fn clear_exited_button(&mut self, b: u8) {
        if b < 16 {
            let idx = usize::from(b);
            self.exited_buttons &= !(1u16 << b);
            self.exited_button_epochs[idx] = 0;
            self.exited_button_reemit_seqs[idx] = 0;
        }
    }

    fn clear_all_exited(&mut self) {
        self.exited_keys.clear();
        self.exited_buttons = 0;
        self.exited_key_epochs = [0; 256];
        self.exited_button_epochs = [0; 16];
        self.exited_key_reemit_seqs = [0; 256];
        self.exited_button_reemit_seqs = [0; 16];
        self.forwarded_exit_key_remap = [(0, 0, 0); 256];
        self.forwarded_exit_button_remap = [(0, 0, 0); 16];
    }

    fn retain_exited(&mut self, snapshot_keys: PressedKeys, snapshot_buttons: u16) {
        let mut removed_keys = PressedKeys::EMPTY;
        for w in 0..4 {
            removed_keys.0[w] = self.exited_keys.0[w] & !snapshot_keys.0[w];
            self.exited_keys.0[w] &= snapshot_keys.0[w];
        }
        removed_keys.for_each_set(|k| {
            let idx = usize::from(k);
            self.exited_key_epochs[idx] = 0;
            self.exited_key_reemit_seqs[idx] = 0;
        });
        let removed_btns = self.exited_buttons & !snapshot_buttons;
        self.exited_buttons &= snapshot_buttons;
        if removed_btns != 0 {
            for b in 0..16u8 {
                if (removed_btns & (1u16 << b)) != 0 {
                    let idx = usize::from(b);
                    self.exited_button_epochs[idx] = 0;
                    self.exited_button_reemit_seqs[idx] = 0;
                }
            }
        }
    }

    /// Re-emit safe exit-epoch targeted releases for any focus-exited control still present in
    /// `snap`, so dropped focus-exit packets heal without stripping `snap` on the wire (which
    /// would falsely fence reordered re-presses on the upstream receiver, R39 H1/H3).
    ///
    /// Returns a tracking copy of `snap` with `exited_*` masked out for `note_forwarded_snapshot`.
    fn emit_exited_leak_releases_and_track_copy(
        &mut self,
        snap: &KeyStateSnapshot,
        snap_ep: u32,
        snap_witness_seq: u64,
        last_discrete_seq: u64,
        last_order_epoch: u32,
        rx_us: u64,
    ) -> KeyStateSnapshot {
        if self.exited_keys.is_empty() && self.exited_buttons == 0 {
            return *snap;
        }
        let not_older_than_state = (snap_ep == 0
            || last_order_epoch == 0
            || (snap_ep.wrapping_sub(last_order_epoch) as i32) >= 0)
            && (snap.seq == 0
                || last_discrete_seq == 0
                || !crate::seq_lt_u64(snap.seq, last_discrete_seq));
        if not_older_than_state {
            self.retain_exited(snap.held_keys, snap.held_buttons);
        }
        let mut leak_keys = PressedKeys::EMPTY;
        for w in 0..4 {
            leak_keys.0[w] = snap.held_keys.0[w] & self.exited_keys.0[w];
        }
        let leak_btns = snap.held_buttons & self.exited_buttons;
        if self.vo_sink.is_some() {
            // Ensure every re-emitted focus-exit release carries either a non-zero order epoch or
            // a fresh monotonic upstream sequence inside the 256-event DualLegInputDeduper window:
            // - R41 H3: never emit unstamped unsequenced `(seq=0, ep=0)` retries (which would
            //   bypass ordering if delayed past a fresh press).
            // - R41 H2: refresh non-zero `exited_*_reemit_seqs` before pointer motion ages them
            //   out of the 256-event deduplication window while staying strictly `<` every future
            //   forwarded press.
            const DEDUP_REFRESH_DISTANCE: u64 = 128;
            leak_keys.for_each_set(|k| {
                let idx = usize::from(k);
                let ep = self.exited_key_epochs[idx];
                let seq = self.exited_key_reemit_seqs[idx];
                let hi = self.highest_emitted_seq();
                let needs_fresh = (ep == 0 && seq == 0)
                    || (seq != 0
                        && hi != 0
                        && crate::seq_lt_u64(seq, hi)
                        && hi.wrapping_sub(seq) >= DEDUP_REFRESH_DISTANCE);
                if needs_fresh {
                    self.ensure_upstream_remap();
                    self.exited_key_reemit_seqs[idx] = self.alloc_upstream_seq();
                }
            });
            if leak_btns != 0 {
                for b in 0..16u8 {
                    if (leak_btns & (1u16 << b)) != 0 {
                        let idx = usize::from(b);
                        let ep = self.exited_button_epochs[idx];
                        let seq = self.exited_button_reemit_seqs[idx];
                        let hi = self.highest_emitted_seq();
                        let needs_fresh = (ep == 0 && seq == 0)
                            || (snap_ep == 0 && seq == 0 && snap_witness_seq > u64::from(u32::MAX))
                            || (seq != 0
                                && hi != 0
                                && crate::seq_lt_u64(seq, hi)
                                && hi.wrapping_sub(seq) >= DEDUP_REFRESH_DISTANCE);
                        if needs_fresh {
                            self.ensure_upstream_remap();
                            self.exited_button_reemit_seqs[idx] = self.alloc_upstream_seq();
                        }
                    }
                }
            }
        }
        if let Some(ref sink) = self.vo_sink {
            leak_keys.for_each_set(|k| {
                let idx = usize::from(k);
                let ep = self.exited_key_epochs[idx];
                let seq = self.exited_key_reemit_seqs[idx];
                let mut up = InputEvent::new(seq, rx_us, InputKind::KeyUp, u16::from(k), 0, 0);
                up.flags = plugged_in_protocol::INPUT_FLAG_FOCUS_EXIT_FENCE
                    | if ep != 0 {
                        plugged_in_protocol::INPUT_FLAG_DISCRETE_ORDER_EPOCH
                    } else {
                        0
                    };
                up.epoch = ep;
                let wire = encode_piin_stack(&up);
                let _ = sink.send_upstream_vo(&wire);
            });
            if leak_btns != 0 {
                for b in 0..16u8 {
                    if (leak_btns & (1u16 << b)) != 0 {
                        let idx = usize::from(b);
                        let ep = self.exited_button_epochs[idx];
                        let seq = self.exited_button_reemit_seqs[idx];
                        // Encode 50-byte epoch witnesses as full untruncated 32-bit `u32 -> i32`
                        // (`INPUT_FLAG_LEAK_WITNESS_SEQ` clear, covering both `ep == 0` mixed
                        // 46B->50B upgrades and high-bit epochs `0x8000_0000+`), and 46-byte
                        // sequence witnesses as unsigned 32-bit deltas (`0..=u32::MAX`) with
                        // `INPUT_FLAG_LEAK_WITNESS_SEQ` set (R43 #3, R44 H4).
                        let (witness_val_b, witness_seq_flag) = if snap_ep != 0 {
                            (snap_ep as i32, 0u8)
                        } else if snap_witness_seq != 0 && !crate::seq_lt_u64(snap_witness_seq, seq)
                        {
                            let delta =
                                snap_witness_seq.wrapping_sub(seq).min(u64::from(u32::MAX)) as u32;
                            (
                                delta as i32,
                                plugged_in_protocol::input::INPUT_FLAG_LEAK_WITNESS_SEQ,
                            )
                        } else {
                            (0, 0u8)
                        };
                        let mut up = InputEvent::new(
                            seq,
                            rx_us,
                            InputKind::MouseButton,
                            u16::from(b),
                            0,
                            witness_val_b,
                        );
                        up.flags = plugged_in_protocol::INPUT_FLAG_FOCUS_EXIT_FENCE
                            | witness_seq_flag
                            | if ep != 0 {
                                plugged_in_protocol::INPUT_FLAG_DISCRETE_ORDER_EPOCH
                            } else {
                                0
                            };
                        up.epoch = ep;
                        let wire = encode_piin_stack(&up);
                        let _ = sink.send_upstream_vo(&wire);
                    }
                }
            }
        }
        let mut tracked = *snap;
        for w in 0..4 {
            tracked.held_keys.0[w] &= !self.exited_keys.0[w];
        }
        tracked.held_buttons &= !self.exited_buttons;
        tracked
    }

    fn note_forwarded_snapshot(&mut self, snap: &KeyStateSnapshot, snap_ep: u32, rx_us: u64) {
        let is_older = if snap_ep != 0 && self.last_snapshot_epoch != 0 {
            (snap_ep.wrapping_sub(self.last_snapshot_epoch) as i32) < 0
        } else if snap.seq != 0 && self.last_snapshot_seq != 0 {
            crate::seq_lt_u64(snap.seq, self.last_snapshot_seq)
        } else {
            false
        };
        if !is_older {
            // Track controls confirmed physically released by an authoritative snapshot (preserving
            // strictly newer presses) so subsequent portal departure never turns a released control
            // into a stale `exited_keys` / `exited_buttons` mask, while keeping `forwarded_keys`
            // intact for defensive selective-exit `KeyUp` emission (R24/R25, R33 H3). For pre-PIKE
            // snapshots (`snap_ep == 0`), expire the 350 ms unsequenced-press protection window
            // independently of whether upstream sequence remapping is enabled (R34 H3).
            self.forwarded_keys.for_each_set(|k| {
                if !snap.held_keys.contains(k) {
                    let idx = usize::from(k);
                    let newer = if snap_ep != 0 {
                        let k_ep = self.forwarded_key_epochs[idx];
                        k_ep != 0 && (snap_ep.wrapping_sub(k_ep) as i32) < 0
                    } else {
                        let unseq_protected = self.unseq_forwarded_keys.contains(k) && {
                            let press_us = self.unseq_forwarded_key_us[idx];
                            rx_us == 0
                                || press_us == 0
                                || rx_us.saturating_sub(press_us)
                                    < crate::PRE_PIKE_UNSEQ_REORDER_GUARD_US
                        };
                        unseq_protected
                            || (snap.seq != 0
                                && self.forwarded_key_seqs[idx] != 0
                                && crate::seq_lt_u64(snap.seq, self.forwarded_key_seqs[idx]))
                    };
                    if !newer {
                        self.snapshot_released_keys.insert(k);
                        self.unseq_forwarded_keys.remove(k);
                        self.unseq_forwarded_key_us[idx] = 0;
                    }
                }
            });
            if self.forwarded_buttons != 0 {
                for b in 0..16u8 {
                    let mask = 1u16 << b;
                    if (self.forwarded_buttons & mask) != 0 && (snap.held_buttons & mask) == 0 {
                        let idx = usize::from(b);
                        let newer = if snap_ep != 0 {
                            let b_ep = self.forwarded_button_epochs[idx];
                            b_ep != 0 && (snap_ep.wrapping_sub(b_ep) as i32) < 0
                        } else {
                            let unseq_protected = (self.unseq_forwarded_buttons & mask) != 0 && {
                                let press_us = self.unseq_forwarded_button_us[idx];
                                rx_us == 0
                                    || press_us == 0
                                    || rx_us.saturating_sub(press_us)
                                        < crate::PRE_PIKE_UNSEQ_REORDER_GUARD_US
                            };
                            unseq_protected
                                || (snap.seq != 0
                                    && self.forwarded_button_seqs[idx] != 0
                                    && crate::seq_lt_u64(snap.seq, self.forwarded_button_seqs[idx]))
                        };
                        if !newer {
                            self.snapshot_released_buttons |= mask;
                            self.unseq_forwarded_buttons &= !mask;
                            self.unseq_forwarded_button_us[idx] = 0;
                        }
                    }
                }
            }
            // Preserve release markers until a snapshot is demonstrably newer than the control's
            // recorded release epoch/seq, so replayed 46-byte or 50-byte snapshots (e.g. `PIKS(7)`
            // replayed after unsequenced `Ctrl↑(0, e3)` or `ButtonUp(0, e3)`) never clear
            // `snapshot_released_*` or resurrect stale `last_snapshot_held_*` bits (R35 H4, R36 H3).
            let mut effective_held_keys = snap.held_keys;
            snap.held_keys.for_each_set(|k| {
                if self.snapshot_released_keys.contains(k) {
                    let idx = usize::from(k);
                    let demonstrably_newer = if snap_ep != 0 {
                        let k_ep = self.forwarded_key_epochs[idx];
                        k_ep != 0 && (snap_ep.wrapping_sub(k_ep) as i32) > 0
                    } else {
                        snap.seq != 0
                            && self.forwarded_key_seqs[idx] != 0
                            && crate::seq_lt_u64(self.forwarded_key_seqs[idx], snap.seq)
                    };
                    if demonstrably_newer {
                        self.snapshot_released_keys.remove(k);
                    } else {
                        effective_held_keys.remove(k);
                    }
                }
            });
            let mut effective_held_buttons = snap.held_buttons;
            for b in 0..16u8 {
                let mask = 1u16 << b;
                if (snap.held_buttons & mask) != 0 && (self.snapshot_released_buttons & mask) != 0 {
                    let idx = usize::from(b);
                    let demonstrably_newer = if snap_ep != 0 {
                        let b_ep = self.forwarded_button_epochs[idx];
                        b_ep != 0 && (snap_ep.wrapping_sub(b_ep) as i32) > 0
                    } else {
                        snap.seq != 0
                            && self.forwarded_button_seqs[idx] != 0
                            && crate::seq_lt_u64(self.forwarded_button_seqs[idx], snap.seq)
                    };
                    if demonstrably_newer {
                        self.snapshot_released_buttons &= !mask;
                    } else {
                        effective_held_buttons &= !mask;
                    }
                }
            }
            self.last_snapshot_held_keys = effective_held_keys;
            self.last_snapshot_held_buttons = effective_held_buttons;
            if snap_ep != 0 {
                self.last_snapshot_epoch = snap_ep;
            }
            if snap.seq != 0 {
                self.last_snapshot_seq = snap.seq;
            }
        }
    }
}

#[derive(Clone)]
struct PortalExitedState {
    keys: PressedKeys,
    buttons: u16,
    key_epochs: [u32; 256],
    button_epochs: [u32; 16],
    key_reemit_seqs: [u64; 256],
    button_reemit_seqs: [u64; 16],
}

impl Default for PortalExitedState {
    fn default() -> Self {
        Self {
            keys: PressedKeys::EMPTY,
            buttons: 0,
            key_epochs: [0; 256],
            button_epochs: [0; 16],
            key_reemit_seqs: [0; 256],
            button_reemit_seqs: [0; 16],
        }
    }
}

impl PortalExitedState {
    fn from_slot(slot: &PortalStreamSlot) -> Self {
        Self {
            keys: slot.exited_keys,
            buttons: slot.exited_buttons,
            key_epochs: slot.exited_key_epochs,
            button_epochs: slot.exited_button_epochs,
            key_reemit_seqs: slot.exited_key_reemit_seqs,
            button_reemit_seqs: slot.exited_button_reemit_seqs,
        }
    }

    #[inline]
    fn clear_key(&mut self, k: u8) {
        let idx = usize::from(k);
        self.keys.remove(k);
        self.key_epochs[idx] = 0;
        self.key_reemit_seqs[idx] = 0;
    }

    #[inline]
    fn clear_button(&mut self, b: u8) {
        if b < 16 {
            let idx = usize::from(b);
            self.buttons &= !(1u16 << b);
            self.button_epochs[idx] = 0;
            self.button_reemit_seqs[idx] = 0;
        }
    }

    fn clear_all(&mut self) {
        self.keys.clear();
        self.buttons = 0;
        self.key_epochs = [0; 256];
        self.button_epochs = [0; 16];
        self.key_reemit_seqs = [0; 256];
        self.button_reemit_seqs = [0; 16];
    }

    fn retain(&mut self, snapshot_keys: PressedKeys, snapshot_buttons: u16) {
        let mut removed_keys = PressedKeys::EMPTY;
        for w in 0..4 {
            removed_keys.0[w] = self.keys.0[w] & !snapshot_keys.0[w];
            self.keys.0[w] &= snapshot_keys.0[w];
        }
        removed_keys.for_each_set(|k| {
            let idx = usize::from(k);
            self.key_epochs[idx] = 0;
            self.key_reemit_seqs[idx] = 0;
        });
        let removed_btns = self.buttons & !snapshot_buttons;
        self.buttons &= snapshot_buttons;
        if removed_btns != 0 {
            for b in 0..16u8 {
                if (removed_btns & (1u16 << b)) != 0 {
                    let idx = usize::from(b);
                    self.button_epochs[idx] = 0;
                    self.button_reemit_seqs[idx] = 0;
                }
            }
        }
    }
}

/// Phase 3D bridge routing portal-targeted input directly to each portal's upstream `VO` leg
/// while bypassing the primary host's [`plugged_in_platform::InputInjector`].
pub struct PortalDirectInputBridge {
    router: PortalInputRouter,
    slots: Box<[PortalStreamSlot]>,
    /// Per-stream monotonic upstream sequence floor preserved across sink re-registration and
    /// unregister/re-register cycles so reusing a live upstream transport never rewinds below
    /// already-accepted sequences (R27 M5).
    stream_seq_floors: [u64; PORTAL_SLOT_COUNT],
    /// Per-stream latched remapping flag preserved across sink replacement and unregister/re-reg
    /// once upstream sequences have diverged from raw viewer sequences (R28 M5).
    stream_remapped: [bool; PORTAL_SLOT_COUNT],
    /// Per-stream focus-exited key/button masks and exit epochs preserved across sink replacement
    /// and unregister/re-register cycles so physically held viewer modifiers stay guarded (R32 H2,
    /// R39 H1/H3). Heap-boxed once at construction to keep stack footprint tiny.
    stream_exited_state: Box<[PortalExitedState]>,
    last_transition_seq: u64,
    last_discrete_seq: u64,
    last_order_epoch: u32,
    next_incarnation: u64,
    allow_input: bool,
    relay_suspended: bool,
    text_owners: [Option<(u64, TextCommitOwner)>; PORTAL_TEXT_OWNER_RING_LEN],
    text_owner_cursor: usize,
    /// Highest `seq` evicted from `text_owners` so replayed portal commits never fall through to
    /// the primary injector after ring wrap (H6/H7).
    text_owner_evicted_floor: Option<u64>,
    /// Monotonic counter incremented whenever a portal sink replacement, unregister, hide, or
    /// watchdog release clears held portal buttons so [`crate::PinnedHostInputProcessor`] advances
    /// its stale-snapshot fences even when `focus_epoch` itself does not change (R23).
    release_generation: u64,
    /// Keys/buttons exited when focus most recently departed an active portal across ANY exit path
    /// (layout hide/removal, unregister, relay suspension, release-all, or pointer leave), drained
    /// by [`crate::PinnedHostInputProcessor::sync_focus_epoch_fence`] into primary's exit mask
    /// (R43 #4).
    last_departed_portal_exited_keys: PressedKeys,
    last_departed_portal_exited_buttons: u16,
}

impl Default for PortalDirectInputBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for PortalDirectInputBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortalDirectInputBridge")
            .field("active_target", &self.router.active_target())
            .field("focus_epoch", &self.router.focus_epoch())
            .field("last_transition_seq", &self.last_transition_seq)
            .field("allow_input", &self.allow_input)
            .field("relay_suspended", &self.relay_suspended)
            .finish_non_exhaustive()
    }
}

impl PortalDirectInputBridge {
    /// Construct an empty bridge focused on [`InputTarget::PrimaryHost`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            router: PortalInputRouter::new(),
            slots: std::iter::repeat_with(PortalStreamSlot::default)
                .take(PORTAL_SLOT_COUNT)
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            stream_seq_floors: [0; PORTAL_SLOT_COUNT],
            stream_remapped: [false; PORTAL_SLOT_COUNT],
            stream_exited_state: std::iter::repeat_with(PortalExitedState::default)
                .take(PORTAL_SLOT_COUNT)
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            last_transition_seq: 0,
            last_discrete_seq: 0,
            last_order_epoch: 0,
            next_incarnation: 1,
            allow_input: true,
            relay_suspended: false,
            text_owners: [None; PORTAL_TEXT_OWNER_RING_LEN],
            text_owner_cursor: 0,
            text_owner_evicted_floor: None,
            release_generation: 0,
            last_departed_portal_exited_keys: PressedKeys::EMPTY,
            last_departed_portal_exited_buttons: 0,
        }
    }

    /// Monotonic counter bumped whenever a portal release/replacement/watchdog clears held
    /// portal buttons.
    #[must_use]
    pub const fn release_generation(&self) -> u64 {
        self.release_generation
    }

    /// Gate all upstream input/release/`PIKS`/`PTXF`/`PITX` mutations on `allow_input`.
    /// `ViewOnly` sessions MUST set this to `false`.
    pub fn set_allow_input(&mut self, allow_input: bool) {
        self.allow_input = allow_input;
    }

    /// Returns `true` when upstream input forwarding and release mutations are permitted.
    #[must_use]
    pub const fn allow_input(&self) -> bool {
        self.allow_input
    }

    /// Suspend or resume portal forwarding while transport is relayed.
    ///
    /// While `true`, retried `PITX(seq)` commits owned by a portal are blocked from forwarding
    /// upstream without clearing or overwriting their recorded owner.
    pub fn set_relay_suspended(&mut self, suspended: bool) {
        self.relay_suspended = suspended;
        if suspended && let InputTarget::Portal(sid) = self.router.active_target() {
            self.record_departed_portal_exited(sid);
        }
    }

    fn record_departed_portal_exited(&mut self, stream_id: u8) {
        if !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id) {
            return;
        }
        let slot = &self.slots[usize::from(stream_id)];
        for w in 0..4 {
            let held_or_snap = slot.forwarded_keys.0[w] | slot.last_snapshot_held_keys.0[w];
            let live_exited = held_or_snap & !slot.snapshot_released_keys.0[w];
            self.last_departed_portal_exited_keys.0[w] |= slot.exited_keys.0[w] | live_exited;
        }
        let held_or_snap_btns = slot.forwarded_buttons | slot.last_snapshot_held_buttons;
        let live_exited_btns = held_or_snap_btns & !slot.snapshot_released_buttons;
        self.last_departed_portal_exited_buttons |= slot.exited_buttons | live_exited_btns;
    }

    /// Return and clear any keys/buttons exited when focus most recently departed an active
    /// portal (R43 #4).
    pub fn take_departed_portal_exited_controls(&mut self) -> (PressedKeys, u16) {
        let keys = self.last_departed_portal_exited_keys;
        let btns = self.last_departed_portal_exited_buttons;
        self.last_departed_portal_exited_keys.clear();
        self.last_departed_portal_exited_buttons = 0;
        (keys, btns)
    }

    /// Returns `true` while portal forwarding is suspended for relayed transport.
    #[must_use]
    pub const fn is_relay_suspended(&self) -> bool {
        self.relay_suspended
    }

    fn alloc_incarnation(&mut self) -> u64 {
        let current = if self.next_incarnation == 0 {
            1
        } else {
            self.next_incarnation
        };
        self.next_incarnation = if current == u64::MAX { 1 } else { current + 1 };
        current
    }

    /// Return the active registration incarnation for `stream_id`, or `0` when unregistered.
    #[must_use]
    pub fn stream_incarnation(&self, stream_id: u8) -> u64 {
        if !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id) {
            return 0;
        }
        self.slots[usize::from(stream_id)].incarnation
    }

    /// Register or replace the upstream `VO` sink and optional [`PortalFrameTap`] for
    /// `stream_id` (`1..=15`). Returns `false` if `stream_id` is out of range.
    ///
    /// When replacing an existing upstream sink, releases held inputs (`ReleaseAll` + empty
    /// `PIKS`) to the PREVIOUS sink (if `allow_input`), retires/drops the previous `text_ack_rx`,
    /// and allocates a strictly new monotonic `incarnation` so late ACKs from the replaced sink
    /// are rejected.
    pub fn register_stream(
        &mut self,
        stream_id: u8,
        vo_sink: Arc<dyn PortalUpstreamSink>,
        tap: Option<Arc<PortalFrameTap>>,
    ) -> bool {
        if !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id) {
            return false;
        }
        let idx = usize::from(stream_id);
        let replacing_sink = self.slots[idx].vo_sink.is_some();
        let was_focused = self.router.active_target() == InputTarget::Portal(stream_id);
        if replacing_sink {
            if self.allow_input {
                self.send_focus_leave_to_portal(stream_id, self.last_transition_seq, 0);
            }
            if was_focused {
                self.router.sync_held_buttons(0);
                self.release_generation = self.release_generation.wrapping_add(1);
            }
        }
        // Preserve monotonic sequence floor and remapping state across sink replacement /
        // re-registration (R27 M5, R28 M5).
        if self.slots[idx].remap_upstream_seq {
            self.stream_remapped[idx] = true;
        }
        let prev_hi = self.slots[idx].highest_emitted_seq();
        if prev_hi != 0
            && (self.stream_seq_floors[idx] == 0
                || crate::seq_lt_u64(self.stream_seq_floors[idx], prev_hi))
        {
            self.stream_seq_floors[idx] = prev_hi;
        }
        let seq_floor = self.stream_seq_floors[idx];
        let keep_remapped = self.stream_remapped[idx];
        if replacing_sink {
            self.stream_exited_state[idx] = PortalExitedState::from_slot(&self.slots[idx]);
        }
        let keep_exited = self.stream_exited_state[idx].clone();
        // Drop the previous slot (including its `text_ack_rx`) before installing the new one.
        let incarnation = self.alloc_incarnation();
        let initial_piks_epoch = vo_sink.supports_piks_epoch();
        self.slots[idx] = PortalStreamSlot {
            incarnation,
            vo_sink: Some(vo_sink),
            tap,
            text_ack_rx: None,
            last_observed_piks_epoch: initial_piks_epoch,
            exited_keys: keep_exited.keys,
            exited_buttons: keep_exited.buttons,
            exited_key_epochs: keep_exited.key_epochs,
            exited_button_epochs: keep_exited.button_epochs,
            exited_key_reemit_seqs: keep_exited.key_reemit_seqs,
            exited_button_reemit_seqs: keep_exited.button_reemit_seqs,
            remap_upstream_seq: keep_remapped,
            highest_forwarded_seq: seq_floor,
            next_upstream_seq: seq_floor.wrapping_add(1).max(1),
            ..PortalStreamSlot::default()
        };
        true
    }

    /// Attach a genuine upstream `PTXA` confirmation receiver for `stream_id` (`1..=15`).
    pub fn attach_text_ack_rx(
        &mut self,
        stream_id: u8,
        rx: tokio::sync::mpsc::UnboundedReceiver<TextCommitAckData>,
    ) -> bool {
        if !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id) {
            return false;
        }
        self.slots[usize::from(stream_id)].text_ack_rx = Some(rx);
        true
    }

    /// Convenience wrapper registering a concrete [`TransportSession`] as a portal's upstream
    /// `VO` sink via the zero-allocation [`PooledSessionPortalSink`] slab adapter.
    ///
    /// Prefer [`Self::register_session_with_piks_epoch_flag`] when attaching an upstream
    /// [`crate::PinnedViewerHandle`], or call [`Self::set_stream_piks_epoch_supported`] once the
    /// upstream leg negotiates `MAGIC_PIKE`.
    pub fn register_session<S: TransportSession>(
        &mut self,
        stream_id: u8,
        control_session: S,
        tap: Option<Arc<PortalFrameTap>>,
    ) -> bool {
        self.register_stream(
            stream_id,
            Arc::new(PooledSessionPortalSink::new(control_session)),
            tap,
        )
    }

    /// Register a concrete [`TransportSession`] sharing a live `MAGIC_PIKE` negotiation flag
    /// (for example [`crate::PinnedViewerHandle::piks_epoch_supported_flag`]).
    pub fn register_session_with_piks_epoch_flag<S: TransportSession>(
        &mut self,
        stream_id: u8,
        control_session: S,
        piks_epoch_supported: Arc<AtomicBool>,
        tap: Option<Arc<PortalFrameTap>>,
    ) -> bool {
        self.register_stream(
            stream_id,
            Arc::new(PooledSessionPortalSink::with_piks_epoch_flag(
                control_session,
                piks_epoch_supported,
            )),
            tap,
        )
    }

    /// Update `MAGIC_PIKE` support for an already-registered portal stream (including streams
    /// registered via [`Self::register_session`]) and immediately flush any cached 50-byte `PIKS`
    /// reconciliation burst if `supported` transitioned `false -> true`.
    pub fn set_stream_piks_epoch_supported(&mut self, stream_id: u8, supported: bool) -> bool {
        if !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id) {
            return false;
        }
        let Some(ref sink) = self.slots[usize::from(stream_id)].vo_sink else {
            return false;
        };
        sink.set_piks_epoch_supported(supported);
        self.poll_piks_epoch_reconciliation();
        true
    }

    /// Detect any upstream portal sink whose `supports_piks_epoch()` transitioned `false -> true`
    /// (e.g. after late `MAGIC_PIKE` negotiation) and immediately forward 2x the latest cached
    /// `PIKS` snapshot so unsequenced lost releases heal even after the viewer's empty tail ended.
    pub fn poll_piks_epoch_reconciliation(&mut self) {
        let active = self.router.active_target();
        let last_discrete_seq = self.last_discrete_seq;
        let last_order_epoch = self.last_order_epoch;
        for stream_id in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
            let slot = &mut self.slots[usize::from(stream_id)];
            let Some(ref sink) = slot.vo_sink else {
                continue;
            };
            let now_supported = sink.supports_piks_epoch();
            if now_supported && !slot.last_observed_piks_epoch {
                slot.last_observed_piks_epoch = true;
                if self.allow_input
                    && active == InputTarget::Portal(stream_id)
                    && let Some((buf, len)) = slot.last_piks_dgram
                {
                    let decoded = KeyStateSnapshot::decode_datagram_with_epoch(&buf[..len]);
                    let cached_ep = decoded.map_or(0, |(_, ep)| ep);
                    let remap_seq = slot
                        .remap_upstream_seq
                        .then(|| slot.upstream_seq_for_snapshot_epoch(cached_ep));
                    if let Some((snap, snap_ep)) = decoded {
                        let _ = slot.emit_exited_leak_releases_and_track_copy(
                            &snap,
                            snap_ep,
                            remap_seq.unwrap_or(snap.seq),
                            last_discrete_seq,
                            last_order_epoch,
                            0,
                        );
                    }
                    let mut out50 =
                        [0u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
                    if let Some(ref sink) = slot.vo_sink {
                        if let Some(up_seq) = remap_seq
                            && let Some((mut snap, snap_ep)) = decoded
                            && snap_ep != 0
                        {
                            snap.seq = up_seq;
                            snap.encode_datagram_with_epoch(snap_ep, &mut out50);
                            let _ = sink.send_upstream_vo(&out50);
                            let _ = sink.send_upstream_vo(&out50);
                        } else {
                            let _ = sink.send_upstream_vo(&buf[..len]);
                            let _ = sink.send_upstream_vo(&buf[..len]);
                        }
                    }
                }
            } else if !now_supported {
                slot.last_observed_piks_epoch = false;
            }
        }
    }

    /// Unregister `stream_id`, removing its rect and immediately releasing held inputs if it
    /// held focus.
    pub fn unregister_stream(&mut self, stream_id: u8) {
        if !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id) {
            return;
        }
        let idx = usize::from(stream_id);
        let was_registered = self.slots[idx].vo_sink.is_some();
        let was_focused = self.router.active_target() == InputTarget::Portal(stream_id);
        if self.allow_input {
            self.remove_rect(stream_id);
        } else {
            self.remove_rect_local(stream_id);
        }
        // Idempotent when called repeatedly on an already-unregistered stream so saved sequence
        // floors, remap state, and exited-control masks are never overwritten with defaults (R33 M5).
        if !was_registered {
            if was_focused {
                self.release_generation = self.release_generation.wrapping_add(1);
            }
            return;
        }
        if self.slots[idx].remap_upstream_seq {
            self.stream_remapped[idx] = true;
        }
        let prev_hi = self.slots[idx].highest_emitted_seq();
        if prev_hi != 0
            && (self.stream_seq_floors[idx] == 0
                || crate::seq_lt_u64(self.stream_seq_floors[idx], prev_hi))
        {
            self.stream_seq_floors[idx] = prev_hi;
        }
        self.stream_exited_state[idx] = PortalExitedState::from_slot(&self.slots[idx]);
        self.slots[idx] = PortalStreamSlot::default();
        if was_focused {
            self.release_generation = self.release_generation.wrapping_add(1);
        }
    }

    /// Inspect the underlying zero-allocation [`PortalInputRouter`].
    #[must_use]
    pub const fn router(&self) -> &PortalInputRouter {
        &self.router
    }

    /// Current focused input target.
    #[must_use]
    pub const fn active_target(&self) -> InputTarget {
        self.router.active_target()
    }

    /// Keys currently held/forwarded on the focused portal (empty when focused on primary host).
    #[must_use]
    pub fn focused_portal_forwarded_keys(&self) -> PressedKeys {
        match self.router.active_target() {
            InputTarget::Portal(stream_id)
                if (PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id) =>
            {
                self.slots[usize::from(stream_id)].forwarded_keys
            }
            _ => PressedKeys::EMPTY,
        }
    }

    /// Union of focus-exited keys remembered across active and reusable portal slots so pre-PIKE
    /// confirming heartbeats containing physically held modifiers can mask known exited controls
    /// (R31 H2, R32 H2).
    #[must_use]
    pub fn all_exited_keys(&self) -> PressedKeys {
        let mut keys = PressedKeys::EMPTY;
        for sid in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
            let idx = usize::from(sid);
            for w in 0..4 {
                keys.0[w] |=
                    self.slots[idx].exited_keys.0[w] | self.stream_exited_state[idx].keys.0[w];
            }
        }
        keys
    }

    /// Union of focus-exited mouse buttons remembered across active and reusable portal slots
    /// (R31 H2, R32 H2).
    #[must_use]
    pub fn all_exited_buttons(&self) -> u16 {
        let mut btns = 0u16;
        for sid in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
            let idx = usize::from(sid);
            btns |= self.slots[idx].exited_buttons | self.stream_exited_state[idx].buttons;
        }
        btns
    }

    /// Focus-exited keys currently tracked on portal slot `stream_id` (R42 #2).
    #[must_use]
    pub fn slot_exited_keys(&self, stream_id: u8) -> PressedKeys {
        if !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id) {
            return PressedKeys::EMPTY;
        }
        self.slots[usize::from(stream_id)].exited_keys
    }

    /// Focus-exited mouse buttons currently tracked on portal slot `stream_id` (R42 #2).
    #[must_use]
    pub fn slot_exited_buttons(&self, stream_id: u8) -> u16 {
        if !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id) {
            return 0;
        }
        self.slots[usize::from(stream_id)].exited_buttons
    }

    /// Focus-exited keys for the currently focused portal slot, or empty when primary is focused.
    #[must_use]
    pub fn focused_portal_exited_keys(&self) -> PressedKeys {
        match self.router.active_target() {
            InputTarget::Portal(sid) => self.slot_exited_keys(sid),
            InputTarget::PrimaryHost => PressedKeys::EMPTY,
        }
    }

    /// Focus-exited buttons for the currently focused portal slot, or `0` when primary is focused.
    #[must_use]
    pub fn focused_portal_exited_buttons(&self) -> u16 {
        match self.router.active_target() {
            InputTarget::Portal(sid) => self.slot_exited_buttons(sid),
            InputTarget::PrimaryHost => 0,
        }
    }

    /// Retire historical focus-exited key mask for `hid` across all portal slots (including
    /// inactive or temporarily unregistered slots) when an authoritative physical press or release
    /// arrives (R32 H3).
    pub fn clear_exited_key(&mut self, hid: u8) {
        self.last_departed_portal_exited_keys.remove(hid);
        for sid in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
            let idx = usize::from(sid);
            self.slots[idx].clear_exited_key(hid);
            self.stream_exited_state[idx].clear_key(hid);
        }
    }

    /// Retire historical focus-exited button mask for `btn` across all portal slots (R32 H3).
    pub fn clear_exited_button(&mut self, btn: u8) {
        if btn >= 16 {
            return;
        }
        self.last_departed_portal_exited_buttons &= !(1u16 << btn);
        for sid in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
            let idx = usize::from(sid);
            self.slots[idx].clear_exited_button(btn);
            self.stream_exited_state[idx].clear_button(btn);
        }
    }

    /// Retire every historical focus-exited control across all portal slots (used on non-focus-exit
    /// `ReleaseAll`).
    pub fn clear_all_exited_controls(&mut self) {
        self.last_departed_portal_exited_keys.clear();
        self.last_departed_portal_exited_buttons = 0;
        for sid in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
            let idx = usize::from(sid);
            self.slots[idx].clear_all_exited();
            self.stream_exited_state[idx].clear_all();
        }
    }

    /// Intersect historical focus-exited control masks across all portal slots with an
    /// authoritative snapshot so controls confirmed released on primary never linger in inactive
    /// portal masks (R32 H3).
    pub fn retain_exited_controls(&mut self, snapshot_keys: PressedKeys, snapshot_buttons: u16) {
        for w in 0..4 {
            self.last_departed_portal_exited_keys.0[w] &= snapshot_keys.0[w];
        }
        self.last_departed_portal_exited_buttons &= snapshot_buttons;
        for sid in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
            let idx = usize::from(sid);
            self.slots[idx].retain_exited(snapshot_keys, snapshot_buttons);
            self.stream_exited_state[idx].retain(snapshot_keys, snapshot_buttons);
        }
    }

    /// Record the latest monotonic transition sequence number used on `ReleaseAll` + empty `PIKS`.
    pub fn note_transition_seq(&mut self, seq: u64) {
        if seq != 0
            && (self.last_transition_seq == 0
                || (seq.wrapping_sub(self.last_transition_seq) as i64) > 0)
        {
            self.last_transition_seq = seq;
        }
    }

    /// Synchronise the router's drag-lock button bitmask from an authoritative `PIKS` snapshot.
    pub fn sync_held_buttons(&mut self, held_buttons: u16) {
        self.router.sync_held_buttons(held_buttons);
    }

    /// Returns `true` when the router tracks held drag-lock mouse buttons or currently focuses a
    /// portal target.
    #[must_use]
    pub const fn has_held_buttons_or_portal_focus(&self) -> bool {
        self.router.held_buttons() != 0
            || matches!(self.router.active_target(), InputTarget::Portal(_))
    }

    /// Reconcile portal drag-lock state after the host input watchdog fires: clear tracked
    /// `held_buttons` and, when a portal holds focus (and `allow_input` is true), emit sequenced
    /// `ReleaseAll` + empty `PIKS` to that portal. Returns `true` if a portal release was sent.
    pub fn reconcile_watchdog_release(&mut self, transition_seq: u64, rx_us: u64) -> bool {
        self.note_transition_seq(transition_seq);
        let focused_portal = match self.router.active_target() {
            InputTarget::Portal(stream_id) => Some(stream_id),
            InputTarget::PrimaryHost => None,
        };
        self.router.sync_held_buttons(0);
        self.release_generation = self.release_generation.wrapping_add(1);
        if !self.allow_input {
            return false;
        }
        if let Some(stream_id) = focused_portal {
            self.send_release_all_to_portal(stream_id, self.last_transition_seq, rx_us);
            return true;
        }
        false
    }

    /// Record the latest monotonic viewer discrete sequence number (never `MouseAbs`) so
    /// synthetic portal focus-loss releases never pollute upstream `PIKS` sequence watermarks.
    pub fn note_discrete_seq(&mut self, seq: u64) {
        if seq != 0
            && (self.last_discrete_seq == 0 || crate::seq_lt_u64(self.last_discrete_seq, seq))
        {
            self.last_discrete_seq = seq;
        }
    }

    /// Record the latest monotonic viewer discrete `order_epoch` observed on this bridge so
    /// synthetic focus-loss `ReleaseAll` and empty `PIKS` snapshots sent to upstream portals
    /// carry an accurate epoch tag rather than an unstamped legacy frame.
    pub fn note_order_epoch(&mut self, order_epoch: u32) {
        if order_epoch != 0
            && (self.last_order_epoch == 0
                || (order_epoch.wrapping_sub(self.last_order_epoch) as i32) > 0)
        {
            self.last_order_epoch = order_epoch;
        }
    }

    /// Forward an authoritative `PIKS` datagram directly to the currently focused portal, if any.
    ///
    /// For unnegotiated upstream sinks (`!supports_piks_epoch()`), emits the 50-byte epoch-tagged
    /// `PIKS` first (preserving full `order_epoch` reconciliation on upgraded hosts registered via
    /// [`Self::register_session`]) and, when `snap.seq != 0`, also emits a stack-encoded 46-byte
    /// legacy `PIKS` (zero heap allocation) for legacy `3229758` hosts. Caches ONLY the newest
    /// epoch-tagged 50-byte snapshot (never regressing `order_epoch`) for immediate reconciliation
    /// if the upstream sink negotiates `MAGIC_PIKE` later.
    pub fn forward_key_state_snapshot(&mut self, raw_piks_dgram: &[u8]) {
        self.forward_key_state_snapshot_at(raw_piks_dgram, 0);
    }

    /// Timestamped variant of [`Self::forward_key_state_snapshot`] used by
    /// [`crate::PinnedHostInputProcessor`] so pre-PIKE 46-byte snapshots enforce the bounded
    /// [`crate::PRE_PIKE_UNSEQ_REORDER_GUARD_US`] guard on recently forwarded unsequenced presses
    /// while promoting valid confirming or post-guard heartbeats (R28 H2).
    pub fn forward_key_state_snapshot_at(&mut self, raw_piks_dgram: &[u8], rx_us: u64) {
        if !self.allow_input
            || (raw_piks_dgram.len() != KEY_STATE_SNAPSHOT_DATAGRAM_LEN
                && raw_piks_dgram.len()
                    != plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN)
            || raw_piks_dgram[0..4] != plugged_in_protocol::MAGIC_PIKS
        {
            return;
        }
        // Cache ONLY the newest 50-byte epoch-tagged snapshot on the active portal slot so late
        // `MAGIC_PIKE` reconciliation never replays an unversioned legacy 46-byte snapshot
        // (R19 H4), an older selective focus-exit snapshot, or a replaced sink's held state
        // (R24 H2).
        if let InputTarget::Portal(stream_id) = self.router.active_target()
            && raw_piks_dgram.len() == plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN
            && let Some((incoming_snap, incoming_ep)) =
                KeyStateSnapshot::decode_datagram_with_epoch(raw_piks_dgram)
        {
            let slot = &mut self.slots[usize::from(stream_id)];
            if slot.vo_sink.is_some() {
                let should_cache = match slot.last_piks_dgram {
                    None => true,
                    Some((ref prev_buf, prev_len)) => {
                        KeyStateSnapshot::decode_datagram_with_epoch(&prev_buf[..prev_len])
                            .is_none_or(|(prev_snap, prev_ep)| {
                                prev_ep == 0
                                    || (incoming_ep.wrapping_sub(prev_ep) as i32) > 0
                                    || (incoming_ep == prev_ep
                                        && !crate::seq_lt_u64(incoming_snap.seq, prev_snap.seq)
                                        && !(incoming_snap.seq == prev_snap.seq
                                            && !prev_snap.has_held_inputs()
                                            && incoming_snap.has_held_inputs()))
                            })
                    }
                };
                if should_cache {
                    let mut cache_buf =
                        [0u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
                    cache_buf.copy_from_slice(raw_piks_dgram);
                    slot.last_piks_dgram = Some((cache_buf, raw_piks_dgram.len()));
                }
            }
        }
        self.poll_piks_epoch_reconciliation();
        if let InputTarget::Portal(stream_id) = self.router.active_target() {
            let idx = usize::from(stream_id);
            let mut out50 = [0u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
            let mut out46 = [0u8; KEY_STATE_SNAPSHOT_DATAGRAM_LEN];
            let last_discrete_seq = self.last_discrete_seq;
            let last_order_epoch = self.last_order_epoch;
            let supports_epoch = self.stream_supports_piks_epoch(stream_id);
            let decoded = KeyStateSnapshot::decode_datagram_with_epoch(raw_piks_dgram);
            let remap_seq = {
                let slot = &mut self.slots[idx];
                if slot.vo_sink.is_some() {
                    if let Some((snap, snap_ep)) = decoded {
                        if !supports_epoch && snap_ep != 0 {
                            slot.ensure_upstream_remap();
                            if slot.last_upstream_discrete_seq == 0
                                && (snap.seq != 0
                                    || !slot.forwarded_keys.is_empty()
                                    || slot.forwarded_buttons != 0)
                            {
                                let up_seq = slot.alloc_upstream_seq();
                                slot.record_upstream_discrete_seq(snap_ep, up_seq);
                            }
                        } else if !slot.remap_upstream_seq && snap.seq != 0 {
                            slot.note_sent_seq(snap.seq);
                        }
                    }
                    let remap_seq = slot.remap_upstream_seq.then(|| match decoded {
                        Some((ref snap, 0)) => slot.resolve_legacy_piks_upstream_seq(snap, rx_us),
                        Some((_, snap_ep)) => slot.upstream_seq_for_snapshot_epoch(snap_ep),
                        None => 0,
                    });
                    if let Some((snap, snap_ep)) = decoded {
                        let snap_witness_seq = remap_seq.unwrap_or(snap.seq);
                        let tracked = slot.emit_exited_leak_releases_and_track_copy(
                            &snap,
                            snap_ep,
                            snap_witness_seq,
                            last_discrete_seq,
                            last_order_epoch,
                            rx_us,
                        );
                        slot.note_forwarded_snapshot(&tracked, snap_ep, rx_us);
                    }
                    remap_seq
                } else {
                    None
                }
            };
            if let Some(up_seq) = remap_seq
                && let Some((mut snap, snap_ep)) = decoded
            {
                let incoming_seq = snap.seq;
                snap.seq = up_seq;
                if snap_ep != 0 {
                    snap.encode_datagram_with_epoch(snap_ep, &mut out50);
                    let _ = self.send_to_portal(stream_id, &out50);
                    if !supports_epoch && up_seq != 0 {
                        snap.encode_datagram(&mut out46);
                        let _ = self.send_to_portal(stream_id, &out46);
                    }
                } else if !(incoming_seq != 0 && up_seq == 0) {
                    snap.encode_datagram(&mut out46);
                    let _ = self.send_to_portal(stream_id, &out46);
                }
                return;
            }
            if raw_piks_dgram.len() == plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN
                && !supports_epoch
            {
                // Dual-format unnegotiated forwarding (R20 H2/H3 + legacy `3229758` compat):
                // 1. Always emit the 50-byte epoch-tagged `PIKS` first so upgraded hosts on
                //    default `register_session()` sinks keep full `order_epoch` reconciliation
                //    across unsequenced, mixed-sequence, and sequenced transitions (ignoring the
                //    trailing 46-byte frame once `last_accepted_snapshot_order_epoch != 0`).
                // 2. When `snap.seq != 0`, also emit a stack-encoded 46-byte legacy `PIKS` so
                //    actual `3229758` hosts (which silently ignore 50-byte frames) receive valid
                //    46-byte snapshots with zero heap allocations.
                let _ = self.send_to_portal(stream_id, raw_piks_dgram);
                if let Some((snap, _)) =
                    KeyStateSnapshot::decode_datagram_with_epoch(raw_piks_dgram)
                    && snap.seq != 0
                {
                    snap.encode_datagram(&mut out46);
                    let _ = self.send_to_portal(stream_id, &out46);
                }
                return;
            }
            let _ = self.send_to_portal(stream_id, raw_piks_dgram);
        }
    }

    /// Look up the bound destination owner for a `PITX(seq)` commit, if previously recorded.
    #[must_use]
    pub fn text_owner(&self, seq: u64) -> Option<InputTarget> {
        self.text_owner_entry(seq).map(|owner| match owner {
            TextCommitOwner::PrimaryHost => InputTarget::PrimaryHost,
            TextCommitOwner::Portal { stream_id, .. } => InputTarget::Portal(stream_id),
        })
    }

    /// Look up the exact bound [`TextCommitOwner`] (including portal sink incarnation) for
    /// `PITX(seq)`.
    #[must_use]
    pub fn text_owner_entry(&self, seq: u64) -> Option<TextCommitOwner> {
        self.text_owners
            .iter()
            .copied()
            .flatten()
            .find_map(|(entry_seq, owner)| (entry_seq == seq).then_some(owner))
    }

    /// Returns `true` when `seq` is at or below the highest sequence evicted from the bounded
    /// `text_owners` ring buffer (H6/H7), preventing replayed commits from falling through to the
    /// primary host injector.
    #[must_use]
    pub fn is_evicted_text_seq(&self, seq: u64) -> bool {
        self.text_owner_evicted_floor
            .is_some_and(|floor| crate::seq_le_u64(seq, floor))
    }

    /// Record the destination owner for `PITX(seq)` in the bounded ring buffer so retries never
    /// split-brain across primary and portal hosts on focus switches, tagging portal owners with
    /// the stream's current registration `incarnation`.
    ///
    /// Ownership is immutable once recorded for a given `seq` (H6/H7): re-recording an existing
    /// `seq` leaves the original owner and `incarnation` untouched.
    pub fn record_text_owner(&mut self, seq: u64, target: InputTarget) {
        for (entry_seq, _entry_owner) in self.text_owners.iter().copied().flatten() {
            if entry_seq == seq {
                return;
            }
        }
        let owner = match target {
            InputTarget::PrimaryHost => TextCommitOwner::PrimaryHost,
            InputTarget::Portal(stream_id) => TextCommitOwner::Portal {
                stream_id,
                incarnation: self.stream_incarnation(stream_id),
            },
        };
        if let Some((old_seq, _old_owner)) = self.text_owners[self.text_owner_cursor]
            && self
                .text_owner_evicted_floor
                .is_none_or(|floor| (old_seq.wrapping_sub(floor) as i64) > 0)
        {
            self.text_owner_evicted_floor = Some(old_seq);
        }
        self.text_owners[self.text_owner_cursor] = Some((seq, owner));
        self.text_owner_cursor = (self.text_owner_cursor + 1) % PORTAL_TEXT_OWNER_RING_LEN;
    }

    /// Insert or update a portal rect. If hiding the focused portal produces a pending release,
    /// immediately emits sequenced `ReleaseAll` + empty `PIKS` on that portal's upstream `VO` sink.
    pub fn upsert_rect(&mut self, rect: PortalRect) -> bool {
        self.upsert_rect_with_seq(rect, self.last_transition_seq)
    }

    /// Variant of [`Self::upsert_rect`] tagging any focus-loss release with `transition_seq`.
    pub fn upsert_rect_with_seq(&mut self, rect: PortalRect, transition_seq: u64) -> bool {
        self.note_transition_seq(transition_seq);
        let prev_target = self.router.active_target();
        let ok = self.router.upsert_rect(rect);
        if ok && let Some(InputTarget::Portal(prev_id)) = self.router.take_pending_release() {
            if self.allow_input {
                self.send_focus_leave_to_portal(prev_id, self.last_transition_seq, 0);
            }
            self.record_departed_portal_exited(prev_id);
        } else if ok
            && let InputTarget::Portal(prev_id) = prev_target
            && self.router.active_target() != prev_target
        {
            self.record_departed_portal_exited(prev_id);
        }
        ok
    }

    /// Remove `stream_id`'s rect and immediately emit sequenced `ReleaseAll` + empty `PIKS` (or
    /// targeted remapped releases on unnegotiated sinks) if it held focus.
    pub fn remove_rect(&mut self, stream_id: u8) {
        self.remove_rect_with_seq(stream_id, self.last_transition_seq);
    }

    /// Variant of [`Self::remove_rect`] tagging any focus-loss release with `transition_seq`.
    pub fn remove_rect_with_seq(&mut self, stream_id: u8, transition_seq: u64) {
        self.note_transition_seq(transition_seq);
        if let Some(InputTarget::Portal(prev_id)) = self.router.remove_rect(stream_id) {
            if self.allow_input {
                self.send_focus_leave_to_portal(prev_id, self.last_transition_seq, 0);
            }
            self.record_departed_portal_exited(prev_id);
        }
    }

    /// Remove `stream_id`'s rect locally without emitting any upstream datagrams.
    pub fn remove_rect_local(&mut self, stream_id: u8) {
        if let Some(InputTarget::Portal(prev_id)) = self.router.remove_rect(stream_id) {
            self.record_departed_portal_exited(prev_id);
        }
        if let Some(InputTarget::Portal(prev_id)) = self.router.take_pending_release() {
            self.record_departed_portal_exited(prev_id);
        }
    }

    /// Clear all local portal rects and drag-lock state without emitting any upstream datagrams.
    pub fn clear_all_rects_local(&mut self) {
        for stream_id in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
            if let Some(InputTarget::Portal(prev_id)) = self.router.remove_rect(stream_id) {
                self.record_departed_portal_exited(prev_id);
            }
        }
        if let Some(InputTarget::Portal(prev_id)) = self.router.take_pending_release() {
            self.record_departed_portal_exited(prev_id);
        }
        self.router.sync_held_buttons(0);
    }

    /// Remove all registered portal rects and emit sequenced `ReleaseAll` + empty `PIKS` to every
    /// registered portal stream (used on recovery replacement and teardown).
    pub fn clear_all_rects_and_release(&mut self, transition_seq: u64, rx_us: u64) {
        self.note_transition_seq(transition_seq);
        let prev_focused = match self.router.active_target() {
            InputTarget::Portal(sid) => Some(sid),
            InputTarget::PrimaryHost => None,
        };
        for stream_id in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
            let _ = self.router.remove_rect(stream_id);
        }
        let pending = self.router.take_pending_release();
        if self.allow_input {
            self.release_all_portals(self.last_transition_seq, rx_us);
        } else {
            self.router.sync_held_buttons(0);
        }
        if let Some(sid) = prev_focused {
            self.record_departed_portal_exited(sid);
        }
        if let Some(InputTarget::Portal(sid)) = pending {
            self.record_departed_portal_exited(sid);
        }
    }

    /// Emit sequenced `ReleaseAll` + empty `PIKS` to every active registered portal and clear
    /// tracked mouse button state.
    pub fn release_all_portals(&mut self, transition_seq: u64, rx_us: u64) {
        self.note_transition_seq(transition_seq);
        let focused_portal = match self.router.active_target() {
            InputTarget::Portal(sid) => Some(sid),
            InputTarget::PrimaryHost => None,
        };
        self.router.sync_held_buttons(0);
        self.release_generation = self.release_generation.wrapping_add(1);
        if !self.allow_input {
            if let Some(sid) = focused_portal {
                self.record_departed_portal_exited(sid);
            }
            return;
        }
        for stream_id in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
            if self.slots[usize::from(stream_id)].vo_sink.is_some() {
                self.send_release_all_to_portal(stream_id, self.last_transition_seq, rx_us);
            }
        }
        if let Some(sid) = focused_portal {
            self.record_departed_portal_exited(sid);
        }
    }

    /// Forward a viewer-originated `ReleaseAll` to every registered portal, preserving its
    /// discrete `order_epoch` stamp (and emitting a 50-byte epoch-tagged empty `PIKS` snapshot)
    /// when `ev` carries `INPUT_FLAG_DISCRETE_ORDER_EPOCH` so delayed copies cannot clear newer
    /// presses on upstream portals.
    pub fn release_all_portals_with_event(
        &mut self,
        ev: &InputEvent,
        discrete_seq: u64,
        rx_us: u64,
    ) {
        let is_focus_exit = (ev.flags & plugged_in_protocol::INPUT_FLAG_FOCUS_EXIT_FENCE) != 0;
        let has_order_epoch =
            (ev.flags & plugged_in_protocol::INPUT_FLAG_DISCRETE_ORDER_EPOCH) != 0 && ev.epoch != 0;
        if !has_order_epoch {
            if is_focus_exit {
                self.note_transition_seq(discrete_seq.max(ev.seq));
                self.router.sync_held_buttons(0);
                self.release_generation = self.release_generation.wrapping_add(1);
                if self.allow_input {
                    let tx_seq = plugged_in_protocol::input::unpack_focus_exit_transition_seq(ev)
                        .max(ev.seq)
                        .max(discrete_seq);
                    for stream_id in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
                        if self.slots[usize::from(stream_id)].vo_sink.is_some() {
                            self.send_focus_leave_to_portal(stream_id, tx_seq, rx_us);
                        }
                    }
                }
                return;
            }
            self.release_all_portals(discrete_seq, rx_us);
            self.clear_all_exited_controls();
            return;
        }
        self.router.sync_held_buttons(0);
        self.release_generation = self.release_generation.wrapping_add(1);
        if !self.allow_input {
            return;
        }
        let wire_epoch = encode_piin_stack(ev);
        let mut legacy_ev = *ev;
        legacy_ev.flags &= !plugged_in_protocol::INPUT_FLAG_PIKS_EPOCH_ACTIVE;
        let piks_seq = if ev.seq != 0 { ev.seq } else { discrete_seq };
        let empty_piks = KeyStateSnapshot::new(piks_seq, PressedKeys::default(), 0);
        let mut piks_epoch_wire = [0u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
        empty_piks.encode_datagram_with_epoch(ev.epoch, &mut piks_epoch_wire);
        let exit_tx_seq = if is_focus_exit {
            plugged_in_protocol::input::unpack_focus_exit_transition_seq(ev)
        } else {
            0
        };
        for stream_id in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
            let slot = &mut self.slots[usize::from(stream_id)];
            let Some(supports_epoch) = slot.vo_sink.as_ref().map(|s| s.supports_piks_epoch())
            else {
                continue;
            };
            let gesture_fence_seq = if is_focus_exit { exit_tx_seq } else { ev.seq };
            let cancel_pinch = slot.active_pinch_start.is_some_and(|(start, _, start_ep)| {
                should_selective_release_cancel_gesture(
                    start,
                    start_ep,
                    is_focus_exit,
                    true,
                    ev.epoch,
                    gesture_fence_seq,
                )
            });
            let cancel_swipe = slot
                .active_swipe_start
                .and_then(|(fingers, start, _, start_ep)| {
                    should_selective_release_cancel_gesture(
                        start,
                        start_ep,
                        is_focus_exit,
                        true,
                        ev.epoch,
                        gesture_fence_seq,
                    )
                    .then_some(fingers)
                });
            let mut leave_release_keys = PressedKeys::EMPTY;
            let mut add_exited_keys = PressedKeys::EMPTY;
            for w in 0..4 {
                let held_or_snap = slot.forwarded_keys.0[w] | slot.last_snapshot_held_keys.0[w];
                leave_release_keys.0[w] = held_or_snap | slot.unconfirmed_released_keys.0[w];
                if is_focus_exit {
                    add_exited_keys.0[w] = held_or_snap & !slot.snapshot_released_keys.0[w];
                }
            }
            let held_or_snap_btns = slot.forwarded_buttons | slot.last_snapshot_held_buttons;
            let leave_release_buttons = held_or_snap_btns | slot.unconfirmed_released_buttons;
            if is_focus_exit {
                let add_exited_btns = held_or_snap_btns & !slot.snapshot_released_buttons;
                slot.record_exited_controls(add_exited_keys, add_exited_btns, ev.epoch);
            } else {
                // Ordinary viewer `ReleaseAll` confirms physical release of every control, so
                // retire exit masks instead of repopulating them (R33 H2).
                slot.clear_all_exited();
            }
            slot.forwarded_keys.clear();
            slot.forwarded_buttons = 0;
            slot.snapshot_released_keys.clear();
            slot.snapshot_released_buttons = 0;
            slot.unconfirmed_released_keys.clear();
            slot.unconfirmed_released_buttons = 0;
            slot.unseq_forwarded_keys.clear();
            slot.unseq_forwarded_buttons = 0;
            slot.last_snapshot_held_keys.clear();
            slot.last_snapshot_held_buttons = 0;
            slot.last_snapshot_epoch = 0;
            slot.last_snapshot_seq = 0;
            slot.last_piks_dgram = None;
            if cancel_pinch {
                slot.active_pinch_start = None;
            }
            if cancel_swipe.is_some() {
                slot.active_swipe_start = None;
            }
            if !supports_epoch {
                slot.ensure_upstream_remap();
                slot.require_pinch_began |= cancel_pinch;
                slot.require_swipe_began |= cancel_swipe.is_some();
                if is_focus_exit {
                    let empty_seq = slot.upstream_seq_for_snapshot_epoch(ev.epoch);
                    let mut slot_piks_ep =
                        [0u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
                    KeyStateSnapshot::new(empty_seq, PressedKeys::default(), 0)
                        .encode_datagram_with_epoch(ev.epoch, &mut slot_piks_ep);
                    if let Some(ref sink) = slot.vo_sink {
                        let _ = sink.send_upstream_vo(&slot_piks_ep);
                        let remap = slot.remap_upstream_seq.then_some((
                            &mut slot.next_upstream_seq,
                            &mut slot.last_upstream_discrete_seq,
                        ));
                        emit_targeted_focus_exit_releases(
                            sink.as_ref(),
                            leave_release_keys,
                            leave_release_buttons,
                            true,
                            ev.epoch,
                            exit_tx_seq,
                            rx_us,
                            remap,
                            Some((
                                &mut slot.exited_key_reemit_seqs,
                                &mut slot.exited_button_reemit_seqs,
                            )),
                        );
                        emit_targeted_gesture_cancels(
                            sink.as_ref(),
                            cancel_pinch,
                            cancel_swipe,
                            rx_us,
                            &mut slot.next_upstream_seq,
                        );
                    }
                } else {
                    // Ordinary stamped `ReleaseAll` on an unnegotiated sink: NEVER emit a
                    // blind `ReleaseAll` or 46-byte empty `PIKS`, because delayed `ReleaseAll`
                    // unconditionally wipes newer presses on legacy `3229758` hosts (R34 H5).
                    // Emit targeted remapped `KeyUp`/`MouseButton(up)` releases carrying
                    // `INPUT_FLAG_DISCRETE_ORDER_EPOCH` plus a 50-byte empty `PIKS(ev.epoch)`
                    // and any targeted gesture cancels.
                    if let Some(ref sink) = slot.vo_sink {
                        let remap = slot.remap_upstream_seq.then_some((
                            &mut slot.next_upstream_seq,
                            &mut slot.last_upstream_discrete_seq,
                        ));
                        emit_targeted_releases_with_flags(
                            sink.as_ref(),
                            leave_release_keys,
                            leave_release_buttons,
                            plugged_in_protocol::INPUT_FLAG_DISCRETE_ORDER_EPOCH,
                            ev.epoch,
                            0,
                            rx_us,
                            remap,
                            None,
                        );
                    }
                    let up_seq = slot.last_upstream_discrete_seq;
                    if up_seq != 0 {
                        slot.record_upstream_discrete_seq(ev.epoch, up_seq);
                        if ev.seq != 0 {
                            slot.record_viewer_seq(ev.seq, up_seq, true);
                        }
                    }
                    let empty_seq = slot.upstream_seq_for_snapshot_epoch(ev.epoch);
                    let mut slot_piks_ep =
                        [0u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
                    KeyStateSnapshot::new(empty_seq, PressedKeys::default(), 0)
                        .encode_datagram_with_epoch(ev.epoch, &mut slot_piks_ep);
                    if let Some(ref sink) = slot.vo_sink {
                        let _ = sink.send_upstream_vo(&slot_piks_ep);
                        emit_targeted_gesture_cancels(
                            sink.as_ref(),
                            cancel_pinch,
                            cancel_swipe,
                            rx_us,
                            &mut slot.next_upstream_seq,
                        );
                    }
                }
                continue;
            }
            if is_focus_exit && slot.remap_upstream_seq {
                // Late-PIKE focus exit on an already-remapped slot (R29): map both `seq` and
                // packed gesture transition fence back into the historical upstream sequence space
                // so a delayed same-epoch focus exit never allocates a higher sequence above a
                // fresh gesture started after `exit_tx_seq`.
                let exit_snap_seq = slot.upstream_seq_for_snapshot_epoch(ev.epoch);
                let raw_exit_tx = if exit_tx_seq != 0 {
                    let mapped_tx = slot.upstream_seq_for_viewer_seq(exit_tx_seq, false);
                    if mapped_tx != 0 {
                        mapped_tx
                    } else {
                        exit_snap_seq
                    }
                } else {
                    exit_snap_seq
                };
                let exit_tx_upstream = clamp_exit_tx_for_preserved_gestures(
                    raw_exit_tx,
                    slot.preserved_gesture_min_up_seq(),
                );
                let mut slot_ev = *ev;
                slot_ev.seq = exit_snap_seq;
                plugged_in_protocol::input::pack_focus_exit_transition_seq(
                    &mut slot_ev,
                    exit_tx_upstream,
                );
                let wire = encode_piin_stack(&slot_ev);
                let mut slot_piks_ep =
                    [0u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
                KeyStateSnapshot::new(exit_snap_seq, PressedKeys::default(), 0)
                    .encode_datagram_with_epoch(ev.epoch, &mut slot_piks_ep);
                if let Some(ref sink) = slot.vo_sink {
                    let _ = sink.send_upstream_vo(&wire);
                    let _ = sink.send_upstream_vo(&slot_piks_ep);
                }
                continue;
            }
            slot.require_pinch_began = false;
            slot.require_swipe_began = false;
            if slot.remap_upstream_seq {
                let min_preserved_up = slot.preserved_gesture_min_up_seq();
                if !is_focus_exit && ev.seq != 0 && min_preserved_up.is_some() {
                    // Late-PIKE ordinary sequenced `ReleaseAll` older than an active remapped
                    // gesture (R36 M4): map back below `min_preserved_up` instead of allocating a
                    // fresh upstream sequence above the gesture so the upstream receiver preserves
                    // the gesture without calling `release_all()`.
                    let mapped = slot.upstream_seq_for_viewer_seq(ev.seq, false);
                    let hist_seq = if mapped != 0 {
                        mapped
                    } else {
                        slot.upstream_seq_for_snapshot_epoch(ev.epoch)
                    };
                    let up_seq = clamp_exit_tx_for_preserved_gestures(hist_seq, min_preserved_up);
                    let slot_piks = KeyStateSnapshot::new(up_seq, PressedKeys::default(), 0);
                    let mut slot_piks_ep =
                        [0u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
                    slot_piks.encode_datagram_with_epoch(ev.epoch, &mut slot_piks_ep);
                    let mut slot_ev = *ev;
                    slot_ev.seq = up_seq;
                    let wire = encode_piin_stack(&slot_ev);
                    if let Some(ref sink) = slot.vo_sink {
                        let _ = sink.send_upstream_vo(&wire);
                        let _ = sink.send_upstream_vo(&slot_piks_ep);
                    }
                    continue;
                }
                let up_seq = slot.alloc_upstream_seq();
                slot.record_upstream_discrete_seq(ev.epoch, up_seq);
                if piks_seq != 0 {
                    slot.record_viewer_seq(piks_seq, up_seq, true);
                }
                let slot_piks = KeyStateSnapshot::new(up_seq, PressedKeys::default(), 0);
                let mut slot_piks_ep =
                    [0u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
                slot_piks.encode_datagram_with_epoch(ev.epoch, &mut slot_piks_ep);
                let mut slot_ev = if supports_epoch { *ev } else { legacy_ev };
                slot_ev.seq = up_seq;
                let wire = encode_piin_stack(&slot_ev);
                if let Some(ref sink) = slot.vo_sink {
                    let _ = sink.send_upstream_vo(&wire);
                    let _ = sink.send_upstream_vo(&slot_piks_ep);
                    if !supports_epoch && up_seq != 0 {
                        let mut slot_piks_leg = [0u8; KEY_STATE_SNAPSHOT_DATAGRAM_LEN];
                        slot_piks.encode_datagram(&mut slot_piks_leg);
                        let _ = sink.send_upstream_vo(&slot_piks_leg);
                    }
                }
            } else {
                slot.note_sent_seq(piks_seq);
                if piks_seq != 0 {
                    slot.record_viewer_seq(piks_seq, piks_seq, true);
                }
                if let Some(ref sink) = slot.vo_sink {
                    let _ = sink.send_upstream_vo(&wire_epoch);
                    let _ = sink.send_upstream_vo(&piks_epoch_wire);
                }
            }
        }
    }

    /// Selectively propagate a delayed portal focus-exit release (`ev` with
    /// `INPUT_FLAG_FOCUS_EXIT_FENCE`) to active portal streams without wiping strictly newer
    /// controls on unnegotiated or legacy `3229758` downstream hosts.
    pub fn forward_selective_focus_exit(
        &mut self,
        ev: &InputEvent,
        exit_seq: u64,
        latest_discrete_seq: u64,
        rx_us: u64,
    ) {
        self.forward_selective_release_inner(ev, exit_seq, latest_discrete_seq, rx_us, true);
    }

    /// Selectively propagate a delayed ordinary stamped `ReleaseAll` (`!is_focus_exit`) arriving
    /// after a strictly newer press to active portal streams without wiping newer controls or
    /// adding stale focus-exit masks (R35 H5).
    pub fn forward_selective_ordinary_release(
        &mut self,
        ev: &InputEvent,
        exit_seq: u64,
        latest_discrete_seq: u64,
        rx_us: u64,
    ) {
        self.forward_selective_release_inner(ev, exit_seq, latest_discrete_seq, rx_us, false);
    }

    fn forward_selective_release_inner(
        &mut self,
        ev: &InputEvent,
        exit_seq: u64,
        latest_discrete_seq: u64,
        rx_us: u64,
        is_focus_exit: bool,
    ) {
        let _ = latest_discrete_seq;
        if !self.allow_input {
            return;
        }
        let has_order_epoch =
            (ev.flags & plugged_in_protocol::INPUT_FLAG_DISCRETE_ORDER_EPOCH) != 0 && ev.epoch != 0;
        let exit_tx_seq = if is_focus_exit {
            plugged_in_protocol::input::unpack_focus_exit_transition_seq(ev)
        } else {
            ev.seq
        };
        let wire_epoch = encode_piin_stack(ev);
        let mut empty_piks_50 = [0u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
        let mut empty_piks_46 = [0u8; KEY_STATE_SNAPSHOT_DATAGRAM_LEN];
        if has_order_epoch {
            KeyStateSnapshot::new(exit_seq, PressedKeys::default(), 0)
                .encode_datagram_with_epoch(ev.epoch, &mut empty_piks_50);
        } else {
            KeyStateSnapshot::new(exit_seq, PressedKeys::default(), 0)
                .encode_datagram(&mut empty_piks_46);
        }

        for stream_id in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
            let slot = &mut self.slots[usize::from(stream_id)];
            if slot.vo_sink.is_none() {
                continue;
            }
            let (rel_keys, rel_btns) =
                compute_selective_exit(slot, has_order_epoch, ev.epoch, exit_seq, is_focus_exit);
            let Some(supports_epoch) = slot.vo_sink.as_ref().map(|s| s.supports_piks_epoch())
            else {
                continue;
            };

            let cancel_pinch = slot.active_pinch_start.is_some_and(|(start, _, start_ep)| {
                should_selective_release_cancel_gesture(
                    start,
                    start_ep,
                    is_focus_exit,
                    has_order_epoch,
                    ev.epoch,
                    exit_tx_seq,
                )
            });
            let cancel_swipe = slot
                .active_swipe_start
                .and_then(|(fingers, start, _, start_ep)| {
                    should_selective_release_cancel_gesture(
                        start,
                        start_ep,
                        is_focus_exit,
                        has_order_epoch,
                        ev.epoch,
                        exit_tx_seq,
                    )
                    .then_some(fingers)
                });
            if cancel_pinch {
                slot.active_pinch_start = None;
            }
            if cancel_swipe.is_some() {
                slot.active_swipe_start = None;
            }

            if supports_epoch {
                if slot.remap_upstream_seq {
                    // Late PIKE negotiation on an already-remapped slot (R27 H1, R28 H3): map the
                    // delayed selective exit back into the historical upstream sequence space for
                    // `ev.epoch` / `exit_seq` and `exit_tx_seq` instead of allocating a fresh
                    // sequence above newer presses or gestures, and NEVER emit an unstamped
                    // zero-sequence `ReleaseAll(0/0)` on a discrete lookup miss.
                    let exit_snap_seq = if has_order_epoch {
                        slot.upstream_seq_for_snapshot_epoch(ev.epoch)
                    } else {
                        slot.upstream_seq_for_viewer_seq(exit_seq, true)
                    };
                    if !has_order_epoch && exit_snap_seq == 0 {
                        slot.require_pinch_began |= cancel_pinch;
                        slot.require_swipe_began |= cancel_swipe.is_some();
                        if let Some(ref sink) = slot.vo_sink {
                            let remap = Some((
                                &mut slot.next_upstream_seq,
                                &mut slot.last_upstream_discrete_seq,
                            ));
                            emit_targeted_focus_exit_releases(
                                sink.as_ref(),
                                rel_keys,
                                rel_btns,
                                false,
                                0,
                                exit_tx_seq,
                                rx_us,
                                remap,
                                is_focus_exit.then_some((
                                    &mut slot.exited_key_reemit_seqs,
                                    &mut slot.exited_button_reemit_seqs,
                                )),
                            );
                            emit_targeted_gesture_cancels(
                                sink.as_ref(),
                                cancel_pinch,
                                cancel_swipe,
                                rx_us,
                                &mut slot.next_upstream_seq,
                            );
                        }
                        continue;
                    }
                    let raw_exit_tx = if exit_tx_seq != 0 {
                        let mapped_tx = slot.upstream_seq_for_viewer_seq(exit_tx_seq, false);
                        if mapped_tx != 0 {
                            mapped_tx
                        } else {
                            exit_snap_seq
                        }
                    } else {
                        exit_snap_seq
                    };
                    let exit_tx_upstream = clamp_exit_tx_for_preserved_gestures(
                        raw_exit_tx,
                        slot.preserved_gesture_min_up_seq(),
                    );
                    let mut slot_ev = *ev;
                    if is_focus_exit {
                        slot_ev.seq = exit_snap_seq;
                        plugged_in_protocol::input::pack_focus_exit_transition_seq(
                            &mut slot_ev,
                            exit_tx_upstream,
                        );
                    } else if ev.seq != 0 {
                        slot_ev.seq = exit_tx_upstream;
                    } else {
                        // Preserve `seq == 0` for unsequenced ordinary `ReleaseAll(0, ep)` so
                        // the upstream negotiated receiver evaluates gesture cancellation in
                        // viewer `order_epoch` space rather than comparing against a historical
                        // discrete sequence below a pre-release gesture (R38 M4).
                        slot_ev.seq = 0;
                    }
                    let wire_ep_slot = encode_piin_stack(&slot_ev);
                    let mut extra_rel_keys = PressedKeys::EMPTY;
                    let mut extra_rel_btns = 0u16;
                    if !has_order_epoch {
                        // If a delayed viewer key/button (`viewer_seq <= exit_seq`) arrived out of
                        // order after a newer key, its remapped upstream sequence exceeds
                        // `exit_snap_seq`, so `ReleaseAll(exit_snap_seq)` cannot release it;
                        // emit targeted remapped releases for those controls (R29).
                        rel_keys.for_each_set(|k| {
                            let up = slot.forwarded_key_up_seqs[usize::from(k)];
                            if up == 0 || crate::seq_lt_u64(exit_snap_seq, up) {
                                extra_rel_keys.insert(k);
                            }
                        });
                        for b in 0..16u8 {
                            let mask = 1u16 << b;
                            if (rel_btns & mask) != 0 {
                                let up = slot.forwarded_button_up_seqs[usize::from(b)];
                                if up == 0 || crate::seq_lt_u64(exit_snap_seq, up) {
                                    extra_rel_btns |= mask;
                                }
                            }
                        }
                    }
                    if let Some(ref sink) = slot.vo_sink {
                        let _ = sink.send_upstream_vo(&wire_ep_slot);
                        if has_order_epoch {
                            let mut piks_50_slot =
                                [0u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
                            KeyStateSnapshot::new(exit_snap_seq, PressedKeys::default(), 0)
                                .encode_datagram_with_epoch(ev.epoch, &mut piks_50_slot);
                            let _ = sink.send_upstream_vo(&piks_50_slot);
                        } else if exit_snap_seq != 0 {
                            let mut piks_46_slot = [0u8; KEY_STATE_SNAPSHOT_DATAGRAM_LEN];
                            KeyStateSnapshot::new(exit_snap_seq, PressedKeys::default(), 0)
                                .encode_datagram(&mut piks_46_slot);
                            let _ = sink.send_upstream_vo(&piks_46_slot);
                        }
                        if !extra_rel_keys.is_empty() || extra_rel_btns != 0 {
                            let remap = Some((
                                &mut slot.next_upstream_seq,
                                &mut slot.last_upstream_discrete_seq,
                            ));
                            emit_targeted_focus_exit_releases(
                                sink.as_ref(),
                                extra_rel_keys,
                                extra_rel_btns,
                                false,
                                0,
                                exit_tx_seq,
                                rx_us,
                                remap,
                                is_focus_exit.then_some((
                                    &mut slot.exited_key_reemit_seqs,
                                    &mut slot.exited_button_reemit_seqs,
                                )),
                            );
                        }
                    }
                } else {
                    slot.note_sent_seq(ev.seq);
                    slot.note_sent_seq(exit_seq);
                    if let Some(ref sink) = slot.vo_sink {
                        let _ = sink.send_upstream_vo(&wire_epoch);
                        if has_order_epoch {
                            let _ = sink.send_upstream_vo(&empty_piks_50);
                        } else {
                            let _ = sink.send_upstream_vo(&empty_piks_46);
                        }
                    }
                }
            } else {
                // Unnegotiated sink (may be actual `3229758` or upgraded `register_session()`):
                // 1. Always enable monotonic upstream sequence remapping so even unstamped
                //    multi-key selective exits emit distinct non-zero sequences for every exited
                //    control rather than `seq == 0` for the 2nd+ control (R27 H3).
                // 2. Send the 50-byte empty `PIKS` (if stamped) using the historical upstream
                //    sequence for `ev.epoch` so upgraded `register_session()` hosts apply exact
                //    selective epoch release + fencing without fencing newer presses.
                // 3. Emit targeted focus-exit `KeyUp` / `MouseButton(up)` releases for ONLY the
                //    exited keys/buttons, plus targeted gesture cancels ONLY for gestures that
                //    started at or before `exit_tx_seq` (R28 M4).
                slot.ensure_upstream_remap();
                slot.require_pinch_began |= cancel_pinch;
                slot.require_swipe_began |= cancel_swipe.is_some();
                if has_order_epoch {
                    let empty_seq = slot.upstream_seq_for_snapshot_epoch(ev.epoch);
                    let mut piks_50_slot =
                        [0u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
                    KeyStateSnapshot::new(empty_seq, PressedKeys::default(), 0)
                        .encode_datagram_with_epoch(ev.epoch, &mut piks_50_slot);
                    if let Some(ref sink) = slot.vo_sink {
                        let _ = sink.send_upstream_vo(&piks_50_slot);
                    }
                }
                if let Some(ref sink) = slot.vo_sink {
                    let remap = Some((
                        &mut slot.next_upstream_seq,
                        &mut slot.last_upstream_discrete_seq,
                    ));
                    if is_focus_exit {
                        emit_targeted_focus_exit_releases(
                            sink.as_ref(),
                            rel_keys,
                            rel_btns,
                            has_order_epoch,
                            ev.epoch,
                            exit_tx_seq,
                            rx_us,
                            remap,
                            Some((
                                &mut slot.exited_key_reemit_seqs,
                                &mut slot.exited_button_reemit_seqs,
                            )),
                        );
                    } else {
                        let flags = if has_order_epoch {
                            plugged_in_protocol::INPUT_FLAG_DISCRETE_ORDER_EPOCH
                        } else {
                            0
                        };
                        emit_targeted_releases_with_flags(
                            sink.as_ref(),
                            rel_keys,
                            rel_btns,
                            flags,
                            if has_order_epoch { ev.epoch } else { 0 },
                            0,
                            rx_us,
                            remap,
                            None,
                        );
                    }
                    emit_targeted_gesture_cancels(
                        sink.as_ref(),
                        cancel_pinch,
                        cancel_swipe,
                        rx_us,
                        &mut slot.next_upstream_seq,
                    );
                }
            }
        }
    }

    /// Selectively propagate a stale empty 50-byte `PIKS` snapshot through an intermediate host
    /// without downgrading it to a 46-byte empty `PIKS` that would wipe strictly newer presses on
    /// legacy `3229758` downstream hosts (R24 H6).
    pub fn forward_selective_empty_piks(
        &mut self,
        raw_piks_50: &[u8],
        exit_epoch: u32,
        exit_seq: u64,
        rx_us: u64,
    ) {
        if !self.allow_input
            || exit_epoch == 0
            || raw_piks_50.len() != plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN
            || raw_piks_50[0..4] != plugged_in_protocol::MAGIC_PIKS
        {
            return;
        }
        let active = self.router.active_target();
        for stream_id in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
            let slot = &mut self.slots[usize::from(stream_id)];
            if slot.vo_sink.is_none() {
                continue;
            }
            let (rel_keys, rel_btns) =
                compute_selective_exit(slot, true, exit_epoch, exit_seq, true);
            let Some(supports_epoch) = slot.vo_sink.as_ref().map(|s| s.supports_piks_epoch())
            else {
                continue;
            };
            let should_send_piks =
                active == InputTarget::Portal(stream_id) || !rel_keys.is_empty() || rel_btns != 0;
            if !supports_epoch {
                slot.ensure_upstream_remap();
            }
            let mut out50 = [0u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
            let piks_wire = if should_send_piks
                && slot.remap_upstream_seq
                && let Some((mut snap, snap_ep)) =
                    KeyStateSnapshot::decode_datagram_with_epoch(raw_piks_50)
                && snap_ep != 0
            {
                snap.seq = slot.upstream_seq_for_snapshot_epoch(snap_ep);
                snap.encode_datagram_with_epoch(snap_ep, &mut out50);
                &out50[..]
            } else {
                if should_send_piks && !slot.remap_upstream_seq {
                    slot.note_sent_seq(exit_seq);
                }
                raw_piks_50
            };
            if let Some(ref sink) = slot.vo_sink {
                if supports_epoch {
                    if should_send_piks {
                        let _ = sink.send_upstream_vo(piks_wire);
                    }
                } else {
                    if should_send_piks {
                        let _ = sink.send_upstream_vo(piks_wire);
                    }
                    let remap = slot.remap_upstream_seq.then_some((
                        &mut slot.next_upstream_seq,
                        &mut slot.last_upstream_discrete_seq,
                    ));
                    emit_targeted_focus_exit_releases(
                        sink.as_ref(),
                        rel_keys,
                        rel_btns,
                        true,
                        exit_epoch,
                        0,
                        rx_us,
                        remap,
                        Some((
                            &mut slot.exited_key_reemit_seqs,
                            &mut slot.exited_button_reemit_seqs,
                        )),
                    );
                }
            }
        }
    }

    /// Route an input event via [`PortalInputRouter`] and dispatch portal-targeted traffic
    /// directly to that portal's upstream `VO` sink.
    ///
    /// When focus leaves a portal, sequenced `ReleaseAll` + empty `PIKS` is emitted to the portal
    /// BEFORE returning [`PortalDispatchOutcome::InjectOnPrimaryHost`]. When focus enters a
    /// portal from the primary host, `release_primary_host` is set `true` so the caller releases
    /// primary keys without injecting the portal's event on the primary host.
    pub fn route_and_forward_input(
        &mut self,
        event: InputEvent,
        rx_us: u64,
    ) -> PortalDispatchOutcome {
        self.route_and_forward_input_with_fence(event, None, rx_us, event.seq)
    }

    /// Route a `PIFN` fenced input event while preserving its `PIFN` framing (`fence_seq`) when
    /// forwarding to a portal's upstream `VO` sink.
    pub fn route_and_forward_fenced_input(
        &mut self,
        fence_seq: u64,
        event: InputEvent,
        rx_us: u64,
    ) -> PortalDispatchOutcome {
        self.route_and_forward_input_with_fence(event, Some(fence_seq), rx_us, event.seq)
    }

    /// Shared zero-allocation routing path preserving optional `PIFN` framing and tagging any
    /// focus-loss `ReleaseAll` + empty `PIKS` with `transition_seq`.
    pub fn route_and_forward_input_with_fence(
        &mut self,
        event: InputEvent,
        fence_seq: Option<u64>,
        rx_us: u64,
        transition_seq: u64,
    ) -> PortalDispatchOutcome {
        self.route_and_forward_input_with_fence_delivery(event, fence_seq, rx_us, transition_seq)
            .0
    }

    /// Variant returning `(outcome, delivered_to_portal, forwarded_ok)` where
    /// `delivered_to_portal` is `Some(stream_id)` only when a `PIFN` datagram carrying `fence_seq`
    /// was actually accepted by the portal's upstream `VO` sink (H1), and `forwarded_ok` is `true`
    /// when a portal event was accepted by the upstream `VO` sink.
    pub(crate) fn route_and_forward_input_with_fence_delivery(
        &mut self,
        event: InputEvent,
        fence_seq: Option<u64>,
        rx_us: u64,
        transition_seq: u64,
    ) -> (PortalDispatchOutcome, Option<u8>, bool) {
        self.note_transition_seq(transition_seq);
        self.note_transition_seq(event.seq);
        let is_focus_exit_release =
            (event.flags & plugged_in_protocol::INPUT_FLAG_FOCUS_EXIT_FENCE) != 0
                && (event.kind == InputKind::KeyUp
                    || (event.kind == InputKind::MouseButton && event.val_a == 0));
        if crate::is_discrete_input_kind(event.kind) && !is_focus_exit_release {
            self.note_discrete_seq(event.seq);
        }
        if (event.flags & plugged_in_protocol::INPUT_FLAG_DISCRETE_ORDER_EPOCH) != 0
            && event.epoch != 0
        {
            self.note_order_epoch(event.epoch);
        }
        self.poll_piks_epoch_reconciliation();
        let decision: PortalRouteDecision = self.router.route_input(event);
        let mut release_primary_host = false;
        match decision.release_previous {
            Some(InputTarget::Portal(prev_id)) => {
                if self.allow_input {
                    self.send_focus_leave_to_portal(prev_id, self.last_transition_seq, rx_us);
                }
                self.record_departed_portal_exited(prev_id);
            }
            Some(InputTarget::PrimaryHost) => {
                release_primary_host = true;
            }
            None => {}
        }

        match decision.target {
            InputTarget::Portal(stream_id) => {
                let (forwarded_ok, delivered_to_portal) = if self.allow_input {
                    let mut fwd_ev = decision.remapped_event;
                    let incoming_seq = fwd_ev.seq;
                    let supports_epoch = self.stream_supports_piks_epoch(stream_id);
                    if !supports_epoch {
                        fwd_ev.flags &= !plugged_in_protocol::INPUT_FLAG_PIKS_EPOCH_ACTIVE;
                    }
                    let has_ev_epoch =
                        (fwd_ev.flags & plugged_in_protocol::INPUT_FLAG_DISCRETE_ORDER_EPOCH) != 0
                            && fwd_ev.epoch != 0;
                    let mut suppress_gesture_continuation = false;
                    if (PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id) {
                        let slot = &mut self.slots[usize::from(stream_id)];
                        if slot.vo_sink.is_some() {
                            match fwd_ev.kind {
                                InputKind::GesturePinch if slot.require_pinch_began => {
                                    let phase =
                                        plugged_in_protocol::ScrollPhase::unpack(fwd_ev.code).0;
                                    if phase == plugged_in_protocol::ScrollPhase::Began {
                                        slot.require_pinch_began = false;
                                    } else if matches!(
                                        phase,
                                        plugged_in_protocol::ScrollPhase::Changed
                                            | plugged_in_protocol::ScrollPhase::None
                                            | plugged_in_protocol::ScrollPhase::MayBegin
                                    ) {
                                        suppress_gesture_continuation = true;
                                    }
                                }
                                InputKind::GestureSwipe if slot.require_swipe_began => {
                                    let phase =
                                        plugged_in_protocol::unpack_gesture_code(fwd_ev.code).0;
                                    if phase == plugged_in_protocol::ScrollPhase::Began {
                                        slot.require_swipe_began = false;
                                    } else if matches!(
                                        phase,
                                        plugged_in_protocol::ScrollPhase::Changed
                                            | plugged_in_protocol::ScrollPhase::None
                                            | plugged_in_protocol::ScrollPhase::MayBegin
                                    ) {
                                        suppress_gesture_continuation = true;
                                    }
                                }
                                _ => {}
                            }
                            if !suppress_gesture_continuation {
                                if !supports_epoch && has_ev_epoch {
                                    slot.ensure_upstream_remap();
                                }
                                if slot.remap_upstream_seq {
                                    let ev_epoch = if has_ev_epoch { fwd_ev.epoch } else { 0 };
                                    if is_focus_exit_release {
                                        const DEDUP_REFRESH_DISTANCE: u64 = 128;
                                        let hi = slot.highest_emitted_seq();
                                        let reuse_or_alloc =
                                            |entry: &mut (u64, u32, u64),
                                             next_up: &mut u64|
                                             -> u64 {
                                                let (prev_in, prev_ep, prev_up) = *entry;
                                                let stale_dedup = prev_up != 0
                                                    && hi != 0
                                                    && crate::seq_lt_u64(prev_up, hi)
                                                    && hi.wrapping_sub(prev_up)
                                                        >= DEDUP_REFRESH_DISTANCE;
                                                if prev_up != 0
                                                    && !stale_dedup
                                                    && prev_in == incoming_seq
                                                    && prev_ep == ev_epoch
                                                    && (incoming_seq != 0 || ev_epoch != 0)
                                                {
                                                    prev_up
                                                } else {
                                                    let up_seq = alloc_upstream_seq_from(next_up);
                                                    *entry = (incoming_seq, ev_epoch, up_seq);
                                                    up_seq
                                                }
                                            };
                                        fwd_ev.seq = match fwd_ev.kind {
                                            InputKind::KeyUp => {
                                                if let Ok(k) = u8::try_from(fwd_ev.code) {
                                                    let idx = usize::from(k);
                                                    reuse_or_alloc(
                                                        &mut slot.forwarded_exit_key_remap[idx],
                                                        &mut slot.next_upstream_seq,
                                                    )
                                                } else {
                                                    slot.alloc_upstream_seq()
                                                }
                                            }
                                            InputKind::MouseButton
                                                if fwd_ev.val_a == 0 && fwd_ev.code < 16 =>
                                            {
                                                let idx = usize::from(fwd_ev.code);
                                                reuse_or_alloc(
                                                    &mut slot.forwarded_exit_button_remap[idx],
                                                    &mut slot.next_upstream_seq,
                                                )
                                            }
                                            _ => slot.alloc_upstream_seq(),
                                        };
                                    } else {
                                        fwd_ev.seq = slot.alloc_upstream_seq();
                                    }
                                }
                            }
                        }
                    }
                    let (ok, delivered) = if suppress_gesture_continuation {
                        (false, None)
                    } else if let Some(seq) = fence_seq {
                        let wire = crate::pinned::encode_pifn_datagram(seq, &fwd_ev);
                        let ok = self.send_to_portal(stream_id, &wire);
                        (ok, ok.then_some(stream_id))
                    } else {
                        let wire = encode_piin_stack(&fwd_ev);
                        (self.send_to_portal(stream_id, &wire), None)
                    };
                    if ok && (PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id) {
                        let ev_epoch = if has_ev_epoch { fwd_ev.epoch } else { 0 };
                        let is_discrete =
                            crate::is_discrete_input_kind(fwd_ev.kind) && !is_focus_exit_release;
                        let slot = &mut self.slots[usize::from(stream_id)];
                        if !slot.remap_upstream_seq {
                            slot.note_sent_seq(fwd_ev.seq);
                        } else if is_discrete {
                            slot.record_upstream_discrete_seq(ev_epoch, fwd_ev.seq);
                        }
                        if incoming_seq != 0 && !is_focus_exit_release {
                            slot.record_viewer_seq(incoming_seq, fwd_ev.seq, is_discrete);
                        }
                        match fwd_ev.kind {
                            InputKind::KeyDown => {
                                if let Ok(k) = u8::try_from(fwd_ev.code) {
                                    let idx = usize::from(k);
                                    slot.forwarded_keys.insert(k);
                                    slot.snapshot_released_keys.remove(k);
                                    slot.unconfirmed_released_keys.remove(k);
                                    slot.clear_exited_key(k);
                                    slot.forwarded_exit_key_remap[idx] = (0, 0, 0);
                                    slot.forwarded_key_epochs[idx] = ev_epoch;
                                    slot.forwarded_key_seqs[idx] = incoming_seq;
                                    slot.forwarded_key_up_seqs[idx] = fwd_ev.seq;
                                    if incoming_seq == 0 {
                                        slot.unseq_forwarded_keys.insert(k);
                                        slot.unseq_forwarded_key_us[idx] = rx_us.max(1);
                                    } else {
                                        slot.unseq_forwarded_keys.remove(k);
                                        slot.unseq_forwarded_key_us[idx] = 0;
                                    }
                                }
                            }
                            InputKind::KeyUp => {
                                if let Ok(k) = u8::try_from(fwd_ev.code) {
                                    let idx = usize::from(k);
                                    slot.forwarded_keys.remove(k);
                                    slot.snapshot_released_keys.insert(k);
                                    slot.unconfirmed_released_keys.insert(k);
                                    slot.clear_exited_key(k);
                                    if !is_focus_exit_release {
                                        slot.forwarded_exit_key_remap[idx] = (0, 0, 0);
                                    }
                                    if ev_epoch != 0 {
                                        slot.forwarded_key_epochs[idx] = ev_epoch;
                                    }
                                    let rel_seq = if incoming_seq != 0 {
                                        incoming_seq
                                    } else {
                                        slot.highest_forwarded_discrete_viewer_seq
                                    };
                                    if rel_seq != 0 {
                                        slot.forwarded_key_seqs[idx] = rel_seq;
                                    }
                                    slot.forwarded_key_up_seqs[idx] = 0;
                                    slot.unseq_forwarded_keys.remove(k);
                                    slot.unseq_forwarded_key_us[idx] = 0;
                                }
                            }
                            InputKind::MouseButton if fwd_ev.code < 16 => {
                                let idx = usize::from(fwd_ev.code);
                                let mask = 1u16 << idx;
                                slot.clear_exited_button(fwd_ev.code as u8);
                                if fwd_ev.val_a != 0 {
                                    slot.forwarded_exit_button_remap[idx] = (0, 0, 0);
                                    slot.snapshot_released_buttons &= !mask;
                                    slot.unconfirmed_released_buttons &= !mask;
                                    slot.forwarded_buttons |= mask;
                                    slot.forwarded_button_epochs[idx] = ev_epoch;
                                    slot.forwarded_button_seqs[idx] = incoming_seq;
                                    slot.forwarded_button_up_seqs[idx] = fwd_ev.seq;
                                    if incoming_seq == 0 {
                                        slot.unseq_forwarded_buttons |= mask;
                                        slot.unseq_forwarded_button_us[idx] = rx_us.max(1);
                                    } else {
                                        slot.unseq_forwarded_buttons &= !mask;
                                        slot.unseq_forwarded_button_us[idx] = 0;
                                    }
                                } else {
                                    if !is_focus_exit_release {
                                        slot.forwarded_exit_button_remap[idx] = (0, 0, 0);
                                    }
                                    slot.forwarded_buttons &= !mask;
                                    slot.snapshot_released_buttons |= mask;
                                    slot.unconfirmed_released_buttons |= mask;
                                    if ev_epoch != 0 {
                                        slot.forwarded_button_epochs[idx] = ev_epoch;
                                    }
                                    let rel_seq = if incoming_seq != 0 {
                                        incoming_seq
                                    } else {
                                        slot.highest_forwarded_discrete_viewer_seq
                                    };
                                    if rel_seq != 0 {
                                        slot.forwarded_button_seqs[idx] = rel_seq;
                                    }
                                    slot.forwarded_button_up_seqs[idx] = 0;
                                    slot.unseq_forwarded_buttons &= !mask;
                                    slot.unseq_forwarded_button_us[idx] = 0;
                                }
                            }
                            InputKind::GesturePinch => {
                                let phase = plugged_in_protocol::ScrollPhase::unpack(fwd_ev.code).0;
                                match phase {
                                    plugged_in_protocol::ScrollPhase::Ended
                                    | plugged_in_protocol::ScrollPhase::Cancelled => {
                                        slot.active_pinch_start = None;
                                    }
                                    plugged_in_protocol::ScrollPhase::Began => {
                                        slot.active_pinch_start =
                                            Some((incoming_seq, fwd_ev.seq, self.last_order_epoch));
                                    }
                                    _ => {
                                        if slot.active_pinch_start.is_none() {
                                            slot.active_pinch_start = Some((
                                                incoming_seq,
                                                fwd_ev.seq,
                                                self.last_order_epoch,
                                            ));
                                        }
                                    }
                                }
                            }
                            InputKind::GestureSwipe => {
                                let (phase, fingers) =
                                    plugged_in_protocol::unpack_gesture_code(fwd_ev.code);
                                match phase {
                                    plugged_in_protocol::ScrollPhase::Ended
                                    | plugged_in_protocol::ScrollPhase::Cancelled => {
                                        slot.active_swipe_start = None;
                                    }
                                    plugged_in_protocol::ScrollPhase::Began => {
                                        slot.active_swipe_start = Some((
                                            fingers,
                                            incoming_seq,
                                            fwd_ev.seq,
                                            self.last_order_epoch,
                                        ));
                                    }
                                    _ => {
                                        if slot.active_swipe_start.is_none() {
                                            slot.active_swipe_start = Some((
                                                fingers,
                                                incoming_seq,
                                                fwd_ev.seq,
                                                self.last_order_epoch,
                                            ));
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    (ok, delivered)
                } else {
                    (false, None)
                };
                (
                    PortalDispatchOutcome::ForwardedToPortal {
                        stream_id,
                        release_primary_host,
                        new_epoch: decision.new_epoch,
                    },
                    delivered_to_portal,
                    forwarded_ok,
                )
            }
            InputTarget::PrimaryHost => (
                PortalDispatchOutcome::InjectOnPrimaryHost {
                    event: decision.remapped_event,
                    new_epoch: decision.new_epoch,
                },
                None,
                false,
            ),
        }
    }

    /// When focus is on a portal, forward a raw `PITX` UTF-8 text-commit datagram directly to
    /// that portal's upstream `VO` sink and return `Some(stream_id)`.
    #[must_use]
    pub fn route_text_commit(&self, raw_pitx_dgram: &[u8]) -> Option<u8> {
        if !self.allow_input
            || self.relay_suspended
            || raw_pitx_dgram.len() <= 4
            || raw_pitx_dgram[0..4] != MAGIC_PITX
        {
            return None;
        }
        let InputTarget::Portal(stream_id) = self.router.route_text_commit_target() else {
            return None;
        };
        if self.send_to_portal(stream_id, raw_pitx_dgram) {
            Some(stream_id)
        } else {
            None
        }
    }

    /// Forward a raw `PITX` datagram directly to the specified portal `stream_id` without
    /// altering or synthesizing a `PTXA` confirmation.
    #[must_use]
    pub fn forward_text_commit_to(&self, stream_id: u8, raw_pitx_dgram: &[u8]) -> bool {
        if !self.allow_input
            || self.relay_suspended
            || raw_pitx_dgram.len() <= 4
            || raw_pitx_dgram[0..4] != MAGIC_PITX
        {
            return false;
        }
        self.send_to_portal(stream_id, raw_pitx_dgram)
    }

    /// Forward a raw `PTXF` text-commit fence datagram to the currently focused portal and every
    /// other active registered portal (including previous portal owners and owners of any recorded
    /// `PITX(seq <= fence_seq)` commit), deduplicated (H1).
    ///
    /// Returns `true` iff every targeted active portal accepted the datagram.
    #[must_use]
    pub fn forward_text_fence(&self, fence_seq: u64, raw_ptxf_dgram: &[u8]) -> bool {
        self.forward_text_fence_excluding(fence_seq, raw_ptxf_dgram, None)
    }

    /// Variant of [`Self::forward_text_fence`] that skips `exclude_stream` when that portal is
    /// simultaneously receiving an atomic `PIFN(fence_seq, ev)` carrying the identical fence.
    ///
    /// Returns `true` iff every remaining targeted active portal accepted the datagram.
    #[must_use]
    pub fn forward_text_fence_excluding(
        &self,
        fence_seq: u64,
        raw_ptxf_dgram: &[u8],
        exclude_stream: Option<u8>,
    ) -> bool {
        if !self.allow_input
            || raw_ptxf_dgram.len() != crate::pinned::PTXF_DATAGRAM_LEN
            || raw_ptxf_dgram[0..4] != crate::pinned::MAGIC_PTXF
        {
            return false;
        }
        let mut sent_mask = 0u16;
        if let InputTarget::Portal(active_id) = self.router.active_target()
            && (PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&active_id)
            && self.slots[usize::from(active_id)].vo_sink.is_some()
        {
            sent_mask |= 1u16 << active_id;
        }
        for (seq, owner) in self.text_owners.iter().copied().flatten() {
            let le = seq == fence_seq || (fence_seq.wrapping_sub(seq) as i64) > 0;
            if le
                && let TextCommitOwner::Portal { stream_id: sid, .. } = owner
                && (PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&sid)
                && self.slots[usize::from(sid)].vo_sink.is_some()
            {
                sent_mask |= 1u16 << sid;
            }
        }
        for sid in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
            if self.slots[usize::from(sid)].vo_sink.is_some() {
                sent_mask |= 1u16 << sid;
            }
        }
        if let Some(ex) = exclude_stream
            && (PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&ex)
        {
            sent_mask &= !(1u16 << ex);
        }
        let mut all_succeeded = true;
        for sid in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
            if (sent_mask & (1u16 << sid)) != 0 && !self.send_to_portal(sid, raw_ptxf_dgram) {
                all_succeeded = false;
            }
        }
        all_succeeded
    }

    /// Returns `true` when at least one portal slot has an attached upstream `PTXA` receiver.
    #[must_use]
    pub fn has_text_ack_rx(&self) -> bool {
        self.slots.iter().any(|slot| slot.text_ack_rx.is_some())
    }

    /// Drain all immediately available upstream `PTXA` confirmations whose `seq` is owned by the
    /// reporting portal `stream_id` at its current registration `incarnation`.
    pub fn drain_confirmed_text_acks(&mut self, mut emit: impl FnMut(TextCommitAckData)) {
        for sid in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
            let current_inc = self.slots[usize::from(sid)].incarnation;
            loop {
                let next = {
                    let Some(rx) = self.slots[usize::from(sid)].text_ack_rx.as_mut() else {
                        break;
                    };
                    match rx.try_recv() {
                        Ok(ack) => Some(ack),
                        Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                        Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                            self.slots[usize::from(sid)].text_ack_rx = None;
                            break;
                        }
                    }
                };
                if let Some(ack) = next
                    && current_inc != 0
                    && self.text_owner_entry(ack.seq)
                        == Some(TextCommitOwner::Portal {
                            stream_id: sid,
                            incarnation: current_inc,
                        })
                {
                    emit(ack);
                }
            }
        }
    }

    /// Asynchronously wait for the next genuine upstream `PTXA` confirmation matching its bound
    /// portal owner and current registration `incarnation`. Returns `None` when no `text_ack_rx`
    /// receivers remain open.
    pub async fn recv_confirmed_text_ack(&mut self) -> Option<TextCommitAckData> {
        loop {
            let result = std::future::poll_fn(|cx| {
                let mut any_open = false;
                for sid in PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX {
                    let Some(rx) = self.slots[usize::from(sid)].text_ack_rx.as_mut() else {
                        continue;
                    };
                    match rx.poll_recv(cx) {
                        std::task::Poll::Ready(Some(ack)) => {
                            return std::task::Poll::Ready(Some((sid, ack)));
                        }
                        std::task::Poll::Ready(None) => {
                            self.slots[usize::from(sid)].text_ack_rx = None;
                        }
                        std::task::Poll::Pending => {
                            any_open = true;
                        }
                    }
                }
                if any_open {
                    std::task::Poll::Pending
                } else {
                    std::task::Poll::Ready(None)
                }
            })
            .await;
            match result {
                Some((sid, ack)) => {
                    let current_inc = self.slots[usize::from(sid)].incarnation;
                    if current_inc != 0
                        && self.text_owner_entry(ack.seq)
                            == Some(TextCommitOwner::Portal {
                                stream_id: sid,
                                incarnation: current_inc,
                            })
                    {
                        return Some(ack);
                    }
                }
                None => return None,
            }
        }
    }

    /// Handle a `MAGIC_PKFR` portal keyframe request by triggering the target stream's
    /// [`PortalFrameTap::request_upstream_keyframe`].
    #[must_use]
    pub fn handle_portal_control_datagram(&self, dgram: &[u8]) -> bool {
        if self.relay_suspended {
            return false;
        }
        let Some((stream_id, _stream_gen)) = decode_portal_keyframe_request(dgram) else {
            return false;
        };
        let Some(ref tap) = self.slots[usize::from(stream_id)].tap else {
            return false;
        };
        tap.request_upstream_keyframe();
        true
    }

    fn stream_supports_piks_epoch(&self, stream_id: u8) -> bool {
        if !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id) {
            return false;
        }
        self.slots[usize::from(stream_id)]
            .vo_sink
            .as_ref()
            .is_some_and(|s| s.supports_piks_epoch())
    }

    fn send_focus_leave_to_portal(&mut self, stream_id: u8, seq: u64, rx_us: u64) {
        self.send_release_all_to_portal_inner(stream_id, seq, rx_us, true);
    }

    fn send_release_all_to_portal(&mut self, stream_id: u8, seq: u64, rx_us: u64) {
        self.send_release_all_to_portal_inner(stream_id, seq, rx_us, false);
    }

    fn send_release_all_to_portal_inner(
        &mut self,
        stream_id: u8,
        seq: u64,
        rx_us: u64,
        allow_snapshot_only_unnegotiated: bool,
    ) {
        if !self.allow_input || !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id)
        {
            return;
        }
        let supports_epoch = self.stream_supports_piks_epoch(stream_id);
        let slot = &mut self.slots[usize::from(stream_id)];
        let cancel_pinch = slot.active_pinch_start.is_some_and(|(start, _, _)| {
            !allow_snapshot_only_unnegotiated || should_exit_cancel_gesture(start, seq)
        });
        let cancel_swipe = slot.active_swipe_start.and_then(|(fingers, start, _, _)| {
            (!allow_snapshot_only_unnegotiated || should_exit_cancel_gesture(start, seq))
                .then_some(fingers)
        });
        let mut leave_release_keys = PressedKeys::EMPTY;
        let mut leave_release_buttons = 0u16;
        let mut add_exited_keys = PressedKeys::EMPTY;
        let mut add_exited_btns = 0u16;
        if slot.vo_sink.is_some() {
            for w in 0..4 {
                let held_or_snap = slot.forwarded_keys.0[w] | slot.last_snapshot_held_keys.0[w];
                leave_release_keys.0[w] = held_or_snap | slot.unconfirmed_released_keys.0[w];
                add_exited_keys.0[w] = held_or_snap & !slot.snapshot_released_keys.0[w];
            }
            let held_or_snap_btns = slot.forwarded_buttons | slot.last_snapshot_held_buttons;
            leave_release_buttons = held_or_snap_btns | slot.unconfirmed_released_buttons;
            add_exited_btns = held_or_snap_btns & !slot.snapshot_released_buttons;
            slot.record_exited_controls(add_exited_keys, add_exited_btns, self.last_order_epoch);
            slot.forwarded_keys.clear();
            slot.forwarded_buttons = 0;
            slot.snapshot_released_keys.clear();
            slot.snapshot_released_buttons = 0;
            slot.unconfirmed_released_keys.clear();
            slot.unconfirmed_released_buttons = 0;
            slot.unseq_forwarded_keys.clear();
            slot.unseq_forwarded_buttons = 0;
            slot.last_snapshot_held_keys.clear();
            slot.last_snapshot_held_buttons = 0;
            slot.last_snapshot_epoch = 0;
            slot.last_snapshot_seq = 0;
            slot.last_piks_dgram = None;
            if cancel_pinch {
                slot.active_pinch_start = None;
            }
            if cancel_swipe.is_some() {
                slot.active_swipe_start = None;
            }
        }
        let has_epoch = self.last_order_epoch != 0;
        let has_unstamped_exited =
            !has_epoch && (!add_exited_keys.is_empty() || add_exited_btns != 0);
        if ((!supports_epoch && (has_epoch || allow_snapshot_only_unnegotiated))
            || has_unstamped_exited)
            && self.slots[usize::from(stream_id)].vo_sink.is_some()
        {
            self.slots[usize::from(stream_id)].ensure_upstream_remap();
        }
        // On a pointer focus-leave to an unnegotiated sink (`!supports_epoch`), NEVER emit a blind
        // `ReleaseAll` or 46-byte empty `PIKS` — even during an active gesture or for unstamped
        // viewers (R23 H4, R27 H3/H4) — because a delayed `ReleaseAll` unconditionally wipes
        // post-reentry presses on legacy `3229758` hosts. Emit the 50-byte empty `PIKS` (when
        // epoch-stamped), targeted remapped `KeyUp`/`MouseButton(up)` releases for every exited
        // control, and explicit `GesturePinch`/`GestureSwipe(Cancelled)` events for any active
        // gesture started at or before `seq` while requiring a fresh `Began` before forwarding
        // subsequent gesture updates (R28 M4). Negotiated peers and hide/teardown/watchdog/relay
        // paths keep `ReleaseAll`.
        if allow_snapshot_only_unnegotiated && !supports_epoch {
            if has_epoch {
                let empty_seq = if self.slots[usize::from(stream_id)].remap_upstream_seq {
                    self.slots[usize::from(stream_id)]
                        .upstream_seq_for_snapshot_epoch(self.last_order_epoch)
                } else {
                    self.last_discrete_seq
                };
                let empty_piks = KeyStateSnapshot::new(empty_seq, PressedKeys::default(), 0);
                let mut piks_epoch_wire =
                    [0u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
                empty_piks.encode_datagram_with_epoch(self.last_order_epoch, &mut piks_epoch_wire);
                let _ = self.send_to_portal(stream_id, &piks_epoch_wire);
            }
            let slot = &mut self.slots[usize::from(stream_id)];
            slot.require_pinch_began |= cancel_pinch;
            slot.require_swipe_began |= cancel_swipe.is_some();
            if let Some(ref sink) = slot.vo_sink {
                let remap = slot.remap_upstream_seq.then_some((
                    &mut slot.next_upstream_seq,
                    &mut slot.last_upstream_discrete_seq,
                ));
                emit_targeted_focus_exit_releases(
                    sink.as_ref(),
                    leave_release_keys,
                    leave_release_buttons,
                    has_epoch,
                    self.last_order_epoch,
                    seq,
                    rx_us,
                    remap,
                    Some((
                        &mut slot.exited_key_reemit_seqs,
                        &mut slot.exited_button_reemit_seqs,
                    )),
                );
                emit_targeted_gesture_cancels(
                    sink.as_ref(),
                    cancel_pinch,
                    cancel_swipe,
                    rx_us,
                    &mut slot.next_upstream_seq,
                );
            }
            return;
        }
        {
            let slot = &mut self.slots[usize::from(stream_id)];
            slot.require_pinch_began = false;
            slot.require_swipe_began = false;
        }
        let (rel_seq, piks_seq, exit_tx_seq) = {
            let slot = &mut self.slots[usize::from(stream_id)];
            if slot.remap_upstream_seq {
                let up_seq = slot.alloc_upstream_seq();
                slot.record_upstream_discrete_seq(
                    if has_epoch { self.last_order_epoch } else { 0 },
                    up_seq,
                );
                // R41 H3: assign unique non-zero re-emit sequences for unstamped exited controls
                // right at focus exit so any subsequent heartbeat retry stays strictly `<` every
                // post-exit press rather than falling back to `(seq=0, ep=0)`.
                if !has_epoch {
                    add_exited_keys.for_each_set(|k| {
                        let idx = usize::from(k);
                        if slot.exited_key_epochs[idx] == 0 {
                            slot.exited_key_reemit_seqs[idx] = slot.alloc_upstream_seq();
                        }
                    });
                    for b in 0..16u8 {
                        if (add_exited_btns & (1u16 << b)) != 0 {
                            let idx = usize::from(b);
                            if slot.exited_button_epochs[idx] == 0 {
                                slot.exited_button_reemit_seqs[idx] = slot.alloc_upstream_seq();
                            }
                        }
                    }
                }
                (up_seq, up_seq, up_seq)
            } else if has_epoch {
                slot.note_sent_seq(self.last_discrete_seq);
                slot.note_sent_seq(seq);
                (self.last_discrete_seq, self.last_discrete_seq, seq)
            } else {
                slot.note_sent_seq(seq);
                (seq, seq, seq)
            }
        };
        {
            let mut rel = InputEvent::new(rel_seq, rx_us, InputKind::ReleaseAll, 0, 0, 0);
            rel.flags |= plugged_in_protocol::INPUT_FLAG_FOCUS_EXIT_FENCE;
            plugged_in_protocol::input::pack_focus_exit_transition_seq(&mut rel, exit_tx_seq);
            if has_epoch {
                rel.flags |= plugged_in_protocol::INPUT_FLAG_DISCRETE_ORDER_EPOCH;
                rel.epoch = self.last_order_epoch;
            }
            let wire = encode_piin_stack(&rel);
            let _ = self.send_to_portal(stream_id, &wire);
            if has_epoch && supports_epoch {
                // Redundant copy only for negotiated peers that understand selective focus exits;
                // legacy `3229758` hosts unconditionally wipe newer controls on a 2nd ReleaseAll.
                let _ = self.send_to_portal(stream_id, &wire);
            }
        }
        if has_epoch {
            let empty_piks = KeyStateSnapshot::new(piks_seq, PressedKeys::default(), 0);
            let mut piks_epoch_wire =
                [0u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
            empty_piks.encode_datagram_with_epoch(self.last_order_epoch, &mut piks_epoch_wire);
            let _ = self.send_to_portal(stream_id, &piks_epoch_wire);
            if !supports_epoch && piks_seq != 0 {
                let legacy_piks = KeyStateSnapshot::new(piks_seq, PressedKeys::default(), 0);
                let mut piks_wire = [0u8; KEY_STATE_SNAPSHOT_DATAGRAM_LEN];
                legacy_piks.encode_datagram(&mut piks_wire);
                let _ = self.send_to_portal(stream_id, &piks_wire);
            }
        } else {
            let empty_piks = KeyStateSnapshot::new(piks_seq, PressedKeys::default(), 0);
            let mut piks_wire = [0u8; KEY_STATE_SNAPSHOT_DATAGRAM_LEN];
            empty_piks.encode_datagram(&mut piks_wire);
            let _ = self.send_to_portal(stream_id, &piks_wire);
        }
    }

    fn send_to_portal(&self, stream_id: u8, dgram: &[u8]) -> bool {
        if !self.allow_input || !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id)
        {
            return false;
        }
        let Some(ref sink) = self.slots[usize::from(stream_id)].vo_sink else {
            return false;
        };
        sink.send_upstream_vo(dgram).is_ok()
    }
}

fn compute_selective_exit(
    slot: &mut PortalStreamSlot,
    has_order_epoch: bool,
    exit_epoch: u32,
    exit_seq: u64,
    is_focus_exit: bool,
) -> (PressedKeys, u16) {
    let snapshot_newer_than_exit = if has_order_epoch {
        slot.last_snapshot_epoch != 0
            && (slot.last_snapshot_epoch.wrapping_sub(exit_epoch) as i32) > 0
    } else {
        exit_seq != 0
            && slot.last_snapshot_seq != 0
            && !crate::seq_le_u64(slot.last_snapshot_seq, exit_seq)
    };
    let mut keys_to_exit = PressedKeys::EMPTY;
    slot.forwarded_keys.for_each_set(|k| {
        let idx = usize::from(k);
        let should_exit = if has_order_epoch {
            let ke = slot.forwarded_key_epochs[idx];
            if ke != 0 {
                (ke.wrapping_sub(exit_epoch) as i32) <= 0
            } else {
                exit_seq != 0
                    && slot.forwarded_key_seqs[idx] != 0
                    && crate::seq_le_u64(slot.forwarded_key_seqs[idx], exit_seq)
            }
        } else {
            let ks = slot.forwarded_key_seqs[idx];
            exit_seq != 0 && ks != 0 && crate::seq_le_u64(ks, exit_seq)
        };
        if should_exit {
            keys_to_exit.insert(k);
        }
    });
    let mut add_exited_keys = PressedKeys::EMPTY;
    for w in 0..4 {
        // Do not add keys already proven re-pressed in a strictly newer snapshot into
        // `exited_keys`, so same-key re-presses whose `PIKS` overtakes `KeyDown` are not
        // masked out before `KeyDown` arrives (R23 H3).
        if is_focus_exit {
            add_exited_keys.0[w] = if snapshot_newer_than_exit {
                keys_to_exit.0[w]
                    & !slot.last_snapshot_held_keys.0[w]
                    & !slot.snapshot_released_keys.0[w]
            } else {
                keys_to_exit.0[w] & !slot.snapshot_released_keys.0[w]
            };
        }
        slot.forwarded_keys.0[w] &= !keys_to_exit.0[w];
        slot.snapshot_released_keys.0[w] &= !keys_to_exit.0[w];
    }
    let mut btns_to_exit = 0u16;
    for b in 0..16u8 {
        let mask = 1u16 << b;
        if (slot.forwarded_buttons & mask) != 0 {
            let idx = usize::from(b);
            let should_exit = if has_order_epoch {
                let be = slot.forwarded_button_epochs[idx];
                if be != 0 {
                    (be.wrapping_sub(exit_epoch) as i32) <= 0
                } else {
                    exit_seq != 0
                        && slot.forwarded_button_seqs[idx] != 0
                        && crate::seq_le_u64(slot.forwarded_button_seqs[idx], exit_seq)
                }
            } else {
                let bs = slot.forwarded_button_seqs[idx];
                exit_seq != 0 && bs != 0 && crate::seq_le_u64(bs, exit_seq)
            };
            if should_exit {
                btns_to_exit |= mask;
            }
        }
    }
    let mut add_exited_btns = 0u16;
    if is_focus_exit {
        add_exited_btns = if snapshot_newer_than_exit {
            btns_to_exit & !slot.last_snapshot_held_buttons & !slot.snapshot_released_buttons
        } else {
            btns_to_exit & !slot.snapshot_released_buttons
        };
    }
    slot.forwarded_buttons &= !btns_to_exit;
    slot.snapshot_released_buttons &= !btns_to_exit;

    let mut rel_keys = keys_to_exit;
    let mut rel_btns = btns_to_exit;
    // Also include unconfirmed physical releases at or below `exit_epoch`/`exit_seq` (without
    // adding them to `exited_*`) so a dropped `KeyUp`/`ButtonUp` before a delayed `ReleaseAll` is
    // still defensively released upstream (R35 H5).
    slot.unconfirmed_released_keys.for_each_set(|k| {
        if !slot.forwarded_keys.contains(k) {
            let idx = usize::from(k);
            let older = if has_order_epoch {
                let ke = slot.forwarded_key_epochs[idx];
                ke == 0 || (ke.wrapping_sub(exit_epoch) as i32) <= 0
            } else {
                let ks = slot.forwarded_key_seqs[idx];
                ks == 0 || (exit_seq != 0 && crate::seq_le_u64(ks, exit_seq))
            };
            if older {
                rel_keys.insert(k);
            }
        }
    });
    for w in 0..4 {
        slot.unconfirmed_released_keys.0[w] &= !rel_keys.0[w];
    }
    for b in 0..16u8 {
        let mask = 1u16 << b;
        if (slot.unconfirmed_released_buttons & mask) != 0 && (slot.forwarded_buttons & mask) == 0 {
            let idx = usize::from(b);
            let older = if has_order_epoch {
                let be = slot.forwarded_button_epochs[idx];
                be == 0 || (be.wrapping_sub(exit_epoch) as i32) <= 0
            } else {
                let bs = slot.forwarded_button_seqs[idx];
                bs == 0 || (exit_seq != 0 && crate::seq_le_u64(bs, exit_seq))
            };
            if older {
                rel_btns |= mask;
            }
        }
    }
    slot.unconfirmed_released_buttons &= !rel_btns;
    if !snapshot_newer_than_exit {
        // Never union controls currently tracked as strictly newer in `slot.forwarded_*`
        // back into targeted releases, and clear exited snapshot bits so repeated selective
        // exits cannot re-release them (R24 H5), while recording snapshot-only departed controls
        // in `exited_*` so subsequent snapshots cannot resurrect drag-lock (R34 H4).
        for w in 0..4 {
            let snap_only_keys = slot.last_snapshot_held_keys.0[w] & !slot.forwarded_keys.0[w];
            rel_keys.0[w] |= snap_only_keys;
            if is_focus_exit {
                add_exited_keys.0[w] |= snap_only_keys & !slot.snapshot_released_keys.0[w];
            }
            slot.last_snapshot_held_keys.0[w] &= !rel_keys.0[w];
        }
        let snap_only_btns = slot.last_snapshot_held_buttons & !slot.forwarded_buttons;
        rel_btns |= snap_only_btns;
        if is_focus_exit {
            add_exited_btns |= snap_only_btns & !slot.snapshot_released_buttons;
        }
        slot.last_snapshot_held_buttons &= !rel_btns;
    }
    if is_focus_exit {
        slot.record_exited_controls(
            add_exited_keys,
            add_exited_btns,
            if has_order_epoch { exit_epoch } else { 0 },
        );
    }
    (rel_keys, rel_btns)
}

#[allow(clippy::too_many_arguments)]
fn emit_targeted_focus_exit_releases(
    sink: &dyn PortalUpstreamSink,
    rel_keys: PressedKeys,
    rel_btns: u16,
    has_order_epoch: bool,
    exit_epoch: u32,
    exit_tx_seq: u64,
    rx_us: u64,
    remap: Option<(&mut u64, &mut u64)>,
    record_exited_seqs: Option<(&mut [u64; 256], &mut [u64; 16])>,
) {
    let flags = plugged_in_protocol::INPUT_FLAG_FOCUS_EXIT_FENCE
        | if has_order_epoch {
            plugged_in_protocol::INPUT_FLAG_DISCRETE_ORDER_EPOCH
        } else {
            0
        };
    let epoch = if has_order_epoch { exit_epoch } else { 0 };
    emit_targeted_releases_with_flags(
        sink,
        rel_keys,
        rel_btns,
        flags,
        epoch,
        exit_tx_seq,
        rx_us,
        remap,
        record_exited_seqs,
    );
}

#[allow(clippy::too_many_arguments)]
fn emit_targeted_releases_with_flags(
    sink: &dyn PortalUpstreamSink,
    rel_keys: PressedKeys,
    rel_btns: u16,
    flags: u8,
    epoch: u32,
    fallback_seq: u64,
    rx_us: u64,
    mut remap: Option<(&mut u64, &mut u64)>,
    mut record_exited_seqs: Option<(&mut [u64; 256], &mut [u64; 16])>,
) {
    let mut next_seq = fallback_seq;
    let mut take_seq = || -> u64 {
        if let Some((ref mut next_upstream_seq, ref mut last_upstream_discrete_seq)) = remap {
            let s = alloc_upstream_seq_from(next_upstream_seq);
            **last_upstream_discrete_seq = s;
            s
        } else {
            let s = next_seq;
            next_seq = 0;
            s
        }
    };
    rel_keys.for_each_set(|k| {
        let emitted_seq = take_seq();
        if let Some((ref mut key_seqs, _)) = record_exited_seqs
            && emitted_seq != 0
        {
            key_seqs[usize::from(k)] = emitted_seq;
        }
        let mut up = InputEvent::new(emitted_seq, rx_us, InputKind::KeyUp, u16::from(k), 0, 0);
        up.flags = flags;
        up.epoch = epoch;
        let wire = encode_piin_stack(&up);
        let _ = sink.send_upstream_vo(&wire);
    });
    for b in 0..16u8 {
        if (rel_btns & (1u16 << b)) != 0 {
            let emitted_seq = take_seq();
            if let Some((_, ref mut btn_seqs)) = record_exited_seqs
                && emitted_seq != 0
            {
                btn_seqs[usize::from(b)] = emitted_seq;
            }
            let mut up = InputEvent::new(
                emitted_seq,
                rx_us,
                InputKind::MouseButton,
                u16::from(b),
                0,
                0,
            );
            up.flags = flags;
            up.epoch = epoch;
            let wire = encode_piin_stack(&up);
            let _ = sink.send_upstream_vo(&wire);
        }
    }
}

fn emit_targeted_gesture_cancels(
    sink: &dyn PortalUpstreamSink,
    had_active_pinch: bool,
    had_active_swipe: Option<u8>,
    rx_us: u64,
    next_upstream_seq: &mut u64,
) {
    if had_active_pinch {
        let seq = alloc_upstream_seq_from(next_upstream_seq);
        let ev = InputEvent::gesture_pinch(
            seq,
            rx_us,
            plugged_in_protocol::ScrollPhase::Cancelled,
            0,
            0,
        );
        let wire = encode_piin_stack(&ev);
        let _ = sink.send_upstream_vo(&wire);
    }
    if let Some(fingers) = had_active_swipe {
        let seq = alloc_upstream_seq_from(next_upstream_seq);
        let ev = InputEvent::gesture_swipe(
            seq,
            rx_us,
            plugged_in_protocol::ScrollPhase::Cancelled,
            fingers,
            0,
            0,
        );
        let wire = encode_piin_stack(&ev);
        let _ = sink.send_upstream_vo(&wire);
    }
}

#[inline]
fn encode_piin_stack(ev: &InputEvent) -> [u8; 4 + INPUT_EVENT_WIRE_LEN] {
    let mut wire = [0u8; 4 + INPUT_EVENT_WIRE_LEN];
    wire[0..4].copy_from_slice(&crate::pinned::MAGIC_PIIN);
    let mut body = [0u8; INPUT_EVENT_WIRE_LEN];
    ev.encode(&mut body);
    wire[4..].copy_from_slice(&body);
    wire
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_media::{HevcParamSets, VideoCodec};
    use plugged_in_protocol::{TextCommitData, encode_portal_keyframe_request};
    use plugged_in_transport::{NetProfile, SimSession};

    fn sample_frame(frame_id: u32, is_keyframe: bool, payload_len: usize) -> EncodedFrame {
        let mut hvcc_payload = Vec::with_capacity(payload_len);
        for i in 0..payload_len {
            hvcc_payload.push(((frame_id as usize).wrapping_add(i) & 0xFF) as u8);
        }
        EncodedFrame {
            frame_id,
            capture_seq: u64::from(frame_id),
            capture_ts_us: 1_000 * u64::from(frame_id),
            source_pts_us: 1_000 * u64::from(frame_id),
            encode_done_us: 1_000 * u64::from(frame_id) + 500,
            last_injected_input_seq: 0,
            send_ts_us: 1_000 * u64::from(frame_id) + 700,
            first_slice_rx_us: 0,
            fec_recovered: false,
            width: 1280,
            height: 720,
            codec: VideoCodec::Hevc,
            is_keyframe,
            param_sets: is_keyframe.then(|| HevcParamSets {
                vps: vec![0x40, 0x01, 0x0C],
                sps: vec![0x42, 0x01, 0x01],
                pps: vec![0x44, 0x01, 0xC1],
            }),
            hvcc_payload,
        }
    }

    fn portal_rect(stream_id: u8, visible: bool, generation: u32) -> PortalRect {
        PortalRect {
            stream_id,
            norm_x: 0.25,
            norm_y: 0.25,
            norm_w: 0.5,
            norm_h: 0.5,
            z_order: 10,
            visible,
            generation,
        }
    }

    #[derive(Default)]
    struct MockVoSink {
        sent: Mutex<Vec<Bytes>>,
    }

    impl MockVoSink {
        fn drain(&self) -> Vec<Bytes> {
            std::mem::take(&mut *self.sent.lock().unwrap())
        }
    }

    impl PortalUpstreamSink for MockVoSink {
        fn send_upstream_vo(&self, dgram: &[u8]) -> Result<(), String> {
            self.sent
                .lock()
                .unwrap()
                .push(Bytes::copy_from_slice(dgram));
            Ok(())
        }
    }

    #[test]
    fn wire_helpers_wrap_unwrap_and_validate_bounds() {
        let pivd = [b'P', b'I', b'V', b'D', 1, 2, 3, 4, 5];
        let wrapped = wrap_portal_video_slice(3, &pivd).expect("valid wrap");
        assert_eq!(&wrapped[0..4], &MAGIC_PVID);
        assert_eq!(wrapped[4], 3);
        assert_eq!(&wrapped[5..], &pivd);

        let (id, inner) = unwrap_portal_video_slice(&wrapped).expect("valid unwrap");
        assert_eq!(id, 3);
        assert_eq!(inner.as_ref(), &pivd);

        // Invalid stream IDs and malformed prefixes rejected.
        assert!(wrap_portal_video_slice(0, &pivd).is_none());
        assert!(wrap_portal_video_slice(16, &pivd).is_none());
        assert!(wrap_portal_video_slice(1, b"NOPE12345").is_none());
        assert!(unwrap_portal_video_slice(&wrapped[..9]).is_none());
        let mut bad_magic = wrapped.to_vec();
        bad_magic[0] = b'X';
        assert!(unwrap_portal_video_slice(&bad_magic).is_none());
        let mut bad_id = wrapped.to_vec();
        bad_id[4] = 0;
        assert!(unwrap_portal_video_slice(&bad_id).is_none());
        let mut bad_inner = wrapped.to_vec();
        bad_inner[5] = b'Z';
        assert!(unwrap_portal_video_slice(&bad_inner).is_none());

        // PortalRect datagram round-trip and invalid rejection.
        let rect = portal_rect(7, true, 4);
        let dgram = encode_portal_rect_datagram(&rect).expect("encode rect");
        assert_eq!(&dgram[0..4], &MAGIC_PRCT);
        assert_eq!(decode_portal_rect_datagram(&dgram), Some(rect));
        assert!(decode_portal_rect_datagram(&dgram[..4]).is_none());
        assert!(encode_portal_rect_datagram(&portal_rect(0, true, 1)).is_none());
    }

    #[tokio::test]
    async fn portal_frame_tap_preserves_keyframe_and_triggers_upstream_idr() {
        let hook_hits = Arc::new(AtomicU64::new(0));
        let hook_hits_clone = Arc::clone(&hook_hits);
        let tap = Arc::new(PortalFrameTap::new().with_keyframe_hook(move || {
            hook_hits_clone.fetch_add(1, Ordering::Relaxed);
        }));

        let idr1 = sample_frame(1, true, 128);
        let p2 = sample_frame(2, false, 64);
        let p3 = sample_frame(3, false, 64);
        let idr4 = sample_frame(4, true, 128);

        tap.tap_frame(&idr1);
        tap.tap_frame(&p2);

        // Unread keyframe MUST survive P-frame arrival and request upstream IDR once.
        let got1 = tap.try_take().expect("idr preserved");
        assert_eq!(got1.frame_id, 1);
        assert!(got1.is_keyframe);
        assert_eq!(got1.hvcc_payload, idr1.hvcc_payload);
        assert_eq!(tap.overwritten_frames(), 1);
        assert_eq!(tap.dropped_for_keyframe(), 1);
        assert_eq!(tap.upstream_keyframe_requests(), 1);
        assert_eq!(hook_hits.load(Ordering::Relaxed), 1);
        assert!(tap.take_upstream_keyframe_request());

        // Subsequent P-frame while awaiting recovery IDR stays suppressed.
        tap.tap_frame(&p3);
        assert!(tap.try_take().is_none());
        assert_eq!(tap.dropped_for_keyframe(), 2);

        // New IDR clears latch and delivers asynchronously via recv_next.
        let tap_producer = Arc::clone(&tap);
        let sender = tokio::spawn(async move {
            tokio::task::yield_now().await;
            tap_producer.tap_frame(&idr4);
            tap_producer.close();
        });
        let got4 = tap.recv_next().await.expect("idr4 delivered");
        assert_eq!(got4.frame_id, 4);
        assert!(got4.is_keyframe);
        assert!(tap.recv_next().await.is_none());
        sender.await.unwrap();
        assert_eq!(tap.forwarded_frames(), 2);
    }

    #[test]
    fn portal_frame_tap_retries_keyframe_request_while_awaiting_idr() {
        let hook_hits = Arc::new(AtomicU64::new(0));
        let hook_hits_clone = Arc::clone(&hook_hits);
        let tap = PortalFrameTap::new().with_keyframe_hook(move || {
            hook_hits_clone.fetch_add(1, Ordering::Relaxed);
        });
        let idr1 = sample_frame(1, true, 64);
        let p2 = sample_frame(2, false, 32);
        let idr3 = sample_frame(3, true, 64);

        let t0 = std::time::Instant::now();
        tap.tap_frame(&idr1);
        tap.tap_frame(&p2);
        assert!(tap.take_upstream_keyframe_request_at(t0));
        assert_eq!(hook_hits.load(Ordering::Relaxed), 1);

        // Before cadence elapses, no retry is emitted (even if first request was lost).
        assert!(!tap.take_upstream_keyframe_request_at(t0 + std::time::Duration::from_millis(100)));
        assert_eq!(hook_hits.load(Ordering::Relaxed), 1);

        // After cadence elapses while still awaiting_keyframe, retry MUST fire deterministically.
        assert!(tap.take_upstream_keyframe_request_at(
            t0 + PORTAL_TAP_KEYFRAME_RETRY_INTERVAL + std::time::Duration::from_millis(10)
        ));
        assert_eq!(hook_hits.load(Ordering::Relaxed), 2);

        // Arrival of recovery IDR clears awaiting_keyframe so no further retries fire.
        tap.tap_frame(&idr3);
        assert!(
            !tap.take_upstream_keyframe_request_at(t0 + PORTAL_TAP_KEYFRAME_RETRY_INTERVAL * 4)
        );
        assert_eq!(hook_hits.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn portal_bridge_sink_replacement_releases_old_and_rejects_stale_text_ack() {
        let sink_a = Arc::new(MockVoSink::default());
        let sink_b = Arc::new(MockVoSink::default());
        let (ack_tx_a, ack_rx_a) = tokio::sync::mpsc::unbounded_channel();
        let (ack_tx_b, ack_rx_b) = tokio::sync::mpsc::unbounded_channel();

        let mut bridge = PortalDirectInputBridge::new();
        assert!(bridge.register_stream(
            1,
            Arc::clone(&sink_a) as Arc<dyn PortalUpstreamSink>,
            None,
        ));
        let inc_a = bridge.stream_incarnation(1);
        assert_ne!(inc_a, 0);
        assert!(bridge.attach_text_ack_rx(1, ack_rx_a));
        assert!(bridge.upsert_rect(portal_rect(1, true, 1)));

        // Focus portal 1, hold key on incarnation A, record text commit owned by incarnation A.
        let _ = bridge.route_and_forward_input(
            InputEvent::new(1, 10, InputKind::MouseAbs, 0, 32_768, 32_768),
            10,
        );
        let _ = bridge
            .route_and_forward_input(InputEvent::new(2, 20, InputKind::KeyDown, 0x04, 1, 0), 20);
        bridge.record_text_owner(10, InputTarget::Portal(1));
        let _ = sink_a.drain();

        // Replace stream 1 with incarnation B -> unnegotiated incarnation A receives targeted
        // KeyUp(0x04) (never a blind ReleaseAll that could wipe a newer key on a reused live
        // legacy sink), and its old ack_rx_a is dropped/retired.
        assert!(bridge.register_stream(
            1,
            Arc::clone(&sink_b) as Arc<dyn PortalUpstreamSink>,
            None,
        ));
        let inc_b = bridge.stream_incarnation(1);
        assert!(inc_b > inc_a);
        let rel_pkts = sink_a.drain();
        assert_eq!(
            rel_pkts.len(),
            1,
            "unnegotiated old sink must receive targeted KeyUp"
        );
        let rel_ev = InputEvent::decode(&rel_pkts[0][4..]).unwrap();
        assert_eq!(rel_ev.kind, InputKind::KeyUp);
        assert_eq!(rel_ev.code, 0x04);
        assert_ne!(
            rel_ev.flags & plugged_in_protocol::INPUT_FLAG_FOCUS_EXIT_FENCE,
            0
        );
        assert!(
            ack_tx_a
                .send(TextCommitAckData {
                    seq: 11,
                    accepted: true,
                })
                .is_err(),
            "old incarnation text_ack_rx must be dropped on replacement"
        );

        // Attach ack_rx_b on incarnation B; commit 11 owned by B is accepted, whereas commit 10
        // (owned by old incarnation A) MUST be rejected even if echoed on ack_rx_b.
        assert!(bridge.attach_text_ack_rx(1, ack_rx_b));
        bridge.record_text_owner(11, InputTarget::Portal(1));
        ack_tx_b
            .send(TextCommitAckData {
                seq: 10,
                accepted: true,
            })
            .unwrap();
        ack_tx_b
            .send(TextCommitAckData {
                seq: 11,
                accepted: true,
            })
            .unwrap();
        let mut confirmed = Vec::new();
        bridge.drain_confirmed_text_acks(|ack| confirmed.push(ack));
        assert_eq!(
            confirmed,
            vec![TextCommitAckData {
                seq: 11,
                accepted: true,
            }]
        );
    }

    #[test]
    fn portal_direct_input_bridge_routes_releases_and_handles_pkfr() {
        let sink = Arc::new(MockVoSink::default());
        let tap = Arc::new(PortalFrameTap::new());
        let mut bridge = PortalDirectInputBridge::new();
        assert!(bridge.register_stream(
            2,
            Arc::clone(&sink) as Arc<dyn PortalUpstreamSink>,
            Some(Arc::clone(&tap))
        ));
        assert!(bridge.upsert_rect(portal_rect(2, true, 1)));

        // Move into portal from PrimaryHost -> releases primary host, sends remapped MouseAbs.
        let enter = InputEvent::new(1, 100, InputKind::MouseAbs, 0, 32_768, 32_768);
        assert_eq!(
            bridge.route_and_forward_input(enter, 100),
            PortalDispatchOutcome::ForwardedToPortal {
                stream_id: 2,
                release_primary_host: true,
                new_epoch: 1,
            }
        );
        let pkts = sink.drain();
        assert_eq!(pkts.len(), 1);
        let ev = InputEvent::decode(&pkts[0][4..]).unwrap();
        assert_eq!(ev.kind, InputKind::MouseAbs);
        assert!((ev.val_a - 32_768).abs() <= 1);
        assert!((ev.val_b - 32_768).abs() <= 1);

        // PITX routes directly to portal 2 while focused.
        let pitx = crate::encode_pitx_datagram(&TextCommitData {
            seq: 1,
            text: "hi café".into(),
        })
        .unwrap();
        assert_eq!(bridge.route_text_commit(&pitx), Some(2));
        let pitx_pkts = sink.drain();
        assert_eq!(pitx_pkts.len(), 1);
        assert_eq!(pitx_pkts[0], pitx);

        // Hold 'A' inside portal 2, then hide portal -> unnegotiated sink receives targeted KeyUp.
        let _ = bridge
            .route_and_forward_input(InputEvent::new(2, 150, InputKind::KeyDown, 0x04, 1, 0), 150);
        let _ = sink.drain();
        assert!(bridge.upsert_rect(portal_rect(2, false, 2)));
        let rel_pkts = sink.drain();
        assert_eq!(rel_pkts.len(), 1);
        let rel_ev = InputEvent::decode(&rel_pkts[0][4..]).unwrap();
        assert_eq!(rel_ev.kind, InputKind::KeyUp);
        assert_eq!(rel_ev.code, 0x04);
        assert!(rel_ev.seq > 2);

        // PKFR triggers tap's upstream keyframe request.
        let pkfr = encode_portal_keyframe_request(2, 9);
        assert!(bridge.handle_portal_control_datagram(&pkfr));
        assert_eq!(tap.upstream_keyframe_requests(), 1);
        assert!(tap.take_upstream_keyframe_request());
        assert!(!bridge.handle_portal_control_datagram(&encode_portal_keyframe_request(9, 1)));
    }

    #[tokio::test]
    async fn forward_encoded_frame_respects_mtu_minus_prefix() {
        let (tx, rx) = SimSession::pair(NetProfile::TAILSCALE_DIRECT, 7);
        let frame = sample_frame(42, true, 6_000);
        let sent = forward_encoded_frame(5, &frame, &tx, 8)
            .await
            .expect("forward slices");
        assert!(sent > 1);
        let mtu = tx.max_datagram_size().unwrap();
        for _ in 0..sent {
            let dgram = rx.recv_raw_datagram().await.expect("recv slice");
            assert!(dgram.len() <= mtu);
            let (sid, inner) = unwrap_portal_video_slice(&dgram).expect("valid PVID");
            assert_eq!(sid, 5);
            assert!(inner.starts_with(&VIDEO_SLICE_MAGIC));
        }
    }

    #[tokio::test]
    async fn recv_confirmed_text_ack_resolves_none_when_final_sender_drops() {
        let sink = Arc::new(MockVoSink::default());
        let (ack_tx, ack_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut bridge = PortalDirectInputBridge::new();
        assert!(bridge.register_stream(1, Arc::clone(&sink) as Arc<dyn PortalUpstreamSink>, None,));
        assert!(bridge.attach_text_ack_rx(1, ack_rx));
        assert!(bridge.has_text_ack_rx());

        drop(ack_tx);
        let res = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            bridge.recv_confirmed_text_ack(),
        )
        .await
        .expect("recv_confirmed_text_ack must not hang when final sender drops");
        assert_eq!(res, None);
        assert!(!bridge.has_text_ack_rx());
    }

    #[test]
    fn prsp_and_prsa_roundtrip_and_reject_invalid_frames() {
        let suspend = encode_portal_relay_suspend(true, 42);
        assert_eq!(suspend.len(), PRSP_DATAGRAM_LEN);
        assert_eq!(decode_portal_relay_suspend(&suspend), Some((true, 42)));
        assert_eq!(decode_portal_relay_suspend_ack(&suspend), None);

        let ack = encode_portal_relay_suspend_ack(false, 43);
        assert_eq!(decode_portal_relay_suspend_ack(&ack), Some((false, 43)));
        assert_eq!(decode_portal_relay_suspend(&ack), None);

        // Reject unsequenced 5-byte legacy payload, seq == 0, high-bit aliasing seqs, and flags > 1.
        assert_eq!(decode_portal_relay_suspend(b"PRSP\x01"), None);
        assert_eq!(
            decode_portal_relay_suspend(&encode_prsp_tagged(MAGIC_PRSP, true, 0)),
            None
        );
        assert_eq!(
            decode_portal_relay_suspend(&encode_portal_relay_suspend(true, PRSP_MAX_SEQ)),
            Some((true, PRSP_MAX_SEQ))
        );
        assert_eq!(
            decode_portal_relay_suspend_ack(&encode_portal_relay_suspend_ack(false, PRSP_MAX_SEQ)),
            Some((false, PRSP_MAX_SEQ))
        );
        for bad_seq in [PRSP_MAX_SEQ + 1, (1u64 << 63) | 1, u64::MAX] {
            assert_eq!(
                decode_portal_relay_suspend(&encode_prsp_tagged(MAGIC_PRSP, true, bad_seq)),
                None,
                "PRSP decoder must reject out-of-range seq {bad_seq:#x}"
            );
            assert_eq!(
                decode_portal_relay_suspend_ack(&encode_prsp_tagged(MAGIC_PRSA, true, bad_seq)),
                None,
                "PRSA decoder must reject out-of-range seq {bad_seq:#x}"
            );
        }
        let mut bad_flag = suspend;
        bad_flag[4] = 2;
        assert_eq!(decode_portal_relay_suspend(&bad_flag), None);
        assert_eq!(
            decode_portal_relay_suspend_ack(&encode_prsp_tagged(MAGIC_PRSA, false, 0)),
            None
        );
        let mut bad_ack_flag = ack;
        bad_ack_flag[4] = 9;
        assert_eq!(decode_portal_relay_suspend_ack(&bad_ack_flag), None);
    }
}
