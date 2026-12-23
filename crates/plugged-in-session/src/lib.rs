//! UI-agnostic live screen-sharing and input-over-video session engine for `plugged-in`.
//!
//! Keeps all QUIC Control+Media pairing, hardware capture/encode/decode orchestration,
//! `LiveVideoAbr` (`VirtualAbrV4`), `PICR` 120 Hz hardware cursor streaming, `VACK`/`RDY0`
//! feedback, and host-side `InputInjector` + `ReceiverKeyState::release_all()` strictly inside
//! the core library — with `#![forbid(unsafe_code)]` and zero UI/GPU framework dependencies.
//!
//! Both standalone `plugged-in-desktop` and embedded `somewhere-desktop` (or any Swift/Kotlin/CLI
//! frontend) implement [`ScreenShareHost`] to present decoded [`VideoFrame`]s and fold status.
#![forbid(unsafe_code)]

#[cfg(target_os = "android")]
pub mod android_audio_playback;
#[cfg(target_os = "android")]
pub mod android_mic_capture;
pub mod audio;
pub mod binding;
pub mod camera;
pub mod host_media_log;
#[cfg(target_os = "ios")]
pub mod ios_audio_playback;
#[cfg(target_os = "ios")]
pub mod ios_mic_capture;
pub mod leg_pair;
#[cfg(target_os = "linux")]
pub mod linux_audio;
#[cfg(target_os = "linux")]
pub mod linux_audio_playback;
#[cfg(target_os = "linux")]
pub mod linux_cam;
#[cfg(target_os = "linux")]
pub mod linux_mic;
#[cfg(target_os = "macos")]
pub mod mac_audio;
#[cfg(target_os = "macos")]
pub mod mac_audio_capture;
#[cfg(target_os = "macos")]
pub mod mac_cam;
#[cfg(target_os = "macos")]
pub mod mac_mic;
#[cfg(target_os = "macos")]
pub mod mac_mic_capture;
pub mod pifs_service;
pub mod recovery;
mod session_recovery;
pub use session_recovery::*;
pub mod relay_clamp;
pub mod stress;
pub mod telemetry;
pub mod three_tier;

mod capture_loop;
mod config;
mod directory;
mod host_streamer;
mod media_send;
mod pairing;
mod pinned;
mod runtime;
mod telemetry_hub;
mod viewer;
mod viewer_decode;

// Linux VA-API returns the coded samples. Untagged HEVC defaults to video range,
// including the output of vah265enc. GStreamer caps can explicitly override it.
// VideoToolbox instead outputs the range requested by its pixel buffer format.
const HEVC_DECODE_FALLBACK: plugged_in_media::ColorMatrix = if cfg!(target_os = "linux") {
    plugged_in_media::ColorMatrix::Bt709Video
} else {
    plugged_in_media::ColorMatrix::Bt709Full
};

pub use binding::{
    BindLegRole, SingleUseBindSlot, generate_session_binding_token, send_bind_proof,
    verify_incoming_bind,
};
pub use config::{
    CursorUpdate, FramePresentation, HostSourceMode, ScreenShareHandle, ScreenShareHost,
    SessionCommand, SessionConfig, SessionLinkStatus, SessionStats, SessionTransportKind,
};
pub use directory::{
    PeerDirectory, PeerDirectoryEntry, StaticPeerDirectory, TailscalePeerDirectory,
};
pub use leg_pair::{LegPair, LegSession, LegTransport};
pub use pifs_service::{
    ActiveLazyMountGuard, ActiveLazyMountSummary, ClientPifsConfig, ClientPifsResult,
    HostPifsConfig, HostPifsManager, HostPifsManagerConfig, IncomingPifsEvent, IncomingPifsOutcome,
    LazyMountState, LazyOfferClosure, LazyOfferHandle, PIFS_DEFAULT_BURST_BYTES,
    PIFS_DEFAULT_MAX_BYTES_PER_SEC, PIFS_DEFAULT_MAX_QUOTA_BYTES, PIFS_DEFAULT_MOUNT_ACK_TIMEOUT,
    PIFS_DEFAULT_OFFER_TIMEOUT, PIFS_DEFAULT_PACED_CHUNK_BYTES, PIFS_DEFAULT_PROGRESS_INTERVAL,
    PIFS_DEFAULT_RPC_TIMEOUT, PIFS_MAX_ACTIVE_LAZY_MOUNTS, PIFS_MAX_CONCURRENT_TRANSFERS,
    PIFS_MAX_RECURSION_DEPTH, PifsDirection, PifsError, PifsOfferCatalog, PifsPacingConfig,
    PifsPolicy, PifsReceiverConfig, PifsReceiverManager, PifsReceiverManagerConfig,
    PifsRemoteLazyFs, PifsTransferProgress, PinnedHostPifsSender, StagedFile, StagedFileDrop,
    ViewerFileDropOutcome, ViewerFileDropRequest, handle_incoming_pifs_channel,
    handle_incoming_pifs_channel_with_timeout, next_pifs_transfer_id, receive_file_offer_eager,
    run_host_pifs_acceptor, run_viewer_pifs_acceptor, send_file_offer, send_file_offer_eager,
    send_file_offer_on_channel, send_file_offer_with_config, serve_lazy_catalog,
    top_level_staged_paths,
};
pub use pinned::{
    PINNED_BULK_WORKLOAD_MIME, PINNED_BULK_WORKLOAD_OFFER_ID, PINNED_VIEWER_DIAL_DEADLINE,
    PinnedBulkWorkloadConfig, PinnedHostConfig, PinnedHostStats, PinnedViewerBulkStats,
    PinnedViewerConfig, PinnedViewerHandle, PinnedViewerTransport, PrestartedMonitorCapture,
    ViewerEndpointAdvertisement, VtDataRateLimitsMode, accept_pinned_leg, dial_pinned_leg,
    dial_pinned_leg_with_scope_ids, expected_bulk_workload_sha256_hex, fill_bulk_workload_chunk,
    run_desktop_host, run_desktop_host_with_camera, run_desktop_host_with_mic,
    run_pinned_host_streamer, run_pinned_host_streamer_prestarted, run_pinned_host_with_audio,
    run_pinned_host_with_camera, run_pinned_host_with_media, spawn_pinned_viewer,
    spawn_pinned_viewer_audio_unavailable, spawn_pinned_viewer_with_audio,
    spawn_pinned_viewer_with_camera, spawn_pinned_viewer_with_media,
};
pub use plugged_in_media::{
    AvcLevel, ClampedVideoMode, CodecLevel, CodecLevelLimits, CodecStandard, HevcLevel,
    PixelFormat, ReceiverVideoCapability, VideoFrame, VideoModeRequest,
    clamp_negotiated_video_mode,
};
pub use plugged_in_media::{
    prewarm_platform_decoder_async, prewarm_platform_encoder_async, probe_platform_p010_support,
};
pub use plugged_in_platform::{
    HostCursorSampler, MockCursorSampler, UnsupportedCursorSampler, native_cursor_sampler,
};
pub use plugged_in_protocol::{
    CURSOR_SCALE_1X_Q8, CURSOR_SCALE_2X_Q8, CapturedDisplayGeometry, CursorOwner,
    CursorOwnershipDecision, CursorShape, HostCursorSample, cursor_overlay_top_left_px,
    map_cursor_to_display, resolve_cursor_ownership,
};
pub use plugged_in_transport::{BulkPressureFeed, BulkYieldMode, BulkYieldPolicy};
#[cfg(feature = "iroh-wan")]
pub use plugged_in_transport_iroh as iroh_wan;
pub use relay_clamp::{RELAYED_MAX_KBPS, RelayClampGovernor};
pub use stress::{
    FlightBundleInput, NetemFaultConfig, SessionFlightRecorder, StressController, StressError,
    StressSnapshot, StressStage, WaterfallRecorder, WaterfallSnapshot,
    export_flight_recorder_bundle_json,
};
pub use telemetry_hub::TelemetryHub;
#[cfg(feature = "iroh-wan")]
pub use three_tier::{
    IrohTierDial, QuinnTierDial, ThreeTierDial, accept_iroh_tier, accept_quinn_tier,
    accept_three_tier, dial_three_tier,
};
pub use three_tier::{ThreeTierSchedule, three_tier_schedule};

/// Shared handle to an active Tier 3 `iroh` dual rig (`PinnedHostConfig::iroh_rig`).
#[cfg(feature = "iroh-wan")]
pub type IrohRigHandle = std::sync::Arc<plugged_in_transport_iroh::IrohDualRig>;
/// Uninhabited without `iroh-wan`: `Option<IrohRigHandle>` is always `None`.
#[cfg(not(feature = "iroh-wan"))]
pub type IrohRigHandle = std::convert::Infallible;
pub use recovery::{
    DEFAULT_FIRST_PICTURE_MAX_RETRIES, DEFAULT_FIRST_PICTURE_RETRY_CADENCE_US,
    FirstPictureAckResult, FirstPictureAction, FirstPictureRecovery, FirstPictureRecoveryConfig,
    FirstPictureState, GateAckOutcome, GatePollAction, GenerationFencedAbrGate,
    MAX_FIRST_PICTURE_RETRY_CADENCE_US, next_stream_generation, wire_stream_gen,
};

#[doc(hidden)]
pub mod hillclimb_support {
    pub use crate::media_send::{
        DEFERRED_PARITY_IDLE_FLUSH, DEFERRED_PARITY_SECOND_FLUSH, DeferredFlushReport,
        DeferredParityQueue, DeferredStage, FlushStats, FrameSendError, SLICE_RETX_MAX_BYTES,
        SLICE_RETX_MAX_FRAMES, SLICE_RETX_MAX_RESPONSES_PER_FRAME, SLICE_RETX_MAX_RTT_US,
        SLICE_RETX_MAX_SLICES_PER_REQUEST, SliceRetxCache, SlicedSendReport, TX_PACING_QUANTUM_US,
        compute_slice_config, compute_tx_pacing_plan, flush_deferred_parity,
    };

    #[allow(clippy::too_many_arguments)]
    pub async fn send_scheduled<S: plugged_in_transport::TransportSession>(
        session: &S,
        frame: &plugged_in_media::EncodedFrame,
        max_dgram: usize,
        fec_group_size: usize,
        include_ext_meta: bool,
        strided_fec: bool,
        target_bitrate_kbps: Option<u32>,
    ) -> Result<SlicedSendReport, FrameSendError> {
        crate::media_send::send_scheduled(
            session,
            frame,
            max_dgram,
            fec_group_size,
            include_ext_meta,
            strided_fec,
            target_bitrate_kbps,
            None,
        )
        .await
    }
}

use std::net::SocketAddr;

use bytes::Bytes;
use plugged_in_protocol::{ControlMessage, VideoAckData};

pub(crate) const MAGIC_CLKP: [u8; 4] = *b"CLKP";
pub(crate) const MAGIC_CLKR: [u8; 4] = *b"CLKR";
pub(crate) const MAGIC_SYNC: [u8; 4] = *b"SYNC";
pub(crate) const MAGIC_RDY0: [u8; 4] = *b"RDY0";
pub(crate) const MAGIC_VACK: [u8; 4] = *b"VACK";
/// Tagged `ControlMessage::VideoStreamConfig` datagram announcing active `stream_gen` and
/// clamped `(width, height, fps)` from host to viewer so viewer `VACK` feedback stays fenced to
/// the exact current stream generation.
pub(crate) const MAGIC_VCFG: [u8; 4] = *b"VCFG";
/// Explicit display/monitor geometry datagram (`VO`, host -> viewer).
pub(crate) const MAGIC_VGEO: [u8; 4] = *b"VGEO";
/// Reliable UTF-8 text-commit chunk datagram (`VO`, viewer -> host).
pub(crate) const MAGIC_PITX: [u8; 4] = *b"PITX";
/// Acknowledgement for a `PITX` text-commit chunk (`VO`, host -> viewer).
pub(crate) const MAGIC_PTXA: [u8; 4] = *b"PTXA";
/// Host input capability advertisement datagram (`VO`, host -> viewer).
pub(crate) const MAGIC_PTXC: [u8; 4] = *b"PTXC";
/// Tells a viewer its input was just ignored, because another device is in control (`VO`, host
/// -> viewer). Four bytes, no payload. Repeated while it goes on, so losing one is harmless.
pub(crate) const MAGIC_PCTL: [u8; 4] = *b"PCTL";
/// 4-byte capability datagram sent by modern viewers on `ctrl_session` right after connect to
/// opt into `FLAG_HAS_EXT_META` (32-byte extended frame metadata). Legacy viewers never send
/// `EXTM` and continue receiving legacy frames without breakage.
pub(crate) const MAGIC_EXTM: [u8; 4] = *b"EXTM";
/// 4-byte capability datagram sent by modern viewers on `ctrl_session` right after connect to
/// opt into `FLAG_FEC_STRIDED` (modulo-stride XOR FEC). Legacy viewers never send `SFEC` and
/// continue receiving legacy contiguous/interleaved FEC without breakage.
pub const MAGIC_SFEC: [u8; 4] = *b"SFEC";
/// 4-byte capability datagram exchanged by modern viewers and hosts on `VO` (`control_session`)
/// to opt into carrying audio renewals (`PAQ1`) and audio packets/hints (`PAX1`/`PAW1`/`PAE1`/Opus)
/// over the `VO` (`InteractiveVoice` / `AC_VO`) lane instead of `VI`. Legacy peers never send
/// `AUVO` and continue using `VI` seamlessly.
pub const MAGIC_AUVO: [u8; 4] = *b"AUVO";
/// 4-byte capability datagram exchanged by modern viewers and hosts on `VO` alongside
/// `MAGIC_AUVO` to opt into `PIA2` `N-1` piggyback audio redundancy (0 ms added latency).
/// Legacy peers ignore unknown 4-byte datagrams and continue receiving `PIA1`.
pub const MAGIC_ARED: [u8; 4] = *b"ARED";
/// 4-byte capability datagram exchanged by modern viewers and hosts on `VO` to opt into
/// uplink microphone streaming (`UMQ1`/`UMX1`/`UMW1`/`UME1`/`UMM1` + `MIC1`/`MIC2`).
/// Legacy peers ignore unknown 4-byte datagrams and stay uplink-silent.
pub const MAGIC_UMIC: [u8; 4] = *b"UMIC";
/// 4-byte capability datagram exchanged by modern viewers and hosts on `VO` to opt into
/// uplink camera streaming (`UCQ1`/`UCP1`/`UCF1`/`UCM1`/`UCX1`/`UCW1`/`UCE1` + `CVCF`/`CVSL`).
/// Legacy peers ignore unknown 4-byte datagrams and stay uplink-camera-silent.
pub const MAGIC_UCAM: [u8; 4] = *b"UCAM";
/// 4-byte capability datagram sent on `VO` by viewers that cannot produce 5 ms Opus
/// (e.g. Android devices without 5 ms `AMediaCodec` `audio/opus` framing) to negotiate
/// uncompressed 48 kHz mono `Codec::PcmS16Le` uplink streaming before audio flows.
/// Legacy hosts without `UMPC` support ignore it so mismatched Opus `UMQ1` is never sent.
pub const MAGIC_UMPC: [u8; 4] = *b"UMPC";
/// 4-byte capability datagram (`NACK`) and selective slice retransmit request (`SNK1`) for
/// Direct-LAN selective slice NACK recovery on `VO`.
pub use plugged_in_media::{MAGIC_NACK, MAGIC_SNK1, SliceNackRequest};
/// Authorized stress directive datagram (`VO`, viewer -> host): `STRS` + JSON
/// [`plugged_in_protocol::StressDirective`]. Applied only with the host-side
/// `diagnostics_stress` / owner permission.
pub const MAGIC_STRS: [u8; 4] = *b"STRS";
/// Live quality preset control datagram (`VO`, viewer -> host):
/// `QPRT(4) + seq(u64 BE) + preset(u8)` (13 bytes). Never overrides ABR congestion cuts or relay caps.
pub const MAGIC_QPRT: [u8; 4] = *b"QPRT";
/// Redacted 1 Hz viewer runtime telemetry datagram (`VO`, viewer -> host):
/// `RTEL(4) + Postcard(ControlMessage::ViewerRuntimeTelemetry)`.
pub(crate) const MAGIC_RTEL: [u8; 4] = *b"RTEL";
/// Host acknowledgement for a sequenced `QPRT` datagram (`VO`, host -> viewer):
/// `QPRA(4) + seq(u64 BE) + preset(u8)` (13 bytes).
pub const MAGIC_QPRA: [u8; 4] = *b"QPRA";
/// Exact wire byte length of `QPRT` and `QPRA` datagrams.
pub const QUALITY_PRESET_DATAGRAM_LEN: usize = 13;
/// Authoritative viewer -> host key-state snapshot datagram magic (`PIKS`).
pub use plugged_in_protocol::MAGIC_PIKS;
pub(crate) const MAX_HOLD_US: u32 = 10_000_000;

fn parse_quality_preset_byte(byte: u8) -> Option<plugged_in_protocol::QualityPreset> {
    match byte {
        0 => Some(plugged_in_protocol::QualityPreset::Auto),
        1 => Some(plugged_in_protocol::QualityPreset::CrispText),
        2 => Some(plugged_in_protocol::QualityPreset::LowLatencyMotion),
        _ => None,
    }
}

fn encode_tagged_quality_preset(
    magic: [u8; 4],
    seq: u64,
    preset: plugged_in_protocol::QualityPreset,
) -> Bytes {
    let mut out = [0u8; QUALITY_PRESET_DATAGRAM_LEN];
    out[0..4].copy_from_slice(&magic);
    out[4..12].copy_from_slice(&seq.to_be_bytes());
    out[12] = preset as u8;
    Bytes::copy_from_slice(&out)
}

fn decode_tagged_quality_preset(
    magic: [u8; 4],
    dgram: &[u8],
) -> Option<(u64, plugged_in_protocol::QualityPreset)> {
    if dgram.len() != QUALITY_PRESET_DATAGRAM_LEN || dgram[0..4] != magic {
        return None;
    }
    let seq = u64::from_be_bytes(dgram[4..12].try_into().ok()?);
    if seq == 0 {
        return None;
    }
    let preset = parse_quality_preset_byte(dgram[12])?;
    Some((seq, preset))
}

/// Encode a sequenced 13-byte `QPRT` live quality preset datagram.
#[must_use]
pub fn encode_quality_preset_datagram(
    seq: u64,
    preset: plugged_in_protocol::QualityPreset,
) -> Bytes {
    encode_tagged_quality_preset(MAGIC_QPRT, seq, preset)
}

/// Decode a sequenced 13-byte `QPRT` live quality preset datagram (`None` when malformed or `seq == 0`).
#[must_use]
pub fn decode_quality_preset_datagram(
    dgram: &[u8],
) -> Option<(u64, plugged_in_protocol::QualityPreset)> {
    decode_tagged_quality_preset(MAGIC_QPRT, dgram)
}

/// Encode a sequenced 13-byte `QPRA` host acknowledgement datagram.
#[must_use]
pub fn encode_quality_preset_ack_datagram(
    seq: u64,
    preset: plugged_in_protocol::QualityPreset,
) -> Bytes {
    encode_tagged_quality_preset(MAGIC_QPRA, seq, preset)
}

/// Decode a sequenced 13-byte `QPRA` host acknowledgement datagram (`None` when malformed or `seq == 0`).
#[must_use]
pub fn decode_quality_preset_ack_datagram(
    dgram: &[u8],
) -> Option<(u64, plugged_in_protocol::QualityPreset)> {
    decode_tagged_quality_preset(MAGIC_QPRA, dgram)
}

/// Encode an `STRS` stress directive datagram.
#[must_use]
pub fn encode_stress_directive(directive: &plugged_in_protocol::StressDirective) -> Option<Bytes> {
    let payload = serde_json::to_vec(directive).ok()?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&MAGIC_STRS);
    out.extend_from_slice(&payload);
    Some(Bytes::from(out))
}

/// Decode an `STRS` stress directive datagram (`None` when malformed).
#[must_use]
pub fn decode_stress_directive(dgram: &[u8]) -> Option<plugged_in_protocol::StressDirective> {
    if dgram.len() <= 4 || dgram[..4] != MAGIC_STRS || dgram.len() > 512 {
        return None;
    }
    serde_json::from_slice(&dgram[4..]).ok()
}
/// Minimum interval between prompt decoded-frame `VACK` datagrams (12 ms => up to ~60-83 Hz
/// live ABR feedback cadence, with the 50 ms `ack_tick` acting as the idle fallback timer).
pub(crate) const PROMPT_VACK_MIN_INTERVAL_US: u64 = 12_000;
/// Maximum safe QUIC media datagram payload over Tailscale's 1280 B IPv6/WireGuard floor.
pub(crate) const TAILSCALE_SAFE_MAX_DGRAM: usize = 1162;

pub(crate) fn encode_vack_datagram(ack: &VideoAckData) -> Option<Bytes> {
    let payload = ControlMessage::VideoAck(*ack).to_bytes().ok()?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&MAGIC_VACK);
    out.extend_from_slice(&payload);
    Some(Bytes::from(out))
}

pub(crate) fn encode_rtel_datagram(
    rtel: &plugged_in_protocol::ViewerRuntimeTelemetry,
) -> Option<Bytes> {
    let payload = ControlMessage::ViewerRuntimeTelemetry(*rtel)
        .to_bytes()
        .ok()?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&MAGIC_RTEL);
    out.extend_from_slice(&payload);
    Some(Bytes::from(out))
}

pub(crate) fn encode_vcfg_datagram(
    stream_gen: u32,
    width: u32,
    height: u32,
    fps: u32,
    virtual_display: bool,
    cursor_separated: bool,
) -> Option<Bytes> {
    let msg = ControlMessage::VideoStreamConfig {
        stream_gen,
        width: width.min(u32::from(u16::MAX)) as u16,
        height: height.min(u32::from(u16::MAX)) as u16,
        fps: fps.min(u32::from(u16::MAX)) as u16,
        virtual_display,
        cursor_separated,
    };
    let payload = msg.to_bytes().ok()?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&MAGIC_VCFG);
    out.extend_from_slice(&payload);
    Some(Bytes::from(out))
}

pub(crate) fn encode_vgeo_datagram(
    geom: &plugged_in_protocol::DisplayGeometryData,
) -> Option<Bytes> {
    if !geom.is_valid() && !geom.is_clear() {
        return None;
    }
    let payload = ControlMessage::DisplayGeometry(*geom).to_bytes().ok()?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&MAGIC_VGEO);
    out.extend_from_slice(&payload);
    Some(Bytes::from(out))
}

pub(crate) fn encode_pitx_datagram(data: &plugged_in_protocol::TextCommitData) -> Option<Bytes> {
    let payload = ControlMessage::TextCommit(data.clone()).to_bytes().ok()?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&MAGIC_PITX);
    out.extend_from_slice(&payload);
    Some(Bytes::from(out))
}

pub(crate) fn encode_ptxa_datagram(ack: &plugged_in_protocol::TextCommitAckData) -> Option<Bytes> {
    let payload = ControlMessage::TextCommitAck(*ack).to_bytes().ok()?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&MAGIC_PTXA);
    out.extend_from_slice(&payload);
    Some(Bytes::from(out))
}

pub(crate) fn encode_ptxc_datagram(supports_utf8_text: bool) -> Option<Bytes> {
    let msg = ControlMessage::InputCapabilities(plugged_in_protocol::InputCapabilitiesData {
        supports_utf8_text,
    });
    let payload = msg.to_bytes().ok()?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&MAGIC_PTXC);
    out.extend_from_slice(&payload);
    Some(Bytes::from(out))
}

pub(crate) fn ephemeral_bind_for(remote: SocketAddr) -> SocketAddr {
    if remote.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    }
}

const TEARDOWN_RELEASE_MAX_ATTEMPTS: usize = 5;
const TEARDOWN_RELEASE_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(10);

#[inline]
const fn pinned_seq_is_strictly_newer(candidate: u64, baseline: u64) -> bool {
    candidate != 0 && (baseline == 0 || (candidate.wrapping_sub(baseline) as i64) > 0)
}

/// RAII guard guaranteeing `release_all` is unconditionally called (with bounded retries on
/// transient OS failure) on disconnect, error, shutdown, or task cancellation whenever
/// `allow_input == true`.
pub(crate) struct InputInjectorGuard {
    pub(crate) _owned_lease: Option<plugged_in_platform::SeatLease>,
    pub(crate) injector: Box<dyn plugged_in_platform::InputInjector>,
    pub(crate) key_state: plugged_in_protocol::ReceiverKeyState,
}

impl InputInjectorGuard {
    fn release_held(&mut self) -> bool {
        let mut last_err = None;
        for attempt in 0..TEARDOWN_RELEASE_MAX_ATTEMPTS {
            match self.injector.release_all(&mut self.key_state) {
                Ok(())
                    if !self.key_state.has_held_inputs()
                        && !self.key_state.has_dirty_releases() =>
                {
                    return true;
                }
                Ok(()) => {}
                Err(e) => {
                    last_err = Some(e);
                }
            }
            if !self.key_state.has_held_inputs() && !self.key_state.has_dirty_releases() {
                return true;
            }
            if attempt + 1 < TEARDOWN_RELEASE_MAX_ATTEMPTS {
                std::thread::sleep(TEARDOWN_RELEASE_RETRY_DELAY);
            }
        }
        let unresolved_keys = plugged_in_protocol::PressedKeys([
            self.key_state.pressed_keys().0[0] | self.key_state.dirty_release_keys().0[0],
            self.key_state.pressed_keys().0[1] | self.key_state.dirty_release_keys().0[1],
            self.key_state.pressed_keys().0[2] | self.key_state.dirty_release_keys().0[2],
            self.key_state.pressed_keys().0[3] | self.key_state.dirty_release_keys().0[3],
        ])
        .count();
        let unresolved_buttons = (self.key_state.pressed_buttons()
            | self.key_state.dirty_release_buttons())
        .count_ones();
        if unresolved_keys > 0 || unresolved_buttons > 0 {
            eprintln!(
                "[plugged-in-session] WARNING: teardown release_all left {unresolved_keys} unresolved key(s) and {unresolved_buttons} unresolved button(s) after {TEARDOWN_RELEASE_MAX_ATTEMPTS} attempts (last_err={last_err:?})"
            );
        }
        false
    }
}

impl Drop for InputInjectorGuard {
    fn drop(&mut self) {
        self.release_held();
    }
}

/// Inject one synthesized [`plugged_in_protocol::KeyTransition`] (watchdog/dirty-retry/snapshot
/// release) with `seq = 0`.
fn inject_pinned_key_transition(
    injector: &mut dyn plugged_in_platform::InputInjector,
    tr: plugged_in_protocol::KeyTransition,
    now_us: u64,
) -> Result<(), plugged_in_platform::PlatformError> {
    use plugged_in_protocol::{InputEvent, InputKind, KeyTransition};
    let ev = match tr {
        KeyTransition::KeyUp(k) => InputEvent::new(0, now_us, InputKind::KeyUp, u16::from(k), 0, 0),
        KeyTransition::KeyDown(k) => {
            InputEvent::new(0, now_us, InputKind::KeyDown, u16::from(k), 1, 0)
        }
        KeyTransition::ButtonUp(b) => {
            InputEvent::new(0, now_us, InputKind::MouseButton, u16::from(b), 0, 0)
        }
        KeyTransition::ButtonDown(b) => {
            InputEvent::new(0, now_us, InputKind::MouseButton, u16::from(b), 1, 0)
        }
    };
    injector.inject(&ev)
}

/// Record a host-side `InputTrace` (`rx -> inject`) for one received `PIIN` event.
fn record_pinned_host_input_trace(
    tele: &TelemetryHub,
    prod: Option<&mut telemetry::FlightRecorderProducer>,
    ev: &plugged_in_protocol::InputEvent,
    key_code: u16,
    rx_us: u64,
    inject_us: u64,
) {
    let rec = telemetry::FlightRecord::input_trace(
        inject_us,
        telemetry::TraceRole::Host,
        ev.seq,
        crate::telemetry_hub::input_kind_code(ev.kind),
        key_code,
        ev.ts_us,
        0,
        0,
        rx_us,
        inject_us,
    );
    if !prod.is_some_and(|p| p.record(rec)) {
        tele.record_flight(rec);
    }
    tele.emit_record_if_tracing(rec);
}

/// Outcome of processing one incoming `VO` control/input datagram in
/// [`PinnedHostInputProcessor::handle_control_datagram`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinnedControlDatagramOutcome {
    /// Datagram was ignored (malformed, unknown magic, or hard-refused in `ViewOnly` mode).
    Ignored,
    /// `CLKP` clock probe handled and `CLKR` reply transmitted on the control session.
    ClockProbe,
    /// `SYNC` keepalive echoed on the control session.
    Sync,
    /// `RDY0` viewer-ready signal received (caller should request a manual keyframe).
    Ready0,
    /// `VACK` video acknowledgement decoded (caller should apply ABR + IDR throttle).
    VideoAck(VideoAckData),
    /// `RTEL` 1 Hz redacted viewer runtime telemetry snapshot decoded.
    ViewerRuntimeTelemetry(plugged_in_protocol::ViewerRuntimeTelemetry),
    /// `STRS` stress directive decoded (caller should authorize and apply it).
    StressDirective(plugged_in_protocol::StressDirective),
    /// `QPRT` live quality preset decoded (caller should update encoder & refiner policy).
    QualityPreset(plugged_in_protocol::QualityPreset),
    /// `PIKS` authoritative key-state snapshot handled.
    KeyStateSnapshot { accepted: bool, released: u32 },
    /// `PIIN` input event handled (`injected` is `true` iff OS injection committed).
    InputEvent { accepted: bool, injected: bool },
    /// `PITX` reliable UTF-8 text-commit chunk handled (`PTXA` echoed on the control session).
    TextCommit { seq: u64, accepted: bool },
    /// `PTXF` text-commit fence advanced the host deduper through `fence_seq`.
    TextFence(u64),
}

/// Production `VO` control/input datagram processor shared directly between
/// [`run_pinned_host_streamer`]'s `ctrl_task` and GPU-free Tier A regression tests.
///
/// Owns the [`InputInjectorGuard`] (running bounded teardown `release_all` retries on drop),
/// hard-refuses both `PIIN` and `PIKS` in `ViewOnly` mode, keeps `VACK`/`CLKP`/`SYNC`/`RDY0`
/// out of the input deadman, stops refreshing the deadman on pointer motion/scroll once any
/// `PIKS` snapshot has been accepted, and fences delayed older presses against every accepted
/// `PIKS` snapshot (empty or non-empty).
pub struct PinnedHostInputProcessor {
    allow_input: bool,
    input_guard: Option<InputInjectorGuard>,
    input_deduper: DualLegInputDeduper,
    text_deduper: plugged_in_protocol::TextCommitDeduper,
    order: plugged_in_protocol::TransitionOrder,
    last_pointer_kind: Option<plugged_in_protocol::InputKind>,
    saw_piks: bool,
    last_accepted_snapshot: Option<plugged_in_protocol::KeyStateSnapshot>,
    last_preset_seq: u64,
    last_preset: plugged_in_protocol::QualityPreset,
    stats: std::sync::Arc<PinnedHostStats>,
    first_rx: Option<std::sync::Arc<tokio::sync::Notify>>,
    last_injected_input_seq: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    input_wake: Option<std::sync::Arc<(std::sync::Mutex<u64>, std::sync::Condvar)>>,
    telemetry: Option<std::sync::Arc<TelemetryHub>>,
    flight_prod: Option<telemetry::FlightRecorderProducer>,
}

impl PinnedHostInputProcessor {
    /// Construct a standalone production `VO` input processor (for GPU-free Tier A tests and
    /// embedded callers). When `allow_input == false`, any supplied injector is dropped unused.
    #[must_use]
    pub fn new(
        allow_input: bool,
        injector: Option<Box<dyn plugged_in_platform::InputInjector>>,
        stats: std::sync::Arc<PinnedHostStats>,
    ) -> Self {
        let input_guard = if allow_input {
            injector.map(|injector| InputInjectorGuard {
                _owned_lease: None,
                injector,
                key_state: plugged_in_protocol::ReceiverKeyState::default(),
            })
        } else {
            drop(injector);
            None
        };
        Self {
            allow_input,
            input_guard,
            input_deduper: DualLegInputDeduper::new(),
            text_deduper: plugged_in_protocol::TextCommitDeduper::new(),
            order: plugged_in_protocol::TransitionOrder::default(),
            last_pointer_kind: None,
            saw_piks: false,
            last_accepted_snapshot: None,
            last_preset_seq: 0,
            last_preset: plugged_in_protocol::QualityPreset::Auto,
            stats,
            first_rx: None,
            last_injected_input_seq: None,
            input_wake: None,
            telemetry: None,
            flight_prod: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_for_host(
        allow_input: bool,
        input_guard: Option<InputInjectorGuard>,
        stats: std::sync::Arc<PinnedHostStats>,
        first_rx: std::sync::Arc<tokio::sync::Notify>,
        last_injected_input_seq: std::sync::Arc<std::sync::atomic::AtomicU64>,
        input_wake: std::sync::Arc<(std::sync::Mutex<u64>, std::sync::Condvar)>,
        telemetry: Option<std::sync::Arc<TelemetryHub>>,
        flight_prod: Option<telemetry::FlightRecorderProducer>,
    ) -> Self {
        Self {
            allow_input,
            input_guard: if allow_input { input_guard } else { None },
            input_deduper: DualLegInputDeduper::new(),
            text_deduper: plugged_in_protocol::TextCommitDeduper::new(),
            order: plugged_in_protocol::TransitionOrder::default(),
            last_pointer_kind: None,
            saw_piks: false,
            last_accepted_snapshot: None,
            last_preset_seq: 0,
            last_preset: plugged_in_protocol::QualityPreset::Auto,
            stats,
            first_rx: Some(first_rx),
            last_injected_input_seq: Some(last_injected_input_seq),
            input_wake: Some(input_wake),
            telemetry,
            flight_prod,
        }
    }

    pub(crate) fn install_injector_guard(&mut self, guard: Option<InputInjectorGuard>) {
        if self.allow_input {
            self.input_guard = guard;
            self.last_pointer_kind = None;
        }
    }

    /// Inspect current logical receiver key state (`None` in `ViewOnly` or before injector init).
    #[must_use]
    pub fn key_state(&self) -> Option<&plugged_in_protocol::ReceiverKeyState> {
        self.input_guard.as_ref().map(|g| &g.key_state)
    }

    /// Whether at least one valid `PIKS` snapshot has been accepted on this session.
    #[must_use]
    pub const fn saw_piks(&self) -> bool {
        self.saw_piks
    }

    /// Whether this host session accepts and can inject reliable UTF-8 text commits (`PITX`).
    #[must_use]
    pub fn supports_text_commit(&self) -> bool {
        self.allow_input
            && self
                .input_guard
                .as_ref()
                .is_some_and(|g| g.injector.supports_text_commit())
    }

    /// Shared host statistics updated by this processor.
    #[must_use]
    pub fn stats(&self) -> &std::sync::Arc<PinnedHostStats> {
        &self.stats
    }

    /// Total unique sequenced input events accepted by [`DualLegInputDeduper`].
    #[must_use]
    pub const fn accepted_inputs(&self) -> u64 {
        self.input_deduper.accepted()
    }

    /// Total duplicate or out-of-window input events dropped by [`DualLegInputDeduper`].
    #[must_use]
    pub const fn duplicate_inputs(&self) -> u64 {
        self.input_deduper.duplicates()
    }

    /// Run one 100 ms host deadman + dirty-release retry tick at monotonic timestamp `now_us`.
    /// Returns the total number of OS releases confirmed on this tick.
    pub fn tick(&mut self, now_us: u64) -> u32 {
        use std::sync::atomic::Ordering;

        let Some(ref mut guard) = self.input_guard else {
            return 0;
        };
        let injector = guard.injector.as_mut();
        injector.poll_inactivity();
        let mut released = 0u32;
        if guard.key_state.has_dirty_releases() {
            let retry = guard
                .key_state
                .retry_dirty_releases(|tr| inject_pinned_key_transition(injector, tr, now_us));
            released = released.saturating_add(retry.released);
        }
        let (_fired, deadman) = guard.key_state.try_check_deadman(
            now_us,
            crate::pinned::PINNED_DEADMAN_TIMEOUT_US,
            |tr| inject_pinned_key_transition(injector, tr, now_us),
        );
        released = released.saturating_add(deadman.released);
        if released > 0 {
            self.stats
                .injected_events
                .fetch_add(u64::from(released), Ordering::Release);
        }
        released
    }

    fn note_control_rx(&self) {
        self.stats
            .control_packets_rx
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        if let Some(ref notify) = self.first_rx {
            notify.notify_one();
        }
    }

    /// Process one incoming `VO` control/input datagram at monotonic receive timestamp `rx_us`.
    pub fn handle_control_datagram<S: plugged_in_transport::TransportSession>(
        &mut self,
        ctrl_session: &S,
        dgram: &[u8],
        rx_us: u64,
    ) -> PinnedControlDatagramOutcome {
        use plugged_in_protocol::{
            InputEvent, InputKind, KEY_STATE_SNAPSHOT_DATAGRAM_LEN, KeyStateSnapshot,
        };
        use std::sync::atomic::Ordering;

        if dgram.len() >= 12 && dgram[0..4] == MAGIC_CLKP {
            self.note_control_rx();
            let mut reply = [0u8; 20];
            reply[0..4].copy_from_slice(&MAGIC_CLKR);
            reply[4..12].copy_from_slice(&dgram[4..12]);
            reply[12..20].copy_from_slice(&rx_us.to_le_bytes());
            let _ = ctrl_session.send_raw_datagram(Bytes::copy_from_slice(&reply));
            return PinnedControlDatagramOutcome::ClockProbe;
        }
        if dgram.len() >= 4 && dgram[0..4] == MAGIC_SYNC {
            self.note_control_rx();
            let _ = ctrl_session.send_raw_datagram(Bytes::copy_from_slice(&MAGIC_SYNC));
            return PinnedControlDatagramOutcome::Sync;
        }
        if dgram.len() >= 4 && dgram[0..4] == MAGIC_RDY0 {
            self.note_control_rx();
            return PinnedControlDatagramOutcome::Ready0;
        }
        if dgram.len() > 4
            && dgram[0..4] == MAGIC_VACK
            && let Ok(ControlMessage::VideoAck(ack)) = ControlMessage::from_bytes(&dgram[4..])
        {
            self.note_control_rx();
            return PinnedControlDatagramOutcome::VideoAck(ack);
        }
        if dgram.len() > 4
            && dgram[0..4] == MAGIC_RTEL
            && let Ok(ControlMessage::ViewerRuntimeTelemetry(rtel)) =
                ControlMessage::from_bytes(&dgram[4..])
        {
            self.note_control_rx();
            return PinnedControlDatagramOutcome::ViewerRuntimeTelemetry(rtel);
        }
        if dgram.len() > 4 && dgram[0..4] == MAGIC_STRS {
            if let Some(directive) = decode_stress_directive(dgram) {
                return PinnedControlDatagramOutcome::StressDirective(directive);
            }
            return PinnedControlDatagramOutcome::Ignored;
        }
        if dgram.len() == QUALITY_PRESET_DATAGRAM_LEN && dgram[0..4] == MAGIC_QPRT {
            let Some((seq, preset)) = decode_quality_preset_datagram(dgram) else {
                return PinnedControlDatagramOutcome::Ignored;
            };
            self.note_control_rx();
            if seq < self.last_preset_seq {
                // Reject stale out-of-order datagrams so a delayed older selection never reverts
                // a newer preset.
                return PinnedControlDatagramOutcome::Ignored;
            }
            if seq == self.last_preset_seq {
                // Duplicate of the latest applied seq: echo QPRA so lost acks converge cleanly.
                let _ = ctrl_session
                    .send_raw_datagram(encode_quality_preset_ack_datagram(seq, self.last_preset));
                return PinnedControlDatagramOutcome::Ignored;
            }
            self.last_preset_seq = seq;
            self.last_preset = preset;
            self.stats.set_quality_preset(preset);
            let _ = ctrl_session.send_raw_datagram(encode_quality_preset_ack_datagram(seq, preset));
            return PinnedControlDatagramOutcome::QualityPreset(preset);
        }
        if dgram.len() > 4
            && dgram[0..4] == MAGIC_PITX
            && let Ok(ControlMessage::TextCommit(data)) = ControlMessage::from_bytes(&dgram[4..])
        {
            let send_ack = |accepted: bool| {
                if let Some(pkt) = encode_ptxa_datagram(&plugged_in_protocol::TextCommitAckData {
                    seq: data.seq,
                    accepted,
                }) {
                    let _ = ctrl_session.send_raw_datagram(pkt);
                }
            };
            if !self.allow_input {
                send_ack(false);
                return PinnedControlDatagramOutcome::TextCommit {
                    seq: data.seq,
                    accepted: false,
                };
            }
            self.note_control_rx();
            if !data.is_valid() || self.input_guard.is_none() {
                send_ack(false);
                return PinnedControlDatagramOutcome::TextCommit {
                    seq: data.seq,
                    accepted: false,
                };
            }
            let accepted = match self.text_deduper.check(data.seq) {
                plugged_in_protocol::TextCommitDecision::Rejected => false,
                plugged_in_protocol::TextCommitDecision::Duplicate { accepted } => accepted,
                plugged_in_protocol::TextCommitDecision::Accept => {
                    let Some(ref mut guard) = self.input_guard else {
                        send_ack(false);
                        return PinnedControlDatagramOutcome::TextCommit {
                            seq: data.seq,
                            accepted: false,
                        };
                    };
                    if guard.key_state.pressed_keys().count() > 0 {
                        let _ = guard.injector.release_all(&mut guard.key_state);
                    }
                    let accepted = if guard.key_state.pressed_keys().count() > 0 {
                        false
                    } else {
                        matches!(guard.injector.inject_text(&data.text), Ok(true))
                    };
                    self.text_deduper.record_outcome(data.seq, accepted);
                    if accepted {
                        self.stats.injected_events.fetch_add(1, Ordering::Release);
                    }
                    accepted
                }
            };
            send_ack(accepted);
            return PinnedControlDatagramOutcome::TextCommit {
                seq: data.seq,
                accepted,
            };
        }
        if dgram.len() == crate::pinned::PTXF_DATAGRAM_LEN
            && dgram[0..4] == crate::pinned::MAGIC_PTXF
        {
            // Hard refusal: `PTXF` fences on a `ViewOnly` session are never counted or applied.
            if !self.allow_input {
                return PinnedControlDatagramOutcome::Ignored;
            }
            let Some(fence_seq) = crate::pinned::decode_ptxf_datagram(dgram) else {
                return PinnedControlDatagramOutcome::Ignored;
            };
            self.note_control_rx();
            self.text_deduper.advance_fence(fence_seq);
            return PinnedControlDatagramOutcome::TextFence(fence_seq);
        }
        if dgram.len() == KEY_STATE_SNAPSHOT_DATAGRAM_LEN && dgram[0..4] == MAGIC_PIKS {
            // Hard refusal: `PIKS` snapshots on a `ViewOnly` session are never decoded,
            // counted as viewer activity, or applied.
            if !self.allow_input {
                return PinnedControlDatagramOutcome::Ignored;
            }
            let Some(snapshot) = KeyStateSnapshot::decode_datagram(dgram) else {
                return PinnedControlDatagramOutcome::Ignored;
            };
            self.note_control_rx();
            let Some(ref mut guard) = self.input_guard else {
                return PinnedControlDatagramOutcome::KeyStateSnapshot {
                    accepted: false,
                    released: 0,
                };
            };
            let injector = guard.injector.as_mut();
            let Some(res) = guard.key_state.try_apply_snapshot(&snapshot, rx_us, |tr| {
                inject_pinned_key_transition(injector, tr, rx_us)
            }) else {
                return PinnedControlDatagramOutcome::KeyStateSnapshot {
                    accepted: false,
                    released: 0,
                };
            };
            self.saw_piks = true;
            self.last_accepted_snapshot = Some(snapshot);
            if !snapshot.has_held_inputs() {
                self.order.fence_empty_key_snapshot(snapshot.seq);
            } else {
                // Non-empty snapshot: fence every absent key and button at `snapshot.seq` so a
                // delayed press (`seq <= snapshot.seq`) for an absent control cannot sneak in.
                for k in 0..=255u8 {
                    if !snapshot.held_keys.contains(k) {
                        let _ = self.order.accept(&InputEvent::new(
                            snapshot.seq,
                            rx_us,
                            InputKind::KeyUp,
                            u16::from(k),
                            0,
                            0,
                        ));
                    }
                }
                for b in 0..16u8 {
                    if (snapshot.held_buttons & (1u16 << b)) == 0 {
                        let _ = self.order.accept(&InputEvent::new(
                            snapshot.seq,
                            rx_us,
                            InputKind::MouseButton,
                            u16::from(b),
                            0,
                            0,
                        ));
                    }
                }
            }
            if res.released > 0 {
                self.stats
                    .injected_events
                    .fetch_add(u64::from(res.released), Ordering::Release);
            }
            return PinnedControlDatagramOutcome::KeyStateSnapshot {
                accepted: true,
                released: res.released,
            };
        }
        if dgram.len() == crate::pinned::PINNED_FENCED_INPUT_WIRE_LEN
            && dgram[0..4] == crate::pinned::MAGIC_PIFN
        {
            // Hard refusal: `PIFN` frames on a `ViewOnly` session are never decoded,
            // counted as viewer activity, fenced, or injected.
            if !self.allow_input {
                return PinnedControlDatagramOutcome::Ignored;
            }
            let Some((fence_seq, ev)) = crate::pinned::decode_pifn_datagram(dgram) else {
                return PinnedControlDatagramOutcome::Ignored;
            };
            // Atomically advance the text-commit fence BEFORE injecting the disruptive event.
            self.text_deduper.advance_fence(fence_seq);
            return self.handle_input_event(ev, rx_us);
        }
        if dgram.len() == crate::pinned::PINNED_INPUT_WIRE_LEN
            && dgram[0..4] == crate::pinned::MAGIC_PIIN
        {
            // Hard refusal: `PIIN` frames on a `ViewOnly` session are never decoded,
            // counted as viewer activity, or injected.
            if !self.allow_input {
                return PinnedControlDatagramOutcome::Ignored;
            }
            let Some(ev) = InputEvent::decode(&dgram[4..]) else {
                return PinnedControlDatagramOutcome::Ignored;
            };
            return self.handle_input_event(ev, rx_us);
        }
        PinnedControlDatagramOutcome::Ignored
    }

    fn handle_input_event(
        &mut self,
        ev: plugged_in_protocol::InputEvent,
        rx_us: u64,
    ) -> PinnedControlDatagramOutcome {
        use plugged_in_protocol::InputKind;
        use std::sync::atomic::Ordering;

        self.note_control_rx();
        let Some(ref mut guard) = self.input_guard else {
            return PinnedControlDatagramOutcome::InputEvent {
                accepted: false,
                injected: false,
            };
        };
        // Wrapping-safe snapshot fence supplementing `TransitionOrder`: drop any delayed press
        // with `seq <= last_accepted_snapshot.seq` for a key/button absent from that snapshot.
        if ev.seq != 0
            && let Some(snap) = self.last_accepted_snapshot
            && !pinned_seq_is_strictly_newer(ev.seq, snap.seq)
        {
            let fenced = match ev.kind {
                InputKind::KeyDown => {
                    u8::try_from(ev.code).is_ok_and(|k| !snap.held_keys.contains(k))
                }
                InputKind::MouseButton if ev.val_a != 0 => {
                    ev.code < 16 && (snap.held_buttons & (1u16 << ev.code)) == 0
                }
                _ => false,
            };
            if fenced {
                return PinnedControlDatagramOutcome::InputEvent {
                    accepted: false,
                    injected: false,
                };
            }
        }
        // `ReleaseAll` bypasses `DualLegInputDeduper` so emergency/cutover release bursts are
        // never suppressed by a previously seen sequence number, while advancing
        // `TransitionOrder::released_through` to fence older delayed presses.
        if ev.kind == InputKind::ReleaseAll {
            let _ = self.order.accept(&ev);
            if ev.seq > 0 {
                guard.key_state.note_input_seq(ev.seq);
            }
            let ok = guard.injector.release_all(&mut guard.key_state).is_ok();
            if ok {
                guard.key_state.on_keepalive(rx_us);
            }
            if let Some(ref tele) = self.telemetry {
                let inject_us = plugged_in_media::now_monotonic_us();
                // Never clobber `last_injected_input_seq` with `ReleaseAll`.
                record_pinned_host_input_trace(
                    tele,
                    self.flight_prod.as_mut(),
                    &ev,
                    0,
                    rx_us,
                    inject_us,
                );
            }
            return PinnedControlDatagramOutcome::InputEvent {
                accepted: true,
                injected: ok,
            };
        }
        if ev.seq != 0 && !self.input_deduper.accept(ev.seq) {
            self.stats
                .input_duplicates_dropped
                .fetch_add(1, Ordering::Relaxed);
            return PinnedControlDatagramOutcome::InputEvent {
                accepted: false,
                injected: false,
            };
        }
        if !self.order.accept(&ev) {
            return PinnedControlDatagramOutcome::InputEvent {
                accepted: false,
                injected: false,
            };
        }
        let injector = guard.injector.as_mut();
        let injected = match ev.kind {
            InputKind::KeyDown => {
                if let Ok(hid) = u8::try_from(ev.code) {
                    guard.key_state.note_input_seq(ev.seq);
                    matches!(
                        guard
                            .key_state
                            .try_key_down(hid, rx_us, |_| injector.inject(&ev)),
                        Ok(Some(_))
                    )
                } else {
                    false
                }
            }
            InputKind::KeyUp => {
                if let Ok(hid) = u8::try_from(ev.code) {
                    guard.key_state.note_input_seq(ev.seq);
                    matches!(
                        guard
                            .key_state
                            .try_key_up(hid, rx_us, |_| injector.inject(&ev)),
                        Ok(Some(_))
                    )
                } else {
                    false
                }
            }
            InputKind::MouseButton => {
                if ev.code < 16 {
                    guard.key_state.note_input_seq(ev.seq);
                    matches!(
                        guard
                            .key_state
                            .try_button(ev.code as u8, ev.val_a != 0, rx_us, |_| injector
                                .inject(&ev),),
                        Ok(Some(_))
                    )
                } else {
                    false
                }
            }
            InputKind::MouseAccum
            | InputKind::MouseAbs
            | InputKind::ScrollContinuous
            | InputKind::ScrollDiscrete => {
                if matches!(ev.kind, InputKind::MouseAbs | InputKind::MouseAccum) {
                    if self.last_pointer_kind.is_some_and(|prev| prev != ev.kind) {
                        injector.reset_mouse_accumulator();
                    }
                    self.last_pointer_kind = Some(ev.kind);
                }
                if injector.inject(&ev).is_ok() {
                    // Once `PIKS` has been observed on this session, only discrete events and
                    // accepted `PIKS` heartbeats refresh the held-input deadman. Legacy
                    // viewers without `PIKS` still refresh on successful drag motion.
                    if !self.saw_piks {
                        guard.key_state.on_keepalive(rx_us);
                    }
                    true
                } else {
                    false
                }
            }
            _ => injector.inject(&ev).is_ok(),
        };
        if injected {
            let inject_us = plugged_in_media::now_monotonic_us();
            self.stats.injected_events.fetch_add(1, Ordering::Release);
            if ev.seq > 0 {
                if let Some(ref last_seq) = self.last_injected_input_seq {
                    last_seq.fetch_max(ev.seq, Ordering::Release);
                }
                if let Some(ref wake) = self.input_wake
                    && let Ok(mut woken_seq) = wake.0.lock()
                    && ev.seq > *woken_seq
                {
                    *woken_seq = ev.seq;
                    wake.1.notify_one();
                }
            }
            if let Some(ref tele) = self.telemetry {
                record_pinned_host_input_trace(
                    tele,
                    self.flight_prod.as_mut(),
                    &ev,
                    ev.code,
                    rx_us,
                    inject_us,
                );
            }
        }
        PinnedControlDatagramOutcome::InputEvent {
            accepted: true,
            injected,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use plugged_in_media::NullDecoderFactory;

    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use plugged_in_media::{CursorDatagram, now_monotonic_us};
    use plugged_in_protocol::{InputEvent, InputKind};
    use plugged_in_transport::{PathKind, QuicPeer, SessionRole};

    use crate::directory::resolve_peer_transport;

    struct TestSink {
        frames: AtomicU64,
        surface_frames: AtomicU64,
        last_surface_dims: Mutex<(u32, u32)>,
        injected: AtomicU64,
        connected: AtomicBool,
        last_echoed_input_seq: AtomicU64,
        last_capture_seq: AtomicU64,
        presented_callbacks: AtomicU64,
        cursor_updates: AtomicU64,
        transport_events: Mutex<Vec<(SessionTransportKind, String)>>,
    }

    impl TestSink {
        fn new() -> Self {
            Self {
                frames: AtomicU64::new(0),
                surface_frames: AtomicU64::new(0),
                last_surface_dims: Mutex::new((0, 0)),
                injected: AtomicU64::new(0),
                connected: AtomicBool::new(false),
                last_echoed_input_seq: AtomicU64::new(0),
                last_capture_seq: AtomicU64::new(0),
                presented_callbacks: AtomicU64::new(0),
                cursor_updates: AtomicU64::new(0),
                transport_events: Mutex::new(Vec::new()),
            }
        }
    }

    impl ScreenShareHost for TestSink {
        fn on_video_frame(&self, _frame: &VideoFrame, is_warmup: bool) -> FramePresentation {
            if !is_warmup {
                self.frames.fetch_add(1, Ordering::SeqCst);
            }
            FramePresentation {
                presented: !is_warmup,
                zero_copy: true,
                used_nv12_renderer: false,
                gpu_ms: 0.25,
            }
        }

        fn on_surface_rendered(
            &self,
            _frame_id: u32,
            width: u32,
            height: u32,
            _decode_done_us: u64,
        ) {
            if let Ok(mut d) = self.last_surface_dims.lock() {
                *d = (width, height);
            }
            self.surface_frames.fetch_add(1, Ordering::SeqCst);
        }

        fn on_frame_meta(
            &self,
            _frame_id: u32,
            capture_seq: u64,
            _source_pts_us: u64,
            last_injected_input_seq: u64,
        ) {
            if capture_seq > 0 {
                self.last_capture_seq.store(capture_seq, Ordering::SeqCst);
            }
            if last_injected_input_seq > 0 {
                self.last_echoed_input_seq
                    .store(last_injected_input_seq, Ordering::SeqCst);
            }
        }

        fn on_frame_presented(&self, _frame_id: u32, _present_ts_us: u64) {
            self.presented_callbacks.fetch_add(1, Ordering::SeqCst);
        }

        fn on_cursor(&self, _cursor: CursorUpdate) {
            self.cursor_updates.fetch_add(1, Ordering::SeqCst);
        }

        fn on_transport_discovered(&self, kind: SessionTransportKind, label: String) {
            if let Ok(mut g) = self.transport_events.lock() {
                g.push((kind, label));
            }
        }

        fn on_peer_connected(&self, _peer_addr: SocketAddr) {
            self.connected.store(true, Ordering::SeqCst);
        }

        fn on_host_injected_count(&self, count: u64) {
            self.injected.store(count, Ordering::SeqCst);
        }
    }

    /// Reserve a free loopback UDP control address (the media leg is OS-assigned and announced
    /// via `MAGIC_MEDI`; no `port + 1` neighbour is required).
    fn alloc_ephemeral_loopback_addr() -> Option<SocketAddr> {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").ok()?;
        probe.local_addr().ok()
    }

    #[test]
    fn screen_share_session_synthetic_loopback_delivers_frames_and_input() {
        let Some(listen_addr) = alloc_ephemeral_loopback_addr() else {
            return;
        };

        let sink = Arc::new(TestSink::new());
        let mut cfg = SessionConfig::new(listen_addr);
        cfg.use_noop_injector = true;

        let handle = ScreenShareHandle::spawn(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);
        std::thread::sleep(Duration::from_millis(120));

        // Dynamically start outgoing synthetic sharing to our own loopback listener.
        handle.start_host(listen_addr, HostSourceMode::Synthetic);

        let deadline = Instant::now() + Duration::from_secs(6);
        let mut sent_input = false;
        while Instant::now() < deadline {
            if sink.connected.load(Ordering::SeqCst) && !sent_input {
                handle.send(SessionCommand::ForwardInput(InputEvent::new(
                    77,
                    now_monotonic_us(),
                    InputKind::MouseAbs,
                    0,
                    32768,
                    32768,
                )));
                handle.frame_presented(1, now_monotonic_us());
                sent_input = true;
            }
            if sink.frames.load(Ordering::SeqCst) >= 3
                && sink.injected.load(Ordering::SeqCst) >= 1
                && sink.last_echoed_input_seq.load(Ordering::SeqCst) == 77
                && sink.presented_callbacks.load(Ordering::SeqCst) >= 1
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        let got_frames = sink.frames.load(Ordering::SeqCst);
        let got_injected = sink.injected.load(Ordering::SeqCst);
        let got_echoed = sink.last_echoed_input_seq.load(Ordering::SeqCst);
        let got_cap_seq = sink.last_capture_seq.load(Ordering::SeqCst);
        let got_presented = sink.presented_callbacks.load(Ordering::SeqCst);
        handle.stop_host();
        handle.shutdown();

        assert!(
            got_frames >= 3,
            "expected >= 3 decoded loopback frames, got {got_frames}"
        );
        assert!(
            got_injected >= 1,
            "expected >= 1 host-injected input event, got {got_injected}"
        );
        assert_eq!(
            got_echoed, 77,
            "expected host to echo last_injected_input_seq=77 over wire, got {got_echoed}"
        );
        assert!(
            got_cap_seq >= 1,
            "expected non-zero capture_seq over wire, got {got_cap_seq}"
        );
        assert!(
            got_presented >= 1,
            "expected FramePresented callback to fire, got {got_presented}"
        );
    }

    #[test]
    fn viewer_dials_host_with_null_decoder_factory_works_over_loopback() {
        let Some(host_listen_addr) = alloc_ephemeral_loopback_addr() else {
            return;
        };
        let Some(dummy_viewer_listen) = alloc_ephemeral_loopback_addr() else {
            return;
        };

        let host_sink = Arc::new(TestSink::new());
        let mut host_cfg = SessionConfig::new(dummy_viewer_listen)
            .with_host_listen_addr(host_listen_addr)
            .with_peer_directory(Arc::new(StaticPeerDirectory::default()));
        host_cfg.initial_host_source = HostSourceMode::Synthetic;
        host_cfg.use_noop_injector = true;

        let viewer_sink = Arc::new(TestSink::new());
        let mut viewer_cfg = SessionConfig::new(dummy_viewer_listen)
            .with_viewer_dial_target(host_listen_addr)
            .with_decoder_factory(Arc::new(NullDecoderFactory))
            .with_peer_directory(Arc::new(StaticPeerDirectory::default()));
        viewer_cfg.use_noop_injector = true;

        let host_handle =
            ScreenShareHandle::spawn(host_cfg, Arc::clone(&host_sink) as Arc<dyn ScreenShareHost>);
        std::thread::sleep(Duration::from_millis(120));
        let viewer_handle = ScreenShareHandle::spawn(
            viewer_cfg,
            Arc::clone(&viewer_sink) as Arc<dyn ScreenShareHost>,
        );

        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if viewer_sink.surface_frames.load(Ordering::SeqCst) >= 3 {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        let surface_frames = viewer_sink.surface_frames.load(Ordering::SeqCst);
        viewer_handle.shutdown();
        host_handle.shutdown();

        assert!(
            surface_frames >= 3,
            "expected >= 3 NullVideoDecoder RenderedToSurface frames in viewer-dials-host mode, got {surface_frames}"
        );
    }

    #[tokio::test]
    async fn peer_directory_matches_exact_connected_ip_not_first_peer() {
        let dir = StaticPeerDirectory::new(vec![
            PeerDirectoryEntry {
                host_name: "alpha-phone".into(),
                ips: vec!["100.64.0.10".parse().expect("ip")],
                transport_kind: SessionTransportKind::DerpRelay,
                relay: Some("fra".into()),
                hybrid_pq: false,
            },
            PeerDirectoryEntry {
                host_name: "maybe".into(),
                ips: vec!["100.64.0.20".parse().expect("ip")],
                transport_kind: SessionTransportKind::TailscaleDirect,
                relay: None,
                hybrid_pq: true,
            },
        ]);

        let (kind_maybe, label_maybe) =
            resolve_peer_transport(&dir, Some("100.64.0.20".parse().expect("ip"))).await;
        assert_eq!(kind_maybe, SessionTransportKind::TailscaleDirect);
        assert!(label_maybe.contains("maybe"), "label was: {label_maybe}");

        let (kind_phone, label_phone) =
            resolve_peer_transport(&dir, Some("100.64.0.10".parse().expect("ip"))).await;
        assert_eq!(kind_phone, SessionTransportKind::DerpRelay);
        assert!(
            label_phone.contains("alpha-phone") && label_phone.contains("fra"),
            "label was: {label_phone}"
        );

        let (kind_lan, label_lan) =
            resolve_peer_transport(&dir, Some("192.168.0.50".parse().expect("ip"))).await;
        assert_eq!(kind_lan, SessionTransportKind::DirectLan);
        assert!(label_lan.contains("192.168.0.50"), "label was: {label_lan}");

        // Unknown Tailscale IP still classifies as Tailscale via PathKind::classify_ip!
        let (kind_unknown_ts, _) =
            resolve_peer_transport(&dir, Some("100.120.5.29".parse().expect("ip"))).await;
        assert_eq!(kind_unknown_ts, SessionTransportKind::TailscaleDirect);
    }

    #[tokio::test]
    async fn picr_cursor_datagrams_over_ctrl_deliver_immediately_without_50ms_throttling() {
        let Some(listen_addr) = alloc_ephemeral_loopback_addr() else {
            return;
        };

        let sink = Arc::new(TestSink::new());
        let mut cfg = SessionConfig::new(listen_addr)
            .with_decoder_factory(Arc::new(NullDecoderFactory))
            .with_peer_directory(Arc::new(StaticPeerDirectory::default()));
        cfg.use_noop_injector = true;

        let handle = ScreenShareHandle::spawn(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);
        tokio::time::sleep(Duration::from_millis(120)).await;

        let client_ctrl = QuicPeer::bind("127.0.0.1:0".parse().expect("addr"), PathKind::DirectLan)
            .expect("bind ctrl");
        let client_media =
            QuicPeer::bind("127.0.0.1:0".parse().expect("addr"), PathKind::DirectLan)
                .expect("bind media");
        let ctrl_sess = client_ctrl
            .connect_with_role(listen_addr, PathKind::DirectLan, SessionRole::Input)
            .await
            .expect("connect ctrl");
        // Learn the viewer's ephemeral media port + single-use token from `MAGIC_MEDI` on the
        // control leg, then dial media and prove the token (no `port + 1`, no IP pairing).
        let announcement = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let d = ctrl_sess.recv_raw_datagram().await.expect("ctrl recv");
                if let Some(a) = crate::pairing::decode_medi(&d) {
                    break a;
                }
            }
        })
        .await
        .expect("MAGIC_MEDI announcement");
        let media_addr = SocketAddr::new(listen_addr.ip(), announcement.media_port);
        let media_sess = client_media
            .connect_with_role(media_addr, PathKind::DirectLan, SessionRole::Media)
            .await
            .expect("connect media");
        send_bind_proof(
            &media_sess,
            &announcement.session_id,
            BindLegRole::Media,
            &announcement.token,
            Duration::from_secs(2),
        )
        .await
        .expect("media bind proof");

        // Wait until viewer accepts both connections.
        let wait_conn = Instant::now() + Duration::from_secs(2);
        while !sink.connected.load(Ordering::SeqCst) && Instant::now() < wait_conn {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(sink.connected.load(Ordering::SeqCst));

        // Send 5 distinct PICR updates over ctrl_session within ~10ms.
        // If throttled by the 50ms ack_tick, they would coalesce to <= 1 update; with immediate
        // delivery, all 5 must arrive promptly.
        let t0 = Instant::now();
        for seq in 1..=5u32 {
            let pkt =
                CursorDatagram::from_norm(1, 1, seq, 1, true, seq as f32 * 0.1, seq as f32 * 0.1)
                    .encode();
            ctrl_sess
                .send_raw_datagram(Bytes::copy_from_slice(&pkt))
                .expect("send PICR on ctrl");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }

        let deadline = Instant::now() + Duration::from_millis(500);
        while sink.cursor_updates.load(Ordering::SeqCst) < 5 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let elapsed = t0.elapsed();
        let got = sink.cursor_updates.load(Ordering::SeqCst);

        ctrl_sess.close();
        client_ctrl.close();
        client_media.close();
        handle.shutdown();

        assert_eq!(
            got, 5,
            "all 5 PICR cursor updates must be delivered uncoalesced"
        );
        assert!(
            elapsed < Duration::from_millis(150),
            "expected immediate PICR delivery without 50ms tick coalescing, took {elapsed:?}"
        );
    }

    #[test]
    fn negotiated_video_mode_clamps_odd_4k120_to_receiver_1080p60_over_loopback() {
        let Some(host_listen_addr) = alloc_ephemeral_loopback_addr() else {
            return;
        };
        let Some(dummy_viewer_listen) = alloc_ephemeral_loopback_addr() else {
            return;
        };

        let host_sink = Arc::new(TestSink::new());
        let mut host_cfg = SessionConfig::new(dummy_viewer_listen)
            .with_host_listen_addr(host_listen_addr)
            .with_peer_directory(Arc::new(StaticPeerDirectory::default()))
            .with_requested_video_mode(VideoModeRequest {
                width: 3841,
                height: 2161,
                fps: 120,
            })
            .with_receiver_video_capability(ReceiverVideoCapability::hevc_1080p60());
        host_cfg.initial_host_source = HostSourceMode::Synthetic;
        host_cfg.use_noop_injector = true;

        let viewer_sink = Arc::new(TestSink::new());
        let mut viewer_cfg = SessionConfig::new(dummy_viewer_listen)
            .with_viewer_dial_target(host_listen_addr)
            .with_decoder_factory(Arc::new(NullDecoderFactory))
            .with_peer_directory(Arc::new(StaticPeerDirectory::default()));
        viewer_cfg.use_noop_injector = true;

        let host_handle =
            ScreenShareHandle::spawn(host_cfg, Arc::clone(&host_sink) as Arc<dyn ScreenShareHost>);
        std::thread::sleep(Duration::from_millis(120));
        let viewer_handle = ScreenShareHandle::spawn(
            viewer_cfg,
            Arc::clone(&viewer_sink) as Arc<dyn ScreenShareHost>,
        );

        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if viewer_sink.surface_frames.load(Ordering::SeqCst) >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        let surface_frames = viewer_sink.surface_frames.load(Ordering::SeqCst);
        let dims = *viewer_sink.last_surface_dims.lock().expect("dims lock");
        viewer_handle.shutdown();
        host_handle.shutdown();

        assert!(
            surface_frames >= 2,
            "expected >= 2 clamped loopback frames, got {surface_frames}"
        );
        let expected = clamp_negotiated_video_mode(
            VideoModeRequest {
                width: 3841,
                height: 2161,
                fps: 120,
            },
            ReceiverVideoCapability::hevc_1080p60(),
        );
        assert!(expected.was_clamped);
        assert_eq!(dims, (expected.width, expected.height));
        assert!(dims.0.is_multiple_of(2) && dims.1.is_multiple_of(2));
        assert!(dims.0 <= 1920 && dims.1 <= 1080);
    }

    #[test]
    fn pinned_host_input_processor_resets_mouse_accumulator_on_abs_accum_transitions() {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Action {
            ResetAcc,
            Inject(InputKind),
        }

        struct RecordingInjector {
            log: Arc<Mutex<Vec<Action>>>,
        }

        impl plugged_in_platform::InputInjector for RecordingInjector {
            fn inject(
                &mut self,
                event: &InputEvent,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                self.log
                    .lock()
                    .expect("log lock")
                    .push(Action::Inject(event.kind));
                Ok(())
            }

            fn warp_normalized(
                &mut self,
                _norm_x: f64,
                _norm_y: f64,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }

            fn reset_mouse_accumulator(&mut self) {
                self.log.lock().expect("log lock").push(Action::ResetAcc);
            }
        }

        fn encode_piin(ev: &InputEvent) -> [u8; crate::pinned::PINNED_INPUT_WIRE_LEN] {
            let mut buf = [0u8; crate::pinned::PINNED_INPUT_WIRE_LEN];
            buf[0..4].copy_from_slice(&crate::pinned::MAGIC_PIIN);
            let mut payload = [0u8; plugged_in_protocol::INPUT_EVENT_WIRE_LEN];
            ev.encode(&mut payload);
            buf[4..].copy_from_slice(&payload);
            buf
        }

        let log = Arc::new(Mutex::new(Vec::new()));
        let (_viewer_sim, host_sim) =
            plugged_in_transport::SimSession::pair(plugged_in_transport::NetProfile::LAN_CLEAN, 1);
        let mut proc = PinnedHostInputProcessor::new(
            true,
            Some(Box::new(RecordingInjector {
                log: Arc::clone(&log),
            })),
            Arc::new(PinnedHostStats::new()),
        );

        let events = [
            InputEvent::new(1, 100, InputKind::MouseAbs, 0, 1000, 1000),
            InputEvent::new(2, 200, InputKind::MouseAbs, 0, 2000, 2000),
            InputEvent::new(3, 300, InputKind::MouseAccum, 0, 10, -5),
            InputEvent::new(4, 400, InputKind::MouseAccum, 0, 20, -10),
            InputEvent::new(5, 500, InputKind::ScrollContinuous, 0, 0, 256),
            InputEvent::new(6, 600, InputKind::MouseAccum, 0, 30, -15),
            InputEvent::new(7, 700, InputKind::MouseAbs, 0, 3000, 3000),
        ];
        for ev in &events {
            let dgram = encode_piin(ev);
            assert_eq!(
                proc.handle_control_datagram(&host_sim, &dgram, ev.ts_us),
                PinnedControlDatagramOutcome::InputEvent {
                    accepted: true,
                    injected: true,
                }
            );
        }

        let recorded = log.lock().expect("log lock").clone();
        assert_eq!(
            recorded,
            vec![
                Action::Inject(InputKind::MouseAbs),
                Action::Inject(InputKind::MouseAbs),
                Action::ResetAcc,
                Action::Inject(InputKind::MouseAccum),
                Action::Inject(InputKind::MouseAccum),
                Action::Inject(InputKind::ScrollContinuous),
                Action::Inject(InputKind::MouseAccum),
                Action::ResetAcc,
                Action::Inject(InputKind::MouseAbs),
            ]
        );
    }

    #[test]
    fn pinned_host_input_processor_deduplicates_overlapping_legs_and_preserves_release_all() {
        struct RecordingInjector {
            injected: Arc<Mutex<Vec<(InputKind, u64)>>>,
            releases: Arc<std::sync::atomic::AtomicU32>,
        }

        impl plugged_in_platform::InputInjector for RecordingInjector {
            fn inject(
                &mut self,
                event: &InputEvent,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                self.injected
                    .lock()
                    .expect("injected lock")
                    .push((event.kind, event.seq));
                Ok(())
            }

            fn warp_normalized(
                &mut self,
                _norm_x: f64,
                _norm_y: f64,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }

            fn release_all(
                &mut self,
                key_state: &mut plugged_in_protocol::ReceiverKeyState,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                let _ = key_state.try_release_all(|_| Ok::<(), ()>(()));
                self.releases
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            }
        }

        fn encode_piin(ev: &InputEvent) -> [u8; crate::pinned::PINNED_INPUT_WIRE_LEN] {
            let mut buf = [0u8; crate::pinned::PINNED_INPUT_WIRE_LEN];
            buf[0..4].copy_from_slice(&crate::pinned::MAGIC_PIIN);
            let mut payload = [0u8; plugged_in_protocol::INPUT_EVENT_WIRE_LEN];
            ev.encode(&mut payload);
            buf[4..].copy_from_slice(&payload);
            buf
        }

        let injected = Arc::new(Mutex::new(Vec::new()));
        let releases = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let stats = Arc::new(PinnedHostStats::new());
        let (_viewer_sim, host_sim) =
            plugged_in_transport::SimSession::pair(plugged_in_transport::NetProfile::LAN_CLEAN, 7);
        let mut proc = PinnedHostInputProcessor::new(
            true,
            Some(Box::new(RecordingInjector {
                injected: Arc::clone(&injected),
                releases: Arc::clone(&releases),
            })),
            Arc::clone(&stats),
        );

        let key_down_10 = InputEvent::new(10, 100, InputKind::KeyDown, 4, 1, 0);
        let move_11 = InputEvent::new(11, 110, InputKind::MouseAccum, 0, 5, -3);
        let btn_12 = InputEvent::new(12, 120, InputKind::MouseButton, 0, 1, 0);
        let release_seq_0 = InputEvent::new(0, 130, InputKind::ReleaseAll, 0, 0, 0);
        let release_seq_15 = InputEvent::new(15, 140, InputKind::ReleaseAll, 0, 0, 0);
        let stale_press_14 = InputEvent::new(14, 150, InputKind::KeyDown, 5, 1, 0);
        let newer_press_16 = InputEvent::new(16, 160, InputKind::KeyDown, 5, 1, 0);

        // First arrival on leg G accepted.
        for ev in [key_down_10, move_11, btn_12] {
            assert_eq!(
                proc.handle_control_datagram(&host_sim, &encode_piin(&ev), ev.ts_us),
                PinnedControlDatagramOutcome::InputEvent {
                    accepted: true,
                    injected: true,
                }
            );
        }
        // Duplicate arrivals on overlapping leg G+1 dropped exactly once each.
        for ev in [key_down_10, move_11, btn_12] {
            assert_eq!(
                proc.handle_control_datagram(&host_sim, &encode_piin(&ev), ev.ts_us + 5),
                PinnedControlDatagramOutcome::InputEvent {
                    accepted: false,
                    injected: false,
                }
            );
        }
        assert_eq!(proc.accepted_inputs(), 3);
        assert_eq!(proc.duplicate_inputs(), 3);
        assert_eq!(stats.input_duplicates_dropped(), 3);

        // Unsequenced and sequenced ReleaseAll (including duplicate) always pass through.
        for ev in [release_seq_0, release_seq_0, release_seq_15, release_seq_15] {
            assert_eq!(
                proc.handle_control_datagram(&host_sim, &encode_piin(&ev), ev.ts_us),
                PinnedControlDatagramOutcome::InputEvent {
                    accepted: true,
                    injected: true,
                }
            );
        }
        assert_eq!(releases.load(std::sync::atomic::Ordering::Relaxed), 4);
        assert_eq!(proc.accepted_inputs(), 3);
        assert_eq!(proc.duplicate_inputs(), 3);

        // Delayed press older than ReleaseAll(seq=15) is fenced by TransitionOrder.
        assert_eq!(
            proc.handle_control_datagram(
                &host_sim,
                &encode_piin(&stale_press_14),
                stale_press_14.ts_us
            ),
            PinnedControlDatagramOutcome::InputEvent {
                accepted: false,
                injected: false,
            }
        );

        // Monotonic newer press after ReleaseAll(seq=15) passes through.
        assert_eq!(
            proc.handle_control_datagram(
                &host_sim,
                &encode_piin(&newer_press_16),
                newer_press_16.ts_us
            ),
            PinnedControlDatagramOutcome::InputEvent {
                accepted: true,
                injected: true,
            }
        );
        assert_eq!(
            *injected.lock().expect("injected lock"),
            vec![
                (InputKind::KeyDown, 10),
                (InputKind::MouseAccum, 11),
                (InputKind::MouseButton, 12),
                (InputKind::KeyDown, 16),
            ]
        );
    }

    #[test]
    fn pinned_host_input_processor_tick_polls_inactivity_without_held_keys() {
        struct PollCountingInjector {
            polls: Arc<std::sync::atomic::AtomicU32>,
        }

        impl plugged_in_platform::InputInjector for PollCountingInjector {
            fn inject(
                &mut self,
                _event: &InputEvent,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }

            fn warp_normalized(
                &mut self,
                _norm_x: f64,
                _norm_y: f64,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }

            fn poll_inactivity(&mut self) {
                self.polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }

        let polls = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let mut proc = PinnedHostInputProcessor::new(
            true,
            Some(Box::new(PollCountingInjector {
                polls: Arc::clone(&polls),
            })),
            Arc::new(PinnedHostStats::new()),
        );
        let key_state = proc.key_state().expect("key state present");
        assert!(!key_state.has_held_inputs());
        assert!(!key_state.has_dirty_releases());

        assert_eq!(proc.tick(100_000), 0);
        assert_eq!(proc.tick(200_000), 0);
        assert_eq!(polls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn pinned_host_input_processor_empty_piks_snapshots_do_not_break_gestures_or_newer_keys() {
        use plugged_in_protocol::{
            InputEvent, InputKind, KEY_STATE_SNAPSHOT_DATAGRAM_LEN, KeyStateSnapshot, PressedKeys,
            ScrollPhase,
        };

        struct AcceptAllInjector {
            events: Arc<Mutex<Vec<InputEvent>>>,
        }

        impl plugged_in_platform::InputInjector for AcceptAllInjector {
            fn inject(
                &mut self,
                event: &InputEvent,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                self.events.lock().unwrap().push(*event);
                Ok(())
            }

            fn warp_normalized(
                &mut self,
                _norm_x: f64,
                _norm_y: f64,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }
        }

        fn encode_piin(ev: &InputEvent) -> [u8; crate::pinned::PINNED_INPUT_WIRE_LEN] {
            let mut buf = [0u8; crate::pinned::PINNED_INPUT_WIRE_LEN];
            buf[0..4].copy_from_slice(&crate::pinned::MAGIC_PIIN);
            let mut payload = [0u8; plugged_in_protocol::INPUT_EVENT_WIRE_LEN];
            ev.encode(&mut payload);
            buf[4..].copy_from_slice(&payload);
            buf
        }

        let (_viewer_sim, host_sim) =
            plugged_in_transport::SimSession::pair(plugged_in_transport::NetProfile::LAN_CLEAN, 11);

        // Regression 1: Empty snapshot 10 -> pinch Began(11) -> repeated empty snapshot 10
        // -> pinch Changed(12) must remain accepted and injected.
        let events1 = Arc::new(Mutex::new(Vec::new()));
        let mut proc1 = PinnedHostInputProcessor::new(
            true,
            Some(Box::new(AcceptAllInjector {
                events: Arc::clone(&events1),
            })),
            Arc::new(PinnedHostStats::new()),
        );
        let mut empty_snap_10 = [0u8; KEY_STATE_SNAPSHOT_DATAGRAM_LEN];
        KeyStateSnapshot {
            seq: 10,
            held_buttons: 0,
            held_keys: PressedKeys::default(),
        }
        .encode_datagram(&mut empty_snap_10);
        assert_eq!(
            proc1.handle_control_datagram(&host_sim, &empty_snap_10, 100),
            PinnedControlDatagramOutcome::KeyStateSnapshot {
                accepted: true,
                released: 0,
            }
        );
        let pinch_began = InputEvent::gesture_pinch(11, 110, ScrollPhase::Began, 0, 0);
        assert_eq!(
            proc1.handle_control_datagram(&host_sim, &encode_piin(&pinch_began), 110),
            PinnedControlDatagramOutcome::InputEvent {
                accepted: true,
                injected: true,
            }
        );
        assert_eq!(
            proc1.handle_control_datagram(&host_sim, &empty_snap_10, 120),
            PinnedControlDatagramOutcome::KeyStateSnapshot {
                accepted: true,
                released: 0,
            }
        );
        let pinch_changed = InputEvent::gesture_pinch(12, 130, ScrollPhase::Changed, 512, 0);
        assert_eq!(
            proc1.handle_control_datagram(&host_sim, &encode_piin(&pinch_changed), 130),
            PinnedControlDatagramOutcome::InputEvent {
                accepted: true,
                injected: true,
            }
        );

        // Regression 2: Mouse motion 12 -> delayed empty snapshot 10 -> valid KeyDown(11)
        // must be accepted and injected.
        let events2 = Arc::new(Mutex::new(Vec::new()));
        let mut proc2 = PinnedHostInputProcessor::new(
            true,
            Some(Box::new(AcceptAllInjector {
                events: Arc::clone(&events2),
            })),
            Arc::new(PinnedHostStats::new()),
        );
        let mouse_12 = InputEvent::new(12, 200, InputKind::MouseAccum, 0, 8, -4);
        assert_eq!(
            proc2.handle_control_datagram(&host_sim, &encode_piin(&mouse_12), 200),
            PinnedControlDatagramOutcome::InputEvent {
                accepted: true,
                injected: true,
            }
        );
        assert_eq!(
            proc2.handle_control_datagram(&host_sim, &empty_snap_10, 210),
            PinnedControlDatagramOutcome::KeyStateSnapshot {
                accepted: true,
                released: 0,
            }
        );
        let key_down_11 = InputEvent::new(11, 220, InputKind::KeyDown, 4, 1, 0);
        assert_eq!(
            proc2.handle_control_datagram(&host_sim, &encode_piin(&key_down_11), 220),
            PinnedControlDatagramOutcome::InputEvent {
                accepted: true,
                injected: true,
            }
        );
    }

    #[test]
    fn quality_preset_control_datagram_roundtrips_and_updates_stats() {
        use plugged_in_protocol::QualityPreset;

        let stats = Arc::new(PinnedHostStats::new());
        assert_eq!(stats.quality_preset(), QualityPreset::Auto);

        // Non-collision check against all existing VO/VI datagram magics.
        let known_magics: [[u8; 4]; 20] = [
            MAGIC_CLKP, MAGIC_CLKR, MAGIC_SYNC, MAGIC_RDY0, MAGIC_VACK, MAGIC_VCFG, MAGIC_VGEO,
            MAGIC_PITX, MAGIC_PTXA, MAGIC_PTXC, MAGIC_EXTM, MAGIC_SFEC, MAGIC_AUVO, MAGIC_ARED,
            MAGIC_UMIC, MAGIC_UCAM, MAGIC_UMPC, MAGIC_STRS, MAGIC_PIKS, MAGIC_PCTL,
        ];
        assert_ne!(MAGIC_QPRT, MAGIC_QPRA);
        for m in known_magics {
            assert_ne!(MAGIC_QPRT, m, "MAGIC_QPRT collides with {m:?}");
            assert_ne!(MAGIC_QPRA, m, "MAGIC_QPRA collides with {m:?}");
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let (viewer_sim, host_sim) =
            plugged_in_transport::SimSession::pair(plugged_in_transport::NetProfile::LAN_CLEAN, 11);
        let mut proc = PinnedHostInputProcessor::new(false, None, Arc::clone(&stats));
        let recv_ack = |sim: &plugged_in_transport::SimSession| {
            rt.block_on(async {
                use plugged_in_transport::TransportSession;
                tokio::time::timeout(
                    std::time::Duration::from_millis(50),
                    sim.recv_raw_datagram(),
                )
                .await
                .ok()
                .and_then(Result::ok)
            })
        };

        let mut seq = 0u64;
        for preset in [
            QualityPreset::CrispText,
            QualityPreset::LowLatencyMotion,
            QualityPreset::Auto,
        ] {
            seq += 1;
            let pkt = encode_quality_preset_datagram(seq, preset);
            assert_eq!(pkt.len(), QUALITY_PRESET_DATAGRAM_LEN);
            assert_eq!(decode_quality_preset_datagram(&pkt), Some((seq, preset)));
            // Allowed even in ViewOnly mode because it does not inject input.
            let outcome = proc.handle_control_datagram(&host_sim, &pkt, 100);
            assert_eq!(outcome, PinnedControlDatagramOutcome::QualityPreset(preset));
            assert_eq!(stats.quality_preset(), preset);
            let ack = recv_ack(&viewer_sim).expect("host must echo QPRA");
            assert_eq!(
                decode_quality_preset_ack_datagram(&ack),
                Some((seq, preset))
            );
        }

        // Delayed older QPRT (seq=2 < last_preset_seq=3) is ignored and must NOT revert stats.
        let stale = encode_quality_preset_datagram(2, QualityPreset::LowLatencyMotion);
        assert_eq!(
            proc.handle_control_datagram(&host_sim, &stale, 150),
            PinnedControlDatagramOutcome::Ignored
        );
        assert_eq!(stats.quality_preset(), QualityPreset::Auto);
        assert!(recv_ack(&viewer_sim).is_none());

        // Duplicate latest QPRT (seq=3 == last_preset_seq=3) echoes QPRA(3, Auto) for lost-ack convergence.
        let dup = encode_quality_preset_datagram(3, QualityPreset::CrispText);
        assert_eq!(
            proc.handle_control_datagram(&host_sim, &dup, 160),
            PinnedControlDatagramOutcome::Ignored
        );
        assert_eq!(stats.quality_preset(), QualityPreset::Auto);
        let dup_ack = recv_ack(&viewer_sim).expect("host must re-echo QPRA for duplicate seq");
        assert_eq!(
            decode_quality_preset_ack_datagram(&dup_ack),
            Some((3, QualityPreset::Auto))
        );

        // Malformed, zero-seq, wrong-len, and invalid preset byte QPRT/QPRA datagrams are rejected.
        assert_eq!(decode_quality_preset_datagram(b"QPRT"), None);
        assert_eq!(decode_quality_preset_datagram(b"QPRT\xFF\xFF"), None);
        assert_eq!(
            decode_quality_preset_datagram(&encode_quality_preset_datagram(
                0,
                QualityPreset::CrispText
            )),
            None
        );
        let mut bad_preset = encode_quality_preset_datagram(4, QualityPreset::Auto).to_vec();
        bad_preset[12] = 9;
        assert_eq!(decode_quality_preset_datagram(&bad_preset), None);
        assert_eq!(
            proc.handle_control_datagram(&host_sim, &bad_preset, 200),
            PinnedControlDatagramOutcome::Ignored
        );
        let mut wrong = Vec::from(&MAGIC_QPRT[..]);
        wrong.extend_from_slice(&ControlMessage::TelemetryRequest.to_bytes().unwrap());
        assert_eq!(decode_quality_preset_datagram(&wrong), None);
        assert_eq!(
            proc.handle_control_datagram(&host_sim, &wrong, 200),
            PinnedControlDatagramOutcome::Ignored
        );
    }

    #[test]
    fn pitx_text_commit_injects_acks_deduplicates_and_refuses_view_only() {
        use plugged_in_protocol::{
            ControlMessage, DisplayGeometryData, InputCapabilitiesData, TextCommitAckData,
            TextCommitData,
        };

        struct TextInjector {
            texts: Arc<Mutex<Vec<String>>>,
        }

        impl plugged_in_platform::InputInjector for TextInjector {
            fn inject(
                &mut self,
                _event: &InputEvent,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }

            fn warp_normalized(
                &mut self,
                _norm_x: f64,
                _norm_y: f64,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }

            fn supports_text_commit(&self) -> bool {
                true
            }

            fn inject_text(
                &mut self,
                text: &str,
            ) -> Result<bool, plugged_in_platform::PlatformError> {
                self.texts.lock().unwrap().push(text.to_string());
                Ok(true)
            }
        }

        // Round-trip VGEO / PTXC / PITX / PTXA helpers.
        let geom = DisplayGeometryData {
            display_id: 2,
            generation: 7,
            logical_w: 1512,
            logical_h: 982,
            scale_milli: 2000,
            encoded_w: 3024,
            encoded_h: 1964,
        };
        let vgeo = encode_vgeo_datagram(&geom).expect("encode VGEO");
        assert_eq!(&vgeo[0..4], &MAGIC_VGEO);
        assert_eq!(
            ControlMessage::from_bytes(&vgeo[4..]).unwrap(),
            ControlMessage::DisplayGeometry(geom)
        );

        let ptxc = encode_ptxc_datagram(true).expect("encode PTXC");
        assert_eq!(&ptxc[0..4], &MAGIC_PTXC);
        assert_eq!(
            ControlMessage::from_bytes(&ptxc[4..]).unwrap(),
            ControlMessage::InputCapabilities(InputCapabilitiesData {
                supports_utf8_text: true
            })
        );

        // Round-trip RTEL viewer runtime telemetry through the VO control processor.
        let rtel = plugged_in_protocol::ViewerRuntimeTelemetry {
            stream_gen: 4,
            decode_p50_us: 1_900,
            decode_p95_us: 3_400,
            present_to_vsync_p50_us: 7_200,
            present_to_vsync_p95_us: 14_100,
            gpu_p50_us: 380,
            overwritten_frames: 2,
            width: 2160,
            height: 1620,
            fps_x10: 600,
            zero_copy: true,
            nv12_renderer: true,
        };
        let rtel_pkt = encode_rtel_datagram(&rtel).expect("encode RTEL");
        assert_eq!(&rtel_pkt[0..4], &MAGIC_RTEL);
        let (rtel_host_sim, _rtel_viewer_sim) =
            plugged_in_transport::SimSession::pair(plugged_in_transport::NetProfile::LAN_CLEAN, 21);
        let rtel_stats = Arc::new(PinnedHostStats::new());
        let mut rtel_proc = PinnedHostInputProcessor::new(false, None, Arc::clone(&rtel_stats));
        assert_eq!(
            rtel_proc.handle_control_datagram(&rtel_host_sim, &rtel_pkt, 1_000),
            PinnedControlDatagramOutcome::ViewerRuntimeTelemetry(rtel)
        );
        assert_eq!(
            rtel_stats.control_packets_rx.load(Ordering::Acquire),
            1,
            "RTEL must count toward control_packets_rx even in ViewOnly mode"
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let recv_ack = |sim: &plugged_in_transport::SimSession| {
            rt.block_on(async {
                use plugged_in_transport::TransportSession;
                let d = tokio::time::timeout(
                    std::time::Duration::from_millis(50),
                    sim.recv_raw_datagram(),
                )
                .await
                .expect("timeout waiting for PTXA")
                .expect("recv PTXA");
                assert_eq!(&d[0..4], &MAGIC_PTXA);
                match ControlMessage::from_bytes(&d[4..]).unwrap() {
                    ControlMessage::TextCommitAck(ack) => ack,
                    other => panic!("unexpected message: {other:?}"),
                }
            })
        };

        let texts = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(PinnedHostStats::new());
        let (viewer_sim, host_sim) =
            plugged_in_transport::SimSession::pair(plugged_in_transport::NetProfile::LAN_CLEAN, 19);
        let mut proc = PinnedHostInputProcessor::new(
            true,
            Some(Box::new(TextInjector {
                texts: Arc::clone(&texts),
            })),
            Arc::clone(&stats),
        );
        assert!(proc.supports_text_commit());

        let msg = TextCommitData {
            seq: 1,
            text: "Micheál 🚀 Zażółć".into(),
        };
        let pkt = encode_pitx_datagram(&msg).expect("encode PITX");
        assert_eq!(
            proc.handle_control_datagram(&host_sim, &pkt, 100),
            PinnedControlDatagramOutcome::TextCommit {
                seq: 1,
                accepted: true
            }
        );
        assert_eq!(
            recv_ack(&viewer_sim),
            TextCommitAckData {
                seq: 1,
                accepted: true
            }
        );
        assert_eq!(stats.injected_events.load(Ordering::Acquire), 1);

        // Duplicate seq re-ACKs accepted=true without injecting a second time.
        assert_eq!(
            proc.handle_control_datagram(&host_sim, &pkt, 120),
            PinnedControlDatagramOutcome::TextCommit {
                seq: 1,
                accepted: true
            }
        );
        assert_eq!(
            recv_ack(&viewer_sim),
            TextCommitAckData {
                seq: 1,
                accepted: true
            }
        );
        assert_eq!(*texts.lock().unwrap(), vec!["Micheál 🚀 Zażółć"]);
        assert_eq!(stats.injected_events.load(Ordering::Acquire), 1);

        // seq=0 is rejected with accepted=false.
        let bad_seq = encode_pitx_datagram(&TextCommitData {
            seq: 0,
            text: "nope".into(),
        })
        .expect("encode bad PITX");
        assert_eq!(
            proc.handle_control_datagram(&host_sim, &bad_seq, 130),
            PinnedControlDatagramOutcome::TextCommit {
                seq: 0,
                accepted: false
            }
        );
        assert_eq!(
            recv_ack(&viewer_sim),
            TextCommitAckData {
                seq: 0,
                accepted: false
            }
        );

        // View-only host refuses PITX without injecting and sends PTXA { accepted: false }.
        let ro_texts = Arc::new(Mutex::new(Vec::new()));
        let ro_stats = Arc::new(PinnedHostStats::new());
        let (ro_viewer, ro_host) =
            plugged_in_transport::SimSession::pair(plugged_in_transport::NetProfile::LAN_CLEAN, 23);
        let mut ro_proc = PinnedHostInputProcessor::new(
            false,
            Some(Box::new(TextInjector {
                texts: Arc::clone(&ro_texts),
            })),
            Arc::clone(&ro_stats),
        );
        assert!(!ro_proc.supports_text_commit());
        assert_eq!(
            ro_proc.handle_control_datagram(&ro_host, &pkt, 150),
            PinnedControlDatagramOutcome::TextCommit {
                seq: 1,
                accepted: false
            }
        );
        assert_eq!(
            recv_ack(&ro_viewer),
            TextCommitAckData {
                seq: 1,
                accepted: false
            }
        );
        assert!(ro_texts.lock().unwrap().is_empty());
        assert_eq!(ro_stats.injected_events.load(Ordering::Acquire), 0);
        assert_eq!(ro_stats.control_packets_rx(), 0);
    }

    #[test]
    fn ptxf_text_fence_rejects_delayed_pitx_and_view_only_skips_control_rx() {
        use plugged_in_protocol::{ControlMessage, TextCommitAckData, TextCommitData};

        struct RecordingTextInjector {
            texts: Arc<Mutex<Vec<String>>>,
        }

        impl plugged_in_platform::InputInjector for RecordingTextInjector {
            fn inject(
                &mut self,
                _event: &InputEvent,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }

            fn warp_normalized(
                &mut self,
                _norm_x: f64,
                _norm_y: f64,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }

            fn supports_text_commit(&self) -> bool {
                true
            }

            fn inject_text(
                &mut self,
                text: &str,
            ) -> Result<bool, plugged_in_platform::PlatformError> {
                self.texts.lock().unwrap().push(text.to_string());
                Ok(true)
            }
        }

        // Round-trip encode/decode checks.
        let fence_pkt = crate::pinned::encode_ptxf_datagram(5);
        assert_eq!(fence_pkt.len(), crate::pinned::PTXF_DATAGRAM_LEN);
        assert_eq!(&fence_pkt[0..4], &crate::pinned::MAGIC_PTXF);
        assert_eq!(crate::pinned::decode_ptxf_datagram(&fence_pkt), Some(5));
        assert_eq!(crate::pinned::decode_ptxf_datagram(b"PTXF"), None);
        let mut bad_magic = fence_pkt;
        bad_magic[0] = b'X';
        assert_eq!(crate::pinned::decode_ptxf_datagram(&bad_magic), None);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let recv_ack = |sim: &plugged_in_transport::SimSession| {
            rt.block_on(async {
                use plugged_in_transport::TransportSession;
                let d = tokio::time::timeout(
                    std::time::Duration::from_millis(50),
                    sim.recv_raw_datagram(),
                )
                .await
                .expect("timeout waiting for PTXA")
                .expect("recv PTXA");
                assert_eq!(&d[0..4], &MAGIC_PTXA);
                match ControlMessage::from_bytes(&d[4..]).unwrap() {
                    ControlMessage::TextCommitAck(ack) => ack,
                    other => panic!("unexpected message: {other:?}"),
                }
            })
        };

        let texts = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(PinnedHostStats::new());
        let (viewer_sim, host_sim) =
            plugged_in_transport::SimSession::pair(plugged_in_transport::NetProfile::LAN_CLEAN, 41);
        let mut proc = PinnedHostInputProcessor::new(
            true,
            Some(Box::new(RecordingTextInjector {
                texts: Arc::clone(&texts),
            })),
            Arc::clone(&stats),
        );

        assert_eq!(
            proc.handle_control_datagram(&host_sim, &fence_pkt, 100),
            PinnedControlDatagramOutcome::TextFence(5)
        );
        assert_eq!(stats.control_packets_rx(), 1);

        let delayed = encode_pitx_datagram(&TextCommitData {
            seq: 5,
            text: "stale".into(),
        })
        .expect("encode PITX(5)");
        assert_eq!(
            proc.handle_control_datagram(&host_sim, &delayed, 110),
            PinnedControlDatagramOutcome::TextCommit {
                seq: 5,
                accepted: false
            }
        );
        assert_eq!(
            recv_ack(&viewer_sim),
            TextCommitAckData {
                seq: 5,
                accepted: false
            }
        );
        assert!(texts.lock().unwrap().is_empty());

        let fresh = encode_pitx_datagram(&TextCommitData {
            seq: 6,
            text: "fresh".into(),
        })
        .expect("encode PITX(6)");
        assert_eq!(
            proc.handle_control_datagram(&host_sim, &fresh, 120),
            PinnedControlDatagramOutcome::TextCommit {
                seq: 6,
                accepted: true
            }
        );
        assert_eq!(
            recv_ack(&viewer_sim),
            TextCommitAckData {
                seq: 6,
                accepted: true
            }
        );
        assert_eq!(*texts.lock().unwrap(), vec!["fresh"]);

        // ViewOnly PTXF and PITX must not advance control_packets_rx.
        let ro_stats = Arc::new(PinnedHostStats::new());
        let (ro_viewer, ro_host) =
            plugged_in_transport::SimSession::pair(plugged_in_transport::NetProfile::LAN_CLEAN, 43);
        let mut ro_proc = PinnedHostInputProcessor::new(false, None, Arc::clone(&ro_stats));
        assert_eq!(
            ro_proc.handle_control_datagram(&ro_host, &fence_pkt, 130),
            PinnedControlDatagramOutcome::Ignored
        );
        assert_eq!(ro_stats.control_packets_rx(), 0);
        assert_eq!(
            ro_proc.handle_control_datagram(&ro_host, &fresh, 140),
            PinnedControlDatagramOutcome::TextCommit {
                seq: 6,
                accepted: false
            }
        );
        assert_eq!(
            recv_ack(&ro_viewer),
            TextCommitAckData {
                seq: 6,
                accepted: false
            }
        );
        assert_eq!(ro_stats.control_packets_rx(), 0);
    }

    #[test]
    fn pitx_caches_failed_outcome_and_releases_held_keys_before_inject_text() {
        use plugged_in_protocol::{
            ControlMessage, InputKind, TextCommitAckData, TextCommitData, hid,
        };

        #[derive(Debug, PartialEq, Eq)]
        enum Event {
            KeyUp(u16),
            Text(String),
        }

        struct ScriptedTextInjector {
            events: Arc<Mutex<Vec<Event>>>,
            text_result: Option<Result<bool, &'static str>>,
            fail_key_up: bool,
        }

        impl plugged_in_platform::InputInjector for ScriptedTextInjector {
            fn inject(
                &mut self,
                event: &InputEvent,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                if event.kind == InputKind::KeyUp {
                    if self.fail_key_up {
                        return Err(plugged_in_platform::PlatformError::Unavailable(
                            "release failed".into(),
                        ));
                    }
                    self.events.lock().unwrap().push(Event::KeyUp(event.code));
                }
                Ok(())
            }

            fn warp_normalized(
                &mut self,
                _norm_x: f64,
                _norm_y: f64,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }

            fn supports_text_commit(&self) -> bool {
                true
            }

            fn inject_text(
                &mut self,
                text: &str,
            ) -> Result<bool, plugged_in_platform::PlatformError> {
                self.events
                    .lock()
                    .unwrap()
                    .push(Event::Text(text.to_string()));
                match self.text_result {
                    Some(Ok(ok)) => Ok(ok),
                    Some(Err(msg)) => {
                        Err(plugged_in_platform::PlatformError::Unavailable(msg.into()))
                    }
                    None => Ok(true),
                }
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let recv_ack = |sim: &plugged_in_transport::SimSession| {
            rt.block_on(async {
                use plugged_in_transport::TransportSession;
                let d = tokio::time::timeout(
                    std::time::Duration::from_millis(50),
                    sim.recv_raw_datagram(),
                )
                .await
                .expect("timeout waiting for PTXA")
                .expect("recv PTXA");
                assert_eq!(&d[0..4], &MAGIC_PTXA);
                match ControlMessage::from_bytes(&d[4..]).unwrap() {
                    ControlMessage::TextCommitAck(ack) => ack,
                    other => panic!("unexpected message: {other:?}"),
                }
            })
        };

        // 1. Ok(false) and Err(_) cache accepted=false and duplicate retry never flips to true.
        for (seed, result) in [(31, Ok(false)), (37, Err("boom"))] {
            let events = Arc::new(Mutex::new(Vec::new()));
            let stats = Arc::new(PinnedHostStats::new());
            let (viewer_sim, host_sim) = plugged_in_transport::SimSession::pair(
                plugged_in_transport::NetProfile::LAN_CLEAN,
                seed,
            );
            let mut proc = PinnedHostInputProcessor::new(
                true,
                Some(Box::new(ScriptedTextInjector {
                    events: Arc::clone(&events),
                    text_result: Some(result),
                    fail_key_up: false,
                })),
                Arc::clone(&stats),
            );
            let pkt = encode_pitx_datagram(&TextCommitData {
                seq: 1,
                text: "fail".into(),
            })
            .expect("encode PITX");
            assert_eq!(
                proc.handle_control_datagram(&host_sim, &pkt, 100),
                PinnedControlDatagramOutcome::TextCommit {
                    seq: 1,
                    accepted: false
                }
            );
            assert_eq!(
                recv_ack(&viewer_sim),
                TextCommitAckData {
                    seq: 1,
                    accepted: false
                }
            );
            // Retry of same seq must re-ACK false without re-injecting.
            assert_eq!(
                proc.handle_control_datagram(&host_sim, &pkt, 120),
                PinnedControlDatagramOutcome::TextCommit {
                    seq: 1,
                    accepted: false
                }
            );
            assert_eq!(
                recv_ack(&viewer_sim),
                TextCommitAckData {
                    seq: 1,
                    accepted: false
                }
            );
            assert_eq!(*events.lock().unwrap(), vec![Event::Text("fail".into())]);
            assert_eq!(stats.injected_events.load(Ordering::Acquire), 0);
        }

        // 2. Held Ctrl in key_state is released via release_all BEFORE inject_text runs.
        let events = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(PinnedHostStats::new());
        let (viewer_sim, host_sim) =
            plugged_in_transport::SimSession::pair(plugged_in_transport::NetProfile::LAN_CLEAN, 41);
        let mut proc = PinnedHostInputProcessor::new(
            true,
            Some(Box::new(ScriptedTextInjector {
                events: Arc::clone(&events),
                text_result: Some(Ok(true)),
                fail_key_up: false,
            })),
            Arc::clone(&stats),
        );
        let ctrl_down = InputEvent::new(
            1,
            90,
            InputKind::KeyDown,
            u16::from(hid::KEY_LEFT_CTRL),
            1,
            0,
        );
        let mut piin = [0u8; crate::pinned::PINNED_INPUT_WIRE_LEN];
        piin[0..4].copy_from_slice(&crate::pinned::MAGIC_PIIN);
        let mut payload = [0u8; plugged_in_protocol::INPUT_EVENT_WIRE_LEN];
        ctrl_down.encode(&mut payload);
        piin[4..].copy_from_slice(&payload);
        assert_eq!(
            proc.handle_control_datagram(&host_sim, &piin, 90),
            PinnedControlDatagramOutcome::InputEvent {
                accepted: true,
                injected: true,
            }
        );
        assert_eq!(
            proc.input_guard
                .as_ref()
                .unwrap()
                .key_state
                .pressed_keys()
                .count(),
            1
        );

        let pkt = encode_pitx_datagram(&TextCommitData {
            seq: 1,
            text: "w".into(),
        })
        .expect("encode PITX");
        assert_eq!(
            proc.handle_control_datagram(&host_sim, &pkt, 100),
            PinnedControlDatagramOutcome::TextCommit {
                seq: 1,
                accepted: true
            }
        );
        assert_eq!(
            recv_ack(&viewer_sim),
            TextCommitAckData {
                seq: 1,
                accepted: true
            }
        );
        assert_eq!(
            proc.input_guard
                .as_ref()
                .unwrap()
                .key_state
                .pressed_keys()
                .count(),
            0
        );
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                Event::KeyUp(u16::from(hid::KEY_LEFT_CTRL)),
                Event::Text("w".into()),
            ]
        );

        // 3. If release_all fails and keys remain held, PITX refuses injection and caches false.
        let fail_events = Arc::new(Mutex::new(Vec::new()));
        let fail_stats = Arc::new(PinnedHostStats::new());
        let (fail_viewer, fail_host) =
            plugged_in_transport::SimSession::pair(plugged_in_transport::NetProfile::LAN_CLEAN, 43);
        let mut fail_proc = PinnedHostInputProcessor::new(
            true,
            Some(Box::new(ScriptedTextInjector {
                events: Arc::clone(&fail_events),
                text_result: Some(Ok(true)),
                fail_key_up: true,
            })),
            Arc::clone(&fail_stats),
        );
        assert_eq!(
            fail_proc.handle_control_datagram(&fail_host, &piin, 90),
            PinnedControlDatagramOutcome::InputEvent {
                accepted: true,
                injected: true,
            }
        );
        assert_eq!(
            fail_proc.handle_control_datagram(&fail_host, &pkt, 100),
            PinnedControlDatagramOutcome::TextCommit {
                seq: 1,
                accepted: false
            }
        );
        assert_eq!(
            recv_ack(&fail_viewer),
            TextCommitAckData {
                seq: 1,
                accepted: false
            }
        );
        assert!(fail_events.lock().unwrap().is_empty());
        assert_eq!(
            fail_proc.handle_control_datagram(&fail_host, &pkt, 120),
            PinnedControlDatagramOutcome::TextCommit {
                seq: 1,
                accepted: false
            }
        );
        assert_eq!(
            recv_ack(&fail_viewer),
            TextCommitAckData {
                seq: 1,
                accepted: false
            }
        );
        assert!(fail_events.lock().unwrap().is_empty());
        // Only the initial `ctrl_down` PIIN event was injected; both refused PITX attempts added 0.
        assert_eq!(fail_stats.injected_events.load(Ordering::Acquire), 1);
    }

    #[test]
    fn pifn_reordered_ahead_of_delayed_pitx_rejects_stale_text() {
        use plugged_in_protocol::{
            ControlMessage, InputEvent, InputKind, TextCommitAckData, TextCommitData,
        };

        #[derive(Debug, PartialEq, Eq)]
        enum Ev {
            Input(InputKind, u16),
            Text(String),
        }

        struct RecordingInjector {
            events: Arc<Mutex<Vec<Ev>>>,
        }

        impl plugged_in_platform::InputInjector for RecordingInjector {
            fn inject(
                &mut self,
                event: &InputEvent,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                self.events
                    .lock()
                    .unwrap()
                    .push(Ev::Input(event.kind, event.code));
                Ok(())
            }

            fn warp_normalized(
                &mut self,
                _norm_x: f64,
                _norm_y: f64,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }

            fn supports_text_commit(&self) -> bool {
                true
            }

            fn inject_text(
                &mut self,
                text: &str,
            ) -> Result<bool, plugged_in_platform::PlatformError> {
                self.events.lock().unwrap().push(Ev::Text(text.to_string()));
                Ok(true)
            }
        }

        let click = InputEvent::new(1, 95, InputKind::MouseButton, 0, 1, 0);
        let pifn = crate::pinned::encode_pifn_datagram(5, &click);
        assert_eq!(pifn.len(), crate::pinned::PINNED_FENCED_INPUT_WIRE_LEN);
        assert_eq!(&pifn[0..4], &crate::pinned::MAGIC_PIFN);
        assert_eq!(crate::pinned::decode_pifn_datagram(&pifn), Some((5, click)));
        assert_eq!(crate::pinned::decode_pifn_datagram(b"PIFN"), None);
        let mut bad_magic = pifn;
        bad_magic[0] = b'X';
        assert_eq!(crate::pinned::decode_pifn_datagram(&bad_magic), None);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let recv_ack = |sim: &plugged_in_transport::SimSession| {
            rt.block_on(async {
                use plugged_in_transport::TransportSession;
                let d = tokio::time::timeout(
                    std::time::Duration::from_millis(50),
                    sim.recv_raw_datagram(),
                )
                .await
                .expect("timeout waiting for PTXA")
                .expect("recv PTXA");
                assert_eq!(&d[0..4], &MAGIC_PTXA);
                match ControlMessage::from_bytes(&d[4..]).unwrap() {
                    ControlMessage::TextCommitAck(ack) => ack,
                    other => panic!("unexpected message: {other:?}"),
                }
            })
        };

        let events = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(PinnedHostStats::new());
        let (viewer_sim, host_sim) =
            plugged_in_transport::SimSession::pair(plugged_in_transport::NetProfile::LAN_CLEAN, 51);
        let mut proc = PinnedHostInputProcessor::new(
            true,
            Some(Box::new(RecordingInjector {
                events: Arc::clone(&events),
            })),
            Arc::clone(&stats),
        );

        // `PIFN(5, mouse_click)` arrives ahead of delayed `PITX(5, "wrong window")`.
        assert_eq!(
            proc.handle_control_datagram(&host_sim, &pifn, 100),
            PinnedControlDatagramOutcome::InputEvent {
                accepted: true,
                injected: true,
            }
        );
        assert_eq!(
            *events.lock().unwrap(),
            vec![Ev::Input(InputKind::MouseButton, 0)]
        );
        assert_eq!(stats.injected_events.load(Ordering::Acquire), 1);

        let delayed = encode_pitx_datagram(&TextCommitData {
            seq: 5,
            text: "wrong window".into(),
        })
        .expect("encode PITX(5)");
        assert_eq!(
            proc.handle_control_datagram(&host_sim, &delayed, 110),
            PinnedControlDatagramOutcome::TextCommit {
                seq: 5,
                accepted: false,
            }
        );
        assert_eq!(
            recv_ack(&viewer_sim),
            TextCommitAckData {
                seq: 5,
                accepted: false,
            }
        );
        assert_eq!(
            *events.lock().unwrap(),
            vec![Ev::Input(InputKind::MouseButton, 0)]
        );
        assert_eq!(stats.injected_events.load(Ordering::Acquire), 1);

        let fresh = encode_pitx_datagram(&TextCommitData {
            seq: 6,
            text: "new window".into(),
        })
        .expect("encode PITX(6)");
        assert_eq!(
            proc.handle_control_datagram(&host_sim, &fresh, 120),
            PinnedControlDatagramOutcome::TextCommit {
                seq: 6,
                accepted: true,
            }
        );
        assert_eq!(
            recv_ack(&viewer_sim),
            TextCommitAckData {
                seq: 6,
                accepted: true,
            }
        );
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                Ev::Input(InputKind::MouseButton, 0),
                Ev::Text("new window".into()),
            ]
        );
        assert_eq!(stats.injected_events.load(Ordering::Acquire), 2);
    }

    #[test]
    fn pifn_after_lost_first_fenced_input_still_fences_stale_text() {
        use plugged_in_protocol::{
            ControlMessage, InputEvent, InputKind, TextCommitAckData, TextCommitData, hid,
        };

        #[derive(Debug, PartialEq, Eq)]
        enum Ev {
            Input(InputKind, u16),
            Text(String),
        }

        struct RecordingInjector {
            events: Arc<Mutex<Vec<Ev>>>,
        }

        impl plugged_in_platform::InputInjector for RecordingInjector {
            fn inject(
                &mut self,
                event: &InputEvent,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                self.events
                    .lock()
                    .unwrap()
                    .push(Ev::Input(event.kind, event.code));
                Ok(())
            }

            fn warp_normalized(
                &mut self,
                _norm_x: f64,
                _norm_y: f64,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }

            fn supports_text_commit(&self) -> bool {
                true
            }

            fn inject_text(
                &mut self,
                text: &str,
            ) -> Result<bool, plugged_in_platform::PlatformError> {
                self.events.lock().unwrap().push(Ev::Text(text.to_string()));
                Ok(true)
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let recv_ack = |sim: &plugged_in_transport::SimSession| {
            rt.block_on(async {
                use plugged_in_transport::TransportSession;
                let d = tokio::time::timeout(
                    std::time::Duration::from_millis(50),
                    sim.recv_raw_datagram(),
                )
                .await
                .expect("timeout waiting for PTXA")
                .expect("recv PTXA");
                assert_eq!(&d[0..4], &MAGIC_PTXA);
                match ControlMessage::from_bytes(&d[4..]).unwrap() {
                    ControlMessage::TextCommitAck(ack) => ack,
                    other => panic!("unexpected message: {other:?}"),
                }
            })
        };

        let events = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(PinnedHostStats::new());
        let (viewer_sim, host_sim) =
            plugged_in_transport::SimSession::pair(plugged_in_transport::NetProfile::LAN_CLEAN, 53);
        let mut proc = PinnedHostInputProcessor::new(
            true,
            Some(Box::new(RecordingInjector {
                events: Arc::clone(&events),
            })),
            Arc::clone(&stats),
        );

        // Simulate first `PIFN(5, click)` lost on the network.
        let lost_click = InputEvent::new(1, 90, InputKind::MouseButton, 0, 1, 0);
        let _lost_pifn = crate::pinned::encode_pifn_datagram(5, &lost_click);

        // Second `PIFN(5, key_down)` arrives and still carries `fence_seq = 5`.
        let key_down = InputEvent::new(2, 95, InputKind::KeyDown, u16::from(hid::KEY_A), 1, 0);
        let arriving_pifn = crate::pinned::encode_pifn_datagram(5, &key_down);
        assert_eq!(
            proc.handle_control_datagram(&host_sim, &arriving_pifn, 100),
            PinnedControlDatagramOutcome::InputEvent {
                accepted: true,
                injected: true,
            }
        );

        let delayed = encode_pitx_datagram(&TextCommitData {
            seq: 5,
            text: "stale".into(),
        })
        .expect("encode PITX(5)");
        assert_eq!(
            proc.handle_control_datagram(&host_sim, &delayed, 110),
            PinnedControlDatagramOutcome::TextCommit {
                seq: 5,
                accepted: false,
            }
        );
        assert_eq!(
            recv_ack(&viewer_sim),
            TextCommitAckData {
                seq: 5,
                accepted: false,
            }
        );
        assert_eq!(
            *events.lock().unwrap(),
            vec![Ev::Input(InputKind::KeyDown, u16::from(hid::KEY_A))]
        );
        assert_eq!(stats.injected_events.load(Ordering::Acquire), 1);
    }
}
