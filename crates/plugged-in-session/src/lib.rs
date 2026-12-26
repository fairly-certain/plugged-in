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
pub mod portal;
pub mod recovery;
mod session_recovery;
pub use session_recovery::*;
pub mod relay_clamp;
pub mod stress;
pub mod telemetry;
pub mod three_tier;
pub mod tile_lane;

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
pub use plugged_in_media::{EncodedFrame, VideoCodec};
pub use plugged_in_media::{
    prewarm_platform_decoder_async, prewarm_platform_encoder_async,
    probe_platform_hevc_decode_chroma, probe_platform_p010_support,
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
pub use portal::{
    PORTAL_VIDEO_GEN_FLAG, PORTAL_VIDEO_GEN_PREFIX_LEN, PORTAL_VIDEO_PREFIX_LEN,
    PooledSessionPortalSink, PortalDirectInputBridge, PortalDispatchOutcome, PortalFrameTap,
    PortalFrameTapStats, PortalHostAttachment, PortalReceiverSink, PortalStateNotify,
    PortalUpstreamSink, decode_portal_rect_datagram, encode_portal_rect_datagram,
    forward_encoded_frame, forward_encoded_frame_cancellable,
    forward_encoded_frame_with_generation_cancellable, portal_chroma_compatible_with_viewer,
    unwrap_portal_video_slice, unwrap_portal_video_slice_with_generation, wrap_portal_video_slice,
    wrap_portal_video_slice_with_generation,
};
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
pub use tile_lane::{
    DecodedStaticTile, STATIC_TILE_BULK_MIME, StaticTileReceiverSink, StaticTileSenderStats,
    StaticTileSessionReceiver, StaticTileSessionSender, StaticTileWireReceiver,
    StaticTileWireSender, nv12_planes_to_rgba,
};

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
/// per-packet adaptive `PcmS16Le` (lossless Direct LAN) <-> `Opus + PIA2` (Wi-Fi jitter,
/// WAN, Relay) switching on the same track generation. Legacy peers ignore `APCM` and stay
/// on Opus.
pub const MAGIC_APCM: [u8; 4] = *b"APCM";
/// Compact 20-byte viewer -> host audio link feedback datagram on `VO` (2 Hz):
/// `AFBK(4) + seq(u32 LE) + missing_delta(u32 LE) + delivered_delta(u32 LE) + max_gap_us(u32 LE)`.
pub const MAGIC_AFBK: [u8; 4] = *b"AFBK";
/// Exact wire byte length of an `AFBK` audio link feedback datagram.
pub const AUDIO_FEEDBACK_DATAGRAM_LEN: usize = 20;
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

/// Compact 2 Hz viewer-to-host audio link telemetry sample carried inside `MAGIC_AFBK`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioLinkFeedback {
    pub seq: u32,
    pub missing_delta: u32,
    pub delivered_delta: u32,
    pub max_gap_us: u32,
}

/// Encode an [`AudioLinkFeedback`] sample into a 20-byte `MAGIC_AFBK` datagram.
pub fn encode_audio_feedback(fb: AudioLinkFeedback) -> Bytes {
    let mut out = [0u8; AUDIO_FEEDBACK_DATAGRAM_LEN];
    out[0..4].copy_from_slice(&MAGIC_AFBK);
    out[4..8].copy_from_slice(&fb.seq.to_le_bytes());
    out[8..12].copy_from_slice(&fb.missing_delta.to_le_bytes());
    out[12..16].copy_from_slice(&fb.delivered_delta.to_le_bytes());
    out[16..20].copy_from_slice(&fb.max_gap_us.to_le_bytes());
    Bytes::copy_from_slice(&out)
}

/// Decode a 20-byte `MAGIC_AFBK` datagram into [`AudioLinkFeedback`].
pub fn decode_audio_feedback(bytes: &[u8]) -> Option<AudioLinkFeedback> {
    if bytes.len() != AUDIO_FEEDBACK_DATAGRAM_LEN || bytes[0..4] != MAGIC_AFBK {
        return None;
    }
    Some(AudioLinkFeedback {
        seq: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
        missing_delta: u32::from_le_bytes(bytes[8..12].try_into().ok()?),
        delivered_delta: u32::from_le_bytes(bytes[12..16].try_into().ok()?),
        max_gap_us: u32::from_le_bytes(bytes[16..20].try_into().ok()?),
    })
}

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

/// Bounded pre-PIKE reorder protection window for stamped unsequenced (`seq == 0`) presses so a
/// lost unsequenced release recovers before the deadman timeout while heartbeats continue.
pub(crate) const PRE_PIKE_UNSEQ_REORDER_GUARD_US: u64 = 350_000;

#[inline]
const fn newer_order_epoch(a: u32, b: u32) -> u32 {
    if a == 0 {
        b
    } else if b == 0 || (a.wrapping_sub(b) as i32) >= 0 {
        a
    } else {
        b
    }
}

#[inline]
const fn pinned_seq_is_strictly_newer(candidate: u64, baseline: u64) -> bool {
    candidate != 0 && (baseline == 0 || (candidate.wrapping_sub(baseline) as i64) > 0)
}

#[inline]
pub(crate) const fn seq_le_u64(candidate: u64, baseline: u64) -> bool {
    candidate == baseline || (baseline.wrapping_sub(candidate) as i64) > 0
}

#[inline]
pub(crate) const fn is_discrete_input_kind(kind: plugged_in_protocol::InputKind) -> bool {
    matches!(
        kind,
        plugged_in_protocol::InputKind::KeyDown
            | plugged_in_protocol::InputKind::KeyUp
            | plugged_in_protocol::InputKind::MouseButton
            | plugged_in_protocol::InputKind::ReleaseAll
    )
}

#[inline]
const fn seq_lt_u64(candidate: u64, baseline: u64) -> bool {
    (baseline.wrapping_sub(candidate) as i64) > 0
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
/// Active trackpad gesture currently down on the primary host OS injector (R32 M1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActivePrimaryGesture {
    Pinch,
    Swipe { fingers: u8 },
}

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
    portal_bridge: Option<portal::PortalDirectInputBridge>,
    last_transition_seq: u64,
    /// Destination-independent text cancellation floor updated on every `PTXF(fence_seq)`
    /// regardless of current focus (H1).
    text_cancel_floor: Option<u64>,
    /// Highest `fence_seq` confirmed delivered to every active registered portal (H1).
    /// Only advances when `PIFN`/`PTXF` delivery succeeded on every target portal so failed
    /// sends remain retryable.
    last_broadcast_text_fence_seq: Option<u64>,
    /// Monotonic watermark of the newest accepted `MouseAbs` sequence number so delayed older
    /// pointer moves never flip focus back across boundaries (H2).
    last_abs_pointer_seq: Option<u64>,
    /// Sequence watermark recorded on every focus transition (`primary <-> portal`,
    /// `portal(a) <-> portal(b)`) so older non-`MouseAbs` input events never cross to the new
    /// destination (H2).
    focus_fence_seq: Option<u64>,
    /// Last observed `PortalInputRouter::focus_epoch()` used to detect focus transitions caused
    /// either by input routing or layout hide/removal (H2).
    last_focus_epoch: u32,
    /// Last observed `PortalDirectInputBridge::release_generation()` used to detect sink
    /// replacement, unregister, and watchdog releases that clear held portal buttons without
    /// changing `focus_epoch` (R23).
    last_portal_release_gen: u64,
    /// Shared monotonic watermark of the newest accepted discrete `InputEvent` (`KeyDown`,
    /// `KeyUp`, `MouseButton`, or non-focus-exit `ReleaseAll`) across BOTH primary and portal
    /// destinations, used to reject stale `PIKS` snapshots (H3). Continuous pointer/scroll events
    /// and `PIKS` snapshots never advance this watermark (R34 H1).
    last_accepted_discrete_input_seq: Option<u64>,
    /// `true` once any discrete `InputEvent` (sequenced OR unsequenced) has been accepted,
    /// distinguishing unsequenced discrete input history from a snapshot-only lost-press start
    /// so unsequenced releases never borrow a future `last_accepted_snapshot.seq` (R36 H2).
    saw_any_discrete_event: bool,
    /// Highest viewer discrete/snapshot sequence watermark observed at or before the latest
    /// `released_order_epoch` advance (or empty snapshot while `released_order_epoch != 0`), so
    /// 46-byte epoch-based stripping never strips strictly newer future snapshots (`PIKS(11)`
    /// arriving once or twice before `KeyDown(11)`, R33 H1, R34 H1).
    released_epoch_seq_watermark: Option<u64>,
    /// Per-control sequence watermark observed when an unsequenced stamped release
    /// (`KeyUp(0, ep)` / `MouseButton(0, up, ep)`) was accepted, bounding 46-byte `newer_than_floors`
    /// stripping to snapshots at or below that sequence (R34 H1, R37 H2).
    key_unseq_release_seq_watermark: [Option<u64>; 256],
    button_unseq_release_seq_watermark: [Option<u64>; 16],
    /// Viewer `order_epoch` of the active unsequenced stamped release for each key/button (`0`
    /// when none is active), so a subsequently received earlier-epoch sequenced discrete event
    /// (`ev.epoch < unseq_release_epoch`) advances that control's release sequence watermark
    /// (R37 H2).
    key_unseq_release_epoch: [u32; 256],
    button_unseq_release_epoch: [u32; 16],
    /// Monotonic timestamp of the latest discrete input or non-empty `PIKS` forwarded to a portal
    /// (or holding drag-lock buttons without a primary injector), driving the portal watchdog.
    portal_last_activity_us: Option<u64>,
    /// `true` once a discrete press (`KeyDown` / `MouseButton` down) or non-empty `PIKS` was
    /// routed to a portal and has not yet been cleared by `ReleaseAll`, empty `PIKS`, focus loss,
    /// or the watchdog.
    portal_dirty_input: bool,
    /// Monotonic viewer discrete order epoch of the newest accepted epoch-tagged `PIKS` snapshot
    /// (`0` when only legacy 46-byte snapshots have been observed).
    last_accepted_snapshot_order_epoch: u32,
    /// Monotonic viewer discrete order epoch of the newest accepted **non-empty** 50-byte `PIKS`
    /// snapshot (`0` if only empty synthetic 50-byte exit fences have been seen).
    last_accepted_nonempty_50b_epoch: u32,
    /// Highest non-zero sequence observed on an accepted 50-byte `PIKS` snapshot.
    last_accepted_50b_seq: Option<u64>,
    /// Receive timestamp (`rx_us.max(1)`) of the newest accepted stamped unsequenced `KeyDown`
    /// per USB HID scancode (`0` if none active).
    key_unseq_press_us: [u64; 256],
    /// Receive timestamp (`rx_us.max(1)`) of the newest accepted stamped unsequenced
    /// `MouseButton(down)` per button index (`0` if none active).
    button_unseq_press_us: [u64; 16],
    /// Primary keys and buttons released on focus transition (`primary -> portal`) so pre-PIKE
    /// confirming heartbeats that still reflect physically held viewer modifiers (e.g. `Ctrl`)
    /// mask only known exited controls without admitting unrelated stale keys (R31 H2).
    primary_exited_keys: plugged_in_protocol::PressedKeys,
    primary_exited_buttons: u16,
    /// Per-control targeted focus-exit fences (`KeyUp` / `MouseButton(up)` carrying
    /// `INPUT_FLAG_FOCUS_EXIT_FENCE`) so same-epoch 46-byte and 50-byte snapshots cannot restore
    /// drag-lock or held keys after a targeted release when the companion empty snapshot is lost
    /// (R32 H1).
    targeted_exit_key_epochs: [u32; 256],
    targeted_exit_button_epochs: [u32; 16],
    targeted_exit_key_seqs: [u64; 256],
    targeted_exit_button_seqs: [u64; 16],
    /// Epoch/sequence through which a button released by a targeted `FOCUS_EXIT_FENCE` retry must
    /// not be restored into drag-lock by repeated identical or witnessed `PIKS` heartbeats (while
    /// still keeping the button unfenced for genuine re-presses, R42 #1).
    button_leak_suppressed_through_epoch: [u32; 16],
    button_leak_suppressed_through_seq: [u64; 16],
    /// Active gesture currently held down on the primary host OS injector, used to emit targeted
    /// `GesturePinch`/`GestureSwipe(Cancelled)` immediately when focus leaves primary or a
    /// selective exit cancels an older gesture without invoking `injector.release_all()` (R32 M1).
    active_primary_gesture: Option<ActivePrimaryGesture>,
    /// Epoch of the newest accepted epoch-tagged `PIKS` snapshot that held each portal button
    /// (separate from `TransitionOrder::button_order_epochs` so delayed discrete presses pass).
    portal_button_snapshot_epochs: [u32; 16],
    /// Sequence of the newest accepted `PIKS` snapshot that held each portal button (separate from
    /// `TransitionOrder::button_seqs` so delayed discrete presses pass while unstamped selective
    /// exits preserve snapshot-only newer drags).
    portal_button_snapshot_seqs: [u64; 16],
    /// Viewer `order_epoch` watermark at the most recent primary `release_all` (from a `ReleaseAll`
    /// datagram, `PITX` pre-release, portal focus entry, or deadman timeout). Epoch-tagged `PIKS`
    /// snapshots strictly newer than this epoch are proven post-`release_all` even if `seq` did not
    /// advance (e.g. unsequenced events after `release_all`).
    release_all_order_epoch_floor: u32,
    /// `true` when the most recent `guard.key_state.release_all_seq_floor` bump came solely from
    /// a primary deadman firing while a portal held focus (R38 H3), so portal `PIKS` heartbeats
    /// are not rejected by primary's deadman floor while still rejecting real `ReleaseAll` floors.
    primary_deadman_while_portal_focused: bool,
    /// Viewer `order_epoch` of the newest accepted sequenced discrete event (`seq != 0`, `0` if
    /// none or legacy unstamped). Used to reject stale unsequenced `PIKS(seq=0, epoch)` snapshots
    /// generated before sequenced input began while still accepting post-reconnect unsequenced
    /// snapshots.
    last_accepted_discrete_seq_order_epoch: u32,
    /// Viewer `order_epoch` watermark recorded on every portal focus transition so delayed
    /// unsequenced events from the previous focus target cannot cross to the new target.
    focus_fence_order_epoch: u32,
    /// `true` once the peer has sent an `InputEvent` carrying `INPUT_FLAG_PIKS_EPOCH_ACTIVE`
    /// (proving `MAGIC_PIKE` is active on the sending leg, so delayed pre-negotiation 46-byte
    /// legacy `PIKS` frames are immediately rejected even before the first 50-byte `PIKS`).
    peer_piks_epoch_active: bool,
}

impl Drop for PinnedHostInputProcessor {
    fn drop(&mut self) {
        if self.allow_input
            && let Some(ref mut bridge) = self.portal_bridge
        {
            bridge.release_all_portals(self.last_transition_seq, 0);
        }
    }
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
            portal_bridge: None,
            last_transition_seq: 0,
            text_cancel_floor: None,
            last_broadcast_text_fence_seq: None,
            last_abs_pointer_seq: None,
            focus_fence_seq: None,
            last_focus_epoch: 0,
            last_portal_release_gen: 0,
            last_accepted_discrete_input_seq: None,
            saw_any_discrete_event: false,
            released_epoch_seq_watermark: None,
            key_unseq_release_seq_watermark: [None; 256],
            button_unseq_release_seq_watermark: [None; 16],
            key_unseq_release_epoch: [0; 256],
            button_unseq_release_epoch: [0; 16],
            portal_last_activity_us: None,
            portal_dirty_input: false,
            last_accepted_snapshot_order_epoch: 0,
            last_accepted_nonempty_50b_epoch: 0,
            last_accepted_50b_seq: None,
            key_unseq_press_us: [0; 256],
            button_unseq_press_us: [0; 16],
            primary_exited_keys: plugged_in_protocol::PressedKeys::EMPTY,
            primary_exited_buttons: 0,
            targeted_exit_key_epochs: [0; 256],
            targeted_exit_button_epochs: [0; 16],
            targeted_exit_key_seqs: [0; 256],
            targeted_exit_button_seqs: [0; 16],
            button_leak_suppressed_through_epoch: [0; 16],
            button_leak_suppressed_through_seq: [0; 16],
            active_primary_gesture: None,
            portal_button_snapshot_epochs: [0; 16],
            portal_button_snapshot_seqs: [0; 16],
            release_all_order_epoch_floor: 0,
            primary_deadman_while_portal_focused: false,
            last_accepted_discrete_seq_order_epoch: 0,
            focus_fence_order_epoch: 0,
            peer_piks_epoch_active: false,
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
            portal_bridge: None,
            last_transition_seq: 0,
            text_cancel_floor: None,
            last_broadcast_text_fence_seq: None,
            last_abs_pointer_seq: None,
            focus_fence_seq: None,
            last_focus_epoch: 0,
            last_portal_release_gen: 0,
            last_accepted_discrete_input_seq: None,
            saw_any_discrete_event: false,
            released_epoch_seq_watermark: None,
            key_unseq_release_seq_watermark: [None; 256],
            button_unseq_release_seq_watermark: [None; 16],
            key_unseq_release_epoch: [0; 256],
            button_unseq_release_epoch: [0; 16],
            portal_last_activity_us: None,
            portal_dirty_input: false,
            last_accepted_snapshot_order_epoch: 0,
            last_accepted_nonempty_50b_epoch: 0,
            last_accepted_50b_seq: None,
            key_unseq_press_us: [0; 256],
            button_unseq_press_us: [0; 16],
            primary_exited_keys: plugged_in_protocol::PressedKeys::EMPTY,
            primary_exited_buttons: 0,
            targeted_exit_key_epochs: [0; 256],
            targeted_exit_button_epochs: [0; 16],
            targeted_exit_key_seqs: [0; 256],
            targeted_exit_button_seqs: [0; 16],
            button_leak_suppressed_through_epoch: [0; 16],
            button_leak_suppressed_through_seq: [0; 16],
            active_primary_gesture: None,
            portal_button_snapshot_epochs: [0; 16],
            portal_button_snapshot_seqs: [0; 16],
            release_all_order_epoch_floor: 0,
            primary_deadman_while_portal_focused: false,
            last_accepted_discrete_seq_order_epoch: 0,
            focus_fence_order_epoch: 0,
            peer_piks_epoch_active: false,
        }
    }

    /// Attach a [`portal::PortalDirectInputBridge`] for direct zero-injector portal input bypass.
    #[must_use]
    pub fn with_portal_bridge(mut self, mut bridge: portal::PortalDirectInputBridge) -> Self {
        bridge.set_allow_input(self.allow_input);
        self.last_focus_epoch = bridge.router().focus_epoch();
        self.last_portal_release_gen = bridge.release_generation();
        self.portal_bridge = Some(bridge);
        self
    }

    /// Install or clear the [`portal::PortalDirectInputBridge`].
    pub fn set_portal_bridge(&mut self, bridge: Option<portal::PortalDirectInputBridge>) {
        self.portal_bridge = bridge.map(|mut b| {
            b.set_allow_input(self.allow_input);
            self.last_focus_epoch = b.router().focus_epoch();
            self.last_portal_release_gen = b.release_generation();
            b
        });
    }

    /// Inspect the attached [`portal::PortalDirectInputBridge`], if any.
    #[must_use]
    pub const fn portal_bridge(&self) -> Option<&portal::PortalDirectInputBridge> {
        self.portal_bridge.as_ref()
    }

    /// Mutably access the attached [`portal::PortalDirectInputBridge`], if any.
    #[must_use]
    pub const fn portal_bridge_mut(&mut self) -> Option<&mut portal::PortalDirectInputBridge> {
        self.portal_bridge.as_mut()
    }

    pub(crate) fn take_portal_bridge(&mut self) -> Option<portal::PortalDirectInputBridge> {
        self.portal_bridge.take()
    }

    pub(crate) fn last_transition_seq(&self) -> u64 {
        self.last_transition_seq
    }

    fn note_transition_seq(&mut self, seq: u64) {
        if seq != 0
            && (self.last_transition_seq == 0
                || (seq.wrapping_sub(self.last_transition_seq) as i64) > 0)
        {
            self.last_transition_seq = seq;
        }
    }

    fn note_accepted_discrete_input_seq(&mut self, seq: u64) {
        if seq != 0
            && self
                .last_accepted_discrete_input_seq
                .is_none_or(|prev| pinned_seq_is_strictly_newer(seq, prev))
        {
            self.last_accepted_discrete_input_seq = Some(seq);
        }
    }

    fn current_discrete_or_snapshot_seq(&self) -> u64 {
        let mut best = self.last_accepted_discrete_input_seq.unwrap_or(0);
        if let Some(snap) = self.last_accepted_snapshot
            && snap.seq != 0
            && (best == 0 || seq_lt_u64(best, snap.seq))
        {
            best = snap.seq;
        }
        if let Some(fence) = self.focus_fence_seq
            && fence != 0
            && (best == 0 || seq_lt_u64(best, fence))
        {
            best = fence;
        }
        best
    }

    fn discrete_seq_for_unseq_release_opt(&self) -> Option<u64> {
        // Use the last accepted sequenced discrete `InputEvent` watermark. Fall back to
        // `last_accepted_snapshot.seq` (or `Some(0)` when neither exists) ONLY when no discrete
        // `InputEvent` (sequenced or unsequenced) has been accepted yet (lost-press snapshot-only
        // start). When only unsequenced discrete events have arrived (`saw_any_discrete_event ==
        // true`, `last_accepted_discrete_input_seq == None`), return only `focus_fence_seq` so a
        // future `PIKS(12)` overtaking `Ctrl↑(0, e2)` never inflates the release watermark (R35 H1,
        // R36 H2).
        let base = if let Some(seq) = self.last_accepted_discrete_input_seq {
            Some(seq)
        } else if !self.saw_any_discrete_event {
            Some(self.last_accepted_snapshot.map_or(0, |s| s.seq))
        } else {
            None
        };
        match (base, self.focus_fence_seq.filter(|&f| f != 0)) {
            (Some(b), Some(f)) => Some(if b == 0 || seq_lt_u64(b, f) { f } else { b }),
            (Some(b), None) => Some(b),
            (None, Some(f)) => Some(f),
            (None, None) => None,
        }
    }

    fn discrete_seq_for_unseq_release(&self) -> u64 {
        self.discrete_seq_for_unseq_release_opt().unwrap_or(0)
    }

    fn bump_released_epoch_seq_watermark(&mut self, seq: u64) {
        // When the release carries an explicit non-zero `seq` (e.g. `ReleaseAll(8, ep=2)` or
        // empty `PIKS(9)`), use that exact sequence without borrowing a higher
        // `last_accepted_snapshot` sequence from a future snapshot that overtook the release
        // (R35 H1).
        let candidate = if seq != 0 {
            seq
        } else {
            self.discrete_seq_for_unseq_release()
        };
        if candidate != 0
            && self
                .released_epoch_seq_watermark
                .is_none_or(|prev| seq_lt_u64(prev, candidate))
        {
            self.released_epoch_seq_watermark = Some(candidate);
        }
    }

    fn advance_text_cancel_floor(&mut self, fence_seq: u64) -> bool {
        let advanced = self
            .text_cancel_floor
            .is_none_or(|prev| seq_lt_u64(prev, fence_seq));
        if advanced {
            self.text_cancel_floor = Some(fence_seq);
        }
        self.text_deduper.advance_fence(fence_seq);
        advanced
    }

    fn apply_text_fence(&mut self, fence_seq: u64) {
        let _ = self.advance_text_cancel_floor(fence_seq);
        if let Some(ref bridge) = self.portal_bridge {
            let ptxf = crate::pinned::encode_ptxf_datagram(fence_seq);
            let all_ok = bridge.forward_text_fence(fence_seq, &ptxf);
            if all_ok
                && self
                    .last_broadcast_text_fence_seq
                    .is_none_or(|prev| seq_lt_u64(prev, fence_seq))
            {
                self.last_broadcast_text_fence_seq = Some(fence_seq);
            }
        }
    }

    /// Emit a targeted `GesturePinch`/`GestureSwipe(Cancelled)` to the primary host injector when
    /// an active primary gesture is invalidated without invoking `injector.release_all()` (R32 M1).
    fn cancel_active_primary_gesture(&mut self, rx_us: u64) {
        let Some(gesture) = self.active_primary_gesture.take() else {
            return;
        };
        let Some(ref mut guard) = self.input_guard else {
            return;
        };
        let ev = match gesture {
            ActivePrimaryGesture::Pinch => plugged_in_protocol::InputEvent::gesture_pinch(
                0,
                rx_us,
                plugged_in_protocol::ScrollPhase::Cancelled,
                0,
                0,
            ),
            ActivePrimaryGesture::Swipe { fingers } => plugged_in_protocol::InputEvent::new(
                0,
                rx_us,
                plugged_in_protocol::InputKind::GestureSwipe,
                plugged_in_protocol::pack_gesture_code(
                    plugged_in_protocol::ScrollPhase::Cancelled,
                    fingers,
                ),
                0,
                0,
            ),
        };
        let _ = guard.injector.inject(&ev);
    }

    /// Selectively release all held keys and buttons whose viewer `order_epoch` is at or below
    /// `exit_epoch` (preserving strictly newer post-re-entry controls `> exit_epoch`) and advance
    /// `TransitionOrder::released_order_epoch` up through `exit_epoch` without altering sequence
    /// watermarks, `release_all_seq_floor`, or `last_activity_us` (R19 H1 / R20 H5 / R21 M7).
    fn apply_selective_epoch_release(
        &mut self,
        exit_epoch: u32,
        gesture_exit: Option<(u64, u64)>,
        rx_us: u64,
    ) -> u32 {
        self.apply_selective_epoch_release_inner(exit_epoch, gesture_exit, true, rx_us)
            .0
    }

    fn apply_selective_epoch_release_inner(
        &mut self,
        exit_epoch: u32,
        gesture_exit: Option<(u64, u64)>,
        is_focus_exit: bool,
        rx_us: u64,
    ) -> (u32, bool) {
        use std::sync::atomic::Ordering;

        let had_active_gesture = self.order.has_active_preserved_gesture();
        if is_focus_exit {
            self.order
                .apply_selective_focus_exit_epoch(exit_epoch, gesture_exit);
        } else {
            let exit_seq = gesture_exit.map_or(0, |(ev_seq, _)| ev_seq);
            self.order
                .apply_selective_ordinary_release_epoch(exit_epoch, exit_seq);
        }
        self.bump_released_epoch_seq_watermark(
            gesture_exit.map_or(0, |(ev_seq, tx_seq)| ev_seq.max(tx_seq)),
        );
        let gesture_cancelled = had_active_gesture && !self.order.has_active_preserved_gesture();
        if gesture_cancelled {
            self.cancel_active_primary_gesture(rx_us);
        }
        let mut released = 0u32;
        if let Some(ref mut guard) = self.input_guard {
            let mut keep_keys = plugged_in_protocol::PressedKeys::default();
            guard.key_state.pressed_keys().for_each_set(|k| {
                let k_epoch = self.order.key_order_epoch(k);
                if k_epoch != 0 && (k_epoch.wrapping_sub(exit_epoch) as i32) > 0 {
                    keep_keys.insert(k);
                }
            });
            let mut keep_buttons = 0u16;
            let primary_btns = guard.key_state.pressed_buttons();
            for b in 0..16u8 {
                if (primary_btns & (1u16 << b)) != 0 {
                    let b_epoch = self.order.button_order_epoch(b);
                    if b_epoch != 0 && (b_epoch.wrapping_sub(exit_epoch) as i32) > 0 {
                        keep_buttons |= 1u16 << b;
                    }
                }
            }
            let injector = guard.injector.as_mut();
            let res = guard.key_state.try_reconcile_releases_preserving_activity(
                keep_keys,
                keep_buttons,
                |tr| inject_pinned_key_transition(injector, tr, rx_us),
            );
            released = res.released;
            if released > 0 {
                self.stats
                    .injected_events
                    .fetch_add(u64::from(released), Ordering::Release);
            }
        }
        let portal_keys = self
            .portal_bridge
            .as_ref()
            .map_or(plugged_in_protocol::PressedKeys::EMPTY, |br| {
                br.focused_portal_forwarded_keys()
            });
        for k in 0..=255u8 {
            let keep_primary = self
                .input_guard
                .as_ref()
                .is_some_and(|g| g.key_state.pressed_keys().contains(k));
            let k_epoch = self.order.key_order_epoch(k);
            let keep_portal = portal_keys.contains(k)
                && k_epoch != 0
                && (k_epoch.wrapping_sub(exit_epoch) as i32) > 0;
            if !keep_primary && !keep_portal {
                self.key_unseq_press_us[usize::from(k)] = 0;
            }
        }
        let mut retained_btns = self
            .input_guard
            .as_ref()
            .map_or(0u16, |g| g.key_state.pressed_buttons());
        if let Some(ref mut bridge) = self.portal_bridge {
            let mut portal_keep_btns = 0u16;
            let cur_portal_btns = bridge.router().held_buttons();
            for b in 0..16u8 {
                if (cur_portal_btns & (1u16 << b)) != 0 {
                    let idx = usize::from(b);
                    let eff_epoch = newer_order_epoch(
                        self.order.button_order_epoch(b),
                        self.portal_button_snapshot_epochs[idx],
                    );
                    if eff_epoch != 0 && (eff_epoch.wrapping_sub(exit_epoch) as i32) > 0 {
                        portal_keep_btns |= 1u16 << b;
                    } else {
                        self.portal_button_snapshot_epochs[idx] = 0;
                    }
                }
            }
            bridge.sync_held_buttons(portal_keep_btns);
            retained_btns |= portal_keep_btns;
        }
        for b in 0..16u8 {
            if (retained_btns & (1u16 << b)) == 0 {
                self.button_unseq_press_us[usize::from(b)] = 0;
            }
        }
        (released, gesture_cancelled)
    }

    /// Selectively release all held keys and buttons whose accepted sequence is at or below
    /// `exit_seq` (preserving strictly newer controls `> exit_seq`) without modifying
    /// `last_activity_us` (R21 H6 / M7).
    fn apply_selective_seq_release(&mut self, exit_seq: u64, exit_tx_seq: u64, rx_us: u64) -> u32 {
        use std::sync::atomic::Ordering;

        let had_active_gesture = self.order.has_active_preserved_gesture();
        self.order
            .apply_selective_focus_exit_seq(exit_seq, exit_tx_seq);
        if had_active_gesture && !self.order.has_active_preserved_gesture() {
            self.cancel_active_primary_gesture(rx_us);
        }
        let mut released = 0u32;
        if let Some(ref mut guard) = self.input_guard {
            let mut keep_keys = plugged_in_protocol::PressedKeys::default();
            guard.key_state.pressed_keys().for_each_set(|k| {
                let k_seq = self.order.key_seq(k);
                if k_seq == 0 || !seq_le_u64(k_seq, exit_seq) {
                    keep_keys.insert(k);
                }
            });
            let mut keep_buttons = 0u16;
            let primary_btns = guard.key_state.pressed_buttons();
            for b in 0..16u8 {
                if (primary_btns & (1u16 << b)) != 0 {
                    let b_seq = self.order.button_seq(b);
                    if b_seq == 0 || !seq_le_u64(b_seq, exit_seq) {
                        keep_buttons |= 1u16 << b;
                    }
                }
            }
            let injector = guard.injector.as_mut();
            let res = guard.key_state.try_reconcile_releases_preserving_activity(
                keep_keys,
                keep_buttons,
                |tr| inject_pinned_key_transition(injector, tr, rx_us),
            );
            released = res.released;
            if released > 0 {
                self.stats
                    .injected_events
                    .fetch_add(u64::from(released), Ordering::Release);
            }
        }
        let portal_keys = self
            .portal_bridge
            .as_ref()
            .map_or(plugged_in_protocol::PressedKeys::EMPTY, |br| {
                br.focused_portal_forwarded_keys()
            });
        for k in 0..=255u8 {
            let keep_primary = self
                .input_guard
                .as_ref()
                .is_some_and(|g| g.key_state.pressed_keys().contains(k));
            let k_seq = self.order.key_seq(k);
            let keep_portal =
                portal_keys.contains(k) && (k_seq == 0 || !seq_le_u64(k_seq, exit_seq));
            if !keep_primary && !keep_portal {
                self.key_unseq_press_us[usize::from(k)] = 0;
            }
        }
        let mut retained_btns = self
            .input_guard
            .as_ref()
            .map_or(0u16, |g| g.key_state.pressed_buttons());
        if let Some(ref mut bridge) = self.portal_bridge {
            let mut portal_keep_btns = 0u16;
            let cur_portal_btns = bridge.router().held_buttons();
            for b in 0..16u8 {
                if (cur_portal_btns & (1u16 << b)) != 0 {
                    let idx = usize::from(b);
                    let b_seq = self.order.button_seq(b);
                    let snap_seq = self.portal_button_snapshot_seqs[idx];
                    let eff_seq = if b_seq == 0 {
                        snap_seq
                    } else if snap_seq == 0 || !seq_lt_u64(b_seq, snap_seq) {
                        b_seq
                    } else {
                        snap_seq
                    };
                    if eff_seq == 0 || !seq_le_u64(eff_seq, exit_seq) {
                        portal_keep_btns |= 1u16 << b;
                    } else {
                        self.portal_button_snapshot_epochs[idx] = 0;
                        self.portal_button_snapshot_seqs[idx] = 0;
                    }
                }
            }
            bridge.sync_held_buttons(portal_keep_btns);
            retained_btns |= portal_keep_btns;
        }
        for b in 0..16u8 {
            if (retained_btns & (1u16 << b)) == 0 {
                self.button_unseq_press_us[usize::from(b)] = 0;
            }
        }
        released
    }

    fn sync_focus_epoch_fence(&mut self, fence_seq: u64, extra_order_epoch: u32) {
        self.sync_focus_epoch_fence_inner(fence_seq, extra_order_epoch, true);
    }

    fn sync_focus_epoch_fence_inner(
        &mut self,
        fence_seq: u64,
        extra_order_epoch: u32,
        fence_gestures: bool,
    ) {
        let (current_epoch, current_release_gen, active_target, cur_portal_btns, departed_controls) = {
            let Some(ref mut bridge) = self.portal_bridge else {
                return;
            };
            let current_epoch = bridge.router().focus_epoch();
            let current_release_gen = bridge.release_generation();
            let active_target = bridge.active_target();
            let cur_portal_btns = bridge.router().held_buttons();
            let departed_controls = if current_epoch != self.last_focus_epoch {
                Some(bridge.take_departed_portal_exited_controls())
            } else {
                None
            };
            (
                current_epoch,
                current_release_gen,
                active_target,
                cur_portal_btns,
                departed_controls,
            )
        };
        if current_epoch != self.last_focus_epoch
            || current_release_gen != self.last_portal_release_gen
        {
            if current_epoch != self.last_focus_epoch {
                self.primary_deadman_while_portal_focused = false;
                if let Some((ex_keys, ex_btns)) = departed_controls
                    && active_target == plugged_in_protocol::InputTarget::PrimaryHost
                {
                    for w in 0..4 {
                        self.primary_exited_keys.0[w] |= ex_keys.0[w];
                    }
                    self.primary_exited_buttons |= ex_btns;
                }
            }
            self.last_focus_epoch = current_epoch;
            self.last_portal_release_gen = current_release_gen;
            self.key_unseq_press_us = [0; 256];
            self.button_unseq_press_us = [0; 16];
            if fence_gestures {
                self.order.fence_gesture_focus_exit(fence_seq);
            }
            if fence_seq != 0 {
                if self
                    .focus_fence_seq
                    .is_none_or(|prev| seq_le_u64(prev, fence_seq))
                {
                    self.focus_fence_seq = Some(fence_seq);
                }
                self.order.fence_empty_key_snapshot(fence_seq);
            }
            let mut high_order_epoch = self.order.highest_seen_order_epoch();
            if extra_order_epoch != 0
                && (high_order_epoch == 0
                    || (extra_order_epoch.wrapping_sub(high_order_epoch) as i32) > 0)
            {
                high_order_epoch = extra_order_epoch;
            }
            if high_order_epoch != 0
                && (self.focus_fence_order_epoch == 0
                    || (high_order_epoch.wrapping_sub(self.focus_fence_order_epoch) as i32) > 0)
            {
                self.focus_fence_order_epoch = high_order_epoch;
            }
            if high_order_epoch != 0 {
                // Local portal hide/remove or focus switch invalidated controls at or below
                // `high_order_epoch`; advance `released_order_epoch` so delayed equal-epoch held
                // `PIKS` snapshots arriving before the next pointer event cannot reinstate
                // drag-lock on the primary host (R22).
                self.order
                    .apply_selective_focus_exit_epoch(high_order_epoch, None);
                self.bump_released_epoch_seq_watermark(fence_seq);
            }
            for b in 0..16u8 {
                if (cur_portal_btns & (1u16 << b)) == 0 {
                    self.portal_button_snapshot_epochs[usize::from(b)] = 0;
                    self.portal_button_snapshot_seqs[usize::from(b)] = 0;
                }
            }
        }
    }

    /// Forward any genuine upstream portal `PTXA` confirmations that have arrived since the last
    /// poll back to the downstream viewer on `ctrl_session`.
    pub fn poll_portal_text_acks<S: plugged_in_transport::TransportSession>(
        &mut self,
        ctrl_session: &S,
    ) {
        if let Some(ref mut bridge) = self.portal_bridge {
            bridge.drain_confirmed_text_acks(|ack| {
                if let Some(pkt) = encode_ptxa_datagram(&ack) {
                    let _ = ctrl_session.send_raw_datagram(pkt);
                }
            });
        }
    }

    /// Asynchronously wait for the next genuine upstream portal `PTXA` confirmation.
    pub(crate) async fn recv_portal_text_ack(
        &mut self,
    ) -> Option<plugged_in_protocol::TextCommitAckData> {
        match self.portal_bridge.as_mut() {
            Some(bridge) => bridge.recv_confirmed_text_ack().await,
            None => std::future::pending().await,
        }
    }

    pub(crate) fn has_portal_text_ack_rx(&self) -> bool {
        self.portal_bridge
            .as_ref()
            .is_some_and(portal::PortalDirectInputBridge::has_text_ack_rx)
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

    /// Returns `true` when either primary `key_state` has held/dirty inputs or the portal router
    /// tracks held drag-lock buttons or active portal focus (so portal-only sessions arm the
    /// input watchdog too).
    #[must_use]
    pub fn has_active_held_state(&self) -> bool {
        self.input_guard
            .as_ref()
            .is_some_and(|g| g.key_state.has_held_inputs() || g.key_state.has_dirty_releases())
            || self
                .portal_bridge
                .as_ref()
                .is_some_and(portal::PortalDirectInputBridge::has_held_buttons_or_portal_focus)
    }

    /// Run one 100 ms host deadman + dirty-release retry tick at monotonic timestamp `now_us`.
    /// Returns the total number of releases confirmed on this tick.
    pub fn tick(&mut self, now_us: u64) -> u32 {
        use std::sync::atomic::Ordering;

        if !self.allow_input {
            return 0;
        }
        let portal_focused = self.portal_bridge.as_ref().is_some_and(|br| {
            matches!(
                br.router().active_target(),
                plugged_in_protocol::InputTarget::Portal(_)
            )
        });
        let mut released = 0u32;
        let mut primary_confirmed_clear = false;
        let primary_still_held = if let Some(ref mut guard) = self.input_guard {
            let injector = guard.injector.as_mut();
            injector.poll_inactivity();
            if guard.key_state.has_dirty_releases() {
                let retry = guard
                    .key_state
                    .retry_dirty_releases(|tr| inject_pinned_key_transition(injector, tr, now_us));
                released = released.saturating_add(retry.released);
                if retry.released > 0 {
                    primary_confirmed_clear = true;
                }
            }
            let (fired, deadman) = guard.key_state.try_check_deadman(
                now_us,
                crate::pinned::PINNED_DEADMAN_TIMEOUT_US,
                |tr| inject_pinned_key_transition(injector, tr, now_us),
            );
            released = released.saturating_add(deadman.released);
            if fired {
                primary_confirmed_clear = true;
                // Do not advance the shared `release_all_order_epoch_floor` up into the portal's
                // newer input epochs when a portal holds focus (for example when a failed primary
                // Ctrl release from portal entry finally clears via deadman while a fresh portal
                // drag is active, R38 H3).
                if !portal_focused {
                    self.release_all_order_epoch_floor = self.order.highest_seen_order_epoch();
                    self.primary_deadman_while_portal_focused = false;
                } else {
                    self.primary_deadman_while_portal_focused = true;
                }
                let portal_keys = self
                    .portal_bridge
                    .as_ref()
                    .map_or(plugged_in_protocol::PressedKeys::EMPTY, |br| {
                        br.focused_portal_forwarded_keys()
                    });
                for k in 0..=255u8 {
                    if !portal_keys.contains(k) {
                        self.key_unseq_press_us[usize::from(k)] = 0;
                    }
                }
                if !guard.key_state.has_held_inputs() {
                    let portal_btns = self
                        .portal_bridge
                        .as_ref()
                        .map_or(0u16, |br| br.router().held_buttons());
                    for b in 0..16u8 {
                        if (portal_btns & (1u16 << b)) == 0 {
                            self.button_unseq_press_us[usize::from(b)] = 0;
                        }
                    }
                }
            }
            if released > 0 {
                self.stats
                    .injected_events
                    .fetch_add(u64::from(released), Ordering::Release);
            }
            guard.key_state.has_held_inputs() || guard.key_state.has_dirty_releases()
        } else {
            false
        };

        let tx_seq = self.last_transition_seq;
        if let Some(ref mut bridge) = self.portal_bridge {
            bridge.poll_piks_epoch_reconciliation();
            let portal_focused = matches!(
                bridge.router().active_target(),
                plugged_in_protocol::InputTarget::Portal(_)
            );
            let portal_timed_out = (self.portal_dirty_input || bridge.router().held_buttons() != 0)
                && self.portal_last_activity_us.is_some_and(|last| {
                    now_us.saturating_sub(last) >= crate::pinned::PINNED_DEADMAN_TIMEOUT_US
                });
            // Only clear portal drag-lock from a primary dirty-release retry or primary deadman
            // when focus is on PrimaryHost (`!portal_focused`). When a portal holds focus (for
            // example after a failed primary Ctrl release during portal entry retries at 100 ms
            // while a fresh portal drag is active), the portal's own deadman timer governs it
            // (R37 H3).
            if (!portal_focused && primary_confirmed_clear && !primary_still_held)
                || portal_timed_out
            {
                let portal_released = bridge.reconcile_watchdog_release(tx_seq, now_us);
                self.portal_last_activity_us = None;
                self.portal_dirty_input = false;
                self.button_unseq_press_us = [0; 16];
                self.portal_button_snapshot_epochs = [0; 16];
                self.portal_button_snapshot_seqs = [0; 16];
                if portal_released {
                    released = released.saturating_add(1);
                }
                self.sync_focus_epoch_fence(tx_seq, 0);
            } else if !primary_still_held && !bridge.has_held_buttons_or_portal_focus() {
                self.portal_dirty_input = false;
                self.portal_last_activity_us = None;
            }
        }
        if released > 0 {
            let held_primary_btns = self
                .input_guard
                .as_ref()
                .map_or(0u16, |g| g.key_state.pressed_buttons());
            let held_portal_btns = self
                .portal_bridge
                .as_ref()
                .map_or(0, |b| b.router().held_buttons());
            let still_held_btns = held_primary_btns | held_portal_btns;
            for b in 0..16u8 {
                if (still_held_btns & (1u16 << b)) == 0 {
                    self.order.clear_held_and_restored_release_floors(
                        plugged_in_protocol::InputKind::MouseButton,
                        u16::from(b),
                    );
                }
            }
            if !self
                .input_guard
                .as_ref()
                .is_some_and(|g| g.key_state.has_held_inputs())
                && !self
                    .portal_bridge
                    .as_ref()
                    .is_some_and(|b| b.has_held_buttons_or_portal_focus())
            {
                self.order.clear_all_held_and_restored_release_floors();
            }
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
        if dgram.len() == plugged_in_protocol::PORTAL_KEYFRAME_REQUEST_WIRE_LEN
            && dgram[0..4] == plugged_in_protocol::MAGIC_PKFR
        {
            if let Some(ref bridge) = self.portal_bridge {
                let _ = bridge.handle_portal_control_datagram(dgram);
            }
            return PinnedControlDatagramOutcome::Ignored;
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
            if !data.is_valid() {
                send_ack(false);
                return PinnedControlDatagramOutcome::TextCommit {
                    seq: data.seq,
                    accepted: false,
                };
            }
            if let Some(ref bridge) = self.portal_bridge
                && bridge.text_owner_entry(data.seq).is_none()
                && bridge.is_evicted_text_seq(data.seq)
            {
                // Ownership history for `data.seq` was evicted from the bounded ring (H6/H7):
                // drop silently BEFORE `text_cancel_floor` / `text_deduper` so replayed portal
                // commits never route to primary or emit a synthetic `PTXA(false)`.
                return PinnedControlDatagramOutcome::Ignored;
            }
            // Destination-independent cancellation check (H1): reject ANY `PITX(seq)` at or below
            // `text_cancel_floor` (only advances on explicit `PTXF` / fenced `PIFN`, never on
            // normal primary commits) BEFORE routing to any portal or primary host.
            let below_cancel_floor = self
                .text_cancel_floor
                .is_some_and(|floor| seq_le_u64(data.seq, floor));
            if below_cancel_floor {
                send_ack(false);
                return PinnedControlDatagramOutcome::TextCommit {
                    seq: data.seq,
                    accepted: false,
                };
            }
            // Known portal owners bypass primary `text_deduper` so a later primary commit never
            // triggers a contradictory synthetic `PTXA(false)` (H6/H7). Drop silently without
            // mutating ownership if retired, replaced, or suspended for relay (H11).
            if let Some(ref mut bridge) = self.portal_bridge
                && let Some(portal::TextCommitOwner::Portal {
                    stream_id,
                    incarnation,
                }) = bridge.text_owner_entry(data.seq)
            {
                if incarnation == 0
                    || bridge.stream_incarnation(stream_id) != incarnation
                    || bridge.is_relay_suspended()
                {
                    return PinnedControlDatagramOutcome::TextCommit {
                        seq: data.seq,
                        accepted: false,
                    };
                }
                let forwarded = bridge.forward_text_commit_to(stream_id, dgram);
                self.poll_portal_text_acks(ctrl_session);
                return PinnedControlDatagramOutcome::TextCommit {
                    seq: data.seq,
                    accepted: forwarded,
                };
            }
            let dedup_decision = self.text_deduper.check(data.seq);
            if matches!(
                dedup_decision,
                plugged_in_protocol::TextCommitDecision::Rejected
                    | plugged_in_protocol::TextCommitDecision::Duplicate { accepted: false }
            ) {
                send_ack(false);
                return PinnedControlDatagramOutcome::TextCommit {
                    seq: data.seq,
                    accepted: false,
                };
            }
            if let Some(ref mut bridge) = self.portal_bridge
                && bridge.text_owner_entry(data.seq).is_none()
            {
                match bridge.router().route_text_commit_target() {
                    plugged_in_protocol::InputTarget::Portal(stream_id) => {
                        if bridge.stream_incarnation(stream_id) == 0 || bridge.is_relay_suspended()
                        {
                            send_ack(false);
                            return PinnedControlDatagramOutcome::TextCommit {
                                seq: data.seq,
                                accepted: false,
                            };
                        }
                        bridge.record_text_owner(
                            data.seq,
                            plugged_in_protocol::InputTarget::Portal(stream_id),
                        );
                        // Forward to the bound portal upstream VO sink and fail closed:
                        // never fabricate a synthetic `PTXA` before genuine upstream
                        // confirmation.
                        let forwarded = bridge.forward_text_commit_to(stream_id, dgram);
                        self.poll_portal_text_acks(ctrl_session);
                        return PinnedControlDatagramOutcome::TextCommit {
                            seq: data.seq,
                            accepted: forwarded,
                        };
                    }
                    plugged_in_protocol::InputTarget::PrimaryHost => {
                        bridge.record_text_owner(
                            data.seq,
                            plugged_in_protocol::InputTarget::PrimaryHost,
                        );
                    }
                }
            }
            if self.input_guard.is_none() {
                send_ack(false);
                return PinnedControlDatagramOutcome::TextCommit {
                    seq: data.seq,
                    accepted: false,
                };
            }
            let accepted = match dedup_decision {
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
                        self.release_all_order_epoch_floor = self.order.highest_seen_order_epoch();
                        self.primary_deadman_while_portal_focused = false;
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
            self.apply_text_fence(fence_seq);
            return PinnedControlDatagramOutcome::TextFence(fence_seq);
        }
        if (dgram.len() == KEY_STATE_SNAPSHOT_DATAGRAM_LEN
            || dgram.len() == plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN)
            && dgram[0..4] == MAGIC_PIKS
        {
            // Hard refusal: `PIKS` snapshots on a `ViewOnly` session are never decoded,
            // counted as viewer activity, or applied.
            if !self.allow_input {
                return PinnedControlDatagramOutcome::Ignored;
            }
            let Some((snapshot, snap_order_epoch)) =
                KeyStateSnapshot::decode_datagram_with_epoch(dgram)
            else {
                return PinnedControlDatagramOutcome::Ignored;
            };
            self.note_control_rx();
            // Synchronise focus fence if an external local portal hide/remove changed
            // `focus_epoch` before this `PIKS` snapshot arrived (R22).
            self.sync_focus_epoch_fence(self.last_transition_seq, 0);
            // sequence watermark and viewer discrete order epoch BEFORE mutating drag-lock state
            // or forwarding to any portal (H3). Unsequenced (`snapshot.seq == 0`) snapshots are
            // accepted ONLY when epoch-tagged (`snap_order_epoch != 0`) and not older than any
            // previously accepted viewer-stamped sequenced discrete input (H2). Once ANY 50-byte
            // epoch-tagged `PIKS` has been accepted, delayed pre-negotiation legacy 46-byte `PIKS`
            // frames (`snap_order_epoch == 0`) are rejected (M1).
            // Pre-PIKE 46-byte heartbeats (`snap_order_epoch == 0`) sent after focus re-entry plus
            // an unsequenced (`seq == 0`) stamped press still carry the viewer's pre-re-entry
            // discrete `snapshot.seq <= focus_fence_seq`, and may also still carry modifiers (e.g.
            // physically held `Ctrl`) that were exited on focus loss. Mask ONLY known focus-exited
            // controls before evaluating the confirmation predicate, requiring at least one
            // unmasked held control and proving EVERY unmasked control is a post-fence unsequenced
            // press so unrelated stale controls remain rejected (R30 H1, R31 H2).
            // Mask ONLY focus-exited controls belonging to the CURRENT destination:
            // - Focused portal: that active portal slot's exited controls only.
            // - Primary host: `self.primary_exited_*` only (retired independently on primary
            //   physical press/release without cancelling unfocused portals' upstream retries,
            //   R31 H2, R32 H3, R42 #2).
            let focused_portal = self.portal_bridge.as_ref().is_some_and(|b| {
                matches!(
                    b.active_target(),
                    plugged_in_protocol::InputTarget::Portal(_)
                )
            });
            let (mut known_exited_keys, mut known_exited_buttons) = if focused_portal {
                self.portal_bridge.as_ref().map_or(
                    (plugged_in_protocol::PressedKeys::EMPTY, 0u16),
                    |br| {
                        (
                            br.focused_portal_exited_keys(),
                            br.focused_portal_exited_buttons(),
                        )
                    },
                )
            } else {
                (self.primary_exited_keys, self.primary_exited_buttons)
            };
            // Proven active unsequenced presses always override historical exit masks (R32 H3).
            for k in 0..=255u8 {
                if self.key_unseq_press_us[usize::from(k)] != 0 {
                    known_exited_keys.remove(k);
                }
            }
            for b in 0..16u8 {
                if self.button_unseq_press_us[usize::from(b)] != 0 {
                    known_exited_buttons &= !(1u16 << b);
                }
            }
            let confirms_only_post_fence_unseq = snap_order_epoch == 0
                && snapshot.has_held_inputs()
                && self.order.highest_seen_order_epoch() != 0
                && (self.focus_fence_order_epoch == 0
                    || (self
                        .order
                        .highest_seen_order_epoch()
                        .wrapping_sub(self.focus_fence_order_epoch)
                        as i32)
                        > 0)
                && {
                    let mut unmasked_keys = snapshot.held_keys;
                    for w in 0..4 {
                        unmasked_keys.0[w] &= !known_exited_keys.0[w];
                    }
                    let unmasked_buttons = snapshot.held_buttons & !known_exited_buttons;
                    let mut all_proven = !unmasked_keys.is_empty() || unmasked_buttons != 0;
                    unmasked_keys.for_each_set(|k| {
                        let k_ep = self.order.key_order_epoch(k);
                        if self.key_unseq_press_us[usize::from(k)] == 0
                            || k_ep == 0
                            || (self.focus_fence_order_epoch != 0
                                && (k_ep.wrapping_sub(self.focus_fence_order_epoch) as i32) <= 0)
                        {
                            all_proven = false;
                        }
                    });
                    if all_proven && unmasked_buttons != 0 {
                        for b in 0..16u8 {
                            if (unmasked_buttons & (1u16 << b)) != 0 {
                                let b_ep = self.order.button_order_epoch(b);
                                if self.button_unseq_press_us[usize::from(b)] == 0
                                    || b_ep == 0
                                    || (self.focus_fence_order_epoch != 0
                                        && (b_ep.wrapping_sub(self.focus_fence_order_epoch) as i32)
                                            <= 0)
                                {
                                    all_proven = false;
                                    break;
                                }
                            }
                        }
                    }
                    all_proven
                };
            let stale_seq = if snapshot.seq == 0 {
                snap_order_epoch == 0
                    || (self.last_accepted_discrete_seq_order_epoch != 0
                        && (snap_order_epoch
                            .wrapping_sub(self.last_accepted_discrete_seq_order_epoch)
                            as i32)
                            < 0)
            } else {
                self.last_accepted_discrete_input_seq
                    .is_some_and(|last_seq| seq_lt_u64(snapshot.seq, last_seq))
                    || self
                        .last_accepted_snapshot
                        .is_some_and(|prev| prev.seq != 0 && seq_lt_u64(snapshot.seq, prev.seq))
                    || (snap_order_epoch == 0
                        && snapshot.has_held_inputs()
                        && !confirms_only_post_fence_unseq
                        && self
                            .focus_fence_seq
                            .is_some_and(|fence| seq_le_u64(snapshot.seq, fence)))
            };
            let empty_50b_only = self.last_accepted_snapshot_order_epoch != 0
                && !self.peer_piks_epoch_active
                && self.last_accepted_nonempty_50b_epoch == 0;
            let stale_empty_50b_legacy = empty_50b_only
                && self
                    .last_accepted_50b_seq
                    .is_some_and(|s| seq_le_u64(snapshot.seq, s))
                && (self.order.highest_seen_order_epoch() == 0
                    || (self
                        .order
                        .highest_seen_order_epoch()
                        .wrapping_sub(self.last_accepted_snapshot_order_epoch)
                        as i32)
                        <= 0);
            let stale_legacy_after_epoch = snap_order_epoch == 0
                && (self.peer_piks_epoch_active
                    || self.last_accepted_nonempty_50b_epoch != 0
                    || stale_empty_50b_legacy
                    || (self.last_accepted_discrete_input_seq.is_none()
                        && self.order.highest_seen_order_epoch() != 0
                        && !confirms_only_post_fence_unseq
                        && self
                            .last_abs_pointer_seq
                            .is_some_and(|abs_seq| seq_lt_u64(snapshot.seq, abs_seq))));
            let released_ep = self.order.released_order_epoch();
            let stale_released_epoch = released_ep != 0
                && if snapshot.has_held_inputs() {
                    (snap_order_epoch.wrapping_sub(released_ep) as i32) <= 0
                } else {
                    (snap_order_epoch.wrapping_sub(released_ep) as i32) < 0
                };
            let stale_older_empty = !snapshot.has_held_inputs()
                && snap_order_epoch != 0
                && self.order.highest_seen_order_epoch() != 0
                && (snap_order_epoch.wrapping_sub(self.order.highest_seen_order_epoch()) as i32)
                    < 0;
            let stale_epoch = snap_order_epoch != 0
                && ((self.last_accepted_snapshot_order_epoch != 0
                    && (snap_order_epoch.wrapping_sub(self.last_accepted_snapshot_order_epoch)
                        as i32)
                        < 0)
                    || stale_released_epoch
                    || stale_older_empty);
            if stale_seq || stale_legacy_after_epoch || stale_epoch {
                // R20 H5 / R21 M7: When a synthetic focus-exit `ReleaseAll` is lost and only its
                // surviving empty 50-byte `PIKS(seq, ep)` arrives AFTER a newer press, selectively
                // release and fence controls at or below `snap_order_epoch` without disturbing
                // newer controls, active gestures, or `last_activity_us`. Duplicate exits at or
                // older than `released_order_epoch` never re-run selective release or forward an
                // older cache entry.
                let at_or_older_than_released =
                    released_ep != 0 && (snap_order_epoch.wrapping_sub(released_ep) as i32) <= 0;
                if snap_order_epoch != 0 && !snapshot.has_held_inputs() {
                    if at_or_older_than_released {
                        if let Some(ref mut bridge) = self.portal_bridge {
                            bridge.forward_selective_empty_piks(
                                dgram,
                                snap_order_epoch,
                                snapshot.seq,
                                rx_us,
                            );
                        }
                        return PinnedControlDatagramOutcome::KeyStateSnapshot {
                            accepted: false,
                            released: 0,
                        };
                    }
                    let released =
                        self.apply_selective_epoch_release(snap_order_epoch, None, rx_us);
                    if let Some(ref mut bridge) = self.portal_bridge {
                        bridge.forward_selective_empty_piks(
                            dgram,
                            snap_order_epoch,
                            snapshot.seq,
                            rx_us,
                        );
                    }
                    return PinnedControlDatagramOutcome::KeyStateSnapshot {
                        accepted: true,
                        released,
                    };
                }
                return PinnedControlDatagramOutcome::KeyStateSnapshot {
                    accepted: false,
                    released: 0,
                };
            }
            // Symmetrically reconcile `effective_snapshot` against any control whose host
            // `order_epoch` is strictly newer than `snap_order_epoch` (or, for a pre-negotiation
            // 46-byte `PIKS`, strictly newer than the newest sequenced discrete input / release_all
            // epoch): a snapshot generated strictly BEFORE a fresh press never clears that press,
            // AND a snapshot generated strictly BEFORE a newer button/key release never reinstates
            // drag-lock or held state.
            let mut effective_snapshot = snapshot;
            let primary_keys = self
                .input_guard
                .as_ref()
                .map(|g| g.key_state.pressed_keys())
                .unwrap_or_default();
            let portal_keys = self
                .portal_bridge
                .as_ref()
                .map_or(plugged_in_protocol::PressedKeys::EMPTY, |br| {
                    br.focused_portal_forwarded_keys()
                });
            let mut held_keys = primary_keys;
            for w in 0..4 {
                held_keys.0[w] |= portal_keys.0[w];
            }
            let held_buttons = self
                .input_guard
                .as_ref()
                .map_or(0u16, |g| g.key_state.pressed_buttons())
                | self
                    .portal_bridge
                    .as_ref()
                    .map_or(0u16, |br| br.router().held_buttons());
            let mut stripped_for_forward_keys = plugged_in_protocol::PressedKeys::EMPTY;
            let mut stripped_for_forward_buttons = 0u16;
            // Controls masked SOLELY by historical focus-exit masks (while still reported held by
            // `snapshot`) remain set in `fence_snapshot` so snapshot fencing and absent-control
            // order updates never reject genuine newer re-presses whose `PIKS` arrives before
            // `KeyDown` (R37 H1).
            let mut exited_mask_only_keys = plugged_in_protocol::PressedKeys::EMPTY;
            let mut exited_mask_only_buttons = 0u16;
            if snap_order_epoch != 0 {
                let mut any_stale_50b_strip = false;
                for k in 0..=255u8 {
                    let k_epoch = self.order.key_order_epoch(k);
                    let k_exit_ep = self.targeted_exit_key_epochs[usize::from(k)];
                    let targeted_exited =
                        k_exit_ep != 0 && (snap_order_epoch.wrapping_sub(k_exit_ep) as i32) <= 0;
                    let newer_rel =
                        k_epoch != 0 && (snap_order_epoch.wrapping_sub(k_epoch) as i32) < 0;
                    let mask_exited_key = focused_portal && known_exited_keys.contains(k);
                    if held_keys.contains(k) {
                        if k_epoch != 0 && (snap_order_epoch.wrapping_sub(k_epoch) as i32) < 0 {
                            effective_snapshot.held_keys.insert(k);
                        }
                    } else if targeted_exited || mask_exited_key || newer_rel {
                        if (targeted_exited || (!focused_portal && newer_rel))
                            && effective_snapshot.held_keys.contains(k)
                        {
                            any_stale_50b_strip = true;
                        }
                        if mask_exited_key
                            && !targeted_exited
                            && !newer_rel
                            && snapshot.held_keys.contains(k)
                        {
                            exited_mask_only_keys.insert(k);
                        }
                        effective_snapshot.held_keys.remove(k);
                        if targeted_exited || newer_rel {
                            stripped_for_forward_keys.insert(k);
                        }
                    }
                }
                for b in 0..16u8 {
                    let mask = 1u16 << b;
                    let b_epoch = self.order.button_order_epoch(b);
                    let b_exit_ep = self.targeted_exit_button_epochs[usize::from(b)];
                    let targeted_exited =
                        b_exit_ep != 0 && (snap_order_epoch.wrapping_sub(b_exit_ep) as i32) <= 0;
                    let leak_suppressed_ep =
                        self.button_leak_suppressed_through_epoch[usize::from(b)];
                    let leak_suppressed = leak_suppressed_ep != 0
                        && (snap_order_epoch.wrapping_sub(leak_suppressed_ep) as i32) <= 0;
                    let newer_rel =
                        b_epoch != 0 && (snap_order_epoch.wrapping_sub(b_epoch) as i32) < 0;
                    if (held_buttons & mask) != 0 {
                        if b_epoch != 0 && (snap_order_epoch.wrapping_sub(b_epoch) as i32) < 0 {
                            effective_snapshot.held_buttons |= mask;
                        }
                    } else if targeted_exited
                        || (known_exited_buttons & mask) != 0
                        || leak_suppressed
                        || newer_rel
                    {
                        if (targeted_exited || newer_rel)
                            && (effective_snapshot.held_buttons & mask) != 0
                        {
                            any_stale_50b_strip = true;
                        }
                        if ((known_exited_buttons & mask) != 0 || leak_suppressed)
                            && !targeted_exited
                            && !newer_rel
                            && (snapshot.held_buttons & mask) != 0
                        {
                            exited_mask_only_buttons |= mask;
                        }
                        effective_snapshot.held_buttons &= !mask;
                        if targeted_exited || newer_rel {
                            stripped_for_forward_buttons |= mask;
                        }
                    }
                }
                if any_stale_50b_strip
                    && snapshot.has_held_inputs()
                    && !effective_snapshot.has_held_inputs()
                    && held_keys.is_empty()
                    && held_buttons == 0
                {
                    return PinnedControlDatagramOutcome::KeyStateSnapshot {
                        accepted: false,
                        released: 0,
                    };
                }
            } else {
                // Pre-negotiation 46-byte legacy `PIKS` (`snap_order_epoch == 0`): symmetrically
                // preserve any stamped unsequenced press (both primary AND focused portal, bounded
                // by `PRE_PIKE_UNSEQ_REORDER_GUARD_US`, R31 H1) OR strip controls that were
                // exited on focus loss (R31 H2) or released at a strictly newer sequence/epoch
                // (including same-epoch targeted `FOCUS_EXIT` releases, R31 H3, R32 H1).
                // Epoch-based stripping only applies when `snapshot.seq` is NOT strictly newer
                // than the watermark recorded at the release/fence itself, so a reordered future
                // snapshot (`PIKS(11, [Ctrl, C])`) arriving once or twice before `KeyDown(11,
                // Ctrl)` after a lost `KeyUp` never strips or fences `Ctrl` (R33 H1, R34 H1).
                let seq_floor_ep = self.last_accepted_discrete_seq_order_epoch;
                let rel_floor_ep = self.release_all_order_epoch_floor;
                let rel_ep_covers_snap = self
                    .released_epoch_seq_watermark
                    .is_some_and(|w| seq_le_u64(snapshot.seq, w))
                    || self
                        .focus_fence_seq
                        .is_some_and(|f| seq_le_u64(snapshot.seq, f));
                for k in 0..=255u8 {
                    let k_epoch = self.order.key_order_epoch(k);
                    let k_seq = self.order.key_seq(k);
                    let k_exit_seq = self.targeted_exit_key_seqs[usize::from(k)];
                    let k_exit_ep = self.targeted_exit_key_epochs[usize::from(k)];
                    let newer_than_floors = k_epoch != 0
                        && (seq_floor_ep == 0 || (k_epoch.wrapping_sub(seq_floor_ep) as i32) > 0)
                        && (rel_floor_ep == 0 || (k_epoch.wrapping_sub(rel_floor_ep) as i32) > 0);
                    let unseq_rel_covers_snap =
                        self.key_unseq_release_seq_watermark[usize::from(k)].is_some_and(|w| {
                            if w == 0 {
                                self.last_accepted_discrete_input_seq.is_none()
                                    && self.last_accepted_snapshot.is_none()
                            } else {
                                seq_le_u64(snapshot.seq, w)
                            }
                        });
                    let released_at_newer_seq =
                        snapshot.seq != 0 && k_seq != 0 && seq_lt_u64(snapshot.seq, k_seq);
                    let targeted_exited = if snapshot.seq != 0 && k_exit_seq != 0 {
                        seq_le_u64(snapshot.seq, k_exit_seq)
                    } else if snapshot.seq != 0 {
                        false
                    } else {
                        k_exit_ep != 0
                            && (seq_floor_ep == 0
                                || (seq_floor_ep.wrapping_sub(k_exit_ep) as i32) <= 0)
                    };
                    let mask_exited_key = known_exited_keys.contains(k)
                        && (focused_portal
                            || self
                                .focus_fence_seq
                                .is_some_and(|fence| seq_le_u64(snapshot.seq, fence)));
                    let other_strip_k = released_at_newer_seq
                        || targeted_exited
                        || (newer_than_floors && unseq_rel_covers_snap)
                        || (!focused_portal
                            && rel_ep_covers_snap
                            && k_epoch != 0
                            && released_ep != 0
                            && (k_epoch.wrapping_sub(released_ep) as i32) <= 0);
                    if held_keys.contains(k) {
                        let press_us = self.key_unseq_press_us[usize::from(k)];
                        if newer_than_floors
                            && press_us != 0
                            && rx_us.saturating_sub(press_us) < PRE_PIKE_UNSEQ_REORDER_GUARD_US
                        {
                            effective_snapshot.held_keys.insert(k);
                        }
                    } else if mask_exited_key || other_strip_k {
                        if mask_exited_key && !other_strip_k && snapshot.held_keys.contains(k) {
                            exited_mask_only_keys.insert(k);
                        }
                        effective_snapshot.held_keys.remove(k);
                        if released_at_newer_seq
                            || targeted_exited
                            || (newer_than_floors && unseq_rel_covers_snap)
                        {
                            stripped_for_forward_keys.insert(k);
                        }
                    }
                }
                for b in 0..16u8 {
                    let mask = 1u16 << b;
                    let b_epoch = self.order.button_order_epoch(b);
                    let b_seq = self.order.button_seq(b);
                    let b_exit_seq = self.targeted_exit_button_seqs[usize::from(b)];
                    let b_exit_ep = self.targeted_exit_button_epochs[usize::from(b)];
                    let newer_than_floors = b_epoch != 0
                        && (seq_floor_ep == 0 || (b_epoch.wrapping_sub(seq_floor_ep) as i32) > 0)
                        && (rel_floor_ep == 0 || (b_epoch.wrapping_sub(rel_floor_ep) as i32) > 0);
                    let unseq_rel_covers_snap =
                        self.button_unseq_release_seq_watermark[usize::from(b)].is_some_and(|w| {
                            if w == 0 {
                                self.last_accepted_discrete_input_seq.is_none()
                                    && self.last_accepted_snapshot.is_none()
                            } else {
                                seq_le_u64(snapshot.seq, w)
                            }
                        });
                    let released_at_newer_seq =
                        snapshot.seq != 0 && b_seq != 0 && seq_lt_u64(snapshot.seq, b_seq);
                    let targeted_exited = if snapshot.seq != 0 && b_exit_seq != 0 {
                        seq_le_u64(snapshot.seq, b_exit_seq)
                    } else if snapshot.seq != 0 {
                        false
                    } else {
                        b_exit_ep != 0
                            && (seq_floor_ep == 0
                                || (seq_floor_ep.wrapping_sub(b_exit_ep) as i32) <= 0)
                    };
                    let leak_suppressed = snapshot.seq != 0
                        && self.button_leak_suppressed_through_seq[usize::from(b)] != 0
                        && seq_le_u64(
                            snapshot.seq,
                            self.button_leak_suppressed_through_seq[usize::from(b)],
                        );
                    let other_strip_b = released_at_newer_seq
                        || targeted_exited
                        || (newer_than_floors && unseq_rel_covers_snap)
                        || (rel_ep_covers_snap
                            && b_epoch != 0
                            && released_ep != 0
                            && (b_epoch.wrapping_sub(released_ep) as i32) <= 0);
                    if (held_buttons & mask) != 0 {
                        let press_us = self.button_unseq_press_us[usize::from(b)];
                        if newer_than_floors
                            && press_us != 0
                            && rx_us.saturating_sub(press_us) < PRE_PIKE_UNSEQ_REORDER_GUARD_US
                        {
                            effective_snapshot.held_buttons |= mask;
                        }
                    } else if (known_exited_buttons & mask) != 0 || leak_suppressed || other_strip_b
                    {
                        if ((known_exited_buttons & mask) != 0 || leak_suppressed)
                            && !other_strip_b
                            && (snapshot.held_buttons & mask) != 0
                        {
                            exited_mask_only_buttons |= mask;
                        }
                        effective_snapshot.held_buttons &= !mask;
                        if released_at_newer_seq
                            || targeted_exited
                            || (newer_than_floors && unseq_rel_covers_snap)
                        {
                            stripped_for_forward_buttons |= mask;
                        }
                    }
                }
                // If EVERY held control in this 46-byte snapshot was already released at a newer
                // sequence/epoch or exited on focus loss and nothing remains held to reconcile,
                // reject the stale snapshot outright so it never refreshes deadman timers or
                // forwards stale held state downstream (R31 H3, R32 H1).
                if snapshot.has_held_inputs()
                    && !effective_snapshot.has_held_inputs()
                    && held_keys.is_empty()
                    && held_buttons == 0
                {
                    return PinnedControlDatagramOutcome::KeyStateSnapshot {
                        accepted: false,
                        released: 0,
                    };
                }
            }
            let older_than_highest_discrete_epoch = snap_order_epoch != 0
                && self.order.highest_seen_order_epoch() != 0
                && (snap_order_epoch.wrapping_sub(self.order.highest_seen_order_epoch()) as i32)
                    < 0;
            let post_release_all_epoch = snap_order_epoch != 0
                && self.release_all_order_epoch_floor != 0
                && (snap_order_epoch.wrapping_sub(self.release_all_order_epoch_floor) as i32) > 0;
            let released = if let Some(ref mut guard) = self.input_guard {
                let post_release_all_legacy = snap_order_epoch == 0
                    && self.release_all_order_epoch_floor != 0
                    && !guard.key_state.has_dirty_releases()
                    && self.order.highest_seen_order_epoch() != 0
                    && (self
                        .order
                        .highest_seen_order_epoch()
                        .wrapping_sub(self.release_all_order_epoch_floor)
                        as i32)
                        > 0;
                let injector = guard.injector.as_mut();
                if older_than_highest_discrete_epoch {
                    if self.release_all_order_epoch_floor != 0
                        && (snap_order_epoch.wrapping_sub(self.release_all_order_epoch_floor)
                            as i32)
                            <= 0
                    {
                        return PinnedControlDatagramOutcome::KeyStateSnapshot {
                            accepted: false,
                            released: 0,
                        };
                    }
                    // R23 M5: An older non-empty snapshot (`snap_order_epoch < highest_seen_order_epoch`)
                    // still reconciles releases for controls `<= snap_order_epoch` (preserving newer
                    // controls), without refreshing `last_activity_us` so replaying an obsolete
                    // snapshot can never extend the deadman timer past 750 ms.
                    guard
                        .key_state
                        .try_reconcile_releases_preserving_activity(
                            effective_snapshot.held_keys,
                            effective_snapshot.held_buttons,
                            |tr| inject_pinned_key_transition(injector, tr, rx_us),
                        )
                        .released
                } else if effective_snapshot.seq == 0 {
                    if self.release_all_order_epoch_floor != 0
                        && (snap_order_epoch.wrapping_sub(self.release_all_order_epoch_floor)
                            as i32)
                            <= 0
                    {
                        return PinnedControlDatagramOutcome::KeyStateSnapshot {
                            accepted: false,
                            released: 0,
                        };
                    }
                    guard
                        .key_state
                        .try_apply_snapshot_epoch_unsequenced(&effective_snapshot, rx_us, |tr| {
                            inject_pinned_key_transition(injector, tr, rx_us)
                        })
                        .released
                } else {
                    let post_release_all_portal =
                        focused_portal && self.primary_deadman_while_portal_focused;
                    let res = if post_release_all_epoch
                        || post_release_all_legacy
                        || post_release_all_portal
                    {
                        guard.key_state.try_apply_snapshot_post_release_all(
                            &effective_snapshot,
                            rx_us,
                            |tr| inject_pinned_key_transition(injector, tr, rx_us),
                        )
                    } else {
                        guard
                            .key_state
                            .try_apply_snapshot(&effective_snapshot, rx_us, |tr| {
                                inject_pinned_key_transition(injector, tr, rx_us)
                            })
                    };
                    let Some(res) = res else {
                        return PinnedControlDatagramOutcome::KeyStateSnapshot {
                            accepted: false,
                            released: 0,
                        };
                    };
                    res.released
                }
            } else if focused_portal {
                // Do not discard valid `PIKS` snapshots for a focused portal when the primary
                // injector is unavailable (H3).
                0
            } else {
                return PinnedControlDatagramOutcome::KeyStateSnapshot {
                    accepted: false,
                    released: 0,
                };
            };
            self.saw_piks = true;
            let remaining_primary_keys = self
                .input_guard
                .as_ref()
                .map(|g| g.key_state.pressed_keys())
                .unwrap_or_default();
            for k in 0..=255u8 {
                if !remaining_primary_keys.contains(k)
                    && !(focused_portal && effective_snapshot.held_keys.contains(k))
                {
                    self.key_unseq_press_us[usize::from(k)] = 0;
                }
            }
            let remaining_primary_btns = self
                .input_guard
                .as_ref()
                .map_or(0u16, |g| g.key_state.pressed_buttons());
            for b in 0..16u8 {
                if ((remaining_primary_btns | effective_snapshot.held_buttons) & (1u16 << b)) == 0 {
                    self.button_unseq_press_us[usize::from(b)] = 0;
                }
            }
            let mut fence_snapshot = effective_snapshot;
            for w in 0..4 {
                fence_snapshot.held_keys.0[w] |= exited_mask_only_keys.0[w];
            }
            fence_snapshot.held_buttons |= exited_mask_only_buttons;
            if effective_snapshot.seq != 0 {
                self.last_accepted_snapshot = Some(fence_snapshot);
                for b in 0..16u8 {
                    let idx = usize::from(b);
                    if (effective_snapshot.held_buttons & (1u16 << b)) != 0 {
                        if self.portal_button_snapshot_seqs[idx] == 0
                            || seq_lt_u64(
                                self.portal_button_snapshot_seqs[idx],
                                effective_snapshot.seq,
                            )
                        {
                            self.portal_button_snapshot_seqs[idx] = effective_snapshot.seq;
                        }
                    } else {
                        self.portal_button_snapshot_seqs[idx] = 0;
                    }
                }
            }
            if snap_order_epoch != 0 {
                if self.last_accepted_snapshot_order_epoch == 0
                    || (snap_order_epoch.wrapping_sub(self.last_accepted_snapshot_order_epoch)
                        as i32)
                        > 0
                {
                    self.last_accepted_snapshot_order_epoch = snap_order_epoch;
                }
                if snapshot.has_held_inputs()
                    && (self.last_accepted_nonempty_50b_epoch == 0
                        || (snap_order_epoch.wrapping_sub(self.last_accepted_nonempty_50b_epoch)
                            as i32)
                            > 0)
                {
                    self.last_accepted_nonempty_50b_epoch = snap_order_epoch;
                }
                if effective_snapshot.seq != 0
                    && self
                        .last_accepted_50b_seq
                        .is_none_or(|s| seq_lt_u64(s, effective_snapshot.seq))
                {
                    self.last_accepted_50b_seq = Some(effective_snapshot.seq);
                }
                for b in 0..16u8 {
                    let idx = usize::from(b);
                    if (effective_snapshot.held_buttons & (1u16 << b)) != 0 {
                        self.portal_button_snapshot_epochs[idx] = newer_order_epoch(
                            self.portal_button_snapshot_epochs[idx],
                            snap_order_epoch,
                        );
                    } else {
                        self.portal_button_snapshot_epochs[idx] = 0;
                    }
                }
                self.order.note_order_epoch(snap_order_epoch);
            }
            if !older_than_highest_discrete_epoch {
                for w in 0..4 {
                    self.primary_exited_keys.0[w] &= snapshot.held_keys.0[w];
                }
                self.primary_exited_buttons &= snapshot.held_buttons;
                if !fence_snapshot.has_held_inputs()
                    && effective_snapshot.seq != 0
                    && self.order.released_order_epoch() != 0
                {
                    self.bump_released_epoch_seq_watermark(effective_snapshot.seq);
                }
            }
            let prev_router_held_btns = self
                .portal_bridge
                .as_ref()
                .map_or(0u16, |b| b.router().held_buttons());
            self.note_transition_seq(effective_snapshot.seq);
            let transition_seq = self.last_transition_seq;
            if let Some(ref mut bridge) = self.portal_bridge {
                bridge.sync_held_buttons(effective_snapshot.held_buttons);
                bridge.note_transition_seq(transition_seq);
                bridge.note_discrete_seq(effective_snapshot.seq);
                if snap_order_epoch != 0 {
                    bridge.note_order_epoch(snap_order_epoch);
                }
                if !stripped_for_forward_keys.is_empty() || stripped_for_forward_buttons != 0 {
                    let mut fwd_snap = snapshot;
                    for w in 0..4 {
                        fwd_snap.held_keys.0[w] &= !stripped_for_forward_keys.0[w];
                    }
                    fwd_snap.held_buttons &= !stripped_for_forward_buttons;
                    if snap_order_epoch != 0 {
                        let mut fwd_buf =
                            [0u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
                        fwd_snap.encode_datagram_with_epoch(snap_order_epoch, &mut fwd_buf);
                        bridge.forward_key_state_snapshot_at(&fwd_buf, rx_us);
                    } else {
                        let mut fwd_buf = [0u8; KEY_STATE_SNAPSHOT_DATAGRAM_LEN];
                        fwd_snap.encode_datagram(&mut fwd_buf);
                        bridge.forward_key_state_snapshot_at(&fwd_buf, rx_us);
                    }
                } else {
                    bridge.forward_key_state_snapshot_at(dgram, rx_us);
                }
            }
            let has_newer_discrete_input = snap_order_epoch != 0
                && self.order.highest_seen_order_epoch() != 0
                && (snap_order_epoch.wrapping_sub(self.order.highest_seen_order_epoch()) as i32)
                    < 0;
            if !fence_snapshot.has_held_inputs() && !has_newer_discrete_input {
                self.portal_dirty_input = false;
                self.portal_last_activity_us = None;
                // R48 M5: Always clear every held and snapshot-restored release floor on an empty
                // snapshot (even when `seq == 0 && snap_order_epoch == 0`) so subsequent legacy
                // clicks are never left blocked by prior snapshot state.
                self.order.clear_all_held_and_restored_release_floors();
                if effective_snapshot.seq != 0 {
                    self.order.fence_empty_key_snapshot(effective_snapshot.seq);
                }
                if snap_order_epoch != 0 {
                    self.order.fence_empty_key_snapshot_epoch(snap_order_epoch);
                }
            } else {
                if !effective_snapshot.has_held_inputs() && !has_newer_discrete_input {
                    self.portal_dirty_input = false;
                    self.portal_last_activity_us = None;
                } else if (focused_portal || effective_snapshot.held_buttons != 0)
                    && !older_than_highest_discrete_epoch
                {
                    self.portal_dirty_input = true;
                    self.portal_last_activity_us = Some(rx_us);
                }
                // Non-empty snapshot (or snapshot with newer discrete input):
                // - Absent controls are fenced through `snap_order_epoch` (and `seq`) so delayed
                //   presses (<= snap_order_epoch) cannot sneak in (H3).
                // - Held controls are fenced strictly BEFORE `snap_order_epoch` (`ep - 1`) so
                //   delayed older releases (< snap_order_epoch) cannot clear a held control while
                //   the matching press (`== snap_order_epoch`) is still accepted (M3).
                let held_prev_epoch = snap_order_epoch.saturating_sub(1);
                for k in 0..=255u8 {
                    if !fence_snapshot.held_keys.contains(k) {
                        self.order
                            .clear_held_and_restored_release_floors(InputKind::KeyUp, u16::from(k));
                        if effective_snapshot.seq != 0 {
                            let _ = self.order.accept(&InputEvent::new(
                                effective_snapshot.seq,
                                rx_us,
                                InputKind::KeyUp,
                                u16::from(k),
                                0,
                                0,
                            ));
                        }
                        if snap_order_epoch != 0 {
                            self.order.fence_absent_control_epoch(
                                InputKind::KeyUp,
                                u16::from(k),
                                snap_order_epoch,
                            );
                        }
                    } else {
                        if held_prev_epoch != 0 {
                            self.order.fence_held_control_release_epoch(
                                InputKind::KeyUp,
                                u16::from(k),
                                held_prev_epoch,
                            );
                        }
                        if effective_snapshot.seq != 0 && effective_snapshot.held_keys.contains(k) {
                            self.order.fence_held_control_release_seq(
                                InputKind::KeyUp,
                                u16::from(k),
                                effective_snapshot.seq,
                            );
                        }
                    }
                }
                for b in 0..16u8 {
                    if (fence_snapshot.held_buttons & (1u16 << b)) == 0 {
                        self.order.clear_held_and_restored_release_floors(
                            InputKind::MouseButton,
                            u16::from(b),
                        );
                        if effective_snapshot.seq != 0 {
                            let _ = self.order.accept(&InputEvent::new(
                                effective_snapshot.seq,
                                rx_us,
                                InputKind::MouseButton,
                                u16::from(b),
                                0,
                                0,
                            ));
                        }
                        if snap_order_epoch != 0 {
                            self.order.fence_absent_control_epoch(
                                InputKind::MouseButton,
                                u16::from(b),
                                snap_order_epoch,
                            );
                        }
                    } else {
                        if held_prev_epoch != 0 {
                            self.order.fence_held_control_release_epoch(
                                InputKind::MouseButton,
                                u16::from(b),
                                held_prev_epoch,
                            );
                        }
                        let mask = 1u16 << b;
                        let idx = usize::from(b);
                        if (effective_snapshot.held_buttons & mask) != 0 {
                            // R48 H2: Every button confirmed held in `effective_snapshot` (whether
                            // already held physically/in-portal or newly restored) establishes a
                            // release-only sequence floor so older delayed `ButtonUp` releases
                            // cannot terminate the current hold.
                            if effective_snapshot.seq != 0 {
                                self.order.fence_held_control_release_seq(
                                    InputKind::MouseButton,
                                    u16::from(b),
                                    effective_snapshot.seq,
                                );
                            }
                            let newly_restored =
                                ((remaining_primary_btns | prev_router_held_btns) & mask) == 0;
                            let confirming_restored =
                                self.order.has_snapshot_restored_button_floor(u16::from(b));
                            if newly_restored || confirming_restored {
                                // R46 H1 / R47 H1: Snapshot restored a missing button OR confirmed
                                // an already snapshot-restored button at a newer seq/epoch: clear
                                // any stale targeted exit sequence and advance both epoch (50B)
                                // and sequence (46B + 50B) floors in `TransitionOrder`.
                                self.targeted_exit_button_seqs[idx] = 0;
                                if held_prev_epoch != 0 {
                                    self.order.fence_snapshot_restored_button_release_epoch(
                                        u16::from(b),
                                        held_prev_epoch,
                                    );
                                }
                                if effective_snapshot.seq != 0 {
                                    self.order.fence_snapshot_restored_button_release_seq(
                                        u16::from(b),
                                        effective_snapshot.seq,
                                    );
                                }
                            } else if effective_snapshot.seq != 0
                                && self.targeted_exit_button_seqs[idx] != 0
                                && seq_lt_u64(
                                    self.targeted_exit_button_seqs[idx],
                                    effective_snapshot.seq,
                                )
                            {
                                self.targeted_exit_button_seqs[idx] = 0;
                            }
                        }
                    }
                }
            }
            if released > 0 {
                self.stats
                    .injected_events
                    .fetch_add(u64::from(released), Ordering::Release);
            }
            return PinnedControlDatagramOutcome::KeyStateSnapshot {
                accepted: true,
                released,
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
            return self.handle_input_with_optional_fence(ev, Some(fence_seq), rx_us);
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
            return self.handle_input_with_optional_fence(ev, None, rx_us);
        }
        PinnedControlDatagramOutcome::Ignored
    }

    fn handle_input_with_optional_fence(
        &mut self,
        ev: plugged_in_protocol::InputEvent,
        fence_seq: Option<u64>,
        rx_us: u64,
    ) -> PinnedControlDatagramOutcome {
        // H1: apply `PIFN` text-commit cancellation strictly before HID admission, dedup, or
        // transition-order checks so rejected inputs (e.g. `KeyDown(1)` after `KeyUp(2)`) still
        // cancel `PITX(<= fence_seq)` on primary and previous portal owners.
        let _ = fence_seq.is_some_and(|seq| self.advance_text_cancel_floor(seq));
        let need_broadcast = fence_seq.is_some_and(|seq| {
            self.last_broadcast_text_fence_seq
                .is_none_or(|prev| seq_lt_u64(prev, seq))
        });
        let is_release_all = ev.kind == plugged_in_protocol::InputKind::ReleaseAll;
        let (outcome, pifn_delivered_portal) =
            self.route_input_with_optional_fence(ev, fence_seq, rx_us);
        if let Some(seq) = fence_seq
            && (need_broadcast || is_release_all)
            && let Some(ref bridge) = self.portal_bridge
        {
            let ptxf = crate::pinned::encode_ptxf_datagram(seq);
            let all_ok = bridge.forward_text_fence_excluding(seq, &ptxf, pifn_delivered_portal);
            if all_ok
                && self
                    .last_broadcast_text_fence_seq
                    .is_none_or(|prev| seq_lt_u64(prev, seq))
            {
                self.last_broadcast_text_fence_seq = Some(seq);
            }
        }
        outcome
    }

    fn route_input_with_optional_fence(
        &mut self,
        ev: plugged_in_protocol::InputEvent,
        fence_seq: Option<u64>,
        rx_us: u64,
    ) -> (PinnedControlDatagramOutcome, Option<u8>) {
        use plugged_in_protocol::InputKind;
        use std::sync::atomic::Ordering;

        // Emergency unstamped `ReleaseAll` bypasses deduper and releases BOTH primary and every
        // portal; viewer-stamped `ReleaseAll` respects its discrete order epoch so delayed copies
        // cannot wipe a fresher press.
        if ev.kind == InputKind::ReleaseAll {
            self.note_control_rx();
            let is_focus_exit = (ev.flags & plugged_in_protocol::INPUT_FLAG_FOCUS_EXIT_FENCE) != 0;
            let has_order_epoch = (ev.flags & plugged_in_protocol::INPUT_FLAG_DISCRETE_ORDER_EPOCH)
                != 0
                && ev.epoch != 0;
            if !self.order.accept(&ev) {
                // R19 H1: If a delayed synthetic focus-exit `ReleaseAll(FOCUS_EXIT|EPOCH, ep=E)`
                // arrives AFTER a strictly newer press (`highest_seen_order_epoch > E`), apply the
                // exit fence selectively: fence all `<= E` delayed presses and release any held
                // control whose epoch is `<= E`, while preserving every newer control (`> E`).
                let exit_tx_seq = plugged_in_protocol::input::unpack_focus_exit_transition_seq(&ev);
                if is_focus_exit
                    && has_order_epoch
                    && self.order.highest_seen_order_epoch() != 0
                    && (self.order.highest_seen_order_epoch().wrapping_sub(ev.epoch) as i32) > 0
                {
                    let released = self.apply_selective_epoch_release(
                        ev.epoch,
                        Some((ev.seq, exit_tx_seq)),
                        rx_us,
                    );
                    if self.focus_fence_order_epoch == 0
                        || (ev.epoch.wrapping_sub(self.focus_fence_order_epoch) as i32) > 0
                    {
                        self.focus_fence_order_epoch = ev.epoch;
                    }
                    let fence_seq = ev.seq.max(exit_tx_seq);
                    if fence_seq != 0
                        && self
                            .focus_fence_seq
                            .is_none_or(|prev| seq_lt_u64(prev, fence_seq))
                    {
                        self.focus_fence_seq = Some(fence_seq);
                    }
                    let discrete_seq = self.current_discrete_or_snapshot_seq();
                    if let Some(ref mut bridge) = self.portal_bridge {
                        let keep_portal_btns = bridge.router().held_buttons();
                        // R20 H4 + R21 H5: preserve the exit's original sequence (`ev.seq`),
                        // never send a blind ReleaseAll to unnegotiated/legacy sinks, and mask
                        // exited controls on subsequent heartbeats.
                        bridge.forward_selective_focus_exit(&ev, ev.seq, discrete_seq, rx_us);
                        bridge.sync_held_buttons(keep_portal_btns);
                    }
                    return (
                        PinnedControlDatagramOutcome::InputEvent {
                            accepted: true,
                            injected: released > 0,
                        },
                        None,
                    );
                }
                if !is_focus_exit
                    && has_order_epoch
                    && self.order.highest_seen_order_epoch() != 0
                    && (self.order.highest_seen_order_epoch().wrapping_sub(ev.epoch) as i32) > 0
                    && (self.order.last_release_all_order_epoch() == 0
                        || (ev
                            .epoch
                            .wrapping_sub(self.order.last_release_all_order_epoch())
                            as i32)
                            > 0)
                {
                    // R35 H5 / R37 M4: Delayed ordinary stamped `ReleaseAll(ep=E)` arriving after
                    // a strictly newer press (`highest_seen_order_epoch > E`): selectively release
                    // only controls with `epoch <= E` and cancel only gestures started at or
                    // before `ev.seq` / `E` while preserving strictly newer controls (`> E`) and
                    // newer gestures. Report `accepted: true` only when at least one older control
                    // or gesture was actually released so zero-effect delayed `ReleaseAll` packets
                    // still report `accepted: false`.
                    let (released, gesture_cancelled) = self.apply_selective_epoch_release_inner(
                        ev.epoch,
                        Some((ev.seq, ev.seq)),
                        false,
                        rx_us,
                    );
                    let discrete_seq = self.current_discrete_or_snapshot_seq();
                    if let Some(ref mut bridge) = self.portal_bridge {
                        let keep_portal_btns = bridge.router().held_buttons();
                        bridge.forward_selective_ordinary_release(&ev, ev.seq, discrete_seq, rx_us);
                        bridge.sync_held_buttons(keep_portal_btns);
                    }
                    let effect = released > 0 || gesture_cancelled;
                    return (
                        PinnedControlDatagramOutcome::InputEvent {
                            accepted: effect,
                            injected: effect,
                        },
                        None,
                    );
                }
                if is_focus_exit
                    && !has_order_epoch
                    && ev.seq != 0
                    && self.order.highest_seen_seq() != 0
                    && seq_lt_u64(ev.seq, self.order.highest_seen_seq())
                {
                    let released = self.apply_selective_seq_release(ev.seq, exit_tx_seq, rx_us);
                    let fence_seq = ev.seq.max(exit_tx_seq);
                    if fence_seq != 0 {
                        if self
                            .focus_fence_seq
                            .is_none_or(|prev| seq_lt_u64(prev, fence_seq))
                        {
                            self.focus_fence_seq = Some(fence_seq);
                        }
                        self.order.fence_empty_key_snapshot(fence_seq);
                    }
                    let discrete_seq = self.current_discrete_or_snapshot_seq();
                    if let Some(ref mut bridge) = self.portal_bridge {
                        let keep_portal_btns = bridge.router().held_buttons();
                        bridge.forward_selective_focus_exit(&ev, ev.seq, discrete_seq, rx_us);
                        bridge.sync_held_buttons(keep_portal_btns);
                    }
                    return (
                        PinnedControlDatagramOutcome::InputEvent {
                            accepted: true,
                            injected: released > 0,
                        },
                        None,
                    );
                }
                return (
                    PinnedControlDatagramOutcome::InputEvent {
                        accepted: false,
                        injected: false,
                    },
                    None,
                );
            }
            if (ev.flags & plugged_in_protocol::INPUT_FLAG_PIKS_EPOCH_ACTIVE) != 0 {
                self.peer_piks_epoch_active = true;
            }
            self.note_transition_seq(ev.seq);
            if !is_focus_exit {
                self.note_accepted_discrete_input_seq(ev.seq);
            }
            self.bump_released_epoch_seq_watermark(ev.seq);
            self.primary_deadman_while_portal_focused = false;
            self.portal_dirty_input = false;
            self.portal_last_activity_us = None;
            self.key_unseq_press_us = [0; 256];
            self.button_unseq_press_us = [0; 16];
            self.key_unseq_release_seq_watermark = [None; 256];
            self.button_unseq_release_seq_watermark = [None; 16];
            self.key_unseq_release_epoch = [0; 256];
            self.button_unseq_release_epoch = [0; 16];
            if !is_focus_exit {
                self.primary_exited_keys.clear();
                self.primary_exited_buttons = 0;
                if let Some(ref mut bridge) = self.portal_bridge {
                    bridge.clear_all_exited_controls();
                }
            }
            self.portal_button_snapshot_epochs = [0; 16];
            self.portal_button_snapshot_seqs = [0; 16];
            // Bound the companion empty `PIKS` sequence on the portal bridge to the release's own
            // sequence (`ev.seq` when non-zero, else `discrete_seq_for_unseq_release()`), never
            // borrowing a higher `last_accepted_snapshot.seq` from a future snapshot that overtook
            // the release (R36 H1).
            let discrete_seq = if ev.seq != 0 {
                ev.seq
            } else {
                self.discrete_seq_for_unseq_release()
            };
            self.saw_any_discrete_event = true;
            if let Some(ref mut bridge) = self.portal_bridge {
                let pre_release_gen = bridge.release_generation();
                bridge.release_all_portals_with_event(&ev, discrete_seq, rx_us);
                if is_focus_exit {
                    // `self.order.accept(&ev)` already applied the exact `exit_tx_seq` gesture
                    // fence above; still advance snapshot/drag-lock fences at `ev`'s own sequence
                    // and epoch without clobbering a strictly newer gesture started after
                    // `exit_tx_seq` (R28 M4, R29).
                    let ev_fence_seq = ev
                        .seq
                        .max(plugged_in_protocol::input::unpack_focus_exit_transition_seq(&ev));
                    let ev_order_epoch = if has_order_epoch { ev.epoch } else { 0 };
                    self.sync_focus_epoch_fence_inner(ev_fence_seq, ev_order_epoch, false);
                } else {
                    // Ordinary viewer `ReleaseAll`: clear all exited-control masks AFTER
                    // forwarding so `release_all_portals_with_event` never leaves stale masks
                    // behind (R33 H2), and consume the bridge's `release_generation` increment
                    // so the next event never installs a pointer-derived `focus_fence_seq`
                    // (R34 H2).
                    bridge.clear_all_exited_controls();
                    if pre_release_gen == self.last_portal_release_gen {
                        self.last_portal_release_gen = bridge.release_generation();
                    }
                }
            }
            return (self.inject_validated_input_event(ev, rx_us), None);
        }

        // Synchronise focus fence if an external layout hide/remove changed `focus_epoch`.
        self.sync_focus_epoch_fence(self.last_transition_seq, 0);

        // Reject reordered `MouseAbs` strictly before hit-testing/routing so delayed inside moves
        // never transfer focus back to a portal (H2).
        if ev.kind == InputKind::MouseAbs
            && ev.seq != 0
            && self
                .last_abs_pointer_seq
                .is_some_and(|last| !pinned_seq_is_strictly_newer(ev.seq, last))
        {
            self.note_control_rx();
            return (
                PinnedControlDatagramOutcome::InputEvent {
                    accepted: false,
                    injected: false,
                },
                None,
            );
        }

        // Reject non-`MouseAbs` events older than the latest focus transition fence (in `seq`
        // space OR viewer `order_epoch` space) so delayed keys/buttons/scrolls never cross focus
        // boundaries (H2/H3).
        let has_order_epoch =
            (ev.flags & plugged_in_protocol::INPUT_FLAG_DISCRETE_ORDER_EPOCH) != 0 && ev.epoch != 0;
        let is_focus_exit_release = (ev.flags & plugged_in_protocol::INPUT_FLAG_FOCUS_EXIT_FENCE)
            != 0
            && (ev.kind == InputKind::KeyUp
                || (ev.kind == InputKind::MouseButton && ev.val_a == 0));
        if ev.kind != InputKind::MouseAbs
            && !is_focus_exit_release
            && ((ev.seq != 0
                && self
                    .focus_fence_seq
                    .is_some_and(|fence| seq_lt_u64(ev.seq, fence)))
                || (has_order_epoch
                    && self.focus_fence_order_epoch != 0
                    && (ev.epoch.wrapping_sub(self.focus_fence_order_epoch) as i32) <= 0))
        {
            // R37 H1: A physical `KeyUp` / `MouseButton(up)` that happened between `Leave` and
            // `Enter` (strictly newer than the exited control's press, even though `< Enter`'s
            // `focus_fence_seq`) must NOT be forwarded into the new focus target, but DOES prove
            // the exited control was physically released — so retire its historical exit mask.
            match ev.kind {
                InputKind::KeyUp => {
                    if let Ok(hid) = u8::try_from(ev.code) {
                        let k_epoch = self.order.key_order_epoch(hid);
                        let k_seq = self.order.key_seq(hid);
                        let newer_than_press = if has_order_epoch && k_epoch != 0 {
                            (ev.epoch.wrapping_sub(k_epoch) as i32) > 0
                        } else if ev.seq != 0 && k_seq != 0 {
                            seq_lt_u64(k_seq, ev.seq)
                        } else {
                            ev.seq != 0 || has_order_epoch
                        };
                        if newer_than_press {
                            self.primary_exited_keys.remove(hid);
                        }
                    }
                }
                InputKind::MouseButton if ev.val_a == 0 && ev.code < 16 => {
                    let btn = ev.code as u8;
                    let b_epoch = self.order.button_order_epoch(btn);
                    let b_seq = self.order.button_seq(btn);
                    let newer_than_press = if has_order_epoch && b_epoch != 0 {
                        (ev.epoch.wrapping_sub(b_epoch) as i32) > 0
                    } else if ev.seq != 0 && b_seq != 0 {
                        seq_lt_u64(b_seq, ev.seq)
                    } else {
                        ev.seq != 0 || has_order_epoch
                    };
                    if newer_than_press {
                        self.primary_exited_buttons &= !(1u16 << btn);
                    }
                }
                _ => {}
            }
            self.note_control_rx();
            return (
                PinnedControlDatagramOutcome::InputEvent {
                    accepted: false,
                    injected: false,
                },
                None,
            );
        }

        // Snapshot fence, DualLegInputDeduper, and TransitionOrder MUST run BEFORE portal
        // routing so replayed, duplicate, or stale datagrams are never forwarded to portals.
        if ev.seq != 0
            && let Some(snap) = self.last_accepted_snapshot
            && snap.seq != 0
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
                self.note_control_rx();
                return (
                    PinnedControlDatagramOutcome::InputEvent {
                        accepted: false,
                        injected: false,
                    },
                    None,
                );
            }
        }
        // Check dedup read-only BEFORE `order.accept` so an event rejected by `order.accept`
        // (e.g. stale `order_epoch` with a high `seq`) never advances the dedup window (L1).
        // A targeted `FOCUS_EXIT_FENCE` `MouseButton(up)` heartbeat retry that reuses its
        // original exit `ev.seq` while carrying a strictly newer live leak-witness epoch/sequence
        // in `ev.val_b` bypasses the deduper (still validated by `self.order.accept` so genuine
        // re-presses stay rejected, R42 #1).
        let is_seq_witness =
            (ev.flags & plugged_in_protocol::input::INPUT_FLAG_LEAK_WITNESS_SEQ) != 0;
        let is_newer_leak_witness =
            is_focus_exit_release && ev.kind == InputKind::MouseButton && ev.code < 16 && {
                let idx = usize::from(ev.code);
                if is_seq_witness {
                    let witness_seq = ev.seq.wrapping_add(u64::from(ev.val_b as u32));
                    let prev_seq = self.button_leak_suppressed_through_seq[idx];
                    witness_seq != 0 && (prev_seq == 0 || seq_lt_u64(prev_seq, witness_seq))
                } else if ev.val_b != 0 {
                    let witness_ep = ev.val_b as u32;
                    let prev_ep = self.button_leak_suppressed_through_epoch[idx];
                    prev_ep == 0 || (witness_ep.wrapping_sub(prev_ep) as i32) > 0
                } else {
                    false
                }
            };
        // R45 H2: On an intermediate portal bridge (`has_focused_portal`), allow matching
        // `FOCUS_EXIT_FENCE` `MouseButton(up)` / `KeyUp` heartbeat retries to bypass local
        // deduplication (still validated by `self.order.accept(&ev)`) so a retry whose first
        // downstream copy was lost in transit between this hop and the leaf recovers on the next
        // heartbeat. On the leaf host (`!has_focused_portal`), `is_forwarded_exit_retry` stays
        // `false` so `DualLegInputDeduper` drops duplicates after the first delivery.
        let has_focused_portal = self.portal_bridge.as_ref().is_some_and(|b| {
            matches!(
                b.active_target(),
                plugged_in_protocol::InputTarget::Portal(_)
            )
        });
        let is_forwarded_exit_retry = has_focused_portal
            && is_focus_exit_release
            && match ev.kind {
                InputKind::MouseButton if ev.code < 16 => {
                    let idx = usize::from(ev.code);
                    if ev.seq != 0 && self.targeted_exit_button_seqs[idx] == ev.seq {
                        true
                    } else if is_seq_witness {
                        let witness_seq = ev.seq.wrapping_add(u64::from(ev.val_b as u32));
                        let prev_seq = self.button_leak_suppressed_through_seq[idx];
                        witness_seq != 0 && prev_seq != 0 && witness_seq == prev_seq
                    } else if ev.val_b != 0 {
                        let prev_ep = self.button_leak_suppressed_through_epoch[idx];
                        prev_ep != 0 && (ev.val_b as u32) == prev_ep
                    } else {
                        false
                    }
                }
                InputKind::KeyUp => u8::try_from(ev.code).is_ok_and(|hid| {
                    ev.seq != 0 && self.targeted_exit_key_seqs[usize::from(hid)] == ev.seq
                }),
                _ => false,
            };
        if ev.seq != 0
            && !is_newer_leak_witness
            && !is_forwarded_exit_retry
            && !self.input_deduper.would_accept(ev.seq)
        {
            self.input_deduper.record_duplicate();
            self.note_control_rx();
            self.stats
                .input_duplicates_dropped
                .fetch_add(1, Ordering::Relaxed);
            return (
                PinnedControlDatagramOutcome::InputEvent {
                    accepted: false,
                    injected: false,
                },
                None,
            );
        }
        if !self.order.accept(&ev) {
            self.note_control_rx();
            return (
                PinnedControlDatagramOutcome::InputEvent {
                    accepted: false,
                    injected: false,
                },
                None,
            );
        }
        if ev.seq != 0 && self.input_deduper.would_accept(ev.seq) {
            let _ = self.input_deduper.accept(ev.seq);
        }

        if (ev.flags & plugged_in_protocol::INPUT_FLAG_PIKS_EPOCH_ACTIVE) != 0 {
            self.peer_piks_epoch_active = true;
        }
        self.note_control_rx();
        self.note_transition_seq(ev.seq);
        if crate::is_discrete_input_kind(ev.kind) && !is_focus_exit_release {
            self.note_accepted_discrete_input_seq(ev.seq);
            if ev.seq != 0 && has_order_epoch {
                if self.last_accepted_discrete_seq_order_epoch == 0
                    || (ev
                        .epoch
                        .wrapping_sub(self.last_accepted_discrete_seq_order_epoch)
                        as i32)
                        > 0
                {
                    self.last_accepted_discrete_seq_order_epoch = ev.epoch;
                }
                // R37 H2: If this sequenced discrete event arrived late (its `ev.epoch` is
                // strictly older than an active unsequenced release's epoch), `ev.seq` preceded
                // that unsequenced release on the viewer — advance that control's release sequence
                // watermark so stale 46-byte snapshots at `<= ev.seq` still strip it.
                for idx in 0..256 {
                    let rel_ep = self.key_unseq_release_epoch[idx];
                    if rel_ep != 0 && (ev.epoch.wrapping_sub(rel_ep) as i32) < 0 {
                        let slot = &mut self.key_unseq_release_seq_watermark[idx];
                        if slot.is_none_or(|prev| prev == 0 || seq_lt_u64(prev, ev.seq)) {
                            *slot = Some(ev.seq);
                        }
                    }
                    let exit_ep = self.targeted_exit_key_epochs[idx];
                    if exit_ep != 0
                        && (ev.epoch.wrapping_sub(exit_ep) as i32) <= 0
                        && (self.targeted_exit_key_seqs[idx] == 0
                            || seq_lt_u64(self.targeted_exit_key_seqs[idx], ev.seq))
                    {
                        self.targeted_exit_key_seqs[idx] = ev.seq;
                    }
                }
                let mut undo_portal_btns = 0u16;
                let mut undo_last_snap_btns = 0u16;
                for idx in 0..16 {
                    let exit_ep = self.targeted_exit_button_epochs[idx];
                    if exit_ep != 0
                        && (ev.epoch.wrapping_sub(exit_ep) as i32) <= 0
                        && (self.targeted_exit_button_seqs[idx] == 0
                            || seq_lt_u64(self.targeted_exit_button_seqs[idx], ev.seq))
                    {
                        self.targeted_exit_button_seqs[idx] = ev.seq;
                    }
                    let rel_ep = self.button_unseq_release_epoch[idx];
                    if rel_ep != 0 && (ev.epoch.wrapping_sub(rel_ep) as i32) < 0 {
                        let slot = &mut self.button_unseq_release_seq_watermark[idx];
                        if slot.is_none_or(|prev| prev == 0 || seq_lt_u64(prev, ev.seq)) {
                            *slot = Some(ev.seq);
                        }
                        // R38 H2 / R39 H4: If a stale pre-release snapshot at `<= ev.seq` had
                        // already restored button `idx` onto the router before this earlier-epoch
                        // discrete event arrived, undo it — UNLESS `portal_button_snapshot_epochs`
                        // proves the drag lock came from a strictly newer epoch `> rel_ep` (e.g.
                        // an unsequenced post-release drag reusing the previous discrete `seq`).
                        let snap_seq = self.portal_button_snapshot_seqs[idx];
                        let snap_ep = self.portal_button_snapshot_epochs[idx];
                        let proven_newer_by_epoch =
                            snap_ep != 0 && (snap_ep.wrapping_sub(rel_ep) as i32) > 0;
                        if snap_seq != 0 && seq_le_u64(snap_seq, ev.seq) && !proven_newer_by_epoch {
                            self.portal_button_snapshot_seqs[idx] = 0;
                            self.portal_button_snapshot_epochs[idx] = 0;
                            undo_portal_btns |= 1u16 << idx;
                            let last_snap_ep = self.last_accepted_snapshot_order_epoch;
                            if last_snap_ep == 0 || (last_snap_ep.wrapping_sub(rel_ep) as i32) <= 0
                            {
                                undo_last_snap_btns |= 1u16 << idx;
                            }
                        }
                    }
                }
                if undo_portal_btns != 0 {
                    if let Some(ref mut bridge) = self.portal_bridge {
                        let kept = bridge.router().held_buttons() & !undo_portal_btns;
                        bridge.sync_held_buttons(kept);
                    }
                    if undo_last_snap_btns != 0
                        && let Some(ref mut snap) = self.last_accepted_snapshot
                        && snap.seq != 0
                        && seq_le_u64(snap.seq, ev.seq)
                    {
                        snap.held_buttons &= !undo_last_snap_btns;
                    }
                }
            }
        }
        if ev.kind == InputKind::MouseAbs && ev.seq != 0 {
            self.last_abs_pointer_seq = Some(ev.seq);
            self.order.note_pointer_reentry(ev.seq);
        }
        if is_focus_exit_release {
            match ev.kind {
                InputKind::KeyUp => {
                    if let Ok(hid) = u8::try_from(ev.code) {
                        let idx = usize::from(hid);
                        if has_order_epoch
                            && (self.targeted_exit_key_epochs[idx] == 0
                                || (ev.epoch.wrapping_sub(self.targeted_exit_key_epochs[idx])
                                    as i32)
                                    > 0)
                        {
                            self.targeted_exit_key_epochs[idx] = ev.epoch;
                        }
                        let exit_wm = if ev.seq != 0 {
                            ev.seq
                        } else if has_order_epoch {
                            let k_ep = self.order.key_order_epoch(hid);
                            let key_seq = if k_ep == 0 || (k_ep.wrapping_sub(ev.epoch) as i32) <= 0
                            {
                                self.order.key_seq(hid)
                            } else {
                                0
                            };
                            let disc_seq = if self.last_accepted_discrete_seq_order_epoch == 0
                                || (self
                                    .last_accepted_discrete_seq_order_epoch
                                    .wrapping_sub(ev.epoch)
                                    as i32)
                                    <= 0
                            {
                                self.last_accepted_discrete_input_seq.unwrap_or(0)
                            } else {
                                0
                            };
                            if disc_seq != 0 && (key_seq == 0 || seq_lt_u64(key_seq, disc_seq)) {
                                disc_seq
                            } else {
                                key_seq
                            }
                        } else {
                            self.last_accepted_discrete_input_seq.unwrap_or(0)
                        };
                        if exit_wm != 0
                            && (self.targeted_exit_key_seqs[idx] == 0
                                || seq_lt_u64(self.targeted_exit_key_seqs[idx], exit_wm))
                        {
                            self.targeted_exit_key_seqs[idx] = exit_wm;
                        }
                    }
                }
                InputKind::MouseButton if ev.val_a == 0 && ev.code < 16 => {
                    let idx = usize::from(ev.code);
                    let btn = ev.code as u8;
                    if has_order_epoch
                        && (self.targeted_exit_button_epochs[idx] == 0
                            || (ev.epoch.wrapping_sub(self.targeted_exit_button_epochs[idx])
                                as i32)
                                > 0)
                    {
                        self.targeted_exit_button_epochs[idx] = ev.epoch;
                    }
                    let exit_wm = if ev.seq != 0 {
                        ev.seq
                    } else if has_order_epoch {
                        let b_ep = self.order.button_order_epoch(btn);
                        let btn_seq = if b_ep == 0 || (b_ep.wrapping_sub(ev.epoch) as i32) <= 0 {
                            self.order.button_seq(btn)
                        } else {
                            0
                        };
                        let disc_seq = if self.last_accepted_discrete_seq_order_epoch == 0
                            || (self
                                .last_accepted_discrete_seq_order_epoch
                                .wrapping_sub(ev.epoch) as i32)
                                <= 0
                        {
                            self.last_accepted_discrete_input_seq.unwrap_or(0)
                        } else {
                            0
                        };
                        if disc_seq != 0 && (btn_seq == 0 || seq_lt_u64(btn_seq, disc_seq)) {
                            disc_seq
                        } else {
                            btn_seq
                        }
                    } else {
                        self.last_accepted_discrete_input_seq.unwrap_or(0)
                    };
                    if exit_wm != 0
                        && (self.targeted_exit_button_seqs[idx] == 0
                            || seq_lt_u64(self.targeted_exit_button_seqs[idx], exit_wm))
                    {
                        self.targeted_exit_button_seqs[idx] = exit_wm;
                    }
                    // R42 #1 / R43 #3 / R44 H4: Prevent repeated identical or leak-witnessed
                    // `PIKS` heartbeats (50-byte epoch-tagged including high-bit epochs
                    // `0x8000_0000+` and mixed 46B->50B upgrades, plus 46-byte pre-PIKE) from
                    // restoring a released button's drag lock on nested portals while keeping the
                    // button unfenced for genuine re-presses.
                    if is_seq_witness {
                        let witness_seq = ev.seq.wrapping_add(u64::from(ev.val_b as u32));
                        if witness_seq != 0
                            && (self.button_leak_suppressed_through_seq[idx] == 0
                                || seq_lt_u64(
                                    self.button_leak_suppressed_through_seq[idx],
                                    witness_seq,
                                ))
                        {
                            self.button_leak_suppressed_through_seq[idx] = witness_seq;
                        }
                    } else if ev.val_b != 0 {
                        let witness_ep = ev.val_b as u32;
                        self.button_leak_suppressed_through_epoch[idx] = newer_order_epoch(
                            self.button_leak_suppressed_through_epoch[idx],
                            witness_ep,
                        );
                    }
                    if self.last_accepted_snapshot_order_epoch != 0 {
                        self.button_leak_suppressed_through_epoch[idx] = newer_order_epoch(
                            self.button_leak_suppressed_through_epoch[idx],
                            self.last_accepted_snapshot_order_epoch,
                        );
                    }
                    if self.last_accepted_snapshot_order_epoch == 0 {
                        if ev.seq != 0
                            && (self.button_leak_suppressed_through_seq[idx] == 0
                                || seq_lt_u64(self.button_leak_suppressed_through_seq[idx], ev.seq))
                        {
                            self.button_leak_suppressed_through_seq[idx] = ev.seq;
                        }
                        if let Some(snap) = self.last_accepted_snapshot
                            && snap.seq != 0
                            && (self.button_leak_suppressed_through_seq[idx] == 0
                                || seq_lt_u64(
                                    self.button_leak_suppressed_through_seq[idx],
                                    snap.seq,
                                ))
                        {
                            self.button_leak_suppressed_through_seq[idx] = snap.seq;
                        }
                    }
                    self.order
                        .clear_snapshot_restored_button_release_epoch(ev.code);
                }
                _ => {}
            }
        } else {
            // Authoritative physical press/release retires ONLY the primary host's local exit
            // mask (each portal slot clears its own upstream retry state independently when an
            // event or snapshot is actually forwarded to that portal, R32 H3, R42 #2).
            match ev.kind {
                InputKind::KeyDown => {
                    if let Ok(hid) = u8::try_from(ev.code) {
                        let idx = usize::from(hid);
                        self.primary_exited_keys.remove(hid);
                        self.targeted_exit_key_seqs[idx] = 0;
                        self.key_unseq_release_seq_watermark[idx] = None;
                        self.key_unseq_release_epoch[idx] = 0;
                    }
                    self.saw_any_discrete_event = true;
                }
                InputKind::KeyUp => {
                    if let Ok(hid) = u8::try_from(ev.code) {
                        let idx = usize::from(hid);
                        self.primary_exited_keys.remove(hid);
                        self.targeted_exit_key_seqs[idx] = 0;
                        if ev.seq == 0 && has_order_epoch {
                            self.key_unseq_release_epoch[idx] = ev.epoch;
                            if let Some(wm) = self.discrete_seq_for_unseq_release_opt() {
                                let slot = &mut self.key_unseq_release_seq_watermark[idx];
                                if slot.is_none_or(|prev| {
                                    prev == 0 || (wm != 0 && seq_lt_u64(prev, wm))
                                }) {
                                    *slot = Some(wm);
                                }
                            }
                        } else {
                            self.key_unseq_release_seq_watermark[idx] = None;
                            self.key_unseq_release_epoch[idx] = 0;
                        }
                    }
                    self.saw_any_discrete_event = true;
                }
                InputKind::MouseButton if ev.code < 16 => {
                    let btn = ev.code as u8;
                    let idx = usize::from(btn);
                    self.primary_exited_buttons &= !(1u16 << btn);
                    self.targeted_exit_button_seqs[idx] = 0;
                    self.button_leak_suppressed_through_epoch[idx] = 0;
                    self.button_leak_suppressed_through_seq[idx] = 0;
                    // R48 H1: Clear snapshot-restored / held release floors only on an
                    // authoritative RELEASE (`val_a == 0`), never on a press (which could be a
                    // delayed press older than the confirming snapshot).
                    if ev.val_a == 0 {
                        self.order.clear_held_and_restored_release_floors(
                            InputKind::MouseButton,
                            ev.code,
                        );
                    }
                    if ev.val_a == 0 && ev.seq == 0 && has_order_epoch {
                        self.button_unseq_release_epoch[idx] = ev.epoch;
                        if let Some(wm) = self.discrete_seq_for_unseq_release_opt() {
                            let slot = &mut self.button_unseq_release_seq_watermark[idx];
                            if slot
                                .is_none_or(|prev| prev == 0 || (wm != 0 && seq_lt_u64(prev, wm)))
                            {
                                *slot = Some(wm);
                            }
                        }
                    } else {
                        self.button_unseq_release_seq_watermark[idx] = None;
                        self.button_unseq_release_epoch[idx] = 0;
                    }
                    self.saw_any_discrete_event = true;
                }
                _ => {}
            }
        }
        let transition_seq = self.last_transition_seq;

        if let Some(ref mut bridge) = self.portal_bridge {
            let event_order_epoch = if has_order_epoch { ev.epoch } else { 0 };
            if event_order_epoch != 0 {
                bridge.note_order_epoch(event_order_epoch);
            }
            let (outcome, pifn_delivered_portal, forwarded_ok) = bridge
                .route_and_forward_input_with_fence_delivery(ev, fence_seq, rx_us, transition_seq);
            let held_buttons_nonzero = bridge.router().held_buttons() != 0;
            // Fence EVERY focus transition (`primary -> portal`, `portal -> primary`,
            // `portal(a) -> portal(b)`) before proceeding or returning (H2/H1) and drain any
            // departed portal's exited controls uniformly into `primary_exited_*` (R43 #4).
            self.sync_focus_epoch_fence(transition_seq, event_order_epoch);
            match outcome {
                portal::PortalDispatchOutcome::ForwardedToPortal {
                    release_primary_host,
                    ..
                } => {
                    match ev.kind {
                        InputKind::KeyDown => {
                            if let Ok(hid) = u8::try_from(ev.code) {
                                let idx = usize::from(hid);
                                if ev.seq == 0 && has_order_epoch {
                                    if self.key_unseq_press_us[idx] == 0 {
                                        self.key_unseq_press_us[idx] = rx_us.max(1);
                                    }
                                } else {
                                    self.key_unseq_press_us[idx] = 0;
                                }
                            }
                        }
                        InputKind::KeyUp => {
                            if let Ok(hid) = u8::try_from(ev.code) {
                                self.key_unseq_press_us[usize::from(hid)] = 0;
                            }
                        }
                        InputKind::MouseButton if ev.code < 16 => {
                            let idx = usize::from(ev.code);
                            if ev.val_a != 0 {
                                if ev.seq == 0 && has_order_epoch {
                                    if self.button_unseq_press_us[idx] == 0 {
                                        self.button_unseq_press_us[idx] = rx_us.max(1);
                                    }
                                } else {
                                    self.button_unseq_press_us[idx] = 0;
                                }
                            } else {
                                self.button_unseq_press_us[idx] = 0;
                                self.portal_button_snapshot_epochs[idx] = 0;
                                self.portal_button_snapshot_seqs[idx] = 0;
                            }
                        }
                        _ => {}
                    }
                    if matches!(ev.kind, InputKind::KeyDown)
                        || (ev.kind == InputKind::MouseButton && ev.val_a != 0)
                    {
                        self.portal_dirty_input = true;
                        self.portal_last_activity_us = Some(rx_us);
                    } else if matches!(ev.kind, InputKind::KeyUp | InputKind::MouseButton)
                        || (!self.saw_piks
                            && forwarded_ok
                            && (self.portal_dirty_input || held_buttons_nonzero)
                            && matches!(
                                ev.kind,
                                InputKind::MouseAbs
                                    | InputKind::MouseAccum
                                    | InputKind::ScrollContinuous
                                    | InputKind::ScrollDiscrete
                            ))
                    {
                        self.portal_last_activity_us = Some(rx_us);
                    }
                    if release_primary_host {
                        let had_primary_inputs = self.input_guard.as_ref().is_some_and(|g| {
                            g.key_state.has_held_inputs() || g.key_state.has_dirty_releases()
                        });
                        if had_primary_inputs && let Some(ref mut guard) = self.input_guard {
                            let released_keys = guard.key_state.pressed_keys();
                            let released_btns = guard.key_state.pressed_buttons();
                            for w in 0..4 {
                                self.primary_exited_keys.0[w] |= released_keys.0[w];
                            }
                            self.primary_exited_buttons |= released_btns;
                            let _ = guard.injector.release_all(&mut guard.key_state);
                            self.active_primary_gesture = None;
                            self.release_all_order_epoch_floor =
                                self.order.highest_seen_order_epoch();
                            self.primary_deadman_while_portal_focused = false;
                            let portal_keys = self
                                .portal_bridge
                                .as_ref()
                                .map_or(plugged_in_protocol::PressedKeys::EMPTY, |br| {
                                    br.focused_portal_forwarded_keys()
                                });
                            for k in 0..=255u8 {
                                if !portal_keys.contains(k) {
                                    self.key_unseq_press_us[usize::from(k)] = 0;
                                }
                            }
                            let portal_btns = self
                                .portal_bridge
                                .as_ref()
                                .map_or(0u16, |br| br.router().held_buttons());
                            for b in 0..16u8 {
                                if (portal_btns & (1u16 << b)) == 0 {
                                    self.button_unseq_press_us[usize::from(b)] = 0;
                                }
                            }
                        } else {
                            // Even with no held primary keys/buttons, immediately cancel any
                            // active primary trackpad gesture so Linux UHID lifts contacts now
                            // instead of waiting for inactivity timeout (R32 M1).
                            self.cancel_active_primary_gesture(rx_us);
                        }
                    }
                    return (
                        PinnedControlDatagramOutcome::InputEvent {
                            accepted: true,
                            injected: false,
                        },
                        pifn_delivered_portal,
                    );
                }
                portal::PortalDispatchOutcome::InjectOnPrimaryHost { event, .. } => {
                    self.primary_deadman_while_portal_focused = false;
                    self.portal_dirty_input = false;
                    if held_buttons_nonzero {
                        if !self.saw_piks
                            || matches!(
                                event.kind,
                                InputKind::KeyDown | InputKind::KeyUp | InputKind::MouseButton
                            )
                            || self.portal_last_activity_us.is_none()
                        {
                            self.portal_last_activity_us = Some(rx_us);
                        }
                    } else {
                        self.portal_last_activity_us = None;
                    }
                    return (self.inject_validated_input_event(event, rx_us), None);
                }
            }
        }
        (self.inject_validated_input_event(ev, rx_us), None)
    }

    fn inject_validated_input_event(
        &mut self,
        ev: plugged_in_protocol::InputEvent,
        rx_us: u64,
    ) -> PinnedControlDatagramOutcome {
        use plugged_in_protocol::InputKind;
        use std::sync::atomic::Ordering;

        let Some(ref mut guard) = self.input_guard else {
            return PinnedControlDatagramOutcome::InputEvent {
                accepted: false,
                injected: false,
            };
        };
        if ev.kind == InputKind::ReleaseAll {
            let is_focus_exit = (ev.flags & plugged_in_protocol::INPUT_FLAG_FOCUS_EXIT_FENCE) != 0;
            let exit_tx_seq = if is_focus_exit {
                plugged_in_protocol::input::unpack_focus_exit_transition_seq(&ev)
            } else {
                0
            };
            if ev.seq > 0 && !is_focus_exit {
                guard.key_state.note_input_seq(ev.seq);
            }
            // R31 M5 / R35: When an older focus-exit or sequenced ordinary `ReleaseAll` preserves
            // a strictly newer active gesture (`has_active_preserved_gesture()`), release held
            // keys/buttons individually without calling `injector.release_all()` so Linux UHID/EIS
            // touchpad contacts are not lifted between `Began` and `Changed`.
            let preserve_gesture = self.order.has_active_preserved_gesture()
                && ((is_focus_exit && exit_tx_seq != 0) || (!is_focus_exit && ev.seq != 0));
            let ok = if preserve_gesture {
                let injector = guard.injector.as_mut();
                guard
                    .key_state
                    .try_release_all(|tr| inject_pinned_key_transition(injector, tr, rx_us))
                    .first_error
                    .is_none()
            } else {
                self.active_primary_gesture = None;
                guard.injector.release_all(&mut guard.key_state).is_ok()
            };
            self.release_all_order_epoch_floor = self.order.highest_seen_order_epoch();
            self.primary_deadman_while_portal_focused = false;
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
        let has_order_epoch =
            (ev.flags & plugged_in_protocol::INPUT_FLAG_DISCRETE_ORDER_EPOCH) != 0 && ev.epoch != 0;
        let is_focus_exit_release = (ev.flags & plugged_in_protocol::INPUT_FLAG_FOCUS_EXIT_FENCE)
            != 0
            && (ev.kind == InputKind::KeyUp
                || (ev.kind == InputKind::MouseButton && ev.val_a == 0));
        let injector = guard.injector.as_mut();
        let injected = match ev.kind {
            InputKind::KeyDown => {
                if let Ok(hid) = u8::try_from(ev.code) {
                    guard.key_state.note_input_seq(ev.seq);
                    match guard
                        .key_state
                        .try_key_down(hid, rx_us, |_| injector.inject(&ev))
                    {
                        Ok(Some(_)) => {
                            self.key_unseq_press_us[usize::from(hid)] =
                                if ev.seq == 0 && has_order_epoch {
                                    rx_us.max(1)
                                } else {
                                    0
                                };
                            true
                        }
                        Ok(None) => {
                            if ev.seq != 0 {
                                self.key_unseq_press_us[usize::from(hid)] = 0;
                            }
                            false
                        }
                        Err(_) => false,
                    }
                } else {
                    false
                }
            }
            InputKind::KeyUp => {
                if let Ok(hid) = u8::try_from(ev.code) {
                    if !is_focus_exit_release {
                        guard.key_state.note_input_seq(ev.seq);
                    }
                    self.key_unseq_press_us[usize::from(hid)] = 0;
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
                    let idx = usize::from(ev.code);
                    if !is_focus_exit_release {
                        guard.key_state.note_input_seq(ev.seq);
                    }
                    if ev.val_a == 0 {
                        self.button_unseq_press_us[idx] = 0;
                        self.portal_button_snapshot_epochs[idx] = 0;
                        self.portal_button_snapshot_seqs[idx] = 0;
                    }
                    match guard
                        .key_state
                        .try_button(ev.code as u8, ev.val_a != 0, rx_us, |_| {
                            injector.inject(&ev)
                        }) {
                        Ok(Some(_)) => {
                            if ev.val_a != 0 {
                                self.button_unseq_press_us[idx] = if ev.seq == 0 && has_order_epoch
                                {
                                    rx_us.max(1)
                                } else {
                                    0
                                };
                            }
                            true
                        }
                        Ok(None) => {
                            if ev.val_a != 0 && ev.seq != 0 {
                                self.button_unseq_press_us[idx] = 0;
                            }
                            false
                        }
                        Err(_) => false,
                    }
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
            InputKind::GesturePinch => {
                let ok = injector.inject(&ev).is_ok();
                if ok {
                    let phase = plugged_in_protocol::ScrollPhase::unpack(ev.code).0;
                    if matches!(
                        phase,
                        plugged_in_protocol::ScrollPhase::Ended
                            | plugged_in_protocol::ScrollPhase::Cancelled
                    ) {
                        if matches!(
                            self.active_primary_gesture,
                            Some(ActivePrimaryGesture::Pinch)
                        ) {
                            self.active_primary_gesture = None;
                        }
                    } else if phase == plugged_in_protocol::ScrollPhase::MayBegin {
                        if self.active_primary_gesture.is_none() {
                            self.active_primary_gesture = Some(ActivePrimaryGesture::Pinch);
                        }
                    } else {
                        self.active_primary_gesture = Some(ActivePrimaryGesture::Pinch);
                    }
                }
                ok
            }
            InputKind::GestureSwipe => {
                let ok = injector.inject(&ev).is_ok();
                if ok {
                    let (phase, fingers) = plugged_in_protocol::unpack_gesture_code(ev.code);
                    if matches!(
                        phase,
                        plugged_in_protocol::ScrollPhase::Ended
                            | plugged_in_protocol::ScrollPhase::Cancelled
                    ) {
                        if matches!(
                            self.active_primary_gesture,
                            Some(ActivePrimaryGesture::Swipe { .. })
                        ) {
                            self.active_primary_gesture = None;
                        }
                    } else if phase == plugged_in_protocol::ScrollPhase::MayBegin {
                        if self.active_primary_gesture.is_none() {
                            self.active_primary_gesture =
                                Some(ActivePrimaryGesture::Swipe { fingers });
                        }
                    } else {
                        self.active_primary_gesture = Some(ActivePrimaryGesture::Swipe { fingers });
                    }
                }
                ok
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
        let known_magics: [[u8; 4]; 22] = [
            MAGIC_CLKP, MAGIC_CLKR, MAGIC_SYNC, MAGIC_RDY0, MAGIC_VACK, MAGIC_VCFG, MAGIC_VGEO,
            MAGIC_PITX, MAGIC_PTXA, MAGIC_PTXC, MAGIC_EXTM, MAGIC_SFEC, MAGIC_AUVO, MAGIC_ARED,
            MAGIC_APCM, MAGIC_AFBK, MAGIC_UMIC, MAGIC_UCAM, MAGIC_UMPC, MAGIC_STRS, MAGIC_PIKS,
            MAGIC_PCTL,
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
