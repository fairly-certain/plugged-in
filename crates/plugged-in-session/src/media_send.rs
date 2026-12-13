//! Shared per-frame dynamic-MTU video slicer + backpressured datagram sender (`W1-02`).
//!
//! Used by BOTH the legacy host streamer and the pinned dual-channel host so the exact same
//! production code (generic over [`TransportSession`]) is exercised by deterministic
//! [`SimSession`](plugged_in_transport::SimSession) tests.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use plugged_in_media::{
    EncodedFrame, SliceConfig, VIDEO_SLICE_HDR_LEN, VideoSliceHeader,
    slice_encoded_frame_cb_with_ext,
};
use plugged_in_transport::{PathKind, TransportError, TransportSession};

use crate::TAILSCALE_SAFE_MAX_DGRAM;

/// Floor for the per-frame datagram ceiling: header + minimum payload + slicer QUIC margin.
pub(crate) const MIN_EFFECTIVE_MAX_DGRAM: usize = VIDEO_SLICE_HDR_LEN + 64 + 16;

/// Shared whole-frame budget for P-frames so stale inter-frames shed promptly under congestion.
const SLICE_BACKPRESSURE_WAIT: Duration = Duration::from_millis(50);
/// Upper bound for keyframe (IDR) whole-frame send budget so large 4K / high-entropy IDRs finish
/// draining over WAN instead of aborting at 50 ms and triggering an IDR death spiral.
const KEYFRAME_BACKPRESSURE_MAX_WAIT: Duration = Duration::from_millis(250);
/// Minimum assumed link rate (5 Mbps) when computing adaptive keyframe send budgets.
const KEYFRAME_BUDGET_MIN_BPS: u128 = 5_000_000;
/// Headroom kept free in the QUIC datagram send buffer before handing over another slice
/// (~1 MTU margin; avoids stalling tight buffers prematurely while slices actively drain).
const SEND_BUFFER_HEADROOM: usize = 1536;
/// Idle flush delay for deferred parity slices of 1- and 2-slice P-frames (separates parity
/// from a 2–5 ms Wi-Fi A-MPDU burst loss without adding perceptible stall when idle).
pub const DEFERRED_PARITY_IDLE_FLUSH: Duration = Duration::from_millis(6);
/// Best-effort flush budget for [`flush_deferred_parity`].
const DEFERRED_PARITY_FLUSH_BUDGET: Duration = Duration::from_millis(4);

/// Compute the whole-frame send budget for `frame`.
///
/// - P-frames always keep the tight 50 ms budget so stale inter-frames shed promptly.
/// - Keyframes receive an adaptive extended budget
///   `clamp(2 * wire_bytes * 8 / max(target_bitrate_kbps * 1000, 5_000_000), 50 ms, 250 ms)`,
///   or the 250 ms ceiling when `target_bitrate_kbps` is `None`.
#[must_use]
pub fn frame_send_budget(frame: &EncodedFrame, target_bitrate_kbps: Option<u32>) -> Duration {
    if !frame.is_keyframe {
        return SLICE_BACKPRESSURE_WAIT;
    }
    let Some(kbps) = target_bitrate_kbps else {
        return KEYFRAME_BACKPRESSURE_MAX_WAIT;
    };
    let param_bytes = frame
        .param_sets
        .as_ref()
        .map_or(0, |ps| ps.vps.len() + ps.sps.len() + ps.pps.len() + 6);
    let wire_bytes = (frame.hvcc_payload.len() + param_bytes) as u128;
    let bps = (u128::from(kbps) * 1_000).max(KEYFRAME_BUDGET_MIN_BPS);
    let budget_us = (2 * wire_bytes * 8 * 1_000_000) / bps;
    let budget = Duration::from_micros(u64::try_from(budget_us).unwrap_or(u64::MAX));
    budget.clamp(SLICE_BACKPRESSURE_WAIT, KEYFRAME_BACKPRESSURE_MAX_WAIT)
}

/// Why a frame could not be fully sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FrameSendError {
    /// Transient rate limit or exhausted frame budget: frame shed, IDR should be requested.
    Backpressure,
    /// The live path datagram ceiling shrank below an in-flight slice (mid-session MTU drop).
    /// The remaining slices of this frame were aborted; the session is still healthy.
    OversizedDatagram {
        attempted: usize,
        max_allowed: Option<usize>,
    },
    /// Non-fatal datagram rejection on a still-open session (e.g. datagrams disabled).
    Rejected,
    /// Underlying connection closed.
    Disconnected,
}

/// Query the live per-frame datagram ceiling right before slicing.
///
/// Clamps to [`TAILSCALE_SAFE_MAX_DGRAM`] only on Tailscale paths (by remote IP class or the
/// session's canonical [`NetworkPath`](plugged_in_protocol::NetworkPath)) and never returns
/// less than [`MIN_EFFECTIVE_MAX_DGRAM`].
pub(crate) fn effective_max_dgram<S: TransportSession>(session: &S, remote_ip: IpAddr) -> usize {
    let mut max_dgram = session
        .max_datagram_size()
        .unwrap_or(TAILSCALE_SAFE_MAX_DGRAM);
    if PathKind::classify_ip(remote_ip) == PathKind::Tailscale
        || session.network_path().is_tailscale()
    {
        max_dgram = max_dgram.min(TAILSCALE_SAFE_MAX_DGRAM);
    }
    max_dgram.max(MIN_EFFECTIVE_MAX_DGRAM)
}

fn classify_send_error<S: TransportSession>(session: &S, err: &TransportError) -> FrameSendError {
    // Some transports expose the relay limiter only as an opaque send failure.
    let limited = |message: &str| {
        let message = message.to_ascii_lowercase();
        [
            "rate limit",
            "rate_limit",
            "rate-limit",
            "ratelimit",
            "backpressure",
            "would block",
            "wouldblock",
        ]
        .iter()
        .any(|marker| message.contains(*marker))
    };
    match *err {
        TransportError::OversizedDatagram {
            attempted,
            max_allowed,
        } => FrameSendError::OversizedDatagram {
            attempted,
            max_allowed,
        },
        _ if session.is_closed() => FrameSendError::Disconnected,
        TransportError::Io(ref e)
            if e.kind() == std::io::ErrorKind::WouldBlock || limited(&e.to_string()) =>
        {
            FrameSendError::Backpressure
        }
        TransportError::Datagram(ref e) if limited(e.message()) => FrameSendError::Backpressure,
        TransportError::Connection(ref e) if limited(e.message()) => FrameSendError::Backpressure,
        TransportError::Config(ref e) if limited(e) => FrameSendError::Backpressure,
        TransportError::Connection(_) => FrameSendError::Disconnected,
        _ => FrameSendError::Rejected,
    }
}

/// Packetizer output summary for one transmitted video frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SlicedSendReport {
    /// Total datagrams produced for this frame (data slices + XOR FEC parity slices, including
    /// any parity slices returned in [`Self::deferred_parity`]).
    pub slice_count: u16,
    /// Total post-packetizer wire bytes produced for this frame (slice headers + ext meta +
    /// param sets + HVCC payload + XOR FEC parity slices).
    pub wire_with_fec_bytes: u32,
    /// Parity datagrams deferred for 1- and 2-slice non-keyframe frames so they are transmitted
    /// separated in time (before the next frame or after [`DEFERRED_PARITY_IDLE_FLUSH`]) rather
    /// than adjacent to the 1–2 data slices inside the same Wi-Fi A-MPDU burst.
    pub deferred_parity: Vec<Bytes>,
}

/// Slice `frame` against `max_dgram` (+ interleaved XOR FEC when enabled) and send every
/// non-deferred slice over `session`.
///
/// Backward-compatible wrapper using the default 250 ms keyframe ceiling (and tight 50 ms
/// P-frame budget). Call [`send_encoded_frame_sliced_with_bitrate`] when the active ABR target
/// bitrate is known for adaptive keyframe budgeting.
#[cfg(test)]
pub(crate) async fn send_encoded_frame_sliced<S: TransportSession>(
    session: &S,
    frame: &EncodedFrame,
    max_dgram: usize,
    fec_group_size: usize,
    include_ext_meta: bool,
) -> Result<SlicedSendReport, FrameSendError> {
    send_encoded_frame_sliced_with_bitrate(
        session,
        frame,
        max_dgram,
        fec_group_size,
        include_ext_meta,
        None,
    )
    .await
}

/// Slice `frame` against `max_dgram` (+ interleaved XOR FEC when `fec_group_size > 0`) and send
/// every non-deferred slice over `session` with a keyframe-aware send budget.
///
/// - When `fec_group_size > 0`, enables `SliceConfig { min_parity_groups: 2, interleave: true }`
///   so multi-slice frames survive 2-packet Wi-Fi burst losses without extra overhead on clean LAN
///   (`fec_group_size == 0`).
/// - For 1- and 2-slice non-keyframe frames with FEC enabled, collects parity datagrams in
///   [`SlicedSendReport::deferred_parity`] for delayed transmission via [`flush_deferred_parity`].
/// - Any send error immediately aborts the remaining slices of this frame, both inside the
///   slicer callback and in the backpressured `pending` drain loop.
pub async fn send_encoded_frame_sliced_with_bitrate<S: TransportSession>(
    session: &S,
    frame: &EncodedFrame,
    max_dgram: usize,
    fec_group_size: usize,
    include_ext_meta: bool,
    target_bitrate_kbps: Option<u32>,
) -> Result<SlicedSendReport, FrameSendError> {
    send_scheduled(
        session,
        frame,
        max_dgram,
        fec_group_size,
        include_ext_meta,
        target_bitrate_kbps,
        None,
    )
    .await
}

/// Keep the existing video headroom available to short audio packets.
/// Service the same bounded queue while slicing and waiting on QUIC.
pub(crate) async fn send_scheduled<S: TransportSession>(
    session: &S,
    frame: &EncodedFrame,
    max_dgram: usize,
    fec_group_size: usize,
    include_ext_meta: bool,
    target_bitrate_kbps: Option<u32>,
    audio: Option<&crate::audio::AudioGrant>,
) -> Result<SlicedSendReport, FrameSendError> {
    let frame_deadline = Instant::now() + frame_send_budget(frame, target_bitrate_kbps);
    let slice_cfg = if fec_group_size > 0 {
        SliceConfig {
            fec_group_size,
            min_parity_groups: 2,
            interleave: true,
        }
    } else {
        SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        }
    };
    let mut pending = Vec::new();
    let mut deferred_parity = Vec::new();
    let mut aborted: Option<FrameSendError> = None;
    let mut slice_count: u16 = 0;
    let mut wire_with_fec_bytes: u32 = 0;
    slice_encoded_frame_cb_with_ext(frame, max_dgram, slice_cfg, include_ext_meta, |slice| {
        if aborted.is_some() {
            return;
        }
        if Instant::now() >= frame_deadline {
            aborted = Some(FrameSendError::Backpressure);
            return;
        }
        slice_count = slice_count.saturating_add(1);
        wire_with_fec_bytes =
            wire_with_fec_bytes.saturating_add(slice.len().min(u32::MAX as usize) as u32);
        if fec_group_size > 0
            && !frame.is_keyframe
            && let Some(hdr) = VideoSliceHeader::decode(&slice)
            && hdr.data_slices <= 2
            && hdr.is_parity()
        {
            deferred_parity.push(slice);
            return;
        }
        if let Some(grant) = audio {
            grant.drain(session);
        }
        if pending.is_empty()
            && session.datagram_send_buffer_space() >= slice.len() + SEND_BUFFER_HEADROOM
        {
            if let Err(e) = session.send_raw_datagram(slice) {
                aborted = Some(classify_send_error(session, &e));
            }
        } else {
            pending.push(slice);
        }
    });
    if let Some(err) = aborted {
        return Err(err);
    }
    for slice in pending {
        wait_for_slice_space(session, slice.len(), frame_deadline, audio).await?;
        if let Err(e) = session.send_raw_datagram(slice) {
            return Err(classify_send_error(session, &e));
        }
    }
    Ok(SlicedSendReport {
        slice_count,
        wire_with_fec_bytes,
        deferred_parity,
    })
}

/// Best-effort flush of deferred parity slices from the preceding 1- or 2-slice P-frame.
///
/// Intended to run right before the next frame's first slice or after
/// [`DEFERRED_PARITY_IDLE_FLUSH`] if the stream goes idle. Uses a short bounded wait and ignores
/// transient send failures so deferred parity never stalls live video.
pub async fn flush_deferred_parity<S: TransportSession>(session: &S, slices: Vec<Bytes>) {
    if slices.is_empty() || session.is_closed() {
        return;
    }
    let deadline = Instant::now() + DEFERRED_PARITY_FLUSH_BUDGET;
    for slice in slices {
        if wait_for_slice_space(session, slice.len(), deadline, None)
            .await
            .is_err()
        {
            break;
        }
        if session.send_raw_datagram(slice).is_err() {
            break;
        }
    }
}

async fn wait_for_slice_space<S: TransportSession>(
    session: &S,
    len: usize,
    frame_deadline: Instant,
    audio: Option<&crate::audio::AudioGrant>,
) -> Result<(), FrameSendError> {
    let needed = len + SEND_BUFFER_HEADROOM;
    let mut yields = 0u8;
    let mut last_space = session.datagram_send_buffer_space();
    loop {
        if session.is_closed() {
            return Err(FrameSendError::Disconnected);
        }
        let now = Instant::now();
        if now >= frame_deadline {
            return Err(FrameSendError::Backpressure);
        }
        if let Some(grant) = audio {
            grant.drain(session);
        }
        let space = session.datagram_send_buffer_space();
        if space >= needed {
            return Ok(());
        }
        // When the QUIC driver task is actively draining the send buffer (available space grew),
        // yield immediately instead of hitting Tokio's 1 ms timer wheel on every slice.
        if space > last_space {
            last_space = space;
            yields = 0;
            tokio::task::yield_now().await;
            continue;
        }
        last_space = space;
        if yields < 4 {
            yields += 1;
            tokio::task::yield_now().await;
        } else {
            let remaining = frame_deadline.saturating_duration_since(now);
            tokio::time::sleep(Duration::from_millis(1).min(remaining)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_media::{FrameReassembler, VideoCodec};
    use plugged_in_transport::{ConnectionFailure, DatagramSendFailure, NetProfile, SimSession};

    fn test_frame(frame_id: u32, payload_len: usize, is_keyframe: bool) -> EncodedFrame {
        EncodedFrame {
            frame_id,
            capture_seq: u64::from(frame_id),
            capture_ts_us: 1_000 + u64::from(frame_id) * 16_666,
            source_pts_us: 0,
            encode_done_us: 0,
            last_injected_input_seq: 0,
            send_ts_us: 0,
            first_slice_rx_us: 0,
            fec_recovered: false,
            width: 1920,
            height: 1080,
            codec: VideoCodec::Hevc,
            is_keyframe,
            param_sets: None,
            hvcc_payload: (0..payload_len)
                .map(|i| ((i.wrapping_mul(37)) ^ frame_id as usize) as u8)
                .collect(),
        }
    }

    #[tokio::test]
    async fn stalled_video_still_services_fresh_audio_in_reserved_space() {
        use crate::audio::{AudioPlayback, AudioSink, AudioSource};
        use plugged_in_media::audio::{Codec, Track};
        use std::{num::NonZeroU64, sync::Arc};
        struct Null;
        impl AudioSink for Null {
            fn packet(&self, _: &[u8]) {}
            fn mute(&self, _: bool) {}
            fn stop(&self) {}
        }
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 42);
        let track = Track {
            generation: NonZeroU64::MIN,
            codec: Codec::Opus,
        };
        let (source, grant) = AudioSource::grant(track);
        let mut viewer = AudioPlayback::new(track, Arc::new(Null));
        viewer.tick(&rx, Instant::now());
        let next = |session: SimSession| async move {
            tokio::time::timeout(Duration::from_secs(1), session.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap()
        };
        grant.reader()(&next(tx.clone()).await);
        tx.set_datagram_send_buffer_space(SEND_BUFFER_HEADROOM);
        let deadline = Instant::now() + Duration::from_secs(1);
        let audio = async {
            tokio::task::yield_now().await;
            let packet = track.packet(0, &[7]).unwrap();
            assert!(source.submit(packet.clone(), Instant::now()));
            assert_eq!(next(rx).await, packet);
            tx.set_datagram_send_buffer_space(8192);
        };
        let (result, ()) = tokio::join!(
            wait_for_slice_space(&tx, 1200, deadline, Some(&grant)),
            audio
        );
        assert!(result.is_ok());
        assert_eq!(source.stats().sent, 1);
    }

    #[tokio::test]
    async fn queued_slice_cannot_restart_an_expired_frame_budget() {
        let (tx, _rx) = SimSession::pair(NetProfile::LAN_CLEAN, 42);
        tx.set_datagram_send_buffer_space(8192);
        let deadline = Instant::now() + SLICE_BACKPRESSURE_WAIT;
        assert_eq!(
            wait_for_slice_space(&tx, 1200, deadline, None).await,
            Ok(())
        );
        // Even a ready buffer cannot rescue the next slice once the budget is spent.
        assert_eq!(
            wait_for_slice_space(&tx, 1200, deadline - SLICE_BACKPRESSURE_WAIT, None).await,
            Err(FrameSendError::Backpressure)
        );
    }

    #[tokio::test]
    async fn transient_limits_do_not_close_a_live_leg() {
        let (tx, _rx) = SimSession::pair(NetProfile::LAN_CLEAN, 43);
        let limit = TransportError::Connection(ConnectionFailure::new("relay rate-limited", false));
        for err in [
            &limit,
            &TransportError::Datagram(DatagramSendFailure::new("RateLimited")),
            &TransportError::Io(std::io::ErrorKind::WouldBlock.into()),
        ] {
            assert_eq!(classify_send_error(&tx, err), FrameSendError::Backpressure);
        }
        assert_eq!(
            classify_send_error(
                &tx,
                &TransportError::Connection(ConnectionFailure::new("lost", true))
            ),
            FrameSendError::Disconnected
        );
        tx.close();
        assert_eq!(
            classify_send_error(&tx, &limit),
            FrameSendError::Disconnected
        );
    }

    #[tokio::test]
    async fn deferred_parity_recovers_single_slice_frame() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 77);
        let mut reasm = FrameReassembler::default();

        // Anchor keyframe (frame 1): keyframes never defer parity.
        let f1 = test_frame(1, 400, true);
        let rep1 = send_encoded_frame_sliced(&tx, &f1, 1200, 16, false)
            .await
            .expect("anchor IDR sends");
        assert!(
            rep1.deferred_parity.is_empty(),
            "keyframes must emit parity immediately"
        );
        let mut got1 = None;
        while let Ok(Ok(d)) =
            tokio::time::timeout(Duration::from_millis(10), rx.recv_raw_datagram()).await
        {
            if let Some(ef) = reasm.push_datagram_bytes(d).unwrap() {
                got1 = Some(ef);
            }
        }
        assert_eq!(got1.expect("anchor frame 1 completes").frame_id, 1);
        assert!(!reasm.needs_keyframe());

        // Frame 2: 1-slice P-frame with FEC enabled -> data sent now, 1 parity slice deferred.
        let f2 = test_frame(2, 700, false);
        let rep2 = send_encoded_frame_sliced(&tx, &f2, 1200, 16, false)
            .await
            .expect("1-slice P-frame sends");
        assert_eq!(rep2.deferred_parity.len(), 1);
        assert_eq!(rep2.slice_count, 2);

        // Drop the lone data slice of frame 2 (simulating a Wi-Fi burst loss) and confirm the
        // parity slice was NOT sent adjacent to it.
        let dropped_data = tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram())
            .await
            .expect("data slice arrived")
            .expect("recv ok");
        let dropped_hdr = VideoSliceHeader::decode(&dropped_data).unwrap();
        assert_eq!(dropped_hdr.frame_id, 2);
        assert!(!dropped_hdr.is_parity());
        assert!(
            tokio::time::timeout(Duration::from_millis(5), rx.recv_raw_datagram())
                .await
                .is_err(),
            "deferred parity must not arrive adjacent to data slice"
        );

        // Flush deferred parity right before frame 3's first slice.
        flush_deferred_parity(&tx, rep2.deferred_parity).await;
        let f3 = test_frame(3, 700, false);
        let rep3 = send_encoded_frame_sliced(&tx, &f3, 1200, 16, false)
            .await
            .expect("frame 3 sends");
        assert_eq!(rep3.deferred_parity.len(), 1);

        let mut decoded = Vec::new();
        while let Ok(Ok(d)) =
            tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram()).await
        {
            if let Some(ef) = reasm.push_datagram_bytes(d).unwrap() {
                decoded.push(ef);
            }
        }
        assert_eq!(
            decoded.len(),
            2,
            "both frame 2 (recovered) and frame 3 decode"
        );
        assert_eq!(decoded[0].frame_id, 2);
        assert_eq!(decoded[0].hvcc_payload, f2.hvcc_payload);
        assert_eq!(decoded[1].frame_id, 3);
        assert_eq!(decoded[1].hvcc_payload, f3.hvcc_payload);
        assert_eq!(reasm.stats().frames_fec_recovered, 1);
        assert!(!reasm.needs_keyframe());

        // 2-slice P-frame defers both parity slices; clean LAN (group=0) defers nothing.
        let f4 = test_frame(4, 1500, false);
        let rep4 = send_encoded_frame_sliced(&tx, &f4, 1200, 16, false)
            .await
            .expect("2-slice P-frame sends");
        assert_eq!(rep4.deferred_parity.len(), 2);

        let rep_lan = send_encoded_frame_sliced(&tx, &f4, 1200, 0, false)
            .await
            .expect("LAN frame sends");
        assert!(rep_lan.deferred_parity.is_empty());
    }

    #[tokio::test]
    async fn keyframe_not_shed_inside_extended_budget() {
        let idr_250kb = test_frame(1, 250 * 1024, true);
        let p_frame = test_frame(2, 12 * 1024, false);

        // Verify adaptive keyframe budget formula vs tight 50 ms P-frame budget.
        assert_eq!(
            frame_send_budget(&p_frame, Some(20_000)),
            Duration::from_millis(50)
        );
        let idr_budget = frame_send_budget(&idr_250kb, Some(20_000));
        assert!(
            idr_budget >= Duration::from_millis(200) && idr_budget <= Duration::from_millis(250),
            "250 KB IDR at 20 Mbps should get ~204.8 ms budget, got {idr_budget:?}"
        );
        assert_eq!(
            frame_send_budget(&idr_250kb, None),
            Duration::from_millis(250)
        );
        assert_eq!(
            frame_send_budget(&test_frame(3, 500 * 1024, true), Some(10_000)),
            Duration::from_millis(250)
        );
        assert_eq!(
            frame_send_budget(&test_frame(4, 4 * 1024, true), Some(20_000)),
            Duration::from_millis(50)
        );

        let (tx, _rx) = SimSession::pair(NetProfile::LAN_CLEAN, 78);

        // 250 KB keyframe survives a 110 ms slow-drain stall (> 50 ms P-frame cap, < ~205 ms IDR cap).
        tx.set_datagram_send_buffer_space(0);
        let tx_unblock = tx.clone();
        let unblock_idr = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(110)).await;
            tx_unblock.set_datagram_send_buffer_space(512 * 1024);
        });
        let idr_report =
            send_encoded_frame_sliced_with_bitrate(&tx, &idr_250kb, 1200, 16, false, Some(20_000))
                .await
                .expect("250 KB keyframe must complete within extended budget");
        unblock_idr.await.unwrap();
        assert!(idr_report.slice_count > 200);
        assert!(idr_report.deferred_parity.is_empty());

        // P-frame under the exact same 110 ms stall still sheds promptly at 50 ms.
        tx.set_datagram_send_buffer_space(0);
        let tx_unblock_p = tx.clone();
        let unblock_p = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(110)).await;
            tx_unblock_p.set_datagram_send_buffer_space(512 * 1024);
        });
        let started = Instant::now();
        let err =
            send_encoded_frame_sliced_with_bitrate(&tx, &p_frame, 1200, 16, false, Some(20_000))
                .await
                .expect_err("P-frame must shed at 50 ms");
        assert_eq!(err, FrameSendError::Backpressure);
        assert!(
            started.elapsed() < Duration::from_millis(105),
            "P-frame should shed near 50 ms, elapsed {:?}",
            started.elapsed()
        );
        unblock_p.await.unwrap();
    }
}
