//! Shared per-frame dynamic-MTU video slicer + backpressured datagram sender (`W1-02`).
//!
//! Used by BOTH the legacy host streamer and the pinned dual-channel host so the exact same
//! production code (generic over [`TransportSession`]) is exercised by deterministic
//! [`SimSession`](plugged_in_transport::SimSession) tests.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use plugged_in_media::{
    EncodedFrame, SliceConfig, VIDEO_SLICE_HDR_LEN, slice_encoded_frame_cb_with_ext,
};
use plugged_in_transport::{PathKind, TransportError, TransportSession};

use crate::TAILSCALE_SAFE_MAX_DGRAM;

/// Floor for the per-frame datagram ceiling: header + minimum payload + slicer QUIC margin.
pub(crate) const MIN_EFFECTIVE_MAX_DGRAM: usize = VIDEO_SLICE_HDR_LEN + 64 + 16;

/// Maximum time a single queued slice may wait for send-buffer space before the frame is shed.
const SLICE_BACKPRESSURE_WAIT: Duration = Duration::from_millis(50);
/// Headroom kept free in the QUIC datagram send buffer before handing over another slice.
const SEND_BUFFER_HEADROOM: usize = 4096;

/// Why a frame could not be fully sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FrameSendError {
    /// Transient send-buffer backpressure stall (> 50 ms): frame shed, IDR should be requested.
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
    match *err {
        TransportError::OversizedDatagram {
            attempted,
            max_allowed,
        } => FrameSendError::OversizedDatagram {
            attempted,
            max_allowed,
        },
        TransportError::Connection(_) => FrameSendError::Disconnected,
        _ if session.is_closed() => FrameSendError::Disconnected,
        _ => FrameSendError::Rejected,
    }
}

/// Packetizer output summary for one transmitted video frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SlicedSendReport {
    /// Total datagrams handed to QUIC (data slices + XOR FEC parity slices).
    pub slice_count: u16,
    /// Total post-packetizer wire bytes handed to QUIC (slice headers + ext meta + param sets +
    /// HVCC payload + XOR FEC parity slices).
    pub wire_with_fec_bytes: u32,
}

/// Slice `frame` against `max_dgram` (+ XOR FEC) and send every slice over `session`.
///
/// Any send error immediately aborts the remaining slices of this frame, both inside the
/// slicer callback and in the backpressured `pending` drain loop. Returns the slice count and
/// total post-packetizer wire-with-FEC bytes emitted on success.
pub(crate) async fn send_encoded_frame_sliced<S: TransportSession>(
    session: &S,
    frame: &EncodedFrame,
    max_dgram: usize,
    fec_group_size: usize,
    include_ext_meta: bool,
) -> Result<SlicedSendReport, FrameSendError> {
    let mut pending = Vec::new();
    let mut aborted: Option<FrameSendError> = None;
    let mut slice_count: u16 = 0;
    let mut wire_with_fec_bytes: u32 = 0;
    slice_encoded_frame_cb_with_ext(
        frame,
        max_dgram,
        SliceConfig { fec_group_size },
        include_ext_meta,
        |slice| {
            if aborted.is_some() {
                return;
            }
            slice_count = slice_count.saturating_add(1);
            wire_with_fec_bytes =
                wire_with_fec_bytes.saturating_add(slice.len().min(u32::MAX as usize) as u32);
            if pending.is_empty()
                && session.datagram_send_buffer_space() >= slice.len() + SEND_BUFFER_HEADROOM
            {
                if let Err(e) = session.send_raw_datagram(slice) {
                    aborted = Some(classify_send_error(session, &e));
                }
            } else {
                pending.push(slice);
            }
        },
    );
    if let Some(err) = aborted {
        return Err(err);
    }
    for slice in pending {
        let wait_deadline = Instant::now() + SLICE_BACKPRESSURE_WAIT;
        let mut yielded = false;
        while session.datagram_send_buffer_space() < slice.len() + SEND_BUFFER_HEADROOM {
            if session.is_closed() {
                return Err(FrameSendError::Disconnected);
            }
            if Instant::now() >= wait_deadline {
                return Err(FrameSendError::Backpressure);
            }
            if !yielded {
                yielded = true;
                tokio::task::yield_now().await;
            } else {
                tokio::time::sleep(Duration::from_micros(250)).await;
            }
        }
        if let Err(e) = session.send_raw_datagram(slice) {
            return Err(classify_send_error(session, &e));
        }
    }
    Ok(SlicedSendReport {
        slice_count,
        wire_with_fec_bytes,
    })
}
