//! Single-connection mutually-pinned zero-copy viewer.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
#[cfg(target_os = "macos")]
use plugged_in_media::PixelFormat;
use plugged_in_media::{
    ColorMatrix, CursorDatagram, CursorDatagramFilter, FrameReassembler, now_monotonic_us,
};
use plugged_in_protocol::{ControlMessage, InputEvent, VideoAckData};
use plugged_in_transport::{NodeId, PathKind, PeerSession, QuicPeer, SessionRole, TransportError};

use super::{
    PINNED_HAPPY_EYEBALLS_HEADSTART, PINNED_VIEWER_DIAL_DEADLINE, send_pinned_input_datagram,
    send_pinned_release_all,
};
use crate::config::{
    CursorUpdate, ScreenShareHost, SessionLinkStatus, SessionStats, SessionTransportKind,
};
use crate::{
    MAGIC_CLKP, MAGIC_CLKR, MAGIC_RDY0, MAGIC_SYNC, MAGIC_VCFG, MAX_HOLD_US, encode_vack_datagram,
};

/// Configuration for [`spawn_pinned_viewer`], connecting a caller-owned client-only [`QuicPeer`]
/// to a mutually-pinned screen-sharing host over a single QUIC connection.
pub struct PinnedViewerConfig {
    pub peer: QuicPeer,
    pub expected_host: NodeId,
    /// Ordered host candidates (LAN first, Tailscale fallback), raced via 120 ms Happy-Eyeballs.
    pub candidates: Vec<(SocketAddr, PathKind)>,
    /// Whether viewer input forwarding is permitted for this session.
    pub allow_input: bool,
}

impl fmt::Debug for PinnedViewerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedViewerConfig")
            .field("expected_host", &self.expected_host)
            .field("candidates", &self.candidates)
            .field("allow_input", &self.allow_input)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
enum PinnedViewerCommand {
    ForwardInput(InputEvent),
    ReleaseAllNow,
    ForceKeyframe,
    Shutdown,
}

struct PinnedViewerShutdownGuard {
    tx: tokio::sync::mpsc::UnboundedSender<PinnedViewerCommand>,
    allow_input: bool,
    join: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for PinnedViewerShutdownGuard {
    fn drop(&mut self) {
        if self.allow_input {
            let _ = self.tx.send(PinnedViewerCommand::ReleaseAllNow);
        }
        let _ = self.tx.send(PinnedViewerCommand::Shutdown);
        if let Ok(mut guard) = self.join.lock()
            && let Some(handle) = guard.take()
            && handle.thread().id() != std::thread::current().id()
        {
            let _ = handle.join();
        }
    }
}

/// Cloneable handle to a running single-connection mutually-pinned zero-copy screen viewer.
///
/// Dropping the last clone automatically sends `ReleaseAllNow` (when `allow_input == true`)
/// followed by `Shutdown`.
#[derive(Clone)]
pub struct PinnedViewerHandle {
    tx: tokio::sync::mpsc::UnboundedSender<PinnedViewerCommand>,
    allow_input: bool,
    _shutdown_guard: Arc<PinnedViewerShutdownGuard>,
}

impl fmt::Debug for PinnedViewerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedViewerHandle")
            .field("allow_input", &self.allow_input)
            .finish_non_exhaustive()
    }
}

impl PinnedViewerHandle {
    /// Convenience alias for [`spawn_pinned_viewer`].
    #[must_use]
    pub fn spawn(cfg: PinnedViewerConfig, host: Arc<dyn ScreenShareHost>) -> Self {
        spawn_pinned_viewer(cfg, host)
    }

    #[must_use]
    pub const fn allow_input(&self) -> bool {
        self.allow_input
    }

    /// Forward a single 32-byte wire [`InputEvent`] to the host (no-op when `allow_input == false`).
    pub fn forward_input(&self, ev: InputEvent) {
        if self.allow_input {
            let _ = self.tx.send(PinnedViewerCommand::ForwardInput(ev));
        }
    }

    /// Send an ungated 3x redundant `ReleaseAll` burst (no-op when `allow_input == false`).
    pub fn release_all_now(&self) {
        if self.allow_input {
            let _ = self.tx.send(PinnedViewerCommand::ReleaseAllNow);
        }
    }

    /// Request an immediate recovery IDR keyframe from the host.
    pub fn force_keyframe(&self) {
        let _ = self.tx.send(PinnedViewerCommand::ForceKeyframe);
    }

    /// Gracefully release held keys (when `allow_input == true`) and shut down the viewer.
    pub fn shutdown(&self) {
        if self.allow_input {
            let _ = self.tx.send(PinnedViewerCommand::ReleaseAllNow);
        }
        let _ = self.tx.send(PinnedViewerCommand::Shutdown);
    }
}

/// Spawn a single-connection mutually-pinned screen-sharing viewer using the caller's
/// already-bound client-only [`QuicPeer`].
///
/// Runs the viewer loop and hardware HEVC decoder on a dedicated OS thread
/// (`plugged-in-pinned-viewer`) so neither caller Tokio workers nor GUI main threads are ever
/// blocked by VideoToolbox / VA-API decode or frame presentation.
#[must_use]
pub fn spawn_pinned_viewer(
    cfg: PinnedViewerConfig,
    host: Arc<dyn ScreenShareHost>,
) -> PinnedViewerHandle {
    let allow_input = cfg.allow_input;
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel::<PinnedViewerCommand>();
    let guard_tx = cmd_tx.clone();
    let host_err = Arc::clone(&host);

    let join_handle = match std::thread::Builder::new()
        .name("plugged-in-pinned-viewer".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                host.on_notice("error: failed to start Tokio runtime for pinned viewer".into());
                return;
            };
            rt.block_on(run_pinned_viewer(cfg, host, cmd_rx));
        }) {
        Ok(handle) => Some(handle),
        Err(e) => {
            host_err.on_notice(format!("error: failed to spawn pinned viewer thread: {e}"));
            None
        }
    };

    PinnedViewerHandle {
        tx: cmd_tx,
        allow_input,
        _shutdown_guard: Arc::new(PinnedViewerShutdownGuard {
            tx: guard_tx,
            allow_input,
            join: std::sync::Mutex::new(join_handle),
        }),
    }
}

type PinnedDialFuture<'a> = Pin<
    Box<
        dyn Future<Output = (SocketAddr, PathKind, Result<PeerSession, TransportError>)>
            + Send
            + 'a,
    >,
>;

async fn dial_pinned_happy_eyeballs(
    peer: &QuicPeer,
    candidates: &[(SocketAddr, PathKind)],
    expected_host: NodeId,
) -> Result<(PeerSession, SocketAddr, PathKind), TransportError> {
    if candidates.is_empty() {
        return Err(TransportError::Config(
            "no pinned screen viewer dial candidates".into(),
        ));
    }
    if candidates.len() == 1 {
        let (addr, path) = candidates[0];
        let sess = peer
            .connect_pinned_with_role(addr, path, SessionRole::Media, expected_host)
            .await?;
        return Ok((sess, addr, path));
    }

    let has_lan = candidates.iter().any(|(_, p)| *p == PathKind::DirectLan);
    let has_ts = candidates.iter().any(|(_, p)| *p == PathKind::Tailscale);
    let (wave_a, mut wave_b): (Vec<_>, Vec<_>) = if has_lan && has_ts {
        candidates
            .iter()
            .copied()
            .partition(|(_, p)| *p == PathKind::DirectLan)
    } else {
        (vec![candidates[0]], candidates[1..].to_vec())
    };

    let make_fut = |addr: SocketAddr, path: PathKind| -> PinnedDialFuture<'_> {
        Box::pin(async move {
            let res = peer
                .connect_pinned_with_role(addr, path, SessionRole::Media, expected_host)
                .await;
            (addr, path, res)
        })
    };

    let mut active: Vec<PinnedDialFuture<'_>> =
        wave_a.into_iter().map(|(a, p)| make_fut(a, p)).collect();
    let mut last_err: Option<TransportError> = None;
    let stagger = tokio::time::sleep(PINNED_HAPPY_EYEBALLS_HEADSTART);
    tokio::pin!(stagger);

    loop {
        if active.is_empty() {
            if !wave_b.is_empty() {
                for (a, p) in wave_b.drain(..) {
                    active.push(make_fut(a, p));
                }
            } else {
                return Err(last_err.unwrap_or_else(|| {
                    TransportError::Config("all pinned screen dial candidates failed".into())
                }));
            }
        }

        let poll_next = std::future::poll_fn(|cx| {
            for idx in 0..active.len() {
                if let std::task::Poll::Ready((addr, path, res)) = active[idx].as_mut().poll(cx) {
                    let _completed = active.swap_remove(idx);
                    return std::task::Poll::Ready(res.map(|s| (s, addr, path)));
                }
            }
            std::task::Poll::Pending
        });

        tokio::select! {
            biased;
            res = poll_next => match res {
                Ok(winner) => {
                    // Cancel every losing leg immediately.
                    drop(active);
                    return Ok(winner);
                }
                Err(e) => last_err = Some(e),
            },
            _ = &mut stagger, if !wave_b.is_empty() => {
                for (a, p) in wave_b.drain(..) {
                    active.push(make_fut(a, p));
                }
            }
        }
    }
}

async fn run_pinned_viewer(
    cfg: PinnedViewerConfig,
    host: Arc<dyn ScreenShareHost>,
    mut cmd_rx: tokio::sync::mpsc::UnboundedReceiver<PinnedViewerCommand>,
) {
    let local_addr = cfg
        .peer
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let allow_input = cfg.allow_input;

    let dial_result = {
        let dial_fut = tokio::time::timeout(
            PINNED_VIEWER_DIAL_DEADLINE,
            dial_pinned_happy_eyeballs(&cfg.peer, &cfg.candidates, cfg.expected_host),
        );
        tokio::pin!(dial_fut);

        loop {
            tokio::select! {
                biased;
                cmd = cmd_rx.recv() => match cmd {
                    Some(PinnedViewerCommand::Shutdown) | None => {
                        cfg.peer.close();
                        host.on_peer_disconnected(local_addr);
                        return;
                    }
                    Some(_) => {}
                },
                res = &mut dial_fut => break res,
            }
        }
    };

    let (session, winning_addr, winning_path) = match dial_result {
        Ok(Ok(triple)) => triple,
        Ok(Err(e)) => {
            host.on_notice(format!("Pinned screen viewer dial failed: {e}"));
            cfg.peer.close();
            host.on_peer_disconnected(local_addr);
            return;
        }
        Err(_) => {
            host.on_notice("Pinned screen viewer dial timed out".into());
            cfg.peer.close();
            host.on_peer_disconnected(local_addr);
            return;
        }
    };

    let (transport_kind, transport_label) = match winning_path {
        PathKind::DirectLan => (
            SessionTransportKind::DirectLan,
            format!("Pinned QUIC Direct LAN ({winning_addr})"),
        ),
        PathKind::Tailscale => (
            SessionTransportKind::TailscaleDirect,
            format!("Pinned QUIC Tailscale ({winning_addr})"),
        ),
    };
    host.on_transport_discovered(transport_kind, transport_label);
    host.on_peer_connected(winning_addr);

    // Send an immediate RTT probe so the host sees active traffic on this winning leg right away.
    {
        let mut ping = [0u8; 12];
        ping[0..4].copy_from_slice(&MAGIC_CLKP);
        ping[4..12].copy_from_slice(&now_monotonic_us().to_le_bytes());
        let _ = session.send_raw_datagram(Bytes::copy_from_slice(&ping));
    }

    let mut reassembler = FrameReassembler::new(6);
    let mut cursor_filter = CursorDatagramFilter::default();

    #[cfg(target_os = "macos")]
    let mut decoder = plugged_in_media::macos::MacHevcDecoder::with_format(
        PixelFormat::Nv12,
        ColorMatrix::Bt709Full,
    );
    #[cfg(target_os = "linux")]
    let dec_notify = Arc::new(tokio::sync::Notify::new());
    #[cfg(target_os = "linux")]
    let mut decoder: Option<plugged_in_media::linux::LinuxVaapiHevcDecoder> = None;
    #[cfg(target_os = "linux")]
    let mut decoder_dims: Option<(u32, u32)> = None;
    #[cfg(target_os = "linux")]
    let mut decoder_error: Option<String> = None;

    let mut frames_rendered: u64 = 0;
    let mut win_frames: u64 = 0;
    let mut win_bytes: u64 = 0;
    let mut prev_fec_recovered: u64 = 0;
    let mut prev_presented: u64 = host.presented_frame_count().unwrap_or(0);
    let mut last_hud = Instant::now();
    let mut hud_tick = tokio::time::interval(Duration::from_millis(250));
    let mut ack_tick = tokio::time::interval(Duration::from_millis(50));
    let mut ack_seq: u32 = 0;
    let mut active_stream_gen: u32 = 1;
    let mut last_decoded_frame: u32 = 0;
    let mut last_presented_frame: u32 = 0;
    let mut last_probe_ts_us: u64 = 0;
    let mut last_probe_rx_us: u64 = 0;
    let mut last_dec_ms = 0.0f64;
    let mut last_gpu_ms = 0.0f64;
    let mut last_zero_copy = false;
    let mut last_nv12_renderer = false;
    let mut last_dims = (1920u32, 1080u32);
    let mut manual_keyframe_req = false;
    let mut sent_release_on_exit = false;

    let send_vack = |session: &PeerSession,
                     reassembler: &FrameReassembler,
                     stream_gen: u32,
                     ack_seq: &mut u32,
                     last_decoded_frame: u32,
                     last_presented_frame: u32,
                     last_probe_ts_us: u64,
                     last_probe_rx_us: u64,
                     win_bytes: u64,
                     last_hud: Instant,
                     needs_kf: bool| {
        if last_probe_rx_us == 0 && !needs_kf {
            return;
        }
        *ack_seq = ack_seq.wrapping_add(1);
        let stats = reassembler.stats();
        let hold_us = if last_probe_rx_us > 0 {
            now_monotonic_us()
                .saturating_sub(last_probe_rx_us)
                .min(u64::from(MAX_HOLD_US)) as u32
        } else {
            0
        };
        let ack = VideoAckData {
            stream_gen,
            ack_seq: *ack_seq,
            last_decoded_frame,
            last_presented_frame,
            frames_fec_recovered: stats.frames_fec_recovered as u32,
            frames_dropped: stats.frames_dropped_incomplete as u32,
            needs_keyframe: needs_kf,
            echo_probe_us: last_probe_ts_us,
            receiver_hold_us: hold_us,
            active_bitrate_kbps: ((win_bytes as f64 * 8.0)
                / last_hud.elapsed().as_secs_f64().max(0.05)
                / 1000.0) as u32,
        };
        if let Some(pkt) = encode_vack_datagram(&ack) {
            let _ = session.send_raw_datagram(pkt);
        }
    };

    loop {
        #[cfg(target_os = "linux")]
        {
            tokio::select! {
                cmd = cmd_rx.recv() => match cmd {
                    Some(PinnedViewerCommand::ForwardInput(ev)) => {
                        if allow_input {
                            send_pinned_input_datagram(&session, &ev);
                        }
                    }
                    Some(PinnedViewerCommand::ReleaseAllNow) => {
                        if allow_input {
                            send_pinned_release_all(&session);
                        }
                    }
                    Some(PinnedViewerCommand::ForceKeyframe) => {
                        manual_keyframe_req = true;
                        reassembler.mark_decode_error();
                        send_vack(
                            &session,
                            &reassembler,
                            active_stream_gen,
                            &mut ack_seq,
                            last_decoded_frame,
                            last_presented_frame,
                            last_probe_ts_us,
                            last_probe_rx_us,
                            win_bytes,
                            last_hud,
                            true,
                        );
                    }
                    Some(PinnedViewerCommand::Shutdown) | None => {
                        if allow_input {
                            send_pinned_release_all(&session);
                            sent_release_on_exit = true;
                        }
                        break;
                    }
                },
                _ = ack_tick.tick() => {
                    let needs_kf = reassembler.needs_keyframe() || manual_keyframe_req;
                    manual_keyframe_req = false;
                    send_vack(
                        &session,
                        &reassembler,
                        active_stream_gen,
                        &mut ack_seq,
                        last_decoded_frame,
                        last_presented_frame,
                        last_probe_ts_us,
                        last_probe_rx_us,
                        win_bytes,
                        last_hud,
                        needs_kf,
                    );
                }
                _ = hud_tick.tick() => {
                    let mut ping = [0u8; 12];
                    ping[0..4].copy_from_slice(&MAGIC_CLKP);
                    ping[4..12].copy_from_slice(&now_monotonic_us().to_le_bytes());
                    let _ = session.send_raw_datagram(Bytes::copy_from_slice(&ping));

                    let dt = last_hud.elapsed().as_secs_f64().max(1e-3);
                    let presented_now = host.presented_frame_count().unwrap_or(frames_rendered);
                    let presented_delta = presented_now.saturating_sub(prev_presented);
                    prev_presented = presented_now;
                    let fps = if presented_delta > 0 {
                        presented_delta as f64 / dt
                    } else {
                        win_frames as f64 / dt
                    };
                    let mbps = (win_bytes as f64 * 8.0) / (dt * 1_000_000.0);
                    let stats = reassembler.stats();
                    let needs_kf = reassembler.needs_keyframe();
                    let fec_delta = stats.frames_fec_recovered.saturating_sub(prev_fec_recovered);
                    prev_fec_recovered = stats.frames_fec_recovered;
                    let status = if decoder_error.is_some() {
                        SessionLinkStatus::Degraded
                    } else if win_frames == 0 && win_bytes == 0 {
                        SessionLinkStatus::IdleSkipping
                    } else if fec_delta > 0 || needs_kf {
                        SessionLinkStatus::Degraded
                    } else {
                        SessionLinkStatus::Live
                    };
                    host.on_stats(SessionStats {
                        status,
                        width: last_dims.0,
                        height: last_dims.1,
                        fps,
                        bitrate_mbps: mbps,
                        decode_ms: last_dec_ms,
                        gpu_ms: last_gpu_ms,
                        zero_copy: last_zero_copy,
                        used_nv12_renderer: last_nv12_renderer,
                        frames_rendered,
                        fec_recovered: stats.frames_fec_recovered,
                        needs_keyframe: needs_kf,
                        notice: decoder_error.clone(),
                    });
                    win_frames = 0;
                    win_bytes = 0;
                    last_hud = Instant::now();
                }
                _ = dec_notify.notified() => {
                    if let Some(ref dec) = decoder {
                        while let Some(Ok(decoded)) = dec.try_recv() {
                            let vf = decoded.frame;
                            if vf.frame_id == 0 {
                                let _ = host.on_video_frame(&vf, true);
                                let _ = session.send_raw_datagram(Bytes::copy_from_slice(&MAGIC_RDY0));
                                dec.recycle_frame(vf);
                                continue;
                            }
                            last_decoded_frame = vf.frame_id;
                            last_dec_ms =
                                vf.decode_done_us.saturating_sub(decoded.reasm_done_us) as f64
                                    / 1000.0;
                            last_dims = (vf.width, vf.height);
                            let pres = host.on_video_frame(&vf, false);
                            if pres.presented {
                                last_presented_frame = vf.frame_id;
                                frames_rendered += 1;
                                win_frames += 1;
                                last_zero_copy = pres.zero_copy;
                                last_nv12_renderer = pres.used_nv12_renderer;
                                last_gpu_ms = pres.gpu_ms;
                            }
                            dec.recycle_frame(vf);
                        }
                    }
                }
                res = session.recv_raw_datagram() => {
                    let Ok(dgram) = res else { break };
                    if dgram.len() >= 20 && dgram[0..4] == MAGIC_CLKR {
                        let t_sent =
                            u64::from_le_bytes(dgram[4..12].try_into().unwrap_or([0; 8]));
                        let rtt_ms = now_monotonic_us().saturating_sub(t_sent) as f64 / 1000.0;
                        if rtt_ms.is_finite() && rtt_ms < 5_000.0 {
                            host.on_rtt_ms(rtt_ms);
                        }
                        continue;
                    }
                    if dgram.len() >= 12 && dgram[0..4] == MAGIC_CLKP {
                        let t_rx = now_monotonic_us();
                        let mut reply = [0u8; 20];
                        reply[0..4].copy_from_slice(&MAGIC_CLKR);
                        reply[4..12].copy_from_slice(&dgram[4..12]);
                        reply[12..20].copy_from_slice(&t_rx.to_le_bytes());
                        let _ = session.send_raw_datagram(Bytes::copy_from_slice(&reply));
                        continue;
                    }
                    if dgram.len() >= 4 && dgram[0..4] == MAGIC_SYNC {
                        continue;
                    }
                    if dgram.len() > 4
                        && dgram[0..4] == MAGIC_VCFG
                        && let Ok(ControlMessage::VideoStreamConfig { stream_gen, .. }) =
                            ControlMessage::from_bytes(&dgram[4..])
                    {
                        if stream_gen > 0 {
                            active_stream_gen = stream_gen;
                        }
                        continue;
                    }
                    if let Some(pkt) = CursorDatagram::decode(&dgram) {
                        if cursor_filter.accept(pkt) {
                            host.on_cursor(CursorUpdate {
                                visible: pkt.visible,
                                norm_x: pkt.norm_x(),
                                norm_y: pkt.norm_y(),
                                shape_id: pkt.shape_id,
                                seq: pkt.seq,
                            });
                        }
                        continue;
                    }
                    win_bytes += dgram.len() as u64;
                    if let Ok(Some(encoded)) = reassembler.push_datagram_bytes(dgram) {
                        last_probe_ts_us = encoded.capture_ts_us;
                        last_probe_rx_us = now_monotonic_us();
                        let dims = (encoded.width.max(16), encoded.height.max(16));
                        if decoder_dims != Some(dims) {
                            let cb = Arc::clone(&dec_notify);
                            match plugged_in_media::linux::LinuxVaapiHevcDecoder::new(
                                dims.0,
                                dims.1,
                                ColorMatrix::Bt709Full,
                            ) {
                                Ok(d) => {
                                    decoder = Some(d.with_on_frame(Arc::new(move || cb.notify_one())));
                                    decoder_dims = Some(dims);
                                    decoder_error = None;
                                }
                                Err(e) => {
                                    decoder = None;
                                    decoder_dims = None;
                                    decoder_error = Some(format!(
                                        "VA-API HEVC decoder failed ({}x{}): {e}",
                                        dims.0, dims.1
                                    ));
                                }
                            }
                        }
                        if let Some(ref mut dec) = decoder
                            && dec.submit(&encoded, last_probe_rx_us).is_err()
                        {
                            reassembler.mark_decode_error();
                        }
                    }
                }
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            tokio::select! {
                cmd = cmd_rx.recv() => match cmd {
                    Some(PinnedViewerCommand::ForwardInput(ev)) => {
                        if allow_input {
                            send_pinned_input_datagram(&session, &ev);
                        }
                    }
                    Some(PinnedViewerCommand::ReleaseAllNow) => {
                        if allow_input {
                            send_pinned_release_all(&session);
                        }
                    }
                    Some(PinnedViewerCommand::ForceKeyframe) => {
                        manual_keyframe_req = true;
                        reassembler.mark_decode_error();
                        send_vack(
                            &session,
                            &reassembler,
                            active_stream_gen,
                            &mut ack_seq,
                            last_decoded_frame,
                            last_presented_frame,
                            last_probe_ts_us,
                            last_probe_rx_us,
                            win_bytes,
                            last_hud,
                            true,
                        );
                    }
                    Some(PinnedViewerCommand::Shutdown) | None => {
                        if allow_input {
                            send_pinned_release_all(&session);
                            sent_release_on_exit = true;
                        }
                        break;
                    }
                },
                _ = ack_tick.tick() => {
                    let needs_kf = reassembler.needs_keyframe() || manual_keyframe_req;
                    manual_keyframe_req = false;
                    send_vack(
                        &session,
                        &reassembler,
                        active_stream_gen,
                        &mut ack_seq,
                        last_decoded_frame,
                        last_presented_frame,
                        last_probe_ts_us,
                        last_probe_rx_us,
                        win_bytes,
                        last_hud,
                        needs_kf,
                    );
                }
                _ = hud_tick.tick() => {
                    let mut ping = [0u8; 12];
                    ping[0..4].copy_from_slice(&MAGIC_CLKP);
                    ping[4..12].copy_from_slice(&now_monotonic_us().to_le_bytes());
                    let _ = session.send_raw_datagram(Bytes::copy_from_slice(&ping));

                    let dt = last_hud.elapsed().as_secs_f64().max(1e-3);
                    let presented_now = host.presented_frame_count().unwrap_or(frames_rendered);
                    let presented_delta = presented_now.saturating_sub(prev_presented);
                    prev_presented = presented_now;
                    let fps = if presented_delta > 0 {
                        presented_delta as f64 / dt
                    } else {
                        win_frames as f64 / dt
                    };
                    let mbps = (win_bytes as f64 * 8.0) / (dt * 1_000_000.0);
                    let stats = reassembler.stats();
                    let needs_kf = reassembler.needs_keyframe();
                    let fec_delta = stats.frames_fec_recovered.saturating_sub(prev_fec_recovered);
                    prev_fec_recovered = stats.frames_fec_recovered;
                    let status = if win_frames == 0 && win_bytes == 0 {
                        SessionLinkStatus::IdleSkipping
                    } else if fec_delta > 0 || needs_kf {
                        SessionLinkStatus::Degraded
                    } else {
                        SessionLinkStatus::Live
                    };
                    host.on_stats(SessionStats {
                        status,
                        width: last_dims.0,
                        height: last_dims.1,
                        fps,
                        bitrate_mbps: mbps,
                        decode_ms: last_dec_ms,
                        gpu_ms: last_gpu_ms,
                        zero_copy: last_zero_copy,
                        used_nv12_renderer: last_nv12_renderer,
                        frames_rendered,
                        fec_recovered: stats.frames_fec_recovered,
                        needs_keyframe: needs_kf,
                        notice: None,
                    });
                    win_frames = 0;
                    win_bytes = 0;
                    last_hud = Instant::now();
                }
                res = session.recv_raw_datagram() => {
                    let Ok(dgram) = res else { break };
                    if dgram.len() >= 20 && dgram[0..4] == MAGIC_CLKR {
                        let t_sent =
                            u64::from_le_bytes(dgram[4..12].try_into().unwrap_or([0; 8]));
                        let rtt_ms = now_monotonic_us().saturating_sub(t_sent) as f64 / 1000.0;
                        if rtt_ms.is_finite() && rtt_ms < 5_000.0 {
                            host.on_rtt_ms(rtt_ms);
                        }
                        continue;
                    }
                    if dgram.len() >= 12 && dgram[0..4] == MAGIC_CLKP {
                        let t_rx = now_monotonic_us();
                        let mut reply = [0u8; 20];
                        reply[0..4].copy_from_slice(&MAGIC_CLKR);
                        reply[4..12].copy_from_slice(&dgram[4..12]);
                        reply[12..20].copy_from_slice(&t_rx.to_le_bytes());
                        let _ = session.send_raw_datagram(Bytes::copy_from_slice(&reply));
                        continue;
                    }
                    if dgram.len() >= 4 && dgram[0..4] == MAGIC_SYNC {
                        continue;
                    }
                    if dgram.len() > 4
                        && dgram[0..4] == MAGIC_VCFG
                        && let Ok(ControlMessage::VideoStreamConfig { stream_gen, .. }) =
                            ControlMessage::from_bytes(&dgram[4..])
                    {
                        if stream_gen > 0 {
                            active_stream_gen = stream_gen;
                        }
                        continue;
                    }
                    if let Some(pkt) = CursorDatagram::decode(&dgram) {
                        if cursor_filter.accept(pkt) {
                            host.on_cursor(CursorUpdate {
                                visible: pkt.visible,
                                norm_x: pkt.norm_x(),
                                norm_y: pkt.norm_y(),
                                shape_id: pkt.shape_id,
                                seq: pkt.seq,
                            });
                        }
                        continue;
                    }
                    win_bytes += dgram.len() as u64;
                    let Ok(Some(encoded)) = reassembler.push_datagram_bytes(dgram) else {
                        continue;
                    };
                    let reasm_us = now_monotonic_us();
                    last_probe_ts_us = encoded.capture_ts_us;
                    last_probe_rx_us = reasm_us;
                    #[cfg(target_os = "macos")]
                    match decoder.decode(&encoded) {
                        Ok(vf) => {
                            if vf.frame_id == 0 {
                                let _ = host.on_video_frame(&vf, true);
                                let _ = session.send_raw_datagram(Bytes::copy_from_slice(&MAGIC_RDY0));
                                continue;
                            }
                            last_decoded_frame = vf.frame_id;
                            last_dec_ms =
                                vf.decode_done_us.saturating_sub(reasm_us) as f64 / 1000.0;
                            last_dims = (vf.width, vf.height);
                            let pres = host.on_video_frame(&vf, false);
                            if pres.presented {
                                last_presented_frame = vf.frame_id;
                                frames_rendered += 1;
                                win_frames += 1;
                                last_zero_copy = pres.zero_copy;
                                last_nv12_renderer = pres.used_nv12_renderer;
                                last_gpu_ms = pres.gpu_ms;
                            }
                        }
                        Err(_) => {
                            reassembler.mark_decode_error();
                        }
                    }
                }
            }
        }
    }

    if allow_input && !sent_release_on_exit {
        send_pinned_release_all(&session);
    }
    // Flush queued ReleaseAll datagrams on the wire before sending CONNECTION_CLOSE, then await
    // endpoint idle under a bounded deadline so the host learns of disconnect immediately instead
    // of waiting ~15-20s for QUIC idle timeout.
    if allow_input {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    session.close();
    cfg.peer.close();
    let _ = tokio::time::timeout(Duration::from_millis(250), cfg.peer.wait_idle()).await;
    host.on_peer_disconnected(winning_addr);
}
