//! Native Linux Wayland input capture using `xdg-desktop-portal` (`ashpd::desktop::input_capture`)
//! and pure-Rust `libei` (`reis`), with automatic
//! `ZonesChanged` barrier re-registration.

use ashpd::desktop::Session;
use std::num::NonZeroU32;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use ashpd::desktop::input_capture::{
    Barrier, BarrierPosition, Capabilities, CreateSessionOptions, DisableOptions, EnableOptions,
    GetZonesOptions, InputCapture, ReleaseOptions, SetPointerBarriersOptions,
};
use futures_util::StreamExt;
use plugged_in_protocol::{Edge, InputEvent, InputKind, MouseAccumulator};
use reis::ei;
use reis::event::{DeviceCapability, EiEvent};
use rtrb::Producer;
use tokio::sync::Notify;

use crate::keymap::evdev_to_hid;
use crate::now_monotonic_us;
use crate::traits::PlatformError;

/// Shared control state between the engine and the Wayland `InputCapture` portal task.
pub struct LinuxCaptureControl {
    pub streaming_remote: AtomicBool,
    pub edge_crossed_norm_bits: AtomicU64,
    epoch: AtomicU32,
    shutdown: AtomicBool,
    on_wake: Option<Arc<dyn Fn() + Send + Sync>>,
    release_notify: Notify,
}

impl LinuxCaptureControl {
    pub fn new(on_wake: Option<Arc<dyn Fn() + Send + Sync>>) -> Arc<Self> {
        Arc::new(Self {
            streaming_remote: AtomicBool::new(false),
            edge_crossed_norm_bits: AtomicU64::new(0),
            epoch: AtomicU32::new(0),
            shutdown: AtomicBool::new(false),
            on_wake,
            release_notify: Notify::new(),
        })
    }

    /// Both portal crossings and explicit switches use the same generation.
    pub fn next_epoch(&self) -> u32 {
        let previous = self
            .epoch
            .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                Some(v.wrapping_add(1).max(1))
            })
            .expect("epoch update always succeeds");
        previous.wrapping_add(1).max(1)
    }

    pub fn focus_epoch(&self) -> u32 {
        self.epoch.load(Ordering::Acquire)
    }

    #[inline]
    pub fn wake(&self) {
        if let Some(ref f) = self.on_wake {
            f();
        }
    }

    /// Ask the Wayland `InputCapture` portal to release pointer/keyboard grab back to local.
    pub fn request_release(&self) {
        self.streaming_remote.store(false, Ordering::SeqCst);
        self.release_notify.notify_one();
        self.wake();
    }

    /// Ask the Wayland `InputCapture` portal loop to release any grab, disable barriers, and exit.
    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.streaming_remote.store(false, Ordering::SeqCst);
        self.release_notify.notify_one();
        self.wake();
    }

    #[inline]
    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }
}

// The portal uses inclusive endpoints along an edge. A right/bottom barrier
// lies just outside the last pixel. Never span a gap between monitors.
fn edge_barriers(rects: &[(i32, i32, i32, i32)], edge: Edge) -> Option<(Vec<Barrier>, f64, f64)> {
    let min_x = rects.iter().map(|r| r.0).min()?;
    let min_y = rects.iter().map(|r| r.1).min()?;
    let max_x = rects.iter().map(|r| r.2).max()?;
    let max_y = rects.iter().map(|r| r.3).max()?;
    let mut barriers = Vec::new();
    for &(x, y, right, bottom) in rects {
        if right <= x || bottom <= y {
            return None;
        }
        let pos = match edge {
            Edge::Left if x == min_x => BarrierPosition::new(x, y, x, bottom - 1),
            Edge::Right if right == max_x => BarrierPosition::new(right, y, right, bottom - 1),
            Edge::Top if y == min_y => BarrierPosition::new(x, y, right - 1, y),
            Edge::Bottom if bottom == max_y => BarrierPosition::new(x, bottom, right - 1, bottom),
            _ => continue,
        };
        let id = NonZeroU32::new((barriers.len() + 1) as u32)?;
        barriers.push(Barrier::new(id, pos));
    }
    let (start, end) = match edge {
        Edge::Left | Edge::Right => (min_y, max_y),
        Edge::Top | Edge::Bottom => (min_x, max_x),
    };
    Some((
        barriers,
        f64::from(start),
        f64::from(end) - f64::from(start),
    ))
}

async fn register_edge(
    portal: &InputCapture,
    session: &Session<InputCapture>,
    edge: Edge,
) -> Result<(f64, f64), PlatformError> {
    let zones = portal
        .zones(session, GetZonesOptions::default())
        .await
        .and_then(|r| r.response())
        .map_err(|e| PlatformError::Unavailable(format!("InputCapture zones: {e}")))?;
    let rects: Vec<_> = zones
        .regions()
        .iter()
        .map(|region| {
            let (x, y) = (region.x_offset(), region.y_offset());
            (
                x,
                y,
                x.saturating_add_unsigned(region.width()),
                y.saturating_add_unsigned(region.height()),
            )
        })
        .collect();
    let (barriers, start, len) = edge_barriers(&rects, edge)
        .ok_or_else(|| PlatformError::Unavailable("invalid display zones".into()))?;
    let response = portal
        .set_pointer_barriers(
            session,
            &barriers,
            zones.zone_set(),
            SetPointerBarriersOptions::default(),
        )
        .await
        .and_then(|r| r.response())
        .map_err(|e| PlatformError::Unavailable(format!("set pointer barriers: {e}")))?;
    if !response.failed_barriers().is_empty() {
        return Err(PlatformError::Unavailable(
            "the compositor rejected the selected screen edge".into(),
        ));
    }
    Ok((start, len))
}

/// Runs the Wayland `InputCapture` + `reis` (`libei`) capture loop asynchronously,
/// pushing canonical 32-byte [`InputEvent`]s into the wait-free `rtrb` producer.
pub async fn run_wayland_capture(
    mut producer: Producer<InputEvent>,
    control: Arc<LinuxCaptureControl>,
    edge: Edge,
) -> Result<(), PlatformError> {
    let connection = super::portal_connection()
        .await
        .map_err(|e| PlatformError::Unavailable(format!("xdg-desktop-portal session bus: {e}")))?;
    let portal = InputCapture::with_connection(connection)
        .await
        .map_err(|e| PlatformError::Unavailable(format!("xdg-desktop-portal InputCapture: {e}")))?;

    let opts = CreateSessionOptions::default()
        .set_capabilities(Capabilities::KEYBOARD | Capabilities::POINTER);
    let (session, _caps) = portal.create_session(None, opts).await.map_err(|e| {
        PlatformError::PermissionDenied(format!("InputCapture create_session: {e}"))
    })?;

    let (mut edge_start, mut edge_len) = register_edge(&portal, &session, edge).await?;
    let eis_fd = portal
        .connect_to_eis(&session, Default::default())
        .await
        .map_err(|e| PlatformError::Unavailable(format!("connect_to_eis: {e}")))?;

    let unix_stream = UnixStream::from(eis_fd);
    unix_stream.set_nonblocking(true)?;
    let ei_ctx = ei::Context::new(unix_stream)
        .map_err(|e| PlatformError::Unavailable(format!("reis ei::Context::new: {e}")))?;
    let (connection, mut ei_stream) = ei_ctx
        .handshake_tokio("plugged-in", ei::handshake::ContextType::Receiver)
        .await
        .map_err(|e| PlatformError::Unavailable(format!("reis handshake_tokio: {e}")))?;

    let mut activated_stream = portal
        .receive_activated()
        .await
        .map_err(|e| PlatformError::Unavailable(format!("receive_activated: {e}")))?;
    let mut deactivated_stream = portal
        .receive_deactivated()
        .await
        .map_err(|e| PlatformError::Unavailable(format!("receive_deactivated: {e}")))?;
    let mut zones_changed_stream = portal
        .receive_zones_changed()
        .await
        .map_err(|e| PlatformError::Unavailable(format!("receive_zones_changed: {e}")))?;

    portal
        .enable(&session, EnableOptions::default())
        .await
        .map_err(|e| PlatformError::Unavailable(format!("InputCapture enable: {e}")))?;

    let mut seq = 0u64;
    let mut mouse_acc = MouseAccumulator::new();
    let mut rem_x = 0.0f64;
    let mut rem_y = 0.0f64;
    let mut active_id: Option<u32> = None;
    let mut release_position = None;
    let mut mods_held: u8 = 0; // bit0=ctrl, bit1=alt, bit2=shift

    let push_ev = |prod: &mut Producer<InputEvent>,
                   seq: &mut u64,
                   ctrl: &LinuxCaptureControl,
                   kind: InputKind,
                   code: u16,
                   val_a: i32,
                   val_b: i32| {
        *seq = seq.wrapping_add(1);
        let ts_us = now_monotonic_us();
        let _ = prod.push(InputEvent::new_in_epoch(
            *seq,
            ts_us,
            ctrl.focus_epoch(),
            kind,
            code,
            val_a,
            val_b,
        ));
        ctrl.wake();
    };

    loop {
        if control.is_shutdown() {
            break;
        }
        tokio::select! {
            _ = control.release_notify.notified() => {
                if let Some(id) = active_id.take() {
                    let _ = portal
                        .release(
                            &session,
                            ReleaseOptions::default().set_activation_id(Some(id)).set_cursor_position(release_position),
                        )
                        .await;
                }
                if control.is_shutdown() {
                    break;
                }
            }
            Some(act) = activated_stream.next() => {
                mouse_acc.reset();
                rem_x = 0.0;
                rem_y = 0.0;
                active_id = act.activation_id();
                release_position = act.cursor_position().map(|(x,y)| {
                    let (x,y) = (f64::from(x),f64::from(y));
                    match edge {
                        Edge::Left => (x+2.0,y),
                        Edge::Right => (x-2.0,y),
                        Edge::Top => (x,y+2.0),
                        Edge::Bottom => (x,y-2.0),
                    }
                });
                if let Some((cx, cy)) = act.cursor_position() {
                    let pos = match edge {
                        Edge::Left | Edge::Right => cy as f64,
                        Edge::Top | Edge::Bottom => cx as f64,
                    };
                    let norm = ((pos - edge_start) / edge_len).clamp(0.0, 1.0);
                    control.edge_crossed_norm_bits.store(norm.to_bits(), Ordering::SeqCst);
                }
                mods_held = 0;
                let norm = f64::from_bits(control.edge_crossed_norm_bits.load(Ordering::Acquire));
                control.next_epoch();
                push_ev(&mut producer, &mut seq, &control, InputKind::FocusEnter, 0,
                        (norm * 1_000_000.0) as i32, 0);
                control.streaming_remote.store(true, Ordering::Release);
                control.wake();
            }
            Some(_deact) = deactivated_stream.next() => {
                active_id = None;
                control.streaming_remote.store(false, Ordering::SeqCst);
                push_ev(&mut producer, &mut seq, &control, InputKind::ReleaseAll, 0, 0, 0);
            }
            Some(_zc) = zones_changed_stream.next() => {
                portal.disable(&session, DisableOptions::default()).await
                    .map_err(|e| PlatformError::Unavailable(format!("disable capture: {e}")))?;
                (edge_start, edge_len) = register_edge(&portal, &session, edge).await?;
                portal.enable(&session, EnableOptions::default()).await
                    .map_err(|e| PlatformError::Unavailable(format!("enable capture: {e}")))?;
            }
            ei_res = ei_stream.next() => {
                let Some(event) = ei_res else { break; };
                let ev = event.map_err(|e| PlatformError::Unavailable(format!("input stream: {e}")))?;
                match ev {
                    EiEvent::SeatAdded(seat_added) => {
                        bind_input(&connection, &seat_added.seat)?;
                    }
                    EiEvent::PointerMotion(m) => {
                        // Preserve fractional sub-pixel remainder so slow glides (<0.5px/tick)
                        // are never dropped by per-event rounding.
                        rem_x += m.dx as f64;
                        rem_y += m.dy as f64;
                        let dx = rem_x.trunc() as i32;
                        let dy = rem_y.trunc() as i32;
                        rem_x -= dx as f64;
                        rem_y -= dy as f64;
                        if dx != 0 || dy != 0 {
                            let (ax, ay) = mouse_acc.push_delta(dx, dy);
                            push_ev(&mut producer, &mut seq, &control, InputKind::MouseAccum, 0, ax, ay);
                        }
                    }
                    EiEvent::Button(b) => {
                        let pressed = i32::from(b.state == ei::button::ButtonState::Press);
                        // Linux evdev BTN_LEFT=0x110 (272) -> wire button 0, RIGHT=273 -> 1, MIDDLE=274 -> 2
                        let wire_btn = b.button.saturating_sub(0x110) as u16;
                        push_ev(&mut producer, &mut seq, &control, InputKind::MouseButton, wire_btn, pressed, 0);
                    }
                    EiEvent::KeyboardKey(k) => {
                        let down = k.state == ei::keyboard::KeyState::Press;
                        let evdev = k.key as u16;
                        // Track Ctrl+Alt+Shift+Esc (evdev 1) emergency local release.
                        match evdev {
                            29 | 97 => if down { mods_held |= 1 } else { mods_held &= !1 },
                            56 | 100 => if down { mods_held |= 2 } else { mods_held &= !2 },
                            42 | 54 => if down { mods_held |= 4 } else { mods_held &= !4 },
                            1 if down && mods_held == 7 => {
                                control.streaming_remote.store(false, Ordering::SeqCst);
                                push_ev(&mut producer, &mut seq, &control, InputKind::ReleaseAll, 0, 0, 0);
                                let _ = portal
                                    .release(
                                        &session,
                                        ReleaseOptions::default().set_activation_id(active_id.take()).set_cursor_position(release_position),
                                    )
                                    .await;
                                continue;
                            }
                            _ => {}
                        }
                        if let Some(hid_key) = evdev_to_hid(evdev) {
                            let kind = if down { InputKind::KeyDown } else { InputKind::KeyUp };
                            push_ev(&mut producer, &mut seq, &control, kind, hid_key as u16, 0, 0);
                        }
                    }
                    EiEvent::ScrollDelta(s) => {
                        let dx = (s.dx * 256.0).round() as i32;
                        let dy = (-s.dy * 256.0).round() as i32;
                        if dx != 0 || dy != 0 {
                            push_ev(&mut producer, &mut seq, &control, InputKind::ScrollContinuous, 0, dx, dy);
                        }
                    }
                    EiEvent::ScrollDiscrete(s) => {
                        let dx = s.discrete_dx;
                        let dy = -s.discrete_dy;
                        if dx != 0 || dy != 0 {
                            push_ev(&mut producer, &mut seq, &control, InputKind::ScrollDiscrete, 0, dx, dy);
                        }
                    }
                    EiEvent::Disconnected(_) => break,
                    _ => {}
                }
            }
            else => break,
        }
    }

    control.request_release();
    let _ = portal.disable(&session, DisableOptions::default()).await;
    Ok(())
}

// reis queues the bind. Its Tokio stream only reads, so waiting for DeviceAdded
// without flushing can leave an active portal grab with no input devices.
fn bind_input(
    connection: &reis::event::Connection,
    seat: &reis::event::Seat,
) -> Result<(), PlatformError> {
    seat.bind_capabilities(
        DeviceCapability::Pointer
            | DeviceCapability::Keyboard
            | DeviceCapability::Button
            | DeviceCapability::Scroll,
    );
    connection
        .flush()
        .map_err(|e| PlatformError::Unavailable(format!("flush EIS input binding: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reis::{
        PendingRequestResult, eis,
        handshake::EisHandshaker,
        request::{EisRequest, EisRequestConverter},
    };
    use std::time::Duration;

    #[test]
    fn edges_end_on_the_last_pixel_and_skip_monitor_gaps() {
        let rects = [(-100, 0, 100, 80), (-100, 120, 0, 200)];
        let positions = |edge| {
            edge_barriers(&rects, edge)
                .unwrap()
                .0
                .iter()
                .map(|b| <(i32, i32, i32, i32)>::from(b.position()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            positions(Edge::Left),
            [(-100, 0, -100, 79), (-100, 120, -100, 199)]
        );
        assert_eq!(positions(Edge::Right), [(100, 0, 100, 79)]);
        assert_eq!(positions(Edge::Top), [(-100, 0, 99, 0)]);
        assert_eq!(positions(Edge::Bottom), [(-100, 200, -1, 200)]);
    }

    #[test]
    fn repeat_crossings_never_reuse_the_returned_epoch() {
        let control = LinuxCaptureControl::new(None);
        assert_eq!(control.next_epoch(), 1);
        control.request_release();
        assert_eq!(control.next_epoch(), 2);
        assert_eq!(control.focus_epoch(), 2);
    }

    #[tokio::test]
    async fn seat_binding_reaches_the_compositor_without_another_event() {
        let (client, server) = UnixStream::pair().unwrap();
        let server = eis::Context::new(server).unwrap();
        let client = ei::Context::new(client).unwrap();
        let capabilities = DeviceCapability::Pointer
            | DeviceCapability::Keyboard
            | DeviceCapability::Button
            | DeviceCapability::Scroll;
        let compositor = async {
            let mut handshake = EisHandshaker::new(&server, 1);
            let mut converter = None;
            loop {
                server.read().unwrap();
                while let Some(pending) = server.pending_request() {
                    let PendingRequestResult::Request(request) = pending else {
                        panic!("invalid EIS request")
                    };
                    if let Some(api) = &mut converter {
                        EisRequestConverter::handle_request(api, request).unwrap();
                        while let Some(event) = api.next_request() {
                            if let EisRequest::Bind(bind) = event {
                                assert_eq!(bind.capabilities, capabilities);
                                return;
                            }
                        }
                    } else if let Some(reply) = handshake.handle_request(request).unwrap() {
                        let api = EisRequestConverter::new(&server, reply, 1);
                        let _seat = api.handle().add_seat(Some("test"), capabilities);
                        converter = Some(api);
                    }
                }
                server.flush().unwrap();
                tokio::task::yield_now().await;
            }
        };
        let capture = async {
            let (connection, mut events) = client
                .handshake_tokio("test", ei::handshake::ContextType::Receiver)
                .await
                .unwrap();
            while let Some(event) = events.next().await {
                if let EiEvent::SeatAdded(added) = event.unwrap() {
                    bind_input(&connection, &added.seat).unwrap();
                    return;
                }
            }
            panic!("expected an EIS seat");
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(compositor, capture)
        })
        .await
        .expect("seat bind was never flushed");
    }
}
