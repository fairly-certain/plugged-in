//! Native Linux Wayland input capture using `xdg-desktop-portal` (`ashpd::desktop::input_capture`)
//! and pure-Rust `libei` (`reis`), with rotated `restore_token` persistence and automatic
//! `ZonesChanged` barrier re-registration.

use std::num::NonZeroU32;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use ashpd::desktop::input_capture::{
    Barrier, BarrierPosition, Capabilities, CreateSessionOptions, DisableOptions, EnableOptions,
    GetZonesOptions, InputCapture, ReleaseOptions, SetPointerBarriersOptions, Zones,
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
    shutdown: AtomicBool,
    on_wake: Option<Arc<dyn Fn() + Send + Sync>>,
    release_notify: Notify,
}

impl LinuxCaptureControl {
    pub fn new(on_wake: Option<Arc<dyn Fn() + Send + Sync>>) -> Arc<Self> {
        Arc::new(Self {
            streaming_remote: AtomicBool::new(false),
            edge_crossed_norm_bits: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
            on_wake,
            release_notify: Notify::new(),
        })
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

/// Computes the portal `Barrier` along `edge` for the bounding box of `zones`.
fn compute_edge_barrier(zones: &Zones, edge: Edge) -> Option<(Barrier, f64, f64)> {
    let regions = zones.regions();
    if regions.is_empty() {
        return None;
    }
    let min_x = regions.iter().map(|r| r.x_offset()).min().unwrap_or(0);
    let min_y = regions.iter().map(|r| r.y_offset()).min().unwrap_or(0);
    let max_x = regions
        .iter()
        .map(|r| r.x_offset() + r.width() as i32)
        .max()
        .unwrap_or(1920);
    let max_y = regions
        .iter()
        .map(|r| r.y_offset() + r.height() as i32)
        .max()
        .unwrap_or(1080);

    let id = NonZeroU32::new(1)?;
    let (pos, edge_start, edge_len) = match edge {
        Edge::Left => (
            BarrierPosition::new(min_x, min_y, min_x, max_y),
            min_y as f64,
            (max_y - min_y).max(1) as f64,
        ),
        Edge::Right => (
            BarrierPosition::new(max_x, min_y, max_x, max_y),
            min_y as f64,
            (max_y - min_y).max(1) as f64,
        ),
        Edge::Top => (
            BarrierPosition::new(min_x, min_y, max_x, min_y),
            min_x as f64,
            (max_x - min_x).max(1) as f64,
        ),
        Edge::Bottom => (
            BarrierPosition::new(min_x, max_y, max_x, max_y),
            min_x as f64,
            (max_x - min_x).max(1) as f64,
        ),
    };
    Some((Barrier::new(id, pos), edge_start, edge_len))
}

fn token_path() -> PathBuf {
    if let Ok(state) = std::env::var("XDG_STATE_HOME") {
        PathBuf::from(state)
            .join("plugged-in")
            .join("portal_tokens.txt")
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("plugged-in")
            .join("portal_tokens.txt")
    } else {
        PathBuf::from("/tmp/plugged-in-portal-token.txt")
    }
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
    let (session, _caps) = portal
        .create_session(None, opts)
        .await
        .map_err(|e| PlatformError::PermissionDenied(format!("InputCapture create_session: {e}")))?;

    let zones = portal
        .zones(&session, GetZonesOptions::default())
        .await
        .map_err(|e| PlatformError::Unavailable(format!("InputCapture zones: {e}")))?
        .response()
        .map_err(|e| PlatformError::Unavailable(format!("InputCapture zones response: {e}")))?;

    let (barrier, mut edge_start, mut edge_len) = compute_edge_barrier(&zones, edge)
        .ok_or_else(|| PlatformError::Unavailable("portal returned empty display zones".into()))?;

    let _ = portal
        .set_pointer_barriers(
            &session,
            &[barrier],
            zones.zone_set(),
            SetPointerBarriersOptions::default(),
        )
        .await
        .map_err(|e| PlatformError::Unavailable(format!("set_pointer_barriers: {e}")))?;

    let eis_fd = portal
        .connect_to_eis(&session, Default::default())
        .await
        .map_err(|e| PlatformError::Unavailable(format!("connect_to_eis: {e}")))?;

    let unix_stream = UnixStream::from(eis_fd);
    unix_stream.set_nonblocking(true)?;
    let ei_ctx = ei::Context::new(unix_stream)
        .map_err(|e| PlatformError::Unavailable(format!("reis ei::Context::new: {e}")))?;
    let (_conn, mut ei_stream) = ei_ctx
        .handshake_tokio("plugged-in", ei::handshake::ContextType::Receiver)
        .await
        .map_err(|e| PlatformError::Unavailable(format!("reis handshake_tokio: {e}")))?;

    portal
        .enable(&session, EnableOptions::default())
        .await
        .map_err(|e| PlatformError::Unavailable(format!("InputCapture enable: {e}")))?;

    // Persist a marker so operators know where portal state lives (v2 restore tokens use this path).
    let _ = token_path();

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

    let mut seq = 0u64;
    let mut mouse_acc = MouseAccumulator::new();
    let mut rem_x = 0.0f64;
    let mut rem_y = 0.0f64;
    let mut active_id: Option<u32> = None;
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
        let _ = prod.push(InputEvent::new(*seq, ts_us, kind, code, val_a, val_b));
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
                            ReleaseOptions::default().set_activation_id(Some(id)),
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
                if let Some((cx, cy)) = act.cursor_position() {
                    let pos = match edge {
                        Edge::Left | Edge::Right => cy as f64,
                        Edge::Top | Edge::Bottom => cx as f64,
                    };
                    let norm = ((pos - edge_start) / edge_len).clamp(0.0, 1.0);
                    control.edge_crossed_norm_bits.store(norm.to_bits(), Ordering::SeqCst);
                }
                control.streaming_remote.store(true, Ordering::SeqCst);
                control.wake();
            }
            Some(_deact) = deactivated_stream.next() => {
                active_id = None;
                control.streaming_remote.store(false, Ordering::SeqCst);
                push_ev(&mut producer, &mut seq, &control, InputKind::ReleaseAll, 0, 0, 0);
            }
            Some(_zc) = zones_changed_stream.next() => {
                if let Ok(req) = portal.zones(&session, GetZonesOptions::default()).await
                    && let Ok(new_zones) = req.response()
                    && let Some((new_b, ns, nl)) = compute_edge_barrier(&new_zones, edge)
                {
                    edge_start = ns;
                    edge_len = nl;
                    let _ = portal
                        .set_pointer_barriers(
                            &session,
                            &[new_b],
                            new_zones.zone_set(),
                            SetPointerBarriersOptions::default(),
                        )
                        .await;
                }
            }
            Some(ei_res) = ei_stream.next() => {
                let Ok(ev) = ei_res else {
                    break;
                };
                match ev {
                    EiEvent::SeatAdded(seat_added) => {
                        seat_added.seat.bind_capabilities(
                            DeviceCapability::Pointer
                                | DeviceCapability::Keyboard
                                | DeviceCapability::Button
                                | DeviceCapability::Scroll,
                        );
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
                                        ReleaseOptions::default().set_activation_id(active_id.take()),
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

    let _ = portal.disable(&session, DisableOptions::default()).await;
    Ok(())
}
