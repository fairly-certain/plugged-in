//! Native Linux Wayland compositor-addressed input injector via `xdg-desktop-portal`
//! (`org.freedesktop.portal.RemoteDesktop::ConnectToEIS`) and pure-Rust `libei` (`reis`),
//! plus GNOME Mutter logical display geometry discovery.
//!
//! Because `libei` `ei_pointer_absolute` injects directly into the compositor in logical
//! region coordinates, it bypasses `libinput` pointer acceleration completely—eliminating
//! cursor-vs-model divergence at every speed (300–6000 px/s).

use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::thread::{self, JoinHandle};

use ashpd::desktop::remote_desktop::{
    ConnectToEISOptions, DeviceType, RemoteDesktop, SelectDevicesOptions, StartOptions,
};
use ashpd::desktop::{CreateSessionOptions, PersistMode};
use futures_util::StreamExt;
use plugged_in_protocol::{
    DisplayRect, DisplayTopology, InputEvent, InputKind, MouseAccumulator, ScrollPhase,
};
use reis::ei;
use reis::event::{DeviceCapability, EiEvent};

use crate::keymap::{ModifierPolicy, hid_to_evdev};
use crate::now_monotonic_us;
use crate::traits::{InputInjector, PlatformError};

const REMOTE_DESKTOP_TOKEN_FILE: &str = "remote_desktop_token.txt";
/// Bounded wait for synchronous EIS submission + flush acknowledgement on discrete key/button/release
/// events so OS-before-logical state never commits a release that failed to reach the compositor.
const EIS_DISCRETE_ACK_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(80);
/// Maximum total time spent waiting for seat + initial EIS devices + `DeviceResumed` during setup.
const EIS_SETUP_DEADLINE: std::time::Duration = std::time::Duration::from_millis(1500);
/// Short settle window after the last `DeviceAdded` / `DeviceResumed` once every advertised
/// device (including at least one pointer device) has entered `emulating == true`.
const EIS_SETUP_SETTLE_WINDOW: std::time::Duration = std::time::Duration::from_millis(150);

trait EisDeviceHandle: PartialEq + Clone {
    fn has_cap(&self, cap: DeviceCapability) -> bool;
}

impl EisDeviceHandle for reis::event::Device {
    fn has_cap(&self, cap: DeviceCapability) -> bool {
        self.has_capability(cap)
    }
}

/// Per-device lifecycle state for a single unique EI device (which may advertise multiple
/// capabilities such as `PointerAbsolute | Button | Scroll` on the same device object).
struct EisDeviceSlot<D = reis::event::Device> {
    device: D,
    resumed: bool,
    emulating: bool,
    seq: u32,
}

impl<D> EisDeviceSlot<D> {
    fn new(device: D) -> Self {
        Self {
            device,
            resumed: false,
            emulating: false,
            seq: 0,
        }
    }

    #[inline]
    fn is_emulating(&self) -> bool {
        self.resumed && self.emulating
    }
}

/// Deduplicated registry of EI devices, ensuring `start_emulating` is called at most once
/// per `DeviceResumed` on each unique device and every injection checks `emulating == true`.
struct EisDeviceRegistry<D = reis::event::Device> {
    slots: Vec<EisDeviceSlot<D>>,
}

impl<D: EisDeviceHandle> Default for EisDeviceRegistry<D> {
    fn default() -> Self {
        Self { slots: Vec::new() }
    }
}

impl<D: EisDeviceHandle> EisDeviceRegistry<D> {
    fn on_device_added(&mut self, device: D) {
        if !self.slots.iter().any(|s| s.device == device) {
            self.slots.push(EisDeviceSlot::new(device));
        }
    }

    /// Marks `device` resumed and, if it is not yet emulating, advances its per-device
    /// sequence counter and calls `start_emulating(&device, seq)` exactly once.
    fn on_device_resumed<F>(&mut self, device: &D, start_emulating: F) -> bool
    where
        F: FnOnce(&D, u32),
    {
        let idx = if let Some(idx) = self.slots.iter().position(|s| s.device == *device) {
            idx
        } else {
            self.slots.push(EisDeviceSlot::new(device.clone()));
            self.slots.len() - 1
        };
        let slot = &mut self.slots[idx];
        slot.resumed = true;
        if !slot.emulating {
            slot.seq = slot.seq.wrapping_add(1);
            if slot.seq == 0 {
                slot.seq = 1;
            }
            start_emulating(&slot.device, slot.seq);
            slot.emulating = true;
            return true;
        }
        false
    }

    /// Marks `device` paused (`resumed = false`, `emulating = false`).
    /// Returns `true` if the paused device advertised `DeviceCapability::Scroll`.
    fn on_device_paused(&mut self, device: &D) -> bool {
        if let Some(slot) = self.slots.iter_mut().find(|s| s.device == *device) {
            slot.resumed = false;
            slot.emulating = false;
            return slot.device.has_cap(DeviceCapability::Scroll);
        }
        false
    }

    /// Removes `device` from the registry.
    /// Returns `true` if the removed device advertised `DeviceCapability::Scroll`.
    fn on_device_removed(&mut self, device: &D) -> bool {
        let mut removed_scroll = false;
        self.slots.retain(|s| {
            if s.device == *device {
                removed_scroll |= s.device.has_cap(DeviceCapability::Scroll);
                false
            } else {
                true
            }
        });
        removed_scroll
    }

    fn slot_for(&self, cap: DeviceCapability) -> Option<&EisDeviceSlot<D>> {
        self.slots
            .iter()
            .find(|s| s.is_emulating() && s.device.has_cap(cap))
            .or_else(|| self.slots.iter().find(|s| s.device.has_cap(cap)))
    }

    fn emulating_slot_for(&self, cap: DeviceCapability) -> Option<&EisDeviceSlot<D>> {
        self.slots
            .iter()
            .find(|s| s.is_emulating() && s.device.has_cap(cap))
    }

    fn has_any_pointer(&self) -> bool {
        self.slots.iter().any(|s| {
            s.device.has_cap(DeviceCapability::PointerAbsolute)
                || s.device.has_cap(DeviceCapability::Pointer)
        })
    }

    fn has_emulating_pointer(&self) -> bool {
        self.slots.iter().any(|s| {
            s.is_emulating()
                && (s.device.has_cap(DeviceCapability::PointerAbsolute)
                    || s.device.has_cap(DeviceCapability::Pointer))
        })
    }

    /// Returns `true` once at least one pointer device is emulating AND every advertised
    /// device (including keyboard, button, and scroll devices) has resumed and begun emulating.
    fn setup_ready_to_settle(&self) -> bool {
        self.has_emulating_pointer()
            && !self.slots.is_empty()
            && self.slots.iter().all(EisDeviceSlot::is_emulating)
    }
}

/// Pure planned EI scroll frames for a single incoming `InputKind::ScrollContinuous` event.
#[derive(Clone, Copy, Debug, PartialEq)]
struct EisScrollPlan {
    /// Frame 1 (optional): smooth scroll `(dx, dy)` with `dx != 0.0 || dy != 0.0`.
    scroll: Option<(f32, f32)>,
    /// Frame 2 (optional, MUST be emitted in its own separate `ei_device.frame` after `scroll`):
    /// `(stop_x, stop_y, is_cancel)`.
    scroll_stop: Option<(bool, bool, bool)>,
}

/// Pure state machine for Linux Wayland EIS (`ei_scroll`) continuous and discrete scroll events.
#[derive(Clone, Copy, Debug, Default)]
struct EisScrollPlanner {
    scrolling_x: bool,
    scrolling_y: bool,
    momentum_suppressed: bool,
}

impl EisScrollPlanner {
    fn reset(&mut self) {
        self.scrolling_x = false;
        self.scrolling_y = false;
        self.momentum_suppressed = false;
    }

    fn plan_continuous(&mut self, code: u16, val_a: i32, val_b: i32) -> EisScrollPlan {
        let (scroll_phase, momentum_phase) = ScrollPhase::unpack(code);

        // Mutter/Wayland computes kinetic coasting natively from `ei_scroll.scroll_stop`.
        // Drop all incoming macOS momentum packets to prevent 2x coasting and accidental
        // post-lift `Ctrl+Wheel` zoom.
        if momentum_phase != ScrollPhase::None {
            self.momentum_suppressed = true;
            return EisScrollPlan {
                scroll: None,
                scroll_stop: None,
            };
        }

        if matches!(
            scroll_phase,
            ScrollPhase::MayBegin | ScrollPhase::Began | ScrollPhase::Changed | ScrollPhase::None
        ) {
            self.momentum_suppressed = false;
        } else if self.momentum_suppressed {
            // Suppress duplicate `Ended`/`Cancelled` after we already sent `scroll_stop`
            // until a new gesture (`Began` or non-momentum `Changed`) begins.
            return EisScrollPlan {
                scroll: None,
                scroll_stop: None,
            };
        }

        // Negate both axes: `val_b > 0` (up) -> negative Wayland Y; `val_a > 0` -> negative
        // Wayland X (matching `uinput`'s `-val_a`). Avoid `-0.0` on zero axes.
        let dx = if val_a == 0 {
            0.0
        } else {
            -(val_a as f32) / 256.0
        };
        let dy = if val_b == 0 {
            0.0
        } else {
            -(val_b as f32) / 256.0
        };

        let mut scroll = None;
        if dx != 0.0 || dy != 0.0 {
            scroll = Some((dx, dy));
            self.scrolling_x |= dx != 0.0;
            self.scrolling_y |= dy != 0.0;
        }

        let mut scroll_stop = None;
        if matches!(scroll_phase, ScrollPhase::Ended | ScrollPhase::Cancelled) {
            if self.scrolling_x || self.scrolling_y {
                scroll_stop = Some((
                    self.scrolling_x,
                    self.scrolling_y,
                    scroll_phase == ScrollPhase::Cancelled,
                ));
                self.scrolling_x = false;
                self.scrolling_y = false;
            }
            self.momentum_suppressed = true;
        }

        EisScrollPlan {
            scroll,
            scroll_stop,
        }
    }

    fn plan_discrete(val_a: i32, val_b: i32) -> Option<(i32, i32)> {
        let dx = val_a.saturating_neg();
        let dy = val_b.saturating_neg();
        if dx == 0 && dy == 0 {
            None
        } else {
            Some((dx, dy))
        }
    }
}

#[inline]
fn is_discrete_eis_event(kind: InputKind) -> bool {
    matches!(
        kind,
        InputKind::KeyDown | InputKind::KeyUp | InputKind::MouseButton | InputKind::ReleaseAll
    )
}

/// Returns `true` if a persisted `RemoteDesktop` portal restore token exists on disk
/// (so headless/SSH startup can attach silently without blocking on a GNOME confirmation dialog).
pub fn has_persisted_remote_desktop_token() -> bool {
    crate::portal_token::has_token(REMOTE_DESKTOP_TOKEN_FILE)
}

/// Query GNOME Mutter's active logical display layout via `org.gnome.Mutter.DisplayConfig`.
/// Returns `None` if `gdbus` fails or returns no active monitors (never fabricates a fallback).
pub fn try_query_mutter_displays() -> Option<DisplayTopology> {
    let mut cmd = Command::new("gdbus");
    if std::env::var("DBUS_SESSION_BUS_ADDRESS").is_err()
        && let Ok(uid) = std::env::var("UID").or_else(|_| {
            Command::new("id")
                .arg("-u")
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        })
    {
        let sock = format!("/run/user/{uid}/bus");
        if std::path::Path::new(&sock).exists() {
            cmd.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={sock}"));
        }
    }
    if let Ok(out) = cmd
        .args([
            "call",
            "--session",
            "--dest",
            "org.gnome.Mutter.DisplayConfig",
            "--object-path",
            "/org/gnome/Mutter/DisplayConfig",
            "--method",
            "org.gnome.Mutter.DisplayConfig.GetCurrentState",
        ])
        .output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        // Extract active `(width, height)` from `'is-current': <true>` mode tuples if present.
        if let Some(displays) = parse_mutter_logical_monitors(&text)
            && !displays.is_empty()
        {
            return Some(DisplayTopology {
                generation: 1,
                displays,
            });
        }
    }
    None
}

/// Query GNOME Mutter's active logical display layout via `org.gnome.Mutter.DisplayConfig`.
/// Falls back to `PLUGGED_IN_SCREEN_W`/`H` or `1920x1080` on non-GNOME compositors.
pub fn query_mutter_displays() -> DisplayTopology {
    if let Some(topo) = try_query_mutter_displays() {
        return topo;
    }

    let w = std::env::var("PLUGGED_IN_SCREEN_W")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(1920);
    let h = std::env::var("PLUGGED_IN_SCREEN_H")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(1080);
    DisplayTopology {
        generation: 1,
        displays: vec![DisplayRect {
            x: 0,
            y: 0,
            width: w,
            height: h,
            scale_milli: 1000,
        }],
    }
}

fn parse_mutter_logical_monitors(gdbus_out: &str) -> Option<Vec<DisplayRect>> {
    // Look for `'is-current': <true>` mode entries: `('1920x1080@60.000', 1920, 1080, ...`
    let mut rects = Vec::new();
    for chunk in gdbus_out.split("'is-current': <true>") {
        let Some(open) = chunk.rfind("('") else {
            continue;
        };
        let mode_part = &chunk[open + 2..];
        let Some(at_or_q) = mode_part.find(['@', '\'']) else {
            continue;
        };
        let dims = &mode_part[..at_or_q];
        if let Some((ws, hs)) = dims.split_once('x')
            && let (Ok(w), Ok(h)) = (ws.parse::<u32>(), hs.parse::<u32>())
            && w >= 640
            && h >= 480
        {
            rects.push(DisplayRect {
                x: 0,
                y: 0,
                width: w,
                height: h,
                scale_milli: 1000,
            });
        }
    }
    if rects.is_empty() { None } else { Some(rects) }
}

enum EisCmd {
    Event {
        event: InputEvent,
        ack: Option<SyncSender<Result<(), PlatformError>>>,
        cancelled: Option<Arc<AtomicBool>>,
    },
    WarpNorm(f64, f64),
    ResetAcc,
    Shutdown,
}

/// Compositor-native Wayland input injector using `RemoteDesktop.ConnectToEIS` (`reis`).
pub struct LinuxRemoteDesktopInjector {
    tx: Option<SyncSender<EisCmd>>,
    topology: DisplayTopology,
    handle: Option<JoinHandle<()>>,
}

impl LinuxRemoteDesktopInjector {
    /// Connect to `org.freedesktop.portal.RemoteDesktop` -> `ConnectToEIS` and bind
    /// `PointerAbsolute | Pointer | Keyboard | Button | Scroll` on the EIS seat.
    pub fn new(policy: ModifierPolicy) -> Result<Self, PlatformError> {
        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<EisCmd>(1024);
        let (ready_tx, ready_rx) = mpsc::channel::<Result<DisplayTopology, PlatformError>>();

        let handle = thread::Builder::new()
            .name("plugged-in-linux-eis-inject".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("eis injector current_thread rt");
                let res = rt.block_on(run_eis_injector_loop(policy, cmd_rx, ready_tx));
                if let Err(e) = res {
                    eprintln!("plugged-in EIS injector exited: {e}");
                }
            })
            .map_err(PlatformError::Io)?;

        let topology = ready_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| {
                PlatformError::Unavailable(
                    "EIS injector timed out or exited waiting for portal readiness".into(),
                )
            })??;

        Ok(Self {
            tx: Some(cmd_tx),
            topology,
            handle: Some(handle),
        })
    }

    /// Exact logical display regions advertised by the compositor's EIS device.
    pub fn topology(&self) -> &DisplayTopology {
        &self.topology
    }
}

impl Drop for LinuxRemoteDesktopInjector {
    fn drop(&mut self) {
        // Drop the sender BEFORE joining the worker so even a full command queue signals
        // `TryRecvError::Disconnected` instead of hanging teardown indefinitely.
        if let Some(tx) = self.tx.take() {
            let _ = tx.try_send(EisCmd::Shutdown);
            drop(tx);
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl InputInjector for LinuxRemoteDesktopInjector {
    fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError> {
        let Some(ref tx) = self.tx else {
            return Err(PlatformError::Unavailable(
                "EIS injector already shut down".into(),
            ));
        };
        if is_discrete_eis_event(event.kind) {
            let (ack_tx, ack_rx) = mpsc::sync_channel::<Result<(), PlatformError>>(1);
            let cancelled = Arc::new(AtomicBool::new(false));
            tx.try_send(EisCmd::Event {
                event: *event,
                ack: Some(ack_tx),
                cancelled: Some(Arc::clone(&cancelled)),
            })
            .map_err(|err| match err {
                mpsc::TrySendError::Full(_) => {
                    PlatformError::Unavailable("EIS injector command queue full".into())
                }
                mpsc::TrySendError::Disconnected(_) => {
                    PlatformError::Unavailable("EIS injector worker disconnected".into())
                }
            })?;
            return match ack_rx.recv_timeout(EIS_DISCRETE_ACK_TIMEOUT) {
                Ok(res) => res,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    // Cancel any queued discrete press so a late worker drain cannot inject an
                    // untracked key/button after we returned Err.
                    cancelled.store(true, Ordering::Release);
                    Err(PlatformError::Unavailable(
                        "EIS injector timed out awaiting discrete event flush ack".into(),
                    ))
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => Err(PlatformError::Unavailable(
                    "EIS injector worker disconnected before discrete event ack".into(),
                )),
            };
        }
        tx.try_send(EisCmd::Event {
            event: *event,
            ack: None,
            cancelled: None,
        })
        .map_err(|err| match err {
            mpsc::TrySendError::Full(_) => {
                PlatformError::Unavailable("EIS injector command queue full".into())
            }
            mpsc::TrySendError::Disconnected(_) => {
                PlatformError::Unavailable("EIS injector worker disconnected".into())
            }
        })
    }

    fn warp_normalized(&mut self, norm_x: f64, norm_y: f64) -> Result<(), PlatformError> {
        let Some(ref tx) = self.tx else {
            return Err(PlatformError::Unavailable(
                "EIS injector already shut down".into(),
            ));
        };
        tx.try_send(EisCmd::WarpNorm(norm_x, norm_y))
            .map_err(|err| match err {
                mpsc::TrySendError::Full(_) => {
                    PlatformError::Unavailable("EIS injector command queue full".into())
                }
                mpsc::TrySendError::Disconnected(_) => {
                    PlatformError::Unavailable("EIS injector worker disconnected".into())
                }
            })
    }

    fn reset_mouse_accumulator(&mut self) {
        if let Some(ref tx) = self.tx {
            let _ = tx.try_send(EisCmd::ResetAcc);
        }
    }
}

async fn run_eis_injector_loop(
    policy: ModifierPolicy,
    cmd_rx: mpsc::Receiver<EisCmd>,
    ready_tx: mpsc::Sender<Result<DisplayTopology, PlatformError>>,
) -> Result<(), PlatformError> {
    let setup = setup_eis_sender().await;
    // The EIS file descriptor does not own the portal connection. Keep the
    // session alive until the loop exits, including when input is idle.
    let EisSetup {
        conn,
        mut ei_stream,
        mut devices,
        region_bounds,
        _portal_session,
    } = match setup {
        Ok(v) => {
            let topo = DisplayTopology {
                generation: 1,
                displays: vec![DisplayRect {
                    x: v.region_bounds.0,
                    y: v.region_bounds.1,
                    width: v.region_bounds.2,
                    height: v.region_bounds.3,
                    scale_milli: 1000,
                }],
            };
            let _ = ready_tx.send(Ok(topo));
            v
        }
        Err(e) => {
            let _ = ready_tx.send(Err(PlatformError::Unavailable(e.to_string())));
            return Err(e);
        }
    };

    let (mut reg_x, mut reg_y, mut reg_w, mut reg_h) = region_bounds;
    let mut mouse_acc = MouseAccumulator::new();
    let mut scroll_planner = EisScrollPlanner::default();
    let mut uhid_scroll = super::uhid::LinuxUhidScrollSink::from_env();

    loop {
        // Pump any pending EIS protocol events non-blockingly first.
        loop {
            match tokio::time::timeout(std::time::Duration::from_micros(50), ei_stream.next()).await
            {
                Ok(Some(Ok(ev))) => match ev {
                    EiEvent::DeviceAdded(added) => {
                        if let Some(first_region) = added.device.regions().first() {
                            reg_x = first_region.x as i32;
                            reg_y = first_region.y as i32;
                            reg_w = first_region.width;
                            reg_h = first_region.height;
                        }
                        devices.on_device_added(added.device);
                    }
                    EiEvent::DevicePaused(paused) => {
                        if devices.on_device_paused(&paused.device) {
                            scroll_planner.reset();
                            uhid_scroll.release_all();
                        }
                    }
                    EiEvent::DeviceResumed(resumed) => {
                        devices.on_device_resumed(&resumed.device, |dev, seq| {
                            dev.device().start_emulating(conn.serial(), seq);
                            let _ = conn.flush();
                        });
                    }
                    EiEvent::DeviceRemoved(removed) => {
                        if devices.on_device_removed(&removed.device) {
                            scroll_planner.reset();
                            uhid_scroll.release_all();
                        }
                    }
                    EiEvent::Disconnected(d) => {
                        uhid_scroll.release_all();
                        eprintln!(
                            "plugged-in EIS disconnected: reason={:?}, last_serial={}, explanation={:?}",
                            d.reason, d.last_serial, d.explanation
                        );
                        return Ok(());
                    }
                    _ => {}
                },
                Ok(Some(Err(e))) => {
                    eprintln!("plugged-in EIS stream error: {e}");
                    return Err(PlatformError::Unavailable(format!("EIS stream error: {e}")));
                }
                Ok(None) => {
                    eprintln!("plugged-in EIS stream closed by server");
                    return Ok(());
                }
                Err(_timeout) => break,
            }
        }

        // Drain incoming commands from the engine thread.
        let mut did_work = false;
        loop {
            let cmd = match cmd_rx.try_recv() {
                Ok(cmd) => cmd,
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
            };
            did_work = true;
            match cmd {
                EisCmd::Shutdown => {
                    uhid_scroll.release_all();
                    return Ok(());
                }
                EisCmd::ResetAcc => mouse_acc.reset(),
                EisCmd::WarpNorm(nx, ny) => {
                    if let Some(slot) =
                        devices.emulating_slot_for(DeviceCapability::PointerAbsolute)
                        && let Some(ptr_abs) = slot.device.interface::<ei::PointerAbsolute>()
                    {
                        let x = reg_x as f32
                            + (nx.clamp(0.0, 1.0) as f32) * (reg_w.saturating_sub(1) as f32);
                        let y = reg_y as f32
                            + (ny.clamp(0.0, 1.0) as f32) * (reg_h.saturating_sub(1) as f32);
                        ptr_abs.motion_absolute(x, y);
                        slot.device
                            .device()
                            .frame(conn.serial(), now_monotonic_us());
                        let _ = conn.flush();
                    }
                }
                EisCmd::Event {
                    event: ev,
                    ack,
                    cancelled,
                } => {
                    let is_press = matches!(ev.kind, InputKind::KeyDown)
                        || (ev.kind == InputKind::MouseButton && ev.val_a != 0);
                    let res = if is_press
                        && cancelled
                            .as_ref()
                            .is_some_and(|c| c.load(Ordering::Acquire))
                    {
                        Err(PlatformError::Unavailable(
                            "EIS discrete press cancelled after ack timeout".into(),
                        ))
                    } else {
                        match ev.kind {
                            InputKind::MouseAbs => {
                                if let Some(slot) =
                                    devices.emulating_slot_for(DeviceCapability::PointerAbsolute)
                                    && let Some(ptr_abs) =
                                        slot.device.interface::<ei::PointerAbsolute>()
                                {
                                    let nx = (ev.val_a as f32 / 65_535.0).clamp(0.0, 1.0);
                                    let ny = (ev.val_b as f32 / 65_535.0).clamp(0.0, 1.0);
                                    let x = reg_x as f32 + nx * (reg_w.saturating_sub(1) as f32);
                                    let y = reg_y as f32 + ny * (reg_h.saturating_sub(1) as f32);
                                    ptr_abs.motion_absolute(x, y);
                                    slot.device
                                        .device()
                                        .frame(conn.serial(), now_monotonic_us());
                                    let _ = conn.flush();
                                }
                                Ok(())
                            }
                            InputKind::MouseAccum => {
                                if let Some((dx, dy)) =
                                    mouse_acc.apply_remote(ev.seq, ev.val_a, ev.val_b)
                                    && let Some(slot) =
                                        devices.emulating_slot_for(DeviceCapability::Pointer)
                                    && let Some(ptr) = slot.device.interface::<ei::Pointer>()
                                {
                                    ptr.motion_relative(dx as f32, dy as f32);
                                    slot.device
                                        .device()
                                        .frame(conn.serial(), now_monotonic_us());
                                    let _ = conn.flush();
                                }
                                Ok(())
                            }
                            InputKind::MouseButton => match devices
                                .slot_for(DeviceCapability::Button)
                            {
                                Some(slot) if !slot.is_emulating() => {
                                    Err(PlatformError::Unavailable(
                                        "EIS button device is paused or not yet emulating".into(),
                                    ))
                                }
                                Some(slot) => {
                                    if let Some(btn) = slot.device.interface::<ei::Button>() {
                                        let evdev_btn = 0x110u32 + (ev.code as u32);
                                        let state = if ev.val_a != 0 {
                                            ei::button::ButtonState::Press
                                        } else {
                                            ei::button::ButtonState::Released
                                        };
                                        btn.button(evdev_btn, state);
                                        slot.device
                                            .device()
                                            .frame(conn.serial(), now_monotonic_us());
                                        conn.flush().map_err(|e| {
                                            PlatformError::Unavailable(format!(
                                                "EIS mouse button flush failed: {e}"
                                            ))
                                        })
                                    } else {
                                        Err(PlatformError::Unavailable(
                                            "EIS seat has no button interface".into(),
                                        ))
                                    }
                                }
                                None => Err(PlatformError::Unavailable(
                                    "EIS seat has no button interface".into(),
                                )),
                            },
                            InputKind::KeyDown | InputKind::KeyUp => {
                                let mapped = policy.map_hid(ev.code as u8);
                                if let Some(evdev) = hid_to_evdev(mapped) {
                                    match devices.slot_for(DeviceCapability::Keyboard) {
                                        Some(slot) if !slot.is_emulating() => {
                                            Err(PlatformError::Unavailable(
                                                "EIS keyboard device is paused or not yet emulating"
                                                    .into(),
                                            ))
                                        }
                                        Some(slot) => {
                                            if let Some(kbd) =
                                                slot.device.interface::<ei::Keyboard>()
                                            {
                                                let state = if ev.kind == InputKind::KeyDown {
                                                    ei::keyboard::KeyState::Press
                                                } else {
                                                    ei::keyboard::KeyState::Released
                                                };
                                                kbd.key(evdev as u32, state);
                                                slot.device
                                                    .device()
                                                    .frame(conn.serial(), now_monotonic_us());
                                                conn.flush().map_err(|e| {
                                                    PlatformError::Unavailable(format!(
                                                        "EIS keyboard flush failed: {e}"
                                                    ))
                                                })
                                            } else {
                                                Err(PlatformError::Unavailable(
                                                    "EIS seat has no keyboard interface".into(),
                                                ))
                                            }
                                        }
                                        None => Err(PlatformError::Unavailable(
                                            "EIS seat has no keyboard interface".into(),
                                        )),
                                    }
                                } else {
                                    Err(PlatformError::Unavailable(format!(
                                        "EIS key has no Linux evdev mapping for HID {mapped:#04x}"
                                    )))
                                }
                            }
                            InputKind::ReleaseAll => {
                                uhid_scroll.release_all();
                                conn.flush().map_err(|e| {
                                    PlatformError::Unavailable(format!(
                                        "EIS release_all flush failed: {e}"
                                    ))
                                })
                            }
                            InputKind::ScrollContinuous => {
                                if uhid_scroll.try_handle_continuous(ev.code, ev.val_a, ev.val_b) {
                                    Ok(())
                                } else {
                                    if let Some(slot) =
                                        devices.emulating_slot_for(DeviceCapability::Scroll)
                                        && let Some(scr) = slot.device.interface::<ei::Scroll>()
                                    {
                                        let plan = scroll_planner
                                            .plan_continuous(ev.code, ev.val_a, ev.val_b);
                                        if let Some((dx, dy)) = plan.scroll {
                                            scr.scroll(dx, dy);
                                            slot.device
                                                .device()
                                                .frame(conn.serial(), now_monotonic_us());
                                            let _ = conn.flush();
                                        }
                                        if let Some((stop_x, stop_y, is_cancel)) = plan.scroll_stop
                                        {
                                            scr.scroll_stop(
                                                u32::from(stop_x),
                                                u32::from(stop_y),
                                                u32::from(is_cancel),
                                            );
                                            slot.device
                                                .device()
                                                .frame(conn.serial(), now_monotonic_us());
                                            let _ = conn.flush();
                                        }
                                    }
                                    Ok(())
                                }
                            }
                            InputKind::ScrollDiscrete => {
                                if let Some(slot) =
                                    devices.emulating_slot_for(DeviceCapability::Scroll)
                                    && let Some(scr) = slot.device.interface::<ei::Scroll>()
                                    && let Some((dx, dy)) =
                                        EisScrollPlanner::plan_discrete(ev.val_a, ev.val_b)
                                {
                                    scr.scroll_discrete(dx, dy);
                                    slot.device
                                        .device()
                                        .frame(conn.serial(), now_monotonic_us());
                                    let _ = conn.flush();
                                }
                                Ok(())
                            }
                            _ => Ok(()),
                        }
                    };
                    if let Some(reply) = ack {
                        let _ = reply.send(res);
                    }
                }
            }
        }
        if !did_work {
            tokio::time::sleep(std::time::Duration::from_micros(400)).await;
        }
    }
}

struct EisSetup {
    conn: reis::event::Connection,
    ei_stream: reis::tokio::EiConvertEventStream,
    devices: EisDeviceRegistry,
    region_bounds: (i32, i32, u32, u32),
    _portal_session: ashpd::desktop::Session<RemoteDesktop>,
}

async fn setup_eis_sender() -> Result<EisSetup, PlatformError> {
    let connection = super::portal_connection()
        .await
        .map_err(|e| PlatformError::Unavailable(format!("xdg-desktop-portal session bus: {e}")))?;
    let portal = RemoteDesktop::with_connection(connection)
        .await
        .map_err(|e| {
            PlatformError::Unavailable(format!("xdg-desktop-portal RemoteDesktop: {e}"))
        })?;
    let session = portal
        .create_session(CreateSessionOptions::default())
        .await
        .map_err(|e| {
            PlatformError::PermissionDenied(format!("RemoteDesktop create_session: {e}"))
        })?;

    let existing_token = crate::portal_token::read_token(REMOTE_DESKTOP_TOKEN_FILE);

    let mut sel_opts = SelectDevicesOptions::default()
        .set_devices(DeviceType::KEYBOARD | DeviceType::POINTER)
        .set_persist_mode(PersistMode::ExplicitlyRevoked);
    if let Some(ref tok) = existing_token {
        sel_opts = sel_opts.set_restore_token(tok.as_str());
    }
    portal
        .select_devices(&session, sel_opts)
        .await
        .map_err(|e| PlatformError::Unavailable(format!("RemoteDesktop select_devices: {e}")))?;

    let started = portal
        .start(&session, None, StartOptions::default())
        .await
        .map_err(|e| PlatformError::PermissionDenied(format!("RemoteDesktop start: {e}")))?
        .response()
        .map_err(|e| {
            PlatformError::PermissionDenied(format!("RemoteDesktop start response: {e}"))
        })?;

    if let Some(new_tok) = started.restore_token() {
        crate::portal_token::write_token(REMOTE_DESKTOP_TOKEN_FILE, new_tok);
    }

    let eis_fd = portal
        .connect_to_eis(&session, ConnectToEISOptions::default())
        .await
        .map_err(|e| PlatformError::Unavailable(format!("RemoteDesktop connect_to_eis: {e}")))?;

    let unix_stream = UnixStream::from(eis_fd);
    unix_stream.set_nonblocking(true)?;
    let ei_ctx = ei::Context::new(unix_stream)
        .map_err(|e| PlatformError::Unavailable(format!("reis ei::Context::new: {e}")))?;
    let (conn, mut ei_stream) = ei_ctx
        .handshake_tokio("plugged-in-injector", ei::handshake::ContextType::Sender)
        .await
        .map_err(|e| PlatformError::Unavailable(format!("reis handshake_tokio(Sender): {e}")))?;

    let mut devices = EisDeviceRegistry::default();
    let mut region_bounds = (0i32, 0i32, 1920u32, 1080u32);

    // Wait up to 1.5s for seat + all advertised EIS devices to emit `DeviceResumed` and enter
    // `emulating == true`, allowing a short 150 ms settle window after the last device event.
    let deadline = std::time::Instant::now() + EIS_SETUP_DEADLINE;
    let mut last_device_activity: Option<std::time::Instant> = None;

    loop {
        let now = std::time::Instant::now();
        if now >= deadline {
            break;
        }
        let ready_to_settle = devices.setup_ready_to_settle();
        let wait = if ready_to_settle {
            let settle_at = last_device_activity.unwrap_or(now) + EIS_SETUP_SETTLE_WINDOW;
            if now >= settle_at {
                break;
            }
            (settle_at - now).min(deadline - now)
        } else {
            (deadline - now).min(EIS_SETUP_SETTLE_WINDOW)
        };

        match tokio::time::timeout(wait, ei_stream.next()).await {
            Ok(Some(Ok(EiEvent::SeatAdded(seat_added)))) => {
                seat_added.seat.bind_capabilities(
                    DeviceCapability::PointerAbsolute
                        | DeviceCapability::Pointer
                        | DeviceCapability::Keyboard
                        | DeviceCapability::Button
                        | DeviceCapability::Scroll,
                );
                let _ = conn.flush();
            }
            Ok(Some(Ok(EiEvent::DeviceAdded(added)))) => {
                let dev = added.device;
                if let Some(first_region) = dev.regions().first() {
                    region_bounds = (
                        first_region.x as i32,
                        first_region.y as i32,
                        first_region.width,
                        first_region.height,
                    );
                }
                devices.on_device_added(dev);
                last_device_activity = Some(std::time::Instant::now());
            }
            Ok(Some(Ok(EiEvent::DeviceResumed(resumed)))) => {
                devices.on_device_resumed(&resumed.device, |dev, seq| {
                    dev.device().start_emulating(conn.serial(), seq);
                    let _ = conn.flush();
                });
                last_device_activity = Some(std::time::Instant::now());
            }
            Ok(Some(Ok(EiEvent::DevicePaused(paused)))) => {
                devices.on_device_paused(&paused.device);
                last_device_activity = Some(std::time::Instant::now());
            }
            Ok(Some(Ok(EiEvent::DeviceRemoved(removed)))) => {
                devices.on_device_removed(&removed.device);
                last_device_activity = Some(std::time::Instant::now());
            }
            Ok(Some(Ok(EiEvent::Disconnected(d)))) => {
                eprintln!(
                    "plugged-in EIS disconnected during setup: reason={:?}, last_serial={}, explanation={:?}",
                    d.reason, d.last_serial, d.explanation
                );
                return Err(PlatformError::Unavailable(format!(
                    "EIS disconnected during setup: {:?}",
                    d.reason
                )));
            }
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(e))) => {
                eprintln!("plugged-in EIS stream error during setup: {e}");
                break;
            }
            Ok(None) => {
                eprintln!("plugged-in EIS stream closed during setup");
                break;
            }
            Err(_elapsed) => {
                if devices.setup_ready_to_settle() {
                    break;
                }
            }
        }
    }

    if !devices.has_any_pointer() {
        return Err(PlatformError::Unavailable(
            "EIS RemoteDesktop seat advertised no pointer devices".into(),
        ));
    }

    Ok(EisSetup {
        conn,
        ei_stream,
        devices,
        region_bounds,
        _portal_session: session,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_protocol::{KeyTransition, ReceiverKeyState, hid::KEY_A};

    #[test]
    fn eis_discrete_release_flush_failure_returns_err_and_keeps_key_dirty_for_retry() {
        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<EisCmd>(16);
        let worker = thread::spawn(move || {
            let mut key_up_attempts = 0u32;
            while let Ok(cmd) = cmd_rx.recv() {
                match cmd {
                    EisCmd::Shutdown => break,
                    EisCmd::Event {
                        event,
                        ack,
                        cancelled: _,
                    } => match event.kind {
                        InputKind::MouseAbs | InputKind::MouseAccum => {
                            assert!(
                                ack.is_none(),
                                "high-rate pointer motion must stay non-blocking without ack"
                            );
                        }
                        InputKind::KeyDown => {
                            let reply = ack.expect("KeyDown must request synchronous ack");
                            let _ = reply.send(Ok(()));
                        }
                        InputKind::KeyUp => {
                            let reply = ack.expect("KeyUp must request synchronous ack");
                            key_up_attempts += 1;
                            if key_up_attempts == 1 {
                                let _ = reply.send(Err(PlatformError::Unavailable(
                                    "simulated EIS flush EPIPE".into(),
                                )));
                            } else {
                                let _ = reply.send(Ok(()));
                            }
                        }
                        InputKind::ReleaseAll => {
                            let reply = ack.expect("ReleaseAll must request synchronous ack");
                            let _ = reply.send(Err(PlatformError::Unavailable(
                                "simulated EIS release_all flush failure".into(),
                            )));
                        }
                        _ => {
                            if let Some(reply) = ack {
                                let _ = reply.send(Ok(()));
                            }
                        }
                    },
                    EisCmd::WarpNorm(_, _) | EisCmd::ResetAcc => {}
                }
            }
        });

        let mut injector = LinuxRemoteDesktopInjector {
            tx: Some(cmd_tx),
            topology: DisplayTopology {
                generation: 1,
                displays: Vec::new(),
            },
            handle: Some(worker),
        };
        let mut key_state = ReceiverKeyState::new();

        // Pointer motion remains non-blocking.
        let motion = InputEvent::new(1, 100, InputKind::MouseAbs, 0, 32_768, 32_768);
        assert!(injector.inject(&motion).is_ok());

        // Discrete KeyDown waits for ack and commits logically on Ok.
        let down = InputEvent::new(2, 200, InputKind::KeyDown, u16::from(KEY_A), 1, 0);
        assert!(
            key_state
                .try_key_down(KEY_A, 200, |_| injector.inject(&down))
                .expect("acked KeyDown succeeds")
                .is_some()
        );
        assert!(key_state.pressed_keys().contains(KEY_A));

        // Discrete KeyUp whose EIS flush fails returns Err and leaves KEY_A held + dirty for retry.
        let up = InputEvent::new(3, 300, InputKind::KeyUp, u16::from(KEY_A), 0, 0);
        assert!(
            key_state
                .try_key_up(KEY_A, 300, |_| injector.inject(&up))
                .is_err(),
            "failed EIS worker flush must propagate Err from inject()"
        );
        assert!(key_state.pressed_keys().contains(KEY_A));
        assert!(key_state.dirty_release_keys().contains(KEY_A));

        // ReleaseAll also waits for ack and propagates flush failure.
        let rel_all = InputEvent::new(0, 350, InputKind::ReleaseAll, 0, 0, 0);
        assert!(injector.inject(&rel_all).is_err());

        // Subsequent dirty retry succeeds once EIS flush recovers.
        let retry = key_state.retry_dirty_releases(|tr| match tr {
            KeyTransition::KeyUp(k) => injector.inject(&InputEvent::new(
                0,
                400,
                InputKind::KeyUp,
                u16::from(k),
                0,
                0,
            )),
            other => panic!("unexpected transition: {other:?}"),
        });
        assert_eq!(retry.released, 1);
        assert!(retry.first_error.is_none());
        assert!(!key_state.has_held_inputs());
        assert!(!key_state.has_dirty_releases());
    }

    #[test]
    fn eis_discrete_event_returns_err_when_worker_disconnects_before_ack() {
        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<EisCmd>(4);
        let worker = thread::spawn(move || {
            // Read the command and exit without replying (simulates EIS disconnect mid-flight).
            let _ = cmd_rx.recv();
        });
        let mut injector = LinuxRemoteDesktopInjector {
            tx: Some(cmd_tx),
            topology: DisplayTopology {
                generation: 1,
                displays: Vec::new(),
            },
            handle: Some(worker),
        };
        let up = InputEvent::new(1, 100, InputKind::KeyUp, u16::from(KEY_A), 0, 0);
        assert!(
            injector.inject(&up).is_err(),
            "disconnected EIS worker must return Err for discrete event"
        );
    }

    #[test]
    fn eis_ack_timeout_cancels_queued_press_and_full_queue_drop_exits_cleanly() {
        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<EisCmd>(1);
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let worker_saw_cancelled = Arc::new(AtomicBool::new(false));
        let saw_clone = Arc::clone(&worker_saw_cancelled);
        let worker = thread::spawn(move || {
            let _ = release_rx.recv();
            while let Ok(cmd) = cmd_rx.recv() {
                if let EisCmd::Event {
                    event, cancelled, ..
                } = cmd
                    && event.kind == InputKind::KeyDown
                    && cancelled
                        .as_ref()
                        .is_some_and(|c| c.load(Ordering::Acquire))
                {
                    saw_clone.store(true, Ordering::Release);
                }
            }
        });
        let mut injector = LinuxRemoteDesktopInjector {
            tx: Some(cmd_tx),
            topology: DisplayTopology {
                generation: 1,
                displays: Vec::new(),
            },
            handle: Some(worker),
        };
        let down = InputEvent::new(1, 100, InputKind::KeyDown, u16::from(KEY_A), 1, 0);
        // Queue holds `down` while worker is paused -> times out after 80 ms and sets cancelled.
        assert!(injector.inject(&down).is_err());
        // Release worker and drop injector while queue is full -> Drop closes sender so join finishes.
        let _ = release_tx.send(());
        drop(injector);
        assert!(
            worker_saw_cancelled.load(Ordering::Acquire),
            "timed-out EIS discrete press must be marked cancelled so worker never injects untracked key"
        );
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct FakeEisDevice {
        id: u32,
        caps: Vec<DeviceCapability>,
    }

    impl EisDeviceHandle for FakeEisDevice {
        fn has_cap(&self, cap: DeviceCapability) -> bool {
            self.caps.contains(&cap)
        }
    }

    #[test]
    fn eis_scroll_planner_two_frame_ended_sign_negation_momentum_drop_and_cancel() {
        let mut planner = EisScrollPlanner::default();

        // Zero-delta `Began` never emits `(0.0, 0.0)`.
        let began = planner.plan_continuous(
            ScrollPhase::pack(ScrollPhase::Began, ScrollPhase::None),
            0,
            0,
        );
        assert_eq!(
            began,
            EisScrollPlan {
                scroll: None,
                scroll_stop: None,
            }
        );

        // Positive `val_a` and `val_b` negate both axes (`-val_a/256`, `-val_b/256`).
        let changed = planner.plan_continuous(
            ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None),
            256,
            512,
        );
        assert_eq!(
            changed,
            EisScrollPlan {
                scroll: Some((-1.0, -2.0)),
                scroll_stop: None,
            }
        );

        // Non-zero `Ended` plans BOTH `scroll` (Frame 1) and `scroll_stop` (Frame 2),
        // never combining them in a single EI frame.
        let ended = planner.plan_continuous(
            ScrollPhase::pack(ScrollPhase::Ended, ScrollPhase::None),
            0,
            -128,
        );
        assert_eq!(
            ended,
            EisScrollPlan {
                scroll: Some((0.0, 0.5)),
                scroll_stop: Some((true, true, false)),
            }
        );

        // Duplicate `Ended` after `scroll_stop` emits nothing (no zero scroll, no double stop).
        let dup_ended = planner.plan_continuous(
            ScrollPhase::pack(ScrollPhase::Ended, ScrollPhase::None),
            0,
            0,
        );
        assert_eq!(
            dup_ended,
            EisScrollPlan {
                scroll: None,
                scroll_stop: None,
            }
        );

        // Incoming macOS momentum packets are dropped completely on EIS.
        for mom_phase in [ScrollPhase::Began, ScrollPhase::Changed, ScrollPhase::Ended] {
            let mom =
                planner.plan_continuous(ScrollPhase::pack(ScrollPhase::None, mom_phase), 128, 512);
            assert_eq!(
                mom,
                EisScrollPlan {
                    scroll: None,
                    scroll_stop: None,
                }
            );
        }

        // New vertical-only gesture followed by `Cancelled` sets `is_cancel = true`
        // and only stops the Y axis.
        let v_move = planner.plan_continuous(
            ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None),
            0,
            256,
        );
        assert_eq!(
            v_move,
            EisScrollPlan {
                scroll: Some((0.0, -1.0)),
                scroll_stop: None,
            }
        );
        let cancel = planner.plan_continuous(
            ScrollPhase::pack(ScrollPhase::Cancelled, ScrollPhase::None),
            0,
            0,
        );
        assert_eq!(
            cancel,
            EisScrollPlan {
                scroll: None,
                scroll_stop: Some((false, true, true)),
            }
        );

        // Discrete scroll negates both axes and skips `(0, 0)`.
        assert_eq!(EisScrollPlanner::plan_discrete(0, 0), None);
        assert_eq!(
            EisScrollPlanner::plan_discrete(120, -240),
            Some((-120, 240))
        );
    }

    #[test]
    fn eis_device_registry_tracks_per_device_emulating_and_pause_resume_lifecycle() {
        let mut reg = EisDeviceRegistry::<FakeEisDevice>::default();
        let ptr_dev = FakeEisDevice {
            id: 1,
            caps: vec![
                DeviceCapability::PointerAbsolute,
                DeviceCapability::Button,
                DeviceCapability::Scroll,
            ],
        };
        let kbd_dev = FakeEisDevice {
            id: 2,
            caps: vec![DeviceCapability::Keyboard],
        };

        reg.on_device_added(ptr_dev.clone());
        reg.on_device_added(kbd_dev.clone());
        assert!(reg.has_any_pointer());
        assert!(!reg.setup_ready_to_settle());
        assert!(
            reg.emulating_slot_for(DeviceCapability::PointerAbsolute)
                .is_none()
        );
        assert!(reg.emulating_slot_for(DeviceCapability::Keyboard).is_none());

        // Resuming the multi-capability pointer calls `start_emulating` ONCE with seq = 1,
        // and setup does NOT settle yet because keyboard is still unresumed.
        let mut starts: Vec<(u32, u32)> = Vec::new();
        assert!(reg.on_device_resumed(&ptr_dev, |d, seq| starts.push((d.id, seq))));
        assert_eq!(starts, vec![(1, 1)]);
        assert!(!reg.setup_ready_to_settle());

        // Duplicate `DeviceResumed` on an already-emulating device must NOT call `start_emulating` twice.
        assert!(!reg.on_device_resumed(&ptr_dev, |d, seq| starts.push((d.id, seq))));
        assert_eq!(starts, vec![(1, 1)]);

        // Once keyboard resumes too, setup is ready to settle.
        assert!(reg.on_device_resumed(&kbd_dev, |d, seq| starts.push((d.id, seq))));
        assert_eq!(starts, vec![(1, 1), (2, 1)]);
        assert!(reg.setup_ready_to_settle());
        assert!(reg.emulating_slot_for(DeviceCapability::Scroll).is_some());
        assert!(reg.emulating_slot_for(DeviceCapability::Keyboard).is_some());

        // Pausing pointer gates continuous & discrete injection and flags scroll reset.
        assert!(reg.on_device_paused(&ptr_dev));
        assert!(
            reg.emulating_slot_for(DeviceCapability::PointerAbsolute)
                .is_none()
        );
        assert!(reg.emulating_slot_for(DeviceCapability::Scroll).is_none());
        assert!(
            !reg.slot_for(DeviceCapability::Button)
                .unwrap()
                .is_emulating()
        );

        // Resuming after pause increments per-device `seq` to 2 and re-enables emulating.
        assert!(reg.on_device_resumed(&ptr_dev, |d, seq| starts.push((d.id, seq))));
        assert_eq!(starts, vec![(1, 1), (2, 1), (1, 2)]);
        assert!(reg.emulating_slot_for(DeviceCapability::Scroll).is_some());

        // Removing device clears its slot and signals scroll reset.
        assert!(reg.on_device_removed(&ptr_dev));
        assert!(reg.slot_for(DeviceCapability::Scroll).is_none());
        assert!(!reg.has_any_pointer());
    }
}
