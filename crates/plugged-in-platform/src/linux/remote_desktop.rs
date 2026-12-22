//! Native Linux Wayland compositor-addressed input injector via `xdg-desktop-portal`
//! (`org.freedesktop.portal.RemoteDesktop::ConnectToEIS`) and pure-Rust `libei` (`reis`),
//! plus GNOME Mutter logical display geometry discovery.
//!
//! Because `libei` `ei_pointer_absolute` injects directly into the compositor in logical
//! region coordinates, it bypasses `libinput` pointer acceleration completely—eliminating
//! cursor-vs-model divergence at every speed (300–6000 px/s).

use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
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
use crate::text_commit::{LinuxKeyStep, plan_linux_text_steps};
use crate::traits::{CapturedDisplayGeometry, InputInjector, PlatformError};

const REMOTE_DESKTOP_TOKEN_FILE: &str = "remote_desktop_token.txt";
/// Bounded wait for synchronous EIS submission + flush acknowledgement on discrete key/button/release
/// events so OS-before-logical state never commits a release that failed to reach the compositor.
const EIS_DISCRETE_ACK_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(80);
/// Bounded wait for synchronous EIS text-commit flush acknowledgement so backpressure cannot stall
/// the control loop.
const EIS_TEXT_COMMIT_ACK_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(250);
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

/// Query the primary Mutter display's identity, logical dimensions, and scale factor.
pub fn query_primary_display_geometry() -> Option<CapturedDisplayGeometry> {
    query_captured_display_geometry(None)
}

/// Query the captured Mutter display's identity, logical dimensions, and scale factor.
///
/// - When exactly one logical monitor is active, returns it unconditionally.
/// - When multiple logical monitors are active, matches `captured_size` against each monitor's
///   (rotation-adjusted) physical OR logical dimensions and returns `Some(...)` only when there
///   is a unique match; otherwise returns `None` so callers suppress `VGEO` rather than emitting
///   the wrong monitor's identity.
pub fn query_captured_display_geometry(
    captured_size: Option<(u32, u32)>,
) -> Option<CapturedDisplayGeometry> {
    let monitors = query_mutter_state_monitors()?;
    select_captured_mutter_monitor(&monitors, captured_size)
}

fn configure_dbus_session_bus(cmd: &mut Command) {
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
}

/// Spawn a background watcher listening for GNOME Mutter `MonitorsChanged` D-Bus signals.
///
/// Calls `on_change` whenever `gdbus monitor` reports a `MonitorsChanged` signal. When `stop`
/// becomes `true`, terminates and reaps the `gdbus` child process promptly without leaking zombies.
pub fn spawn_mutter_display_change_watcher(
    stop: Arc<AtomicBool>,
    on_change: impl Fn() + Send + 'static,
) -> Option<JoinHandle<()>> {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::sync::Mutex;

    if stop.load(Ordering::Acquire) {
        return None;
    }

    let mut cmd = Command::new("gdbus");
    configure_dbus_session_bus(&mut cmd);
    let mut child = cmd
        .args([
            "monitor",
            "--session",
            "--dest",
            "org.gnome.Mutter.DisplayConfig",
            "--object-path",
            "/org/gnome/Mutter/DisplayConfig",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let child = Arc::new(Mutex::new(Some(child)));
    let child_for_stop = Arc::clone(&child);
    let child_on_err = Arc::clone(&child);
    let stop_for_watchdog = Arc::clone(&stop);
    let done = Arc::new(AtomicBool::new(false));
    let done_for_watchdog = Arc::clone(&done);

    let spawned = thread::Builder::new()
        .name("plugged-in-mutter-watch".into())
        .spawn(move || {
            let watchdog = thread::Builder::new()
                .name("plugged-in-mutter-stop".into())
                .spawn(move || {
                    while !stop_for_watchdog.load(Ordering::Acquire)
                        && !done_for_watchdog.load(Ordering::Acquire)
                    {
                        thread::sleep(std::time::Duration::from_millis(200));
                    }
                    if let Ok(mut guard) = child_for_stop.lock()
                        && let Some(ref mut proc) = *guard
                    {
                        let _ = proc.kill();
                    }
                })
                .ok();

            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            while !stop.load(Ordering::Acquire) {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if line.contains("MonitorsChanged") {
                            on_change();
                        }
                    }
                }
            }

            done.store(true, Ordering::Release);
            if let Ok(mut guard) = child.lock()
                && let Some(mut proc) = guard.take()
            {
                let _ = proc.kill();
                let _ = proc.wait();
            }
            if let Some(wd) = watchdog {
                let _ = wd.join();
            }
        });

    if spawned.is_err()
        && let Ok(mut guard) = child_on_err.lock()
        && let Some(mut proc) = guard.take()
    {
        let _ = proc.kill();
        let _ = proc.wait();
    }
    spawned.ok()
}

fn query_mutter_state_monitors() -> Option<Vec<ParsedMutterMonitor>> {
    let mut cmd = Command::new("gdbus");
    configure_dbus_session_bus(&mut cmd);
    let out = cmd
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
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_mutter_state_monitors(&text)
}

/// Query GNOME Mutter's active logical display layout via `org.gnome.Mutter.DisplayConfig`.
/// Returns `None` if `gdbus` fails or returns no active monitors (never fabricates a fallback).
pub fn try_query_mutter_displays() -> Option<DisplayTopology> {
    let monitors = query_mutter_state_monitors()?;
    let displays = mutter_monitors_to_display_rects(&monitors);
    if displays.is_empty() {
        None
    } else {
        Some(DisplayTopology {
            generation: 1,
            displays,
        })
    }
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

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedMutterMonitor {
    display_id: u32,
    connector: String,
    x: i32,
    y: i32,
    phys_w: u32,
    phys_h: u32,
    logical_w: u32,
    logical_h: u32,
    scale_milli: u32,
    is_primary: bool,
}

fn fnv1a_32_nonzero(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in bytes {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    if hash == 0 { 1 } else { hash }
}

fn strip_gvariant_type_prefix(s: &str) -> &str {
    let trimmed = s.trim();
    if !trimmed.starts_with('@') {
        return trimmed;
    }
    // Skip `@<type>` token up to the first ASCII whitespace outside quotes/brackets.
    if let Some(idx) = trimmed.find(char::is_whitespace) {
        trimmed[idx..].trim()
    } else {
        trimmed
    }
}

fn strip_outer_delim(s: &str, open: u8, close: u8) -> Option<&str> {
    let s = strip_gvariant_type_prefix(s);
    let bytes = s.as_bytes();
    if bytes.len() < 2 || bytes[0] != open || bytes[bytes.len() - 1] != close {
        return None;
    }
    Some(&s[1..s.len() - 1])
}

fn split_gvariant_elements(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = inner.as_bytes();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut quote: u8 = 0;
    let mut escape = false;

    for (i, &b) in bytes.iter().enumerate() {
        if quote != 0 {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == quote {
                quote = 0;
            }
            continue;
        }
        match b {
            b'\'' | b'"' => quote = b,
            b'(' | b'[' | b'{' | b'<' => depth += 1,
            b')' | b']' | b'}' | b'>' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                parts.push(inner[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }

    let tail = inner[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn unquote_gvariant_str(s: &str) -> Option<String> {
    let s = strip_gvariant_type_prefix(s);
    let bytes = s.as_bytes();
    if bytes.len() < 2 {
        return None;
    }
    let q = bytes[0];
    if (q != b'\'' && q != b'"') || bytes[bytes.len() - 1] != q {
        return None;
    }
    let mut out = String::with_capacity(bytes.len() - 2);
    let mut chars = s[1..s.len() - 1].chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(esc) = chars.next() {
                out.push(esc);
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn parse_gvariant_scalar<T: std::str::FromStr>(s: &str) -> Option<T> {
    let s = strip_gvariant_type_prefix(s);
    s.split_whitespace().last()?.parse::<T>().ok()
}

fn split_gvariant_dict_entry(entry: &str) -> Option<(&str, &str)> {
    let bytes = entry.as_bytes();
    let mut depth = 0usize;
    let mut quote: u8 = 0;
    let mut escape = false;
    for (i, &b) in bytes.iter().enumerate() {
        if quote != 0 {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == quote {
                quote = 0;
            }
            continue;
        }
        match b {
            b'\'' | b'"' => quote = b,
            b'(' | b'[' | b'{' | b'<' => depth += 1,
            b')' | b']' | b'}' | b'>' => depth = depth.saturating_sub(1),
            b':' if depth == 0 => {
                return Some((entry[..i].trim(), entry[i + 1..].trim()));
            }
            _ => {}
        }
    }
    None
}

fn gvariant_mode_is_current(props: &str) -> bool {
    let Some(inner) = strip_outer_delim(props, b'{', b'}') else {
        return false;
    };
    for entry in split_gvariant_elements(inner) {
        let Some((k, v)) = split_gvariant_dict_entry(entry) else {
            continue;
        };
        if unquote_gvariant_str(k).as_deref() == Some("is-current") {
            let val = strip_outer_delim(v, b'<', b'>').unwrap_or(v);
            if parse_gvariant_scalar::<bool>(val) == Some(true) {
                return true;
            }
        }
    }
    false
}

fn parse_mutter_state_monitors(gdbus_out: &str) -> Option<Vec<ParsedMutterMonitor>> {
    use std::collections::HashMap;

    let top_inner = strip_outer_delim(gdbus_out, b'(', b')')?;
    let top_elems = split_gvariant_elements(top_inner);
    if top_elems.len() < 3 {
        return None;
    }

    // Element 1: physical monitors -> connector -> (phys_w, phys_h) from `'is-current': <true>`.
    let mut current_modes: HashMap<String, (u32, u32)> = HashMap::new();
    let phys_inner = strip_outer_delim(top_elems[1], b'[', b']')?;
    for phys_mon in split_gvariant_elements(phys_inner) {
        let Some(mon_inner) = strip_outer_delim(phys_mon, b'(', b')') else {
            continue;
        };
        let mon_elems = split_gvariant_elements(mon_inner);
        if mon_elems.len() < 2 {
            continue;
        }
        let Some(id_inner) = strip_outer_delim(mon_elems[0], b'(', b')') else {
            continue;
        };
        let id_elems = split_gvariant_elements(id_inner);
        let Some(connector) = id_elems.first().and_then(|s| unquote_gvariant_str(s)) else {
            continue;
        };
        let Some(modes_inner) = strip_outer_delim(mon_elems[1], b'[', b']') else {
            continue;
        };
        for mode in split_gvariant_elements(modes_inner) {
            let Some(mode_inner) = strip_outer_delim(mode, b'(', b')') else {
                continue;
            };
            let mode_elems = split_gvariant_elements(mode_inner);
            if mode_elems.len() < 4 {
                continue;
            }
            let Some(props) = mode_elems.last() else {
                continue;
            };
            if !gvariant_mode_is_current(props) {
                continue;
            }
            if let (Some(w), Some(h)) = (
                parse_gvariant_scalar::<u32>(mode_elems[1]),
                parse_gvariant_scalar::<u32>(mode_elems[2]),
            ) && w > 0
                && h > 0
            {
                current_modes.insert(connector, (w, h));
                break;
            }
        }
    }

    // Element 2: logical monitors `(x, y, scale, transform, is_primary, [(conn, ...)], props)`.
    let logical_inner = strip_outer_delim(top_elems[2], b'[', b']')?;
    let mut monitors = Vec::new();
    for log_mon in split_gvariant_elements(logical_inner) {
        let Some(log_inner) = strip_outer_delim(log_mon, b'(', b')') else {
            continue;
        };
        let log_elems = split_gvariant_elements(log_inner);
        if log_elems.len() < 6 {
            continue;
        }
        let Some(x) = parse_gvariant_scalar::<i32>(log_elems[0]) else {
            continue;
        };
        let Some(y) = parse_gvariant_scalar::<i32>(log_elems[1]) else {
            continue;
        };
        let Some(scale) = parse_gvariant_scalar::<f64>(log_elems[2]) else {
            continue;
        };
        if !scale.is_finite() || scale <= 0.0 {
            continue;
        }
        let Some(transform) = parse_gvariant_scalar::<u32>(log_elems[3]) else {
            continue;
        };
        let is_primary = parse_gvariant_scalar::<bool>(log_elems[4]).unwrap_or(false);
        let Some(conns_inner) = strip_outer_delim(log_elems[5], b'[', b']') else {
            continue;
        };
        let conns = split_gvariant_elements(conns_inner);
        let Some(first_conn_tuple) = conns.first().and_then(|s| strip_outer_delim(s, b'(', b')'))
        else {
            continue;
        };
        let Some(connector) = split_gvariant_elements(first_conn_tuple)
            .first()
            .and_then(|s| unquote_gvariant_str(s))
        else {
            continue;
        };
        let Some(&(raw_w, raw_h)) = current_modes.get(&connector) else {
            continue;
        };
        let (phys_w, phys_h) = if transform % 2 == 1 {
            (raw_h, raw_w)
        } else {
            (raw_w, raw_h)
        };
        let scale_milli = (scale * 1000.0).round().clamp(500.0, 4000.0) as u32;
        let logical_w = ((phys_w as f64) / scale).round().max(1.0) as u32;
        let logical_h = ((phys_h as f64) / scale).round().max(1.0) as u32;
        let display_id = fnv1a_32_nonzero(connector.as_bytes());
        monitors.push(ParsedMutterMonitor {
            display_id,
            connector,
            x,
            y,
            phys_w,
            phys_h,
            logical_w,
            logical_h,
            scale_milli,
            is_primary,
        });
    }

    if monitors.is_empty() {
        None
    } else {
        Some(monitors)
    }
}

fn mutter_monitors_to_display_rects(monitors: &[ParsedMutterMonitor]) -> Vec<DisplayRect> {
    monitors
        .iter()
        .map(|m| DisplayRect {
            x: m.x,
            y: m.y,
            width: m.logical_w,
            height: m.logical_h,
            scale_milli: m.scale_milli,
        })
        .collect()
}

fn select_captured_mutter_monitor(
    monitors: &[ParsedMutterMonitor],
    captured_size: Option<(u32, u32)>,
) -> Option<CapturedDisplayGeometry> {
    if monitors.len() == 1 {
        let m = &monitors[0];
        return Some(CapturedDisplayGeometry {
            display_id: m.display_id,
            logical_w: m.logical_w,
            logical_h: m.logical_h,
            scale_milli: m.scale_milli,
        });
    }
    let (cw, ch) = captured_size?;
    let mut matched: Option<&ParsedMutterMonitor> = None;
    for m in monitors {
        if (m.phys_w, m.phys_h) == (cw, ch) || (m.logical_w, m.logical_h) == (cw, ch) {
            if matched.is_some() {
                return None;
            }
            matched = Some(m);
        }
    }
    matched.map(|m| CapturedDisplayGeometry {
        display_id: m.display_id,
        logical_w: m.logical_w,
        logical_h: m.logical_h,
        scale_milli: m.scale_milli,
    })
}

#[cfg(test)]
fn parse_mutter_logical_monitors(gdbus_out: &str) -> Option<Vec<DisplayRect>> {
    let monitors = parse_mutter_state_monitors(gdbus_out)?;
    Some(mutter_monitors_to_display_rects(&monitors))
}

/// Maximum number of queued commands drained in a single batch before flushing once and
/// re-entering `tokio::select!` so EIS lifecycle events are never starved under sustained input.
const EIS_MAX_BATCH_DRAIN: usize = 64;
/// Preallocated lock-free SPSC ring capacity for EIS injector commands (zero heap allocations on
/// high-rate motion/scroll bursts).
const EIS_CMD_QUEUE_CAPACITY: usize = 1024;
/// Bounded writable-readiness retry budget when `reis::Connection::flush()` hits `WouldBlock`.
const EIS_FLUSH_RETRY_BUDGET: std::time::Duration = std::time::Duration::from_millis(50);

const EIS_CMD_QUEUED: u8 = 0;
const EIS_CMD_CLAIMED: u8 = 1;
const EIS_CMD_CANCELLED: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiscreteCancelOutcome {
    CancelledBeforeClaim,
    AlreadyClaimed,
    AlreadyCancelled,
}

fn try_claim_discrete(state: &AtomicU8) -> bool {
    state
        .compare_exchange(
            EIS_CMD_QUEUED,
            EIS_CMD_CLAIMED,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
}

fn try_cancel_discrete(state: &AtomicU8) -> DiscreteCancelOutcome {
    match state.compare_exchange(
        EIS_CMD_QUEUED,
        EIS_CMD_CANCELLED,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => DiscreteCancelOutcome::CancelledBeforeClaim,
        Err(EIS_CMD_CLAIMED) => DiscreteCancelOutcome::AlreadyClaimed,
        Err(_) => DiscreteCancelOutcome::AlreadyCancelled,
    }
}

fn wait_fd_writable(
    fd: std::os::unix::io::RawFd,
    timeout: std::time::Duration,
) -> std::io::Result<bool> {
    let timeout_ms = i32::try_from(timeout.as_millis())
        .unwrap_or(i32::MAX)
        .max(1);
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: `pfd` points to one valid `pollfd` entry for the duration of the syscall.
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if rc == 0 {
        return Ok(false);
    }
    if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
        return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
    }
    Ok((pfd.revents & libc::POLLOUT) != 0)
}

fn flush_eis_with_retry(
    mut flush_once: impl FnMut() -> std::io::Result<()>,
    mut wait_writable: impl FnMut(std::time::Duration) -> std::io::Result<bool>,
    budget: std::time::Duration,
) -> std::io::Result<()> {
    let deadline = std::time::Instant::now() + budget;
    loop {
        match flush_once() {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
                if std::time::Instant::now() >= deadline {
                    return Err(err);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                let now = std::time::Instant::now();
                if now >= deadline {
                    return Err(err);
                }
                match wait_writable(deadline - now) {
                    Ok(true) => continue,
                    Ok(false) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::WouldBlock,
                            "EIS socket remained unwritable past flush budget",
                        ));
                    }
                    Err(wait_err) if wait_err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(wait_err) => return Err(wait_err),
                }
            }
            Err(err) => return Err(err),
        }
    }
}

enum EisCmd {
    Event {
        event: InputEvent,
        ack: Option<SyncSender<Result<(), PlatformError>>>,
        cancel_state: Option<Arc<AtomicU8>>,
    },
    InjectTextSteps {
        steps: Vec<LinuxKeyStep>,
        ack: SyncSender<Result<(), PlatformError>>,
        state: Arc<AtomicU8>,
    },
    WarpNorm(f64, f64),
    ResetAcc,
    Shutdown,
}

struct EisCmdChannelState {
    notify: tokio::sync::Notify,
    closed: AtomicBool,
}

struct EisCmdSender {
    producer: rtrb::Producer<EisCmd>,
    state: Arc<EisCmdChannelState>,
}

struct EisCmdReceiver {
    consumer: rtrb::Consumer<EisCmd>,
    state: Arc<EisCmdChannelState>,
}

enum EisTryRecv {
    Cmd(EisCmd),
    Empty,
    Closed,
}

fn eis_cmd_channel(capacity: usize) -> (EisCmdSender, EisCmdReceiver) {
    let (producer, consumer) = rtrb::RingBuffer::new(capacity);
    let state = Arc::new(EisCmdChannelState {
        notify: tokio::sync::Notify::new(),
        closed: AtomicBool::new(false),
    });
    (
        EisCmdSender {
            producer,
            state: Arc::clone(&state),
        },
        EisCmdReceiver { consumer, state },
    )
}

impl EisCmdSender {
    fn try_send(&mut self, cmd: EisCmd) -> Result<(), PlatformError> {
        if self.producer.is_abandoned() || self.state.closed.load(Ordering::Acquire) {
            return Err(PlatformError::Unavailable(
                "EIS injector worker disconnected".into(),
            ));
        }
        self.producer
            .push(cmd)
            .map_err(|_| PlatformError::Unavailable("EIS injector command queue full".into()))?;
        self.state.notify.notify_one();
        Ok(())
    }

    fn close_with_shutdown(&mut self) {
        let _ = self.producer.push(EisCmd::Shutdown);
        self.state.closed.store(true, Ordering::Release);
        self.state.notify.notify_one();
    }
}

impl Drop for EisCmdSender {
    fn drop(&mut self) {
        self.state.closed.store(true, Ordering::Release);
        self.state.notify.notify_one();
    }
}

impl EisCmdReceiver {
    async fn recv(&mut self) -> Option<EisCmd> {
        loop {
            let notified = self.state.notify.notified();
            // Register BEFORE checking the ring and `closed` flag so no wakeup can be lost.
            tokio::pin!(notified);
            notified.as_mut().enable();

            if let Ok(cmd) = self.consumer.pop() {
                return Some(cmd);
            }
            if self.state.closed.load(Ordering::Acquire) || self.consumer.is_abandoned() {
                return None;
            }
            notified.await;
        }
    }

    fn try_recv(&mut self) -> EisTryRecv {
        match self.consumer.pop() {
            Ok(cmd) => EisTryRecv::Cmd(cmd),
            Err(rtrb::PopError::Empty) => {
                if self.state.closed.load(Ordering::Acquire) || self.consumer.is_abandoned() {
                    EisTryRecv::Closed
                } else {
                    EisTryRecv::Empty
                }
            }
        }
    }

    #[cfg(test)]
    fn blocking_recv(&mut self) -> Option<EisCmd> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("test current_thread rt");
        rt.block_on(self.recv())
    }
}

impl Drop for EisCmdReceiver {
    fn drop(&mut self) {
        self.state.closed.store(true, Ordering::Release);
    }
}

/// Compositor-native Wayland input injector using `RemoteDesktop.ConnectToEIS` (`reis`).
pub struct LinuxRemoteDesktopInjector {
    tx: Option<EisCmdSender>,
    topology: DisplayTopology,
    handle: Option<JoinHandle<()>>,
    abandoned: Arc<AtomicBool>,
}

impl LinuxRemoteDesktopInjector {
    /// Connect to `org.freedesktop.portal.RemoteDesktop` -> `ConnectToEIS` and bind
    /// `PointerAbsolute | Pointer | Keyboard | Button | Scroll` on the EIS seat.
    pub fn new(policy: ModifierPolicy) -> Result<Self, PlatformError> {
        let (cmd_tx, cmd_rx) = eis_cmd_channel(EIS_CMD_QUEUE_CAPACITY);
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
            abandoned: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Exact logical display regions advertised by the compositor's EIS device.
    pub fn topology(&self) -> &DisplayTopology {
        &self.topology
    }
}

impl Drop for LinuxRemoteDesktopInjector {
    fn drop(&mut self) {
        // Close the ring BEFORE joining the worker so even a full command queue signals EOF
        // instead of hanging teardown indefinitely.
        if let Some(mut tx) = self.tx.take() {
            tx.close_with_shutdown();
            drop(tx);
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl InputInjector for LinuxRemoteDesktopInjector {
    fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError> {
        let Some(ref mut tx) = self.tx else {
            return Err(PlatformError::Unavailable(
                "EIS injector already shut down".into(),
            ));
        };
        if is_discrete_eis_event(event.kind) {
            let (ack_tx, ack_rx) = mpsc::sync_channel::<Result<(), PlatformError>>(1);
            let is_press = matches!(event.kind, InputKind::KeyDown)
                || (event.kind == InputKind::MouseButton && event.val_a != 0);
            let cancel_state = is_press.then(|| Arc::new(AtomicU8::new(EIS_CMD_QUEUED)));
            tx.try_send(EisCmd::Event {
                event: *event,
                ack: Some(ack_tx),
                cancel_state: cancel_state.clone(),
            })?;
            return match ack_rx.recv_timeout(EIS_DISCRETE_ACK_TIMEOUT) {
                Ok(res) => res,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Some(state) = cancel_state {
                        let msg = match try_cancel_discrete(&state) {
                            DiscreteCancelOutcome::CancelledBeforeClaim => {
                                "EIS injector timed out awaiting discrete event flush ack (cancelled before injection)"
                            }
                            DiscreteCancelOutcome::AlreadyClaimed => {
                                // Worker already claimed this press and is executing its bounded
                                // flush retry (`EIS_FLUSH_RETRY_BUDGET`). Wait for the real flush
                                // result so a live press is never reported as failed while active.
                                let reconcile_wait =
                                    EIS_FLUSH_RETRY_BUDGET + std::time::Duration::from_millis(20);
                                match ack_rx.recv_timeout(reconcile_wait) {
                                    Ok(res) => return res,
                                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                                        return Err(PlatformError::Unavailable(
                                            "EIS injector worker disconnected while reconciling claimed discrete press"
                                                .into(),
                                        ));
                                    }
                                    Err(mpsc::RecvTimeoutError::Timeout) => {
                                        // Best-effort release so an unacknowledged claimed press
                                        // cannot remain stuck down if the worker recovers later.
                                        let release = match event.kind {
                                            InputKind::KeyDown => Some(InputEvent {
                                                kind: InputKind::KeyUp,
                                                ..*event
                                            }),
                                            InputKind::MouseButton if event.val_a != 0 => {
                                                Some(InputEvent { val_a: 0, ..*event })
                                            }
                                            _ => None,
                                        };
                                        if let Some(rel) = release {
                                            let _ = tx.try_send(EisCmd::Event {
                                                event: rel,
                                                ack: None,
                                                cancel_state: None,
                                            });
                                        }
                                        "EIS injector timed out awaiting claimed discrete press reconciliation"
                                    }
                                }
                            }
                            DiscreteCancelOutcome::AlreadyCancelled => {
                                "EIS injector timed out awaiting discrete event flush ack (already cancelled)"
                            }
                        };
                        Err(PlatformError::Unavailable(msg.into()))
                    } else {
                        Err(PlatformError::Unavailable(
                            "EIS injector timed out awaiting discrete event flush ack".into(),
                        ))
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => Err(PlatformError::Unavailable(
                    "EIS injector worker disconnected before discrete event ack".into(),
                )),
            };
        }
        tx.try_send(EisCmd::Event {
            event: *event,
            ack: None,
            cancel_state: None,
        })
    }

    fn warp_normalized(&mut self, norm_x: f64, norm_y: f64) -> Result<(), PlatformError> {
        let Some(ref mut tx) = self.tx else {
            return Err(PlatformError::Unavailable(
                "EIS injector already shut down".into(),
            ));
        };
        tx.try_send(EisCmd::WarpNorm(norm_x, norm_y))
    }

    fn reset_mouse_accumulator(&mut self) {
        if let Some(ref mut tx) = self.tx {
            let _ = tx.try_send(EisCmd::ResetAcc);
        }
    }

    fn supports_text_commit(&self) -> bool {
        if self.abandoned.load(Ordering::Acquire) {
            return false;
        }
        let tx_alive = self.tx.as_ref().is_some_and(|tx| {
            !tx.producer.is_abandoned() && !tx.state.closed.load(Ordering::Acquire)
        });
        let worker_alive = self.handle.as_ref().is_some_and(|h| !h.is_finished());
        tx_alive && worker_alive
    }

    fn inject_text(&mut self, text: &str) -> Result<bool, PlatformError> {
        if self.abandoned.load(Ordering::Acquire) {
            return Err(PlatformError::Unavailable(
                "EIS injector abandoned after wedged text commit".into(),
            ));
        }
        let steps = plan_linux_text_steps(text);
        if steps.is_empty() {
            return Ok(true);
        }
        let Some(ref mut tx) = self.tx else {
            return Err(PlatformError::Unavailable(
                "EIS injector already shut down".into(),
            ));
        };
        let (ack_tx, ack_rx) = mpsc::sync_channel::<Result<(), PlatformError>>(1);
        let cancel_state = Arc::new(AtomicU8::new(EIS_CMD_QUEUED));
        tx.try_send(EisCmd::InjectTextSteps {
            steps,
            ack: ack_tx,
            state: Arc::clone(&cancel_state),
        })?;
        match ack_rx.recv_timeout(EIS_TEXT_COMMIT_ACK_TIMEOUT) {
            Ok(res) => res.map(|()| true),
            Err(mpsc::RecvTimeoutError::Timeout) => match try_cancel_discrete(&cancel_state) {
                DiscreteCancelOutcome::CancelledBeforeClaim
                | DiscreteCancelOutcome::AlreadyCancelled => Err(PlatformError::Unavailable(
                    "EIS text commit ack timed out (cancelled before execution)".into(),
                )),
                DiscreteCancelOutcome::AlreadyClaimed => {
                    match ack_rx.recv_timeout(EIS_TEXT_COMMIT_ACK_TIMEOUT) {
                        Ok(res) => res.map(|()| true),
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            Err(PlatformError::Unavailable(
                                "EIS injector worker disconnected while draining claimed text commit"
                                    .into(),
                            ))
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            self.abandoned.store(true, Ordering::Release);
                            Err(PlatformError::Unavailable(
                                "EIS text commit ack timed out while worker was executing (injector marked abandoned)"
                                    .into(),
                            ))
                        }
                    }
                }
            },
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(PlatformError::Unavailable(
                "EIS injector worker disconnected before text commit ack".into(),
            )),
        }
    }

    fn release_all(
        &mut self,
        key_state: &mut plugged_in_protocol::ReceiverKeyState,
    ) -> Result<(), PlatformError> {
        use plugged_in_protocol::KeyTransition;
        let res = key_state.try_release_all(|tr| {
            let ev = match tr {
                KeyTransition::KeyUp(hid) => {
                    InputEvent::new(0, 0, InputKind::KeyUp, u16::from(hid), 0, 0)
                }
                KeyTransition::ButtonUp(btn) => {
                    InputEvent::new(0, 0, InputKind::MouseButton, u16::from(btn), 0, 0)
                }
                KeyTransition::KeyDown(_) | KeyTransition::ButtonDown(_) => return Ok(()),
            };
            self.inject(&ev)
        });
        let release_ev = InputEvent::new(1, now_monotonic_us(), InputKind::ReleaseAll, 0, 0, 0);
        let uhid_res = self.inject(&release_ev);
        if let Some(e) = res.first_error {
            return Err(e);
        }
        uhid_res
    }
}

enum EisLoopAction {
    Continue,
    Exit,
    Fatal(PlatformError),
}

trait EisLoopHandler<E> {
    fn on_ei_event(&mut self, ev: E) -> EisLoopAction;
    fn on_cmd(&mut self, cmd: EisCmd, needs_flush: &mut bool) -> EisLoopAction;
    fn flush_batch(&mut self) -> Result<(), PlatformError>;
    fn on_shutdown(&mut self);
    fn has_held_mouse_button(&self) -> bool {
        false
    }
    fn idle_timeout(&self) -> Option<std::time::Duration> {
        None
    }
    fn on_idle_tick(&mut self) {}
}

/// Bitmask of currently injected mouse buttons (`0..16`, matching `plugged-in-session`'s
/// 16-button mouse mask). Updated ONLY after a button press/release is claimed and injected.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
struct HeldMouseButtons(u16);

impl HeldMouseButtons {
    #[inline]
    fn apply(&mut self, code: u16, pressed: bool) {
        if let Some(bit) = 1u16.checked_shl(u32::from(code)) {
            if pressed {
                self.0 |= bit;
            } else {
                self.0 &= !bit;
            }
        }
    }

    #[inline]
    fn clear(&mut self) {
        self.0 = 0;
    }

    #[inline]
    fn any(self) -> bool {
        self.0 != 0
    }
}

#[inline]
fn is_coalescable_mouse_abs(cmd: &EisCmd) -> bool {
    matches!(
        cmd,
        EisCmd::Event {
            event,
            ack: None,
            cancel_state: None,
        } if event.kind == InputKind::MouseAbs
    )
}

/// Coalesces consecutive unpressed, non-ack `MouseAbs` commands within a single drained batch
/// to the newest sequenced position while strictly preserving:
/// - relative ordering around every non-`MouseAbs` command and any ack-/cancel-bearing command,
/// - newest `seq` when UDP packets arrive slightly out of order (never overwriting seq 102 with 101),
/// - every drag trajectory sample while the handler reports any injected mouse button held.
#[derive(Default)]
struct MouseAbsCoalescer {
    pending: Option<EisCmd>,
}

impl MouseAbsCoalescer {
    fn push(&mut self, cmd: EisCmd, buttons_held: bool) -> (Option<EisCmd>, Option<EisCmd>) {
        if !buttons_held && is_coalescable_mouse_abs(&cmd) {
            if let (Some(EisCmd::Event { event: prev, .. }), EisCmd::Event { event: next, .. }) =
                (&self.pending, &cmd)
                && next.seq != 0
                && prev.seq != 0
                && next.seq < prev.seq
            {
                // Reordered older mouse move within this batch: retain the newer position.
                return (None, None);
            }
            self.pending = Some(cmd);
            (None, None)
        } else {
            (self.pending.take(), Some(cmd))
        }
    }

    fn flush(&mut self) -> Option<EisCmd> {
        self.pending.take()
    }
}

fn finish_exit_flush<E, H: EisLoopHandler<E>>(
    handler: &mut H,
    needs_flush: &mut bool,
) -> Result<(), PlatformError> {
    if *needs_flush {
        *needs_flush = false;
        if let Err(err) = handler.flush_batch() {
            handler.on_shutdown();
            return Err(err);
        }
    }
    Ok(())
}

/// Fair event-driven `tokio::select!` loop awaiting EIS protocol events, injector commands,
/// and (only when active UHID contacts exist) the gesture inactivity timeout. After waking on
/// a command, drains up to `EIS_MAX_BATCH_DRAIN` immediately queued commands, coalesces
/// consecutive `MouseAbs` events to the latest position within the batch, and flushes once so
/// bursts stay coalesced while neither source can starve the other (or shutdown teardown).
async fn run_eis_select_loop<S, E, H>(
    ei_stream: &mut S,
    cmd_rx: &mut EisCmdReceiver,
    handler: &mut H,
) -> Result<(), PlatformError>
where
    S: futures_util::Stream<Item = Result<E, PlatformError>> + Unpin,
    H: EisLoopHandler<E>,
{
    let mut coalescer = MouseAbsCoalescer::default();
    loop {
        let idle_timeout = handler.idle_timeout();
        let idle_sleep = async {
            match idle_timeout {
                Some(dur) => tokio::time::sleep(dur).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            maybe_ev = ei_stream.next() => {
                match maybe_ev {
                    Some(Ok(ev)) => {
                        match handler.on_ei_event(ev) {
                            EisLoopAction::Continue => {}
                            EisLoopAction::Exit => return Ok(()),
                            EisLoopAction::Fatal(err) => {
                                handler.on_shutdown();
                                return Err(err);
                            }
                        }
                    }
                    Some(Err(e)) => {
                        handler.on_shutdown();
                        return Err(e);
                    }
                    None => {
                        handler.on_shutdown();
                        return Ok(());
                    }
                }
            }
            () = idle_sleep => {
                handler.on_idle_tick();
            }
            maybe_cmd = cmd_rx.recv() => {
                let Some(first_cmd) = maybe_cmd else {
                    handler.on_shutdown();
                    return Ok(());
                };
                let mut needs_flush = false;
                let mut cmd = first_cmd;
                let mut processed = 0usize;
                let mut closed_during_drain = false;
                loop {
                    let (pending, ready) = coalescer.push(cmd, handler.has_held_mouse_button());
                    for item in pending.into_iter().chain(ready) {
                        match handler.on_cmd(item, &mut needs_flush) {
                            EisLoopAction::Continue => {}
                            EisLoopAction::Exit => {
                                return finish_exit_flush(handler, &mut needs_flush);
                            }
                            EisLoopAction::Fatal(err) => {
                                // Never retry flushing unsent bytes after a fatal flush failure.
                                handler.on_shutdown();
                                return Err(err);
                            }
                        }
                    }
                    processed += 1;
                    if processed >= EIS_MAX_BATCH_DRAIN {
                        break;
                    }
                    match cmd_rx.try_recv() {
                        EisTryRecv::Cmd(next_cmd) => cmd = next_cmd,
                        EisTryRecv::Empty => break,
                        EisTryRecv::Closed => {
                            closed_during_drain = true;
                            break;
                        }
                    }
                }
                if let Some(trailing) = coalescer.flush() {
                    match handler.on_cmd(trailing, &mut needs_flush) {
                        EisLoopAction::Continue => {}
                        EisLoopAction::Exit => {
                            return finish_exit_flush(handler, &mut needs_flush);
                        }
                        EisLoopAction::Fatal(err) => {
                            handler.on_shutdown();
                            return Err(err);
                        }
                    }
                }
                if needs_flush {
                    if let Err(err) = handler.flush_batch() {
                        handler.on_shutdown();
                        return Err(err);
                    }
                    needs_flush = false;
                }
                let _ = needs_flush;
                if closed_during_drain {
                    handler.on_shutdown();
                    return Ok(());
                }
                if processed >= EIS_MAX_BATCH_DRAIN {
                    // Yield after a saturated batch so the current-thread Tokio runtime services
                    // its I/O reactor (EIS socket readiness) even under continuous ring traffic.
                    tokio::task::yield_now().await;
                }
            }
        }
    }
}

struct LiveEisHandler {
    ei_ctx: ei::Context,
    conn: reis::event::Connection,
    devices: EisDeviceRegistry,
    reg_x: i32,
    reg_y: i32,
    reg_w: u32,
    reg_h: u32,
    policy: ModifierPolicy,
    mouse_acc: MouseAccumulator,
    held_mouse_buttons: HeldMouseButtons,
    scroll_planner: EisScrollPlanner,
    uhid_scroll: super::uhid::LinuxUhidScrollSink,
}

impl LiveEisHandler {
    fn flush_conn(&self, context: &str) -> Result<(), PlatformError> {
        flush_eis_with_retry(
            || self.conn.flush().map_err(std::io::Error::from),
            |rem| wait_fd_writable(self.ei_ctx.as_raw_fd(), rem),
            EIS_FLUSH_RETRY_BUDGET,
        )
        .map_err(|e| PlatformError::Unavailable(format!("EIS {context} flush failed: {e}")))
    }
}

impl EisLoopHandler<EiEvent> for LiveEisHandler {
    fn on_ei_event(&mut self, ev: EiEvent) -> EisLoopAction {
        match ev {
            EiEvent::DeviceAdded(added) => {
                if let Some(first_region) = added.device.regions().first() {
                    self.reg_x = first_region.x as i32;
                    self.reg_y = first_region.y as i32;
                    self.reg_w = first_region.width;
                    self.reg_h = first_region.height;
                }
                self.devices.on_device_added(added.device);
                EisLoopAction::Continue
            }
            EiEvent::DevicePaused(paused) => {
                if self.devices.on_device_paused(&paused.device) {
                    self.scroll_planner.reset();
                    self.uhid_scroll.release_all();
                }
                if self
                    .devices
                    .emulating_slot_for(DeviceCapability::Button)
                    .is_none()
                {
                    self.held_mouse_buttons.clear();
                }
                EisLoopAction::Continue
            }
            EiEvent::DeviceResumed(resumed) => {
                let conn = &self.conn;
                let started = self.devices.on_device_resumed(&resumed.device, |dev, seq| {
                    dev.device().start_emulating(conn.serial(), seq);
                });
                if started && let Err(err) = self.flush_conn("start_emulating") {
                    return EisLoopAction::Fatal(err);
                }
                EisLoopAction::Continue
            }
            EiEvent::DeviceRemoved(removed) => {
                if self.devices.on_device_removed(&removed.device) {
                    self.scroll_planner.reset();
                    self.uhid_scroll.release_all();
                }
                if self
                    .devices
                    .emulating_slot_for(DeviceCapability::Button)
                    .is_none()
                {
                    self.held_mouse_buttons.clear();
                }
                EisLoopAction::Continue
            }
            EiEvent::Disconnected(d) => {
                self.held_mouse_buttons.clear();
                self.uhid_scroll.release_all();
                eprintln!(
                    "plugged-in EIS disconnected: reason={:?}, last_serial={}, explanation={:?}",
                    d.reason, d.last_serial, d.explanation
                );
                EisLoopAction::Exit
            }
            _ => EisLoopAction::Continue,
        }
    }

    fn on_cmd(&mut self, cmd: EisCmd, needs_flush: &mut bool) -> EisLoopAction {
        match cmd {
            EisCmd::Shutdown => {
                self.uhid_scroll.release_all();
                return EisLoopAction::Exit;
            }
            EisCmd::ResetAcc => self.mouse_acc.reset(),
            EisCmd::InjectTextSteps { steps, ack, state } => {
                if !try_claim_discrete(&state) {
                    let _ = ack.send(Err(PlatformError::Unavailable(
                        "EIS text commit cancelled before execution".into(),
                    )));
                    return EisLoopAction::Continue;
                }
                const FLUSH_EVERY_STEPS: usize = 32;
                let mut fatal_err: Option<PlatformError> = None;
                let res = match self.devices.slot_for(DeviceCapability::Keyboard) {
                    Some(slot) if !slot.is_emulating() => Err(PlatformError::Unavailable(
                        "EIS keyboard device is paused or not yet emulating".into(),
                    )),
                    Some(slot) => {
                        if let Some(kbd) = slot.device.interface::<ei::Keyboard>() {
                            let mut flush_res = Ok(());
                            let mut emitted_since_flush = 0usize;
                            for step in steps {
                                let state = if step.pressed {
                                    ei::keyboard::KeyState::Press
                                } else {
                                    ei::keyboard::KeyState::Released
                                };
                                kbd.key(step.evdev_code, state);
                                slot.device
                                    .device()
                                    .frame(self.conn.serial(), now_monotonic_us());
                                *needs_flush = true;
                                emitted_since_flush += 1;
                                if emitted_since_flush >= FLUSH_EVERY_STEPS {
                                    flush_res = self.flush_conn("text commit");
                                    if flush_res.is_ok() {
                                        *needs_flush = false;
                                        emitted_since_flush = 0;
                                    } else {
                                        if let Err(ref e) = flush_res {
                                            fatal_err =
                                                Some(PlatformError::Unavailable(e.to_string()));
                                        }
                                        break;
                                    }
                                }
                            }
                            if flush_res.is_ok() && emitted_since_flush > 0 {
                                flush_res = self.flush_conn("text commit");
                                if flush_res.is_ok() {
                                    *needs_flush = false;
                                } else if let Err(ref e) = flush_res {
                                    fatal_err = Some(PlatformError::Unavailable(e.to_string()));
                                }
                            }
                            flush_res
                        } else {
                            Err(PlatformError::Unavailable(
                                "EIS seat has no keyboard interface".into(),
                            ))
                        }
                    }
                    None => Err(PlatformError::Unavailable(
                        "EIS seat has no keyboard interface".into(),
                    )),
                };
                let _ = ack.send(res);
                if let Some(err) = fatal_err {
                    return EisLoopAction::Fatal(err);
                }
            }
            EisCmd::WarpNorm(nx, ny) => {
                if let Some(slot) = self
                    .devices
                    .emulating_slot_for(DeviceCapability::PointerAbsolute)
                    && let Some(ptr_abs) = slot.device.interface::<ei::PointerAbsolute>()
                {
                    let x = self.reg_x as f32
                        + (nx.clamp(0.0, 1.0) as f32) * (self.reg_w.saturating_sub(1) as f32);
                    let y = self.reg_y as f32
                        + (ny.clamp(0.0, 1.0) as f32) * (self.reg_h.saturating_sub(1) as f32);
                    ptr_abs.motion_absolute(x, y);
                    slot.device
                        .device()
                        .frame(self.conn.serial(), now_monotonic_us());
                    *needs_flush = true;
                }
            }
            EisCmd::Event {
                event: ev,
                ack,
                cancel_state,
            } => {
                let claimed = cancel_state
                    .as_ref()
                    .is_none_or(|state| try_claim_discrete(state));
                let mut fatal_err: Option<PlatformError> = None;
                let res = if !claimed {
                    Err(PlatformError::Unavailable(
                        "EIS discrete press cancelled after ack timeout".into(),
                    ))
                } else {
                    match ev.kind {
                        InputKind::MouseAbs => {
                            if let Some(slot) = self
                                .devices
                                .emulating_slot_for(DeviceCapability::PointerAbsolute)
                                && let Some(ptr_abs) =
                                    slot.device.interface::<ei::PointerAbsolute>()
                            {
                                let nx = (ev.val_a as f32 / 65_535.0).clamp(0.0, 1.0);
                                let ny = (ev.val_b as f32 / 65_535.0).clamp(0.0, 1.0);
                                let x =
                                    self.reg_x as f32 + nx * (self.reg_w.saturating_sub(1) as f32);
                                let y =
                                    self.reg_y as f32 + ny * (self.reg_h.saturating_sub(1) as f32);
                                ptr_abs.motion_absolute(x, y);
                                slot.device
                                    .device()
                                    .frame(self.conn.serial(), now_monotonic_us());
                                *needs_flush = true;
                            }
                            Ok(())
                        }
                        InputKind::MouseAccum => {
                            if let Some((dx, dy)) =
                                self.mouse_acc.apply_remote(ev.seq, ev.val_a, ev.val_b)
                                && let Some(slot) =
                                    self.devices.emulating_slot_for(DeviceCapability::Pointer)
                                && let Some(ptr) = slot.device.interface::<ei::Pointer>()
                            {
                                ptr.motion_relative(dx as f32, dy as f32);
                                slot.device
                                    .device()
                                    .frame(self.conn.serial(), now_monotonic_us());
                                *needs_flush = true;
                            }
                            Ok(())
                        }
                        InputKind::MouseButton => match self
                            .devices
                            .slot_for(DeviceCapability::Button)
                        {
                            Some(slot) if !slot.is_emulating() => Err(PlatformError::Unavailable(
                                "EIS button device is paused or not yet emulating".into(),
                            )),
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
                                        .frame(self.conn.serial(), now_monotonic_us());
                                    *needs_flush = true;
                                    let flush_res = self.flush_conn("mouse button");
                                    if flush_res.is_ok() {
                                        *needs_flush = false;
                                        self.held_mouse_buttons.apply(ev.code, ev.val_a != 0);
                                    } else if let Err(ref e) = flush_res {
                                        fatal_err = Some(PlatformError::Unavailable(e.to_string()));
                                    }
                                    flush_res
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
                            let mapped = self.policy.map_hid(ev.code as u8);
                            if let Some(evdev) = hid_to_evdev(mapped) {
                                match self.devices.slot_for(DeviceCapability::Keyboard) {
                                    Some(slot) if !slot.is_emulating() => {
                                        Err(PlatformError::Unavailable(
                                            "EIS keyboard device is paused or not yet emulating"
                                                .into(),
                                        ))
                                    }
                                    Some(slot) => {
                                        if let Some(kbd) = slot.device.interface::<ei::Keyboard>() {
                                            let state = if ev.kind == InputKind::KeyDown {
                                                ei::keyboard::KeyState::Press
                                            } else {
                                                ei::keyboard::KeyState::Released
                                            };
                                            kbd.key(evdev as u32, state);
                                            slot.device
                                                .device()
                                                .frame(self.conn.serial(), now_monotonic_us());
                                            *needs_flush = true;
                                            let flush_res = self.flush_conn("keyboard");
                                            if flush_res.is_ok() {
                                                *needs_flush = false;
                                            } else if let Err(ref e) = flush_res {
                                                fatal_err =
                                                    Some(PlatformError::Unavailable(e.to_string()));
                                            }
                                            flush_res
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
                            self.uhid_scroll.release_all();
                            self.scroll_planner.reset();
                            let flush_res = self.flush_conn("release_all");
                            if flush_res.is_ok() {
                                *needs_flush = false;
                            } else if let Err(ref e) = flush_res {
                                fatal_err = Some(PlatformError::Unavailable(e.to_string()));
                            }
                            flush_res
                        }
                        InputKind::ScrollContinuous => {
                            if self
                                .uhid_scroll
                                .try_handle_continuous(ev.code, ev.val_a, ev.val_b)
                            {
                                Ok(())
                            } else {
                                if let Some(slot) =
                                    self.devices.emulating_slot_for(DeviceCapability::Scroll)
                                    && let Some(scr) = slot.device.interface::<ei::Scroll>()
                                {
                                    let plan = self
                                        .scroll_planner
                                        .plan_continuous(ev.code, ev.val_a, ev.val_b);
                                    if let Some((dx, dy)) = plan.scroll {
                                        scr.scroll(dx, dy);
                                        slot.device
                                            .device()
                                            .frame(self.conn.serial(), now_monotonic_us());
                                        *needs_flush = true;
                                    }
                                    if let Some((stop_x, stop_y, is_cancel)) = plan.scroll_stop {
                                        scr.scroll_stop(
                                            u32::from(stop_x),
                                            u32::from(stop_y),
                                            u32::from(is_cancel),
                                        );
                                        slot.device
                                            .device()
                                            .frame(self.conn.serial(), now_monotonic_us());
                                        *needs_flush = true;
                                    }
                                }
                                Ok(())
                            }
                        }
                        InputKind::ScrollDiscrete => {
                            if let Some(slot) =
                                self.devices.emulating_slot_for(DeviceCapability::Scroll)
                                && let Some(scr) = slot.device.interface::<ei::Scroll>()
                                && let Some((dx, dy)) =
                                    EisScrollPlanner::plan_discrete(ev.val_a, ev.val_b)
                            {
                                scr.scroll_discrete(dx, dy);
                                slot.device
                                    .device()
                                    .frame(self.conn.serial(), now_monotonic_us());
                                *needs_flush = true;
                            }
                            Ok(())
                        }
                        InputKind::GesturePinch => {
                            let (phase, _) = ScrollPhase::unpack(ev.code);
                            self.uhid_scroll.try_handle_pinch(phase, ev.val_a);
                            Ok(())
                        }
                        InputKind::GestureSwipe => {
                            let (phase, fingers) =
                                plugged_in_protocol::unpack_gesture_code(ev.code);
                            self.uhid_scroll
                                .try_handle_swipe(phase, fingers, ev.val_a, ev.val_b);
                            Ok(())
                        }
                        _ => Ok(()),
                    }
                };
                if let Some(reply) = ack {
                    let _ = reply.send(res);
                }
                if let Some(err) = fatal_err {
                    return EisLoopAction::Fatal(err);
                }
            }
        }
        EisLoopAction::Continue
    }

    fn flush_batch(&mut self) -> Result<(), PlatformError> {
        self.flush_conn("batch")
    }

    fn has_held_mouse_button(&self) -> bool {
        self.held_mouse_buttons.any()
    }

    fn on_shutdown(&mut self) {
        self.uhid_scroll.release_all();
    }

    fn idle_timeout(&self) -> Option<std::time::Duration> {
        self.uhid_scroll
            .next_stale_deadline_remaining(std::time::Instant::now())
    }

    fn on_idle_tick(&mut self) {
        let _ = self.uhid_scroll.release_if_stale(std::time::Instant::now());
    }
}

async fn run_eis_injector_loop(
    policy: ModifierPolicy,
    mut cmd_rx: EisCmdReceiver,
    ready_tx: mpsc::Sender<Result<DisplayTopology, PlatformError>>,
) -> Result<(), PlatformError> {
    let setup = setup_eis_sender().await;
    // The EIS file descriptor does not own the portal connection. Keep the
    // session alive until the loop exits, including when input is idle.
    let EisSetup {
        ei_ctx,
        conn,
        ei_stream,
        devices,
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

    let (reg_x, reg_y, reg_w, reg_h) = region_bounds;
    let mut handler = LiveEisHandler {
        ei_ctx,
        conn,
        devices,
        reg_x,
        reg_y,
        reg_w,
        reg_h,
        policy,
        mouse_acc: MouseAccumulator::new(),
        held_mouse_buttons: HeldMouseButtons::default(),
        scroll_planner: EisScrollPlanner::default(),
        uhid_scroll: super::uhid::LinuxUhidScrollSink::from_env(),
    };
    let mut mapped_stream = ei_stream.map(|item| {
        item.map_err(|e| {
            eprintln!("plugged-in EIS stream error: {e}");
            PlatformError::Unavailable(format!("EIS stream error: {e}"))
        })
    });

    let res = run_eis_select_loop(&mut mapped_stream, &mut cmd_rx, &mut handler).await;
    drop(_portal_session);
    res
}

struct EisSetup {
    ei_ctx: ei::Context,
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
        ei_ctx,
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
        let (cmd_tx, mut cmd_rx) = eis_cmd_channel(16);
        let worker = thread::spawn(move || {
            let mut key_up_attempts = 0u32;
            while let Some(cmd) = cmd_rx.blocking_recv() {
                match cmd {
                    EisCmd::Shutdown => break,
                    EisCmd::Event {
                        event,
                        ack,
                        cancel_state: _,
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
                    EisCmd::InjectTextSteps { ack, .. } => {
                        let _ = ack.send(Ok(()));
                    }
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
            abandoned: Arc::new(AtomicBool::new(false)),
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
        let (cmd_tx, mut cmd_rx) = eis_cmd_channel(4);
        let worker = thread::spawn(move || {
            // Read the command and exit without replying (simulates EIS disconnect mid-flight).
            let _ = cmd_rx.blocking_recv();
        });
        let mut injector = LinuxRemoteDesktopInjector {
            tx: Some(cmd_tx),
            topology: DisplayTopology {
                generation: 1,
                displays: Vec::new(),
            },
            handle: Some(worker),
            abandoned: Arc::new(AtomicBool::new(false)),
        };
        let up = InputEvent::new(1, 100, InputKind::KeyUp, u16::from(KEY_A), 0, 0);
        assert!(
            injector.inject(&up).is_err(),
            "disconnected EIS worker must return Err for discrete event"
        );
    }

    #[test]
    fn eis_ack_timeout_cancels_queued_press_and_full_queue_drop_exits_cleanly() {
        let (cmd_tx, mut cmd_rx) = eis_cmd_channel(1);
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let worker_saw_cancelled = Arc::new(AtomicBool::new(false));
        let saw_clone = Arc::clone(&worker_saw_cancelled);
        let worker = thread::spawn(move || {
            let _ = release_rx.recv();
            while let Some(cmd) = cmd_rx.blocking_recv() {
                if let EisCmd::Event {
                    event,
                    cancel_state,
                    ..
                } = cmd
                    && event.kind == InputKind::KeyDown
                    && cancel_state
                        .as_ref()
                        .is_some_and(|state| !try_claim_discrete(state))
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
            abandoned: Arc::new(AtomicBool::new(false)),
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

    struct TestEisHandler {
        ei_events: Arc<std::sync::atomic::AtomicUsize>,
        received: Arc<std::sync::Mutex<Vec<InputKind>>>,
        flush_count: Arc<std::sync::atomic::AtomicUsize>,
        shutdown_count: Arc<std::sync::atomic::AtomicUsize>,
        fail_flush: bool,
    }

    impl EisLoopHandler<()> for TestEisHandler {
        fn on_ei_event(&mut self, (): ()) -> EisLoopAction {
            self.ei_events.fetch_add(1, Ordering::Relaxed);
            EisLoopAction::Continue
        }

        fn on_cmd(&mut self, cmd: EisCmd, needs_flush: &mut bool) -> EisLoopAction {
            match cmd {
                EisCmd::Shutdown => EisLoopAction::Exit,
                EisCmd::Event { event, ack, .. } => {
                    self.received.lock().unwrap().push(event.kind);
                    if let Some(reply) = ack {
                        if self.fail_flush {
                            *needs_flush = true;
                            let err = PlatformError::Unavailable("simulated flush failure".into());
                            let _ = reply.send(Err(PlatformError::Unavailable(err.to_string())));
                            return EisLoopAction::Fatal(err);
                        }
                        *needs_flush = false;
                        self.flush_count.fetch_add(1, Ordering::Relaxed);
                        let _ = reply.send(Ok(()));
                    } else {
                        *needs_flush = true;
                    }
                    EisLoopAction::Continue
                }
                EisCmd::InjectTextSteps { ack, .. } => {
                    *needs_flush = false;
                    self.flush_count.fetch_add(1, Ordering::Relaxed);
                    let _ = ack.send(Ok(()));
                    EisLoopAction::Continue
                }
                EisCmd::WarpNorm(_, _) | EisCmd::ResetAcc => {
                    *needs_flush = true;
                    EisLoopAction::Continue
                }
            }
        }

        fn flush_batch(&mut self) -> Result<(), PlatformError> {
            self.flush_count.fetch_add(1, Ordering::Relaxed);
            if self.fail_flush {
                Err(PlatformError::Unavailable(
                    "simulated batch flush failure".into(),
                ))
            } else {
                Ok(())
            }
        }

        fn on_shutdown(&mut self) {
            self.shutdown_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn eis_select_loop_delivers_commands_promptly_and_coalesces_batches() {
        let (mut cmd_tx, mut cmd_rx) = eis_cmd_channel(16);
        let mut ei_stream = futures_util::stream::pending::<Result<(), PlatformError>>();

        let received = Arc::new(std::sync::Mutex::new(Vec::<InputKind>::new()));
        let flush_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let shutdown_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let mut handler = TestEisHandler {
            ei_events: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            received: Arc::clone(&received),
            flush_count: Arc::clone(&flush_count),
            shutdown_count: Arc::clone(&shutdown_count),
            fail_flush: false,
        };

        let task = tokio::spawn(async move {
            run_eis_select_loop(&mut ei_stream, &mut cmd_rx, &mut handler).await
        });

        // Pre-queue a burst of motion events before the task runs — they must coalesce into 1 flush.
        for seq in 0..4u32 {
            cmd_tx
                .try_send(EisCmd::Event {
                    event: InputEvent::new(
                        u64::from(seq),
                        0,
                        InputKind::MouseAbs,
                        0,
                        seq as i32,
                        seq as i32,
                    ),
                    ack: None,
                    cancel_state: None,
                })
                .unwrap();
        }
        // Queue a discrete event with ack and verify it completes promptly without timer sleeps.
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        let started = std::time::Instant::now();
        cmd_tx
            .try_send(EisCmd::Event {
                event: InputEvent::new(4, 0, InputKind::KeyDown, u16::from(KEY_A), 1, 0),
                ack: Some(ack_tx),
                cancel_state: None,
            })
            .unwrap();
        let ack_res = tokio::task::spawn_blocking(move || {
            ack_rx.recv_timeout(std::time::Duration::from_millis(50))
        })
        .await
        .unwrap()
        .expect("discrete event ack arrived promptly");
        assert!(ack_res.is_ok());
        assert!(
            started.elapsed() < std::time::Duration::from_millis(50),
            "command delivery took too long: {:?}",
            started.elapsed()
        );

        // Drop sender -> loop must shut down cleanly and run on_shutdown once.
        drop(cmd_tx);
        let loop_res = tokio::time::timeout(std::time::Duration::from_millis(50), task)
            .await
            .expect("select loop exited promptly on channel drop")
            .unwrap();
        assert!(loop_res.is_ok());
        assert_eq!(shutdown_count.load(Ordering::Relaxed), 1);
        assert_eq!(
            *received.lock().unwrap(),
            vec![InputKind::MouseAbs, InputKind::KeyDown]
        );
        // The 4 MouseAbs events coalesced to 1 before KeyDown and flushed once -> total 1 flush.
        assert_eq!(flush_count.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn eis_select_loop_exits_cleanly_on_shutdown_and_stream_end() {
        let (cmd_tx, mut cmd_rx) = eis_cmd_channel(4);
        let (ev_tx, ev_rx) = tokio::sync::mpsc::channel::<Result<(), PlatformError>>(4);
        let mut ei_stream = Box::pin(futures_util::stream::unfold(ev_rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        }));

        let shut = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut handler = TestEisHandler {
            ei_events: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            received: Arc::new(std::sync::Mutex::new(Vec::new())),
            flush_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            shutdown_count: Arc::clone(&shut),
            fail_flush: false,
        };
        let task = tokio::spawn(async move {
            run_eis_select_loop(&mut ei_stream, &mut cmd_rx, &mut handler).await
        });

        drop(ev_tx);
        let res = tokio::time::timeout(std::time::Duration::from_millis(50), task)
            .await
            .expect("select loop exited promptly on EIS stream EOF")
            .unwrap();
        assert!(res.is_ok());
        assert_eq!(shut.load(Ordering::Relaxed), 1);
        drop(cmd_tx);
    }

    #[tokio::test]
    async fn eis_select_loop_is_fair_when_both_sources_are_continuously_ready() {
        let (mut cmd_tx, mut cmd_rx) = eis_cmd_channel(EIS_CMD_QUEUE_CAPACITY);
        let mut ei_stream = futures_util::stream::repeat_with(|| Ok(()));

        let ei_events = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let received = Arc::new(std::sync::Mutex::new(Vec::<InputKind>::new()));
        let flush_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let shutdown_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        // Pre-fill > 32 motion events followed by Shutdown so both branches are ready on every poll.
        for seq in 0..80u32 {
            cmd_tx
                .try_send(EisCmd::Event {
                    event: InputEvent::new(
                        u64::from(seq),
                        0,
                        InputKind::MouseAbs,
                        0,
                        seq as i32,
                        seq as i32,
                    ),
                    ack: None,
                    cancel_state: None,
                })
                .unwrap();
        }
        cmd_tx.try_send(EisCmd::Shutdown).unwrap();

        let mut handler = TestEisHandler {
            ei_events: Arc::clone(&ei_events),
            received: Arc::clone(&received),
            flush_count: Arc::clone(&flush_count),
            shutdown_count: Arc::clone(&shutdown_count),
            fail_flush: false,
        };

        let res = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            run_eis_select_loop(&mut ei_stream, &mut cmd_rx, &mut handler),
        )
        .await
        .expect("fair select loop must not starve commands or shutdown");
        assert!(res.is_ok());
        // 64 MouseAbs in batch 1 collapse to 1; 16 MouseAbs + Shutdown in batch 2 collapse to 1.
        assert_eq!(received.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn eis_select_loop_propagates_batch_and_discrete_flush_failures_as_terminal() {
        // Batch flush failure exits loop with Err and runs on_shutdown.
        let (mut cmd_tx, mut cmd_rx) = eis_cmd_channel(8);
        let mut ei_stream = futures_util::stream::pending::<Result<(), PlatformError>>();
        let shut = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut handler = TestEisHandler {
            ei_events: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            received: Arc::new(std::sync::Mutex::new(Vec::new())),
            flush_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            shutdown_count: Arc::clone(&shut),
            fail_flush: true,
        };
        cmd_tx
            .try_send(EisCmd::Event {
                event: InputEvent::new(1, 0, InputKind::MouseAbs, 0, 1, 2),
                ack: None,
                cancel_state: None,
            })
            .unwrap();
        let res = run_eis_select_loop(&mut ei_stream, &mut cmd_rx, &mut handler).await;
        assert!(res.is_err());
        assert_eq!(shut.load(Ordering::Relaxed), 1);

        // Discrete flush failure fails ack and exits loop terminally without calling flush_batch again.
        let (mut cmd_tx, mut cmd_rx) = eis_cmd_channel(8);
        let mut ei_stream = futures_util::stream::pending::<Result<(), PlatformError>>();
        let shut = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let flushes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut handler = TestEisHandler {
            ei_events: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            received: Arc::new(std::sync::Mutex::new(Vec::new())),
            flush_count: Arc::clone(&flushes),
            shutdown_count: Arc::clone(&shut),
            fail_flush: true,
        };
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        cmd_tx
            .try_send(EisCmd::Event {
                event: InputEvent::new(2, 0, InputKind::KeyDown, u16::from(KEY_A), 1, 0),
                ack: Some(ack_tx),
                cancel_state: None,
            })
            .unwrap();
        let res = run_eis_select_loop(&mut ei_stream, &mut cmd_rx, &mut handler).await;
        assert!(res.is_err());
        assert!(ack_rx.recv().unwrap().is_err());
        assert_eq!(shut.load(Ordering::Relaxed), 1);
        assert_eq!(flushes.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn eis_flush_retry_handles_would_block_interrupted_and_terminal_errors() {
        // Recovers after WouldBlock + Interrupted once socket becomes writable.
        let mut calls = 0u32;
        let mut waits = 0u32;
        let ok = flush_eis_with_retry(
            || {
                calls += 1;
                match calls {
                    1 => Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
                    2 => Err(std::io::Error::from(std::io::ErrorKind::Interrupted)),
                    _ => Ok(()),
                }
            },
            |_| {
                waits += 1;
                Ok(true)
            },
            std::time::Duration::from_millis(50),
        );
        assert!(ok.is_ok());
        assert_eq!(calls, 3);
        assert_eq!(waits, 1);

        // Fails cleanly when socket stays unwritable past budget.
        let unwritable = flush_eis_with_retry(
            || Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
            |_| Ok(false),
            std::time::Duration::from_millis(20),
        );
        assert!(matches!(
            unwritable,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
        ));

        // Fails immediately on BrokenPipe without waiting.
        let mut pipe_waits = 0u32;
        let broken = flush_eis_with_retry(
            || Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)),
            |_| {
                pipe_waits += 1;
                Ok(true)
            },
            std::time::Duration::from_millis(50),
        );
        assert!(matches!(
            broken,
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe
        ));
        assert_eq!(pipe_waits, 0);
    }

    #[test]
    fn eis_discrete_cancel_state_transitions_are_atomic_and_mutually_exclusive() {
        let state = AtomicU8::new(EIS_CMD_QUEUED);
        assert!(try_claim_discrete(&state));
        assert!(!try_claim_discrete(&state));
        assert_eq!(
            try_cancel_discrete(&state),
            DiscreteCancelOutcome::AlreadyClaimed
        );

        let state2 = AtomicU8::new(EIS_CMD_QUEUED);
        assert_eq!(
            try_cancel_discrete(&state2),
            DiscreteCancelOutcome::CancelledBeforeClaim
        );
        assert!(!try_claim_discrete(&state2));
        assert_eq!(
            try_cancel_discrete(&state2),
            DiscreteCancelOutcome::AlreadyCancelled
        );
    }

    #[test]
    fn gesture_events_are_non_discrete_and_route_safely_when_uhid_disabled() {
        assert!(!is_discrete_eis_event(InputKind::GesturePinch));
        assert!(!is_discrete_eis_event(InputKind::GestureSwipe));

        let mut sink = super::super::uhid::LinuxUhidScrollSink::disabled();
        let pinch = InputEvent::gesture_pinch(1, 100, ScrollPhase::Began, 32_768, 0);
        let (phase, _) = ScrollPhase::unpack(pinch.code);
        assert!(!sink.try_handle_pinch(phase, pinch.val_a));

        let swipe = InputEvent::gesture_swipe(2, 200, ScrollPhase::Changed, 3, 25, -10);
        let (phase, fingers) = plugged_in_protocol::unpack_gesture_code(swipe.code);
        assert!(!sink.try_handle_swipe(phase, fingers, swipe.val_a, swipe.val_b));
        sink.release_all();
    }

    #[test]
    fn eis_release_all_forwards_release_all_even_without_held_keys_and_preserves_dirty() {
        let (cmd_tx, mut cmd_rx) = eis_cmd_channel(16);
        let seen = Arc::new(std::sync::Mutex::new(Vec::<InputKind>::new()));
        let seen_worker = Arc::clone(&seen);
        let fail_key_up = Arc::new(AtomicBool::new(false));
        let fail_key_up_worker = Arc::clone(&fail_key_up);
        let fail_release_all = Arc::new(AtomicBool::new(false));
        let fail_release_all_worker = Arc::clone(&fail_release_all);

        let worker = thread::spawn(move || {
            while let Some(cmd) = cmd_rx.blocking_recv() {
                match cmd {
                    EisCmd::Shutdown => break,
                    EisCmd::Event { event, ack, .. } => {
                        seen_worker.lock().unwrap().push(event.kind);
                        let res = match event.kind {
                            InputKind::KeyUp if fail_key_up_worker.load(Ordering::Acquire) => {
                                Err(PlatformError::Unavailable("simulated KeyUp failure".into()))
                            }
                            InputKind::ReleaseAll
                                if fail_release_all_worker.load(Ordering::Acquire) =>
                            {
                                Err(PlatformError::Unavailable(
                                    "simulated ReleaseAll failure".into(),
                                ))
                            }
                            _ => Ok(()),
                        };
                        if let Some(reply) = ack {
                            let _ = reply.send(res);
                        }
                    }
                    EisCmd::InjectTextSteps { ack, .. } => {
                        let _ = ack.send(Ok(()));
                    }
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
            abandoned: Arc::new(AtomicBool::new(false)),
        };
        let mut key_state = ReceiverKeyState::new();

        // 1. Zero held keys/buttons: ReleaseAll is still sent to the worker to lift UHID contacts.
        assert!(injector.release_all(&mut key_state).is_ok());
        assert_eq!(*seen.lock().unwrap(), vec![InputKind::ReleaseAll]);

        // 2. Failing KeyUp keeps key dirty & returns first_error, while ReleaseAll still fires.
        seen.lock().unwrap().clear();
        fail_key_up.store(true, Ordering::Release);
        key_state.on_key_down(KEY_A, 100);
        let err = injector
            .release_all(&mut key_state)
            .expect_err("KeyUp error must be returned");
        assert!(err.to_string().contains("simulated KeyUp failure"));
        assert!(key_state.pressed_keys().contains(KEY_A));
        assert!(key_state.dirty_release_keys().contains(KEY_A));
        assert_eq!(
            *seen.lock().unwrap(),
            vec![InputKind::KeyUp, InputKind::ReleaseAll]
        );

        // 3. With no held keys, ReleaseAll error propagates cleanly.
        fail_key_up.store(false, Ordering::Release);
        fail_release_all.store(true, Ordering::Release);
        let mut empty = ReceiverKeyState::new();
        let err = injector
            .release_all(&mut empty)
            .expect_err("ReleaseAll error must propagate when no key error occurred");
        assert!(err.to_string().contains("simulated ReleaseAll failure"));
    }

    #[tokio::test]
    async fn eis_select_loop_fires_idle_tick_when_gesture_timeout_expires() {
        struct IdleTickHandler {
            deadline: Option<std::time::Instant>,
            ticks: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl EisLoopHandler<()> for IdleTickHandler {
            fn on_ei_event(&mut self, (): ()) -> EisLoopAction {
                EisLoopAction::Continue
            }
            fn on_cmd(&mut self, _cmd: EisCmd, _needs_flush: &mut bool) -> EisLoopAction {
                EisLoopAction::Exit
            }
            fn flush_batch(&mut self) -> Result<(), PlatformError> {
                Ok(())
            }
            fn on_shutdown(&mut self) {}
            fn idle_timeout(&self) -> Option<std::time::Duration> {
                let d = self.deadline?;
                Some(d.saturating_duration_since(std::time::Instant::now()))
            }
            fn on_idle_tick(&mut self) {
                self.ticks.fetch_add(1, Ordering::Relaxed);
                self.deadline = None;
            }
        }

        let (cmd_tx, mut cmd_rx) = eis_cmd_channel(4);
        let mut ei_stream = futures_util::stream::pending::<Result<(), PlatformError>>();
        let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut handler = IdleTickHandler {
            deadline: Some(std::time::Instant::now() + std::time::Duration::from_millis(20)),
            ticks: Arc::clone(&ticks),
        };
        let task = tokio::spawn(async move {
            run_eis_select_loop(&mut ei_stream, &mut cmd_rx, &mut handler).await
        });

        // No events or commands sent: idle tick must still fire promptly.
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        assert_eq!(ticks.load(Ordering::Relaxed), 1);

        drop(cmd_tx);
        let res = tokio::time::timeout(std::time::Duration::from_millis(50), task)
            .await
            .expect("select loop exited cleanly")
            .unwrap();
        assert!(res.is_ok());
    }

    fn coalesce_batch(cmds: Vec<EisCmd>) -> Vec<EisCmd> {
        let mut coalescer = MouseAbsCoalescer::default();
        let mut held = HeldMouseButtons::default();
        let mut out = Vec::with_capacity(cmds.len());
        for cmd in cmds {
            let (pending, ready) = coalescer.push(cmd, held.any());
            for item in pending.into_iter().chain(ready) {
                if let EisCmd::Event { event, .. } = &item {
                    match event.kind {
                        InputKind::MouseButton => held.apply(event.code, event.val_a != 0),
                        InputKind::ReleaseAll => held.clear(),
                        _ => {}
                    }
                }
                out.push(item);
            }
        }
        out.extend(coalescer.flush());
        out
    }

    fn mouse_abs_cmd(seq: u64, x: i32, y: i32) -> EisCmd {
        EisCmd::Event {
            event: InputEvent::new(seq, 0, InputKind::MouseAbs, 0, x, y),
            ack: None,
            cancel_state: None,
        }
    }

    fn event_cmd(seq: u64, kind: InputKind, code: u16, a: i32, b: i32) -> EisCmd {
        EisCmd::Event {
            event: InputEvent::new(seq, 0, kind, code, a, b),
            ack: None,
            cancel_state: None,
        }
    }

    type CmdSummary = (&'static str, u64, i32, i32);

    fn summarize_cmds(cmds: &[EisCmd]) -> Vec<CmdSummary> {
        cmds.iter()
            .map(|c| match c {
                EisCmd::Event { event, .. } => {
                    let label = match event.kind {
                        InputKind::MouseAbs => "MouseAbs",
                        InputKind::MouseAccum => "MouseAccum",
                        InputKind::MouseButton => "MouseButton",
                        InputKind::KeyDown => "KeyDown",
                        InputKind::KeyUp => "KeyUp",
                        InputKind::ScrollContinuous => "ScrollContinuous",
                        InputKind::ScrollDiscrete => "ScrollDiscrete",
                        InputKind::GesturePinch => "GesturePinch",
                        InputKind::ReleaseAll => "ReleaseAll",
                        _ => "Other",
                    };
                    (label, event.seq, event.val_a, event.val_b)
                }
                EisCmd::InjectTextSteps { steps, .. } => {
                    ("InjectTextSteps", 0, steps.len() as i32, 0)
                }
                EisCmd::WarpNorm(x, y) => {
                    ("WarpNorm", 0, (*x * 1000.0) as i32, (*y * 1000.0) as i32)
                }
                EisCmd::ResetAcc => ("ResetAcc", 0, 0, 0),
                EisCmd::Shutdown => ("Shutdown", 0, 0, 0),
            })
            .collect()
    }

    #[test]
    fn mouse_abs_coalescer_handles_empty_single_and_64_burst() {
        assert!(coalesce_batch(Vec::new()).is_empty());

        let single = coalesce_batch(vec![mouse_abs_cmd(7, 123, 456)]);
        assert_eq!(summarize_cmds(&single), vec![("MouseAbs", 7, 123, 456)]);

        let burst: Vec<EisCmd> = (0..EIS_MAX_BATCH_DRAIN as u64)
            .map(|seq| mouse_abs_cmd(seq, seq as i32 * 10, seq as i32 * 20))
            .collect();
        let collapsed = coalesce_batch(burst);
        assert_eq!(
            summarize_cmds(&collapsed),
            vec![("MouseAbs", 63, 630, 1260)]
        );
    }

    #[test]
    fn mouse_abs_coalescer_preserves_order_click_coords_drag_and_reordered_seq() {
        let cmds = vec![
            mouse_abs_cmd(1, 100, 100),
            mouse_abs_cmd(2, 200, 200),
            event_cmd(3, InputKind::MouseButton, 0, 1, 0),
            // Drag trajectory while button 0 is held: away and back must NOT collapse.
            mouse_abs_cmd(4, 250, 250),
            mouse_abs_cmd(5, 200, 200),
            event_cmd(6, InputKind::MouseButton, 0, 0, 0),
            // Post-release hover moves coalesce again.
            mouse_abs_cmd(7, 300, 300),
            mouse_abs_cmd(8, 310, 310),
            event_cmd(9, InputKind::KeyDown, u16::from(KEY_A), 1, 0),
            mouse_abs_cmd(10, 320, 320),
            event_cmd(11, InputKind::ScrollDiscrete, 0, 0, 120),
            mouse_abs_cmd(12, 400, 400),
            mouse_abs_cmd(13, 450, 450),
            EisCmd::WarpNorm(0.5, 0.25),
            mouse_abs_cmd(14, 500, 500),
            mouse_abs_cmd(15, 600, 600),
            event_cmd(16, InputKind::ReleaseAll, 0, 0, 0),
            mouse_abs_cmd(17, 700, 700),
        ];
        assert_eq!(
            summarize_cmds(&coalesce_batch(cmds)),
            vec![
                ("MouseAbs", 2, 200, 200),
                ("MouseButton", 3, 1, 0),
                ("MouseAbs", 4, 250, 250),
                ("MouseAbs", 5, 200, 200),
                ("MouseButton", 6, 0, 0),
                ("MouseAbs", 8, 310, 310),
                ("KeyDown", 9, 1, 0),
                ("MouseAbs", 10, 320, 320),
                ("ScrollDiscrete", 11, 0, 120),
                ("MouseAbs", 13, 450, 450),
                ("WarpNorm", 0, 500, 250),
                ("MouseAbs", 15, 600, 600),
                ("ReleaseAll", 16, 0, 0),
                ("MouseAbs", 17, 700, 700),
            ]
        );

        // Reordered UDP burst (102, 101, ButtonDown) must keep newest position 102 before click.
        let reordered = vec![
            mouse_abs_cmd(102, 800, 900),
            mouse_abs_cmd(101, 100, 200),
            event_cmd(103, InputKind::MouseButton, 0, 1, 0),
        ];
        assert_eq!(
            summarize_cmds(&coalesce_batch(reordered)),
            vec![("MouseAbs", 102, 800, 900), ("MouseButton", 103, 1, 0),]
        );
    }

    #[test]
    fn mouse_abs_coalescer_never_drops_ack_or_cancel_bearing_mouse_abs() {
        let (ack_tx, _ack_rx) = mpsc::sync_channel(1);
        let cancel = Arc::new(AtomicU8::new(EIS_CMD_QUEUED));
        let cmds = vec![
            mouse_abs_cmd(1, 10, 10),
            EisCmd::Event {
                event: InputEvent::new(2, 0, InputKind::MouseAbs, 0, 20, 20),
                ack: Some(ack_tx),
                cancel_state: None,
            },
            EisCmd::Event {
                event: InputEvent::new(3, 0, InputKind::MouseAbs, 0, 30, 30),
                ack: None,
                cancel_state: Some(cancel),
            },
            mouse_abs_cmd(4, 40, 40),
            mouse_abs_cmd(5, 50, 50),
        ];
        assert_eq!(
            summarize_cmds(&coalesce_batch(cmds)),
            vec![
                ("MouseAbs", 1, 10, 10),
                ("MouseAbs", 2, 20, 20),
                ("MouseAbs", 3, 30, 30),
                ("MouseAbs", 5, 50, 50),
            ]
        );
    }

    #[tokio::test]
    async fn eis_select_loop_coalesces_mouse_abs_around_click_and_trailing_burst() {
        #[derive(Default)]
        struct SeqHandler {
            dispatched: Arc<std::sync::Mutex<Vec<CmdSummary>>>,
            flushes: Arc<std::sync::atomic::AtomicUsize>,
            held: HeldMouseButtons,
        }

        impl EisLoopHandler<()> for SeqHandler {
            fn on_ei_event(&mut self, (): ()) -> EisLoopAction {
                EisLoopAction::Continue
            }
            fn on_cmd(&mut self, cmd: EisCmd, needs_flush: &mut bool) -> EisLoopAction {
                let entry = summarize_cmds(std::slice::from_ref(&cmd))[0];
                if let EisCmd::Event { event, .. } = &cmd {
                    match event.kind {
                        InputKind::MouseButton => self.held.apply(event.code, event.val_a != 0),
                        InputKind::ReleaseAll => self.held.clear(),
                        _ => {}
                    }
                }
                self.dispatched.lock().unwrap().push(entry);
                *needs_flush = true;
                if matches!(cmd, EisCmd::Shutdown) {
                    EisLoopAction::Exit
                } else {
                    EisLoopAction::Continue
                }
            }
            fn flush_batch(&mut self) -> Result<(), PlatformError> {
                self.flushes.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            fn on_shutdown(&mut self) {}
            fn has_held_mouse_button(&self) -> bool {
                self.held.any()
            }
        }

        let (mut cmd_tx, mut cmd_rx) = eis_cmd_channel(16);
        let mut ei_stream = futures_util::stream::pending::<Result<(), PlatformError>>();
        let dispatched = Arc::new(std::sync::Mutex::new(Vec::new()));
        let flushes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut handler = SeqHandler {
            dispatched: Arc::clone(&dispatched),
            flushes: Arc::clone(&flushes),
            held: HeldMouseButtons::default(),
        };

        cmd_tx.try_send(mouse_abs_cmd(1, 100, 100)).unwrap();
        cmd_tx.try_send(mouse_abs_cmd(2, 200, 200)).unwrap();
        cmd_tx
            .try_send(event_cmd(3, InputKind::MouseButton, 0, 1, 0))
            .unwrap();
        // Drag while held is preserved; release then resumes coalescing for trailing hover burst.
        cmd_tx.try_send(mouse_abs_cmd(4, 210, 210)).unwrap();
        cmd_tx
            .try_send(event_cmd(5, InputKind::MouseButton, 0, 0, 0))
            .unwrap();
        cmd_tx.try_send(mouse_abs_cmd(6, 260, 260)).unwrap();
        cmd_tx.try_send(mouse_abs_cmd(7, 300, 300)).unwrap();
        drop(cmd_tx);

        let res = run_eis_select_loop(&mut ei_stream, &mut cmd_rx, &mut handler).await;
        assert!(res.is_ok());
        assert_eq!(
            *dispatched.lock().unwrap(),
            vec![
                ("MouseAbs", 2, 200, 200),
                ("MouseButton", 3, 1, 0),
                ("MouseAbs", 4, 210, 210),
                ("MouseButton", 5, 0, 0),
                ("MouseAbs", 7, 300, 300),
            ]
        );
        // Trailing MouseAbs(300, 300) was flushed even though channel closed during drain.
        assert_eq!(flushes.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn held_mouse_buttons_tracks_all_16_buttons_without_overflow() {
        // Press 9 buttons (0..9), release the first 8 (0..8): button 8 must remain held so
        // drag moves are still NOT coalesced; releasing button 8 restores hover coalescing.
        let mut cmds = Vec::new();
        let mut seq = 1u64;
        for btn in 0..9u16 {
            cmds.push(event_cmd(seq, InputKind::MouseButton, btn, 1, 0));
            seq += 1;
        }
        for btn in 0..8u16 {
            cmds.push(event_cmd(seq, InputKind::MouseButton, btn, 0, 0));
            seq += 1;
        }
        // Drag while button 8 (9th button) is still held: must preserve both points.
        cmds.push(mouse_abs_cmd(seq, 100, 100));
        let drag1_seq = seq;
        seq += 1;
        cmds.push(mouse_abs_cmd(seq, 200, 200));
        let drag2_seq = seq;
        seq += 1;
        // Release button 8 -> hover coalescing resumes.
        cmds.push(event_cmd(seq, InputKind::MouseButton, 8, 0, 0));
        seq += 1;
        cmds.push(mouse_abs_cmd(seq, 300, 300));
        seq += 1;
        cmds.push(mouse_abs_cmd(seq, 400, 400));
        let hover_seq = seq;

        let out = summarize_cmds(&coalesce_batch(cmds));
        let abs_only: Vec<CmdSummary> = out
            .into_iter()
            .filter(|(label, _, _, _)| *label == "MouseAbs")
            .collect();
        assert_eq!(
            abs_only,
            vec![
                ("MouseAbs", drag1_seq, 100, 100),
                ("MouseAbs", drag2_seq, 200, 200),
                ("MouseAbs", hover_seq, 400, 400),
            ]
        );
    }

    #[tokio::test]
    async fn eis_select_loop_tracks_only_successful_button_transitions_for_coalescing() {
        struct OutcomeHandler {
            dispatched: Arc<std::sync::Mutex<Vec<CmdSummary>>>,
            held: HeldMouseButtons,
            fail_next_release: bool,
        }

        impl EisLoopHandler<()> for OutcomeHandler {
            fn on_ei_event(&mut self, (): ()) -> EisLoopAction {
                EisLoopAction::Continue
            }
            fn on_cmd(&mut self, cmd: EisCmd, needs_flush: &mut bool) -> EisLoopAction {
                if let EisCmd::Event {
                    event,
                    cancel_state,
                    ..
                } = &cmd
                {
                    let claimed = cancel_state.as_ref().is_none_or(|s| try_claim_discrete(s));
                    if !claimed {
                        return EisLoopAction::Continue;
                    }
                    if event.kind == InputKind::MouseButton {
                        if event.val_a == 0 && self.fail_next_release {
                            self.fail_next_release = false;
                            return EisLoopAction::Continue;
                        }
                        self.held.apply(event.code, event.val_a != 0);
                    }
                }
                let entry = summarize_cmds(std::slice::from_ref(&cmd))[0];
                self.dispatched.lock().unwrap().push(entry);
                *needs_flush = true;
                EisLoopAction::Continue
            }
            fn flush_batch(&mut self) -> Result<(), PlatformError> {
                Ok(())
            }
            fn on_shutdown(&mut self) {}
            fn has_held_mouse_button(&self) -> bool {
                self.held.any()
            }
        }

        let (mut cmd_tx, mut cmd_rx) = eis_cmd_channel(32);
        let mut ei_stream = futures_util::stream::pending::<Result<(), PlatformError>>();
        let dispatched = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut handler = OutcomeHandler {
            dispatched: Arc::clone(&dispatched),
            held: HeldMouseButtons::default(),
            fail_next_release: true,
        };

        // 1) Cancelled press must NOT set held state -> following hover burst still coalesces.
        let cancelled = Arc::new(AtomicU8::new(EIS_CMD_CANCELLED));
        cmd_tx
            .try_send(EisCmd::Event {
                event: InputEvent::new(1, 0, InputKind::MouseButton, 0, 1, 0),
                ack: None,
                cancel_state: Some(cancelled),
            })
            .unwrap();
        cmd_tx.try_send(mouse_abs_cmd(2, 10, 10)).unwrap();
        cmd_tx.try_send(mouse_abs_cmd(3, 20, 20)).unwrap();

        // 2) Successful press, then FAILED release + successful ReleaseAll (UHID-only, sends no
        //    EIS button releases) -> button stays held -> drag still NOT coalesced.
        cmd_tx
            .try_send(event_cmd(4, InputKind::MouseButton, 0, 1, 0))
            .unwrap();
        cmd_tx
            .try_send(event_cmd(5, InputKind::MouseButton, 0, 0, 0))
            .unwrap();
        cmd_tx
            .try_send(event_cmd(6, InputKind::ReleaseAll, 0, 0, 0))
            .unwrap();
        cmd_tx.try_send(mouse_abs_cmd(7, 30, 30)).unwrap();
        cmd_tx.try_send(mouse_abs_cmd(8, 40, 40)).unwrap();

        // 3) Successful release -> hover coalescing resumes.
        cmd_tx
            .try_send(event_cmd(9, InputKind::MouseButton, 0, 0, 0))
            .unwrap();
        cmd_tx.try_send(mouse_abs_cmd(10, 50, 50)).unwrap();
        cmd_tx.try_send(mouse_abs_cmd(11, 60, 60)).unwrap();
        drop(cmd_tx);

        run_eis_select_loop(&mut ei_stream, &mut cmd_rx, &mut handler)
            .await
            .unwrap();
        assert_eq!(
            *dispatched.lock().unwrap(),
            vec![
                ("MouseAbs", 3, 20, 20),
                ("MouseButton", 4, 1, 0),
                ("ReleaseAll", 6, 0, 0),
                ("MouseAbs", 7, 30, 30),
                ("MouseAbs", 8, 40, 40),
                ("MouseButton", 9, 0, 0),
                ("MouseAbs", 11, 60, 60),
            ]
        );
    }

    #[test]
    fn eis_inject_text_uses_single_command_slot_and_propagates_ack_and_failure() {
        let (cmd_tx, mut cmd_rx) = eis_cmd_channel(1);
        let received_batches = Arc::new(std::sync::Mutex::new(Vec::<Vec<LinuxKeyStep>>::new()));
        let received_clone = Arc::clone(&received_batches);
        let fail_next = Arc::new(AtomicBool::new(false));
        let fail_clone = Arc::clone(&fail_next);

        let worker = thread::spawn(move || {
            while let Some(cmd) = cmd_rx.blocking_recv() {
                match cmd {
                    EisCmd::Shutdown => break,
                    EisCmd::InjectTextSteps { steps, ack, state } => {
                        if !try_claim_discrete(&state) {
                            let _ = ack.send(Err(PlatformError::Unavailable(
                                "EIS text commit cancelled before execution".into(),
                            )));
                            continue;
                        }
                        received_clone.lock().unwrap().push(steps);
                        let res = if fail_clone.swap(false, Ordering::AcqRel) {
                            Err(PlatformError::Unavailable(
                                "simulated EIS text commit failure".into(),
                            ))
                        } else {
                            Ok(())
                        };
                        let _ = ack.send(res);
                    }
                    _ => {}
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
            abandoned: Arc::new(AtomicBool::new(false)),
        };

        assert!(injector.supports_text_commit());
        // Empty / control-only text commits cleanly without queuing anything.
        assert!(injector.inject_text("\0").unwrap());
        assert!(received_batches.lock().unwrap().is_empty());

        // Multi-codepoint Unicode text travels in a single queue slot (capacity = 1).
        assert!(injector.inject_text("Micheál").unwrap());
        assert_eq!(received_batches.lock().unwrap().len(), 1);
        assert_eq!(
            received_batches.lock().unwrap()[0],
            plan_linux_text_steps("Micheál")
        );

        // Flush failure propagates as Err.
        fail_next.store(true, Ordering::Release);
        let err = injector
            .inject_text("ok")
            .expect_err("EIS text commit failure must propagate");
        assert!(
            err.to_string()
                .contains("simulated EIS text commit failure")
        );

        // Closing the worker reports supports_text_commit() == false.
        if let Some(mut tx) = injector.tx.take() {
            tx.close_with_shutdown();
        }
        if let Some(h) = injector.handle.take() {
            h.join().unwrap();
        }
        assert!(!injector.supports_text_commit());
    }

    #[test]
    fn eis_inject_text_timeout_cancels_before_execution_with_zero_steps() {
        let (cmd_tx, mut cmd_rx) = eis_cmd_channel(2);
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let executed_keys = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let executed_clone = Arc::clone(&executed_keys);
        let saw_cancelled = Arc::new(AtomicBool::new(false));
        let saw_cancelled_clone = Arc::clone(&saw_cancelled);

        let worker = thread::spawn(move || {
            // Stall longer than EIS_TEXT_COMMIT_ACK_TIMEOUT while command remains queued.
            let _ = release_rx.recv();
            while let Some(cmd) = cmd_rx.blocking_recv() {
                match cmd {
                    EisCmd::Shutdown => break,
                    EisCmd::InjectTextSteps { steps, ack, state } => {
                        if !try_claim_discrete(&state) {
                            saw_cancelled_clone.store(true, Ordering::Release);
                            let _ = ack.send(Err(PlatformError::Unavailable(
                                "cancelled before execution".into(),
                            )));
                            continue;
                        }
                        executed_clone.fetch_add(steps.len(), Ordering::AcqRel);
                        let _ = ack.send(Ok(()));
                    }
                    _ => {}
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
            abandoned: Arc::new(AtomicBool::new(false)),
        };

        let err = injector
            .inject_text("never type this")
            .expect_err("stalled EIS text commit must time out");
        assert!(err.to_string().contains("cancelled before execution"));
        assert!(injector.supports_text_commit());

        let _ = release_tx.send(());
        drop(injector);
        assert!(saw_cancelled.load(Ordering::Acquire));
        assert_eq!(executed_keys.load(Ordering::Acquire), 0);
    }

    #[test]
    fn mutter_parser_single_monitor_1080p() {
        let sample = "(uint32 1, [(('HDMI-1', 'DEL', 'DELL U2415', '123'), [('1920x1080@60.000', 1920, 1080, 60.0, 1.0, [1.0, 2.0], {'is-current': <true>, 'is-preferred': <true>}), ('1280x720@60.000', 1280, 720, 60.0, 1.0, [1.0], @a{sv} {})], {'is-builtin': <false>})], [(0, 0, 1.0, uint32 0, true, [('HDMI-1', 'DEL', 'DELL U2415', '123')], @a{sv} {})], {'layout-mode': <uint32 1>})";
        let monitors = parse_mutter_state_monitors(sample).expect("single monitor parses");
        assert_eq!(monitors.len(), 1);
        assert_eq!(monitors[0].connector, "HDMI-1");
        assert_eq!(monitors[0].logical_w, 1920);
        assert_eq!(monitors[0].logical_h, 1080);
        assert_eq!(monitors[0].scale_milli, 1000);
        assert!(monitors[0].is_primary);
        assert_ne!(monitors[0].display_id, 0);

        let rects = parse_mutter_logical_monitors(sample).expect("rects");
        assert_eq!(
            rects,
            vec![DisplayRect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
                scale_milli: 1000,
            }]
        );

        let geom = select_captured_mutter_monitor(&monitors, None).expect("single geometry");
        assert_eq!(
            geom,
            CapturedDisplayGeometry {
                display_id: fnv1a_32_nonzero(b"HDMI-1"),
                logical_w: 1920,
                logical_h: 1080,
                scale_milli: 1000,
            }
        );
    }

    #[test]
    fn mutter_parser_dual_hidpi_and_rotated_matches_by_captured_size() {
        let sample = "(uint32 3, [(('DP-1', 'LG', 'LG HDR 4K', 'A1'), [('3840x2160@60.000', 3840, 2160, 60.0, 2.0, [1.0, 2.0], {'is-current': <true>})], {}), (('HDMI-1', 'DEL', 'DELL P2419H', 'B2'), [('1920x1080@60.000', 1920, 1080, 60.0, 1.0, [1.0], {'is-current': <true>})], {})], [(0, 0, 2.0, uint32 0, true, [('DP-1', 'LG', 'LG HDR 4K', 'A1')], @a{sv} {}), (1920, 0, 1.0, uint32 1, false, [('HDMI-1', 'DEL', 'DELL P2419H', 'B2')], @a{sv} {})], @a{sv} {})";
        let monitors = parse_mutter_state_monitors(sample).expect("dual monitors parse");
        assert_eq!(monitors.len(), 2);

        let rects = mutter_monitors_to_display_rects(&monitors);
        assert_eq!(
            rects,
            vec![
                DisplayRect {
                    x: 0,
                    y: 0,
                    width: 1920,
                    height: 1080,
                    scale_milli: 2000,
                },
                DisplayRect {
                    x: 1920,
                    y: 0,
                    width: 1080,
                    height: 1920,
                    scale_milli: 1000,
                },
            ]
        );

        // Match DP-1 by physical size (3840x2160).
        let dp1 = select_captured_mutter_monitor(&monitors, Some((3840, 2160))).expect("dp1 match");
        assert_eq!(
            dp1,
            CapturedDisplayGeometry {
                display_id: fnv1a_32_nonzero(b"DP-1"),
                logical_w: 1920,
                logical_h: 1080,
                scale_milli: 2000,
            }
        );

        // Match rotated HDMI-1 by rotated logical/physical size (1080x1920).
        let hdmi1 =
            select_captured_mutter_monitor(&monitors, Some((1080, 1920))).expect("hdmi1 match");
        assert_eq!(
            hdmi1,
            CapturedDisplayGeometry {
                display_id: fnv1a_32_nonzero(b"HDMI-1"),
                logical_w: 1080,
                logical_h: 1920,
                scale_milli: 1000,
            }
        );

        // Missing or unmatched captured size suppresses VGEO.
        assert_eq!(select_captured_mutter_monitor(&monitors, None), None);
        assert_eq!(
            select_captured_mutter_monitor(&monitors, Some((2560, 1440))),
            None
        );
    }

    #[test]
    fn mutter_parser_identical_dual_monitors_returns_none_when_ambiguous() {
        let sample = "(uint32 2, [(('DP-1', 'DEL', 'U2415', '1'), [('1920x1080@60.000', 1920, 1080, 60.0, 1.0, [1.0], {'is-current': <true>})], {}), (('DP-2', 'DEL', 'U2415', '2'), [('1920x1080@60.000', 1920, 1080, 60.0, 1.0, [1.0], {'is-current': <true>})], {})], [(0, 0, 1.0, uint32 0, true, [('DP-1', 'DEL', 'U2415', '1')], @a{sv} {}), (1920, 0, 1.0, uint32 0, false, [('DP-2', 'DEL', 'U2415', '2')], @a{sv} {})], @a{sv} {})";
        let monitors = parse_mutter_state_monitors(sample).expect("identical dual monitors parse");
        assert_eq!(monitors.len(), 2);
        assert_eq!(
            select_captured_mutter_monitor(&monitors, Some((1920, 1080))),
            None
        );
    }
}
