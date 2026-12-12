//! Native Linux Wayland compositor-addressed input injector via `xdg-desktop-portal`
//! (`org.freedesktop.portal.RemoteDesktop::ConnectToEIS`) and pure-Rust `libei` (`reis`),
//! plus GNOME Mutter logical display geometry discovery.
//!
//! Because `libei` `ei_pointer_absolute` injects directly into the compositor in logical
//! region coordinates, it bypasses `libinput` pointer acceleration completely—eliminating
//! cursor-vs-model divergence at every speed (300–6000 px/s).

use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::mpsc::{self, SyncSender};
use std::thread::{self, JoinHandle};

use ashpd::desktop::{CreateSessionOptions, PersistMode};
use ashpd::desktop::remote_desktop::{
    ConnectToEISOptions, DeviceType, RemoteDesktop, SelectDevicesOptions, StartOptions,
};
use futures_util::StreamExt;
use plugged_in_protocol::{
    DisplayRect, DisplayTopology, InputEvent, InputKind, MouseAccumulator,
};
use reis::ei;
use reis::event::{DeviceCapability, EiEvent};

use crate::keymap::{ModifierPolicy, hid_to_evdev};
use crate::now_monotonic_us;
use crate::traits::{InputInjector, PlatformError};

const REMOTE_DESKTOP_TOKEN_FILE: &str = "remote_desktop_token.txt";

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
    Event(InputEvent),
    WarpNorm(f64, f64),
    ResetAcc,
    Shutdown,
}

/// Compositor-native Wayland input injector using `RemoteDesktop.ConnectToEIS` (`reis`).
pub struct LinuxRemoteDesktopInjector {
    tx: SyncSender<EisCmd>,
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
            tx: cmd_tx,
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
        let _ = self.tx.try_send(EisCmd::Shutdown);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl InputInjector for LinuxRemoteDesktopInjector {
    fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError> {
        let _ = self.tx.try_send(EisCmd::Event(*event));
        Ok(())
    }

    fn warp_normalized(&mut self, norm_x: f64, norm_y: f64) -> Result<(), PlatformError> {
        let _ = self.tx.try_send(EisCmd::WarpNorm(norm_x, norm_y));
        Ok(())
    }

    fn reset_mouse_accumulator(&mut self) {
        let _ = self.tx.try_send(EisCmd::ResetAcc);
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
    let (
        conn,
        mut ei_stream,
        mut abs_dev,
        mut rel_dev,
        mut kbd_dev,
        mut btn_dev,
        mut scroll_dev,
        region_bounds,
        _portal_session,
    ) = match setup {
        Ok(v) => {
            let topo = DisplayTopology {
                generation: 1,
                displays: vec![DisplayRect {
                    x: v.7.0,
                    y: v.7.1,
                    width: v.7.2,
                    height: v.7.3,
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
    let mut mouse_acc = MouseAccumulator::new();
    let mut seq = 1u32;

    loop {
        // Pump any pending EIS protocol events non-blockingly first.
        while let Ok(Some(Ok(ev))) =
            tokio::time::timeout(std::time::Duration::from_micros(50), ei_stream.next()).await
        {
            match ev {
                EiEvent::DeviceAdded(added) => {
                    let dev = added.device;
                    if dev.has_capability(DeviceCapability::PointerAbsolute) {
                        abs_dev = Some(dev.clone());
                    }
                    if dev.has_capability(DeviceCapability::Pointer) {
                        rel_dev = Some(dev.clone());
                    }
                    if dev.has_capability(DeviceCapability::Keyboard) {
                        kbd_dev = Some(dev.clone());
                    }
                    if dev.has_capability(DeviceCapability::Button) {
                        btn_dev = Some(dev.clone());
                    }
                    if dev.has_capability(DeviceCapability::Scroll) {
                        scroll_dev = Some(dev);
                    }
                }
                EiEvent::DeviceResumed(resumed) => {
                    seq = seq.wrapping_add(1);
                    resumed.device.device().start_emulating(conn.serial(), seq);
                    let _ = conn.flush();
                }
                EiEvent::Disconnected(_) => return Ok(()),
                _ => {}
            }
        }

        // Drain incoming commands from the engine thread.
        let mut did_work = false;
        while let Ok(cmd) = cmd_rx.try_recv() {
            did_work = true;
            match cmd {
                EisCmd::Shutdown => return Ok(()),
                EisCmd::ResetAcc => mouse_acc.reset(),
                EisCmd::WarpNorm(nx, ny) => {
                    if let Some(ref dev) = abs_dev
                        && let Some(ptr_abs) = dev.interface::<ei::PointerAbsolute>()
                    {
                        let x = reg_x as f32 + (nx.clamp(0.0, 1.0) as f32) * (reg_w.saturating_sub(1) as f32);
                        let y = reg_y as f32 + (ny.clamp(0.0, 1.0) as f32) * (reg_h.saturating_sub(1) as f32);
                        ptr_abs.motion_absolute(x, y);
                        dev.device().frame(conn.serial(), now_monotonic_us());
                        let _ = conn.flush();
                    }
                }
                EisCmd::Event(ev) => match ev.kind {
                    InputKind::MouseAbs => {
                        if let Some(ref dev) = abs_dev
                            && let Some(ptr_abs) = dev.interface::<ei::PointerAbsolute>()
                        {
                            let nx = (ev.val_a as f32 / 65_535.0).clamp(0.0, 1.0);
                            let ny = (ev.val_b as f32 / 65_535.0).clamp(0.0, 1.0);
                            let x = reg_x as f32 + nx * (reg_w.saturating_sub(1) as f32);
                            let y = reg_y as f32 + ny * (reg_h.saturating_sub(1) as f32);
                            ptr_abs.motion_absolute(x, y);
                            dev.device().frame(conn.serial(), now_monotonic_us());
                            let _ = conn.flush();
                        }
                    }
                    InputKind::MouseAccum => {
                        if let Some((dx, dy)) = mouse_acc.apply_remote(ev.seq, ev.val_a, ev.val_b)
                            && let Some(ref dev) = rel_dev
                            && let Some(ptr) = dev.interface::<ei::Pointer>()
                        {
                            ptr.motion_relative(dx as f32, dy as f32);
                            dev.device().frame(conn.serial(), now_monotonic_us());
                            let _ = conn.flush();
                        }
                    }
                    InputKind::MouseButton => {
                        if let Some(ref dev) = btn_dev
                            && let Some(btn) = dev.interface::<ei::Button>()
                        {
                            let evdev_btn = 0x110u32 + (ev.code as u32);
                            let state = if ev.val_a != 0 {
                                ei::button::ButtonState::Press
                            } else {
                                ei::button::ButtonState::Released
                            };
                            btn.button(evdev_btn, state);
                            dev.device().frame(conn.serial(), now_monotonic_us());
                            let _ = conn.flush();
                        }
                    }
                    InputKind::KeyDown | InputKind::KeyUp => {
                        let mapped = policy.map_hid(ev.code as u8);
                        if let Some(evdev) = hid_to_evdev(mapped)
                            && let Some(ref dev) = kbd_dev
                            && let Some(kbd) = dev.interface::<ei::Keyboard>()
                        {
                            let state = if ev.kind == InputKind::KeyDown {
                                ei::keyboard::KeyState::Press
                            } else {
                                ei::keyboard::KeyState::Released
                            };
                            kbd.key(evdev as u32, state);
                            dev.device().frame(conn.serial(), now_monotonic_us());
                            let _ = conn.flush();
                        }
                    }
                    InputKind::ScrollContinuous => {
                        if let Some(ref dev) = scroll_dev
                            && let Some(scr) = dev.interface::<ei::Scroll>()
                        {
                            scr.scroll(ev.val_a as f32 / 256.0, -(ev.val_b as f32) / 256.0);
                            dev.device().frame(conn.serial(), now_monotonic_us());
                            let _ = conn.flush();
                        }
                    }
                    InputKind::ScrollDiscrete => {
                        if let Some(ref dev) = scroll_dev
                            && let Some(scr) = dev.interface::<ei::Scroll>()
                        {
                            scr.scroll_discrete(ev.val_a, -ev.val_b);
                            dev.device().frame(conn.serial(), now_monotonic_us());
                            let _ = conn.flush();
                        }
                    }
                    _ => {}
                },
            }
        }
        if !did_work {
            tokio::time::sleep(std::time::Duration::from_micros(400)).await;
        }
    }
}

type EisSetupTuple = (
    reis::event::Connection,
    reis::tokio::EiConvertEventStream,
    Option<reis::event::Device>,
    Option<reis::event::Device>,
    Option<reis::event::Device>,
    Option<reis::event::Device>,
    Option<reis::event::Device>,
    (i32, i32, u32, u32),
    ashpd::desktop::Session<RemoteDesktop>,
);

async fn setup_eis_sender() -> Result<EisSetupTuple, PlatformError> {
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
        .map_err(|e| PlatformError::PermissionDenied(format!("RemoteDesktop create_session: {e}")))?;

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
        .map_err(|e| PlatformError::PermissionDenied(format!("RemoteDesktop start response: {e}")))?;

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

    let mut abs_dev = None;
    let mut rel_dev = None;
    let mut kbd_dev = None;
    let mut btn_dev = None;
    let mut scroll_dev = None;
    let mut region_bounds = (0i32, 0i32, 1920u32, 1080u32);

    // Wait up to 1.5s for seat + initial EIS devices + regions.
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1500);
    while std::time::Instant::now() < deadline {
        match tokio::time::timeout(std::time::Duration::from_millis(150), ei_stream.next()).await {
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
                if dev.has_capability(DeviceCapability::PointerAbsolute) {
                    abs_dev = Some(dev.clone());
                }
                if dev.has_capability(DeviceCapability::Pointer) {
                    rel_dev = Some(dev.clone());
                }
                if dev.has_capability(DeviceCapability::Keyboard) {
                    kbd_dev = Some(dev.clone());
                }
                if dev.has_capability(DeviceCapability::Button) {
                    btn_dev = Some(dev.clone());
                }
                if dev.has_capability(DeviceCapability::Scroll) {
                    scroll_dev = Some(dev);
                }
            }
            Ok(Some(Ok(EiEvent::DeviceResumed(resumed)))) => {
                resumed.device.device().start_emulating(conn.serial(), 1);
                let _ = conn.flush();
                if abs_dev.is_some() || rel_dev.is_some() {
                    break;
                }
            }
            Ok(Some(Ok(_))) => {}
            _ => {
                if abs_dev.is_some() || rel_dev.is_some() {
                    break;
                }
            }
        }
    }

    if abs_dev.is_none() && rel_dev.is_none() {
        return Err(PlatformError::Unavailable(
            "EIS RemoteDesktop seat advertised no pointer devices".into(),
        ));
    }

    Ok((
        conn,
        ei_stream,
        abs_dev,
        rel_dev,
        kbd_dev,
        btn_dev,
        scroll_dev,
        region_bounds,
        session,
    ))
}
