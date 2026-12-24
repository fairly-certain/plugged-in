//! OS-native platform integrations for `plugged-in` (all `unsafe` OS FFI isolated here).

use std::sync::OnceLock;
use std::time::Instant;

pub mod click_state;
pub mod cursor;
#[cfg(unix)]
pub mod display_mode;
#[cfg(unix)]
pub mod identity_store;
pub mod keymap;
pub mod lazy_fs;
pub mod net_monitor;
pub mod net_qos;
pub mod nfs_loopback;
pub mod permissions;
#[cfg(unix)]
pub(crate) mod portal_token;
pub mod power;
pub mod seat_lease;
pub mod source_probe;
pub mod text_commit;
pub mod traits;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "ios")]
pub mod ios_power;

#[cfg(target_os = "linux")]
pub mod linux;

pub use cursor::{
    HostCursorSampler, LinuxPortalCursorChoice, MockCursorSampler, UnsupportedCursorSampler,
    native_cursor_sampler, select_linux_portal_cursor_mode,
};
#[cfg(unix)]
pub use display_mode::{
    DISPLAY_MODE_RECORD_FILE, DISPLAY_MODE_RECORD_SCHEMA_VERSION, DisplayModeBackend,
    DisplayModeManager, DisplayModeRestoreOutcome, DisplayModeRestoreRecord, DisplayModeSnapshot,
    DisplayModeStore, MockDisplayModeBackend, REFRESH_TOLERANCE_MILLI_HZ,
    normalize_orientation_deg,
};
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use display_mode::{NativeDisplayModeBackend, native_display_mode_manager};
#[cfg(unix)]
pub use identity_store::{
    MAX_SECRET_FILE_BYTES, default_identity_dir, ensure_private_identity_dir,
    read_private_secret_file, remove_private_secret_file, write_private_secret_file,
};
pub use keymap::{ModifierPolicy, evdev_to_hid, hid_to_evdev, hid_to_macos, macos_to_hid};
pub use lazy_fs::{
    LAZY_FS_ROOT_HANDLE, LazyFsEntry, LazyFsError, LazyRemoteFs, MemoryLazyFs,
    host_supports_lazy_mount,
};
#[cfg(target_os = "linux")]
pub use linux::drag_drop::{
    decode_uri_list, encode_uri_list, publish_file_uris_to_clipboard, read_file_uris_from_clipboard,
};
#[cfg(target_os = "linux")]
pub use linux::headless_wayland::{
    CompositorLaunchPlan, HeadlessDisplaySpec, HeadlessWaylandCompositor, HeadlessWaylandProbe,
    HeadlessWaylandSession, build_launch_plan, probe_headless_wayland_backends, sway_mode_command,
};
#[cfg(target_os = "linux")]
pub use linux::uhid_touchpad::{
    LinuxUhidTouchpad, TouchpadContact, encode_ptp_input_report, is_uhid_available,
};
#[cfg(target_os = "macos")]
pub use macos::viewer_tap::{
    MacViewerInputTap, MacViewerTapEvent, MacViewerTapMode, is_macos_system_chord,
    macos_accessibility_trusted, prompt_macos_accessibility_trust,
};
pub use net_monitor::{
    InterfaceAddr, InterfaceMediaKind, MockNetworkBackend, NETWORK_SUBSCRIPTION_CAPACITY,
    NetworkChangeEvent, NetworkChangeKind, NetworkCoordinator, NetworkEventSink,
    NetworkListenerGuard, NetworkMonitorBackend, NetworkSubscription,
    classify_interface_media_by_name, is_thunderbolt_bridge_display_name,
    is_virtual_or_tunnel_ifname, kame_embedded_scope_id, native_network_backend,
    normalize_kame_ipv6,
};
pub use net_qos::{BufferProfile, GrantedBuffers, TrafficClass, apply_udp_qos, tune_udp_buffers};
pub use nfs_loopback::{
    LoopbackNfsServer, MAX_CONCURRENT_CONNS, MAX_RPC_MESSAGE_BYTES, NFS_LOOPBACK_RTMAX,
    NFS_LOOPBACK_RTPREF, SPOTLIGHT_BLOCKER_HANDLE, SPOTLIGHT_BLOCKER_NAME,
};
pub use permissions::{
    PermissionEntry, PermissionKind, PermissionReport, PermissionStatus, check_permission,
    current_app_bundle_path, detect_responsible_app, open_permission_settings, probe_permissions,
    relaunch_current_app, request_and_open_settings, reveal_current_app_in_finder,
};
pub use power::{
    DisplaySleepAssertionGuard, GenerationFencedTeardown, LatencyCriticalGuard, MockPowerBackend,
    MockPowerOp, PhysicalWakePolicy, PowerBackend, PowerCoordinator, PowerEvent, PowerEventSink,
    PowerListenerGuard, PowerSubscription, SleepAck, TeardownReason, TeardownReport, TeardownStep,
    native_power_backend,
};
pub use seat_lease::{
    ALLOWED_MACOS_SEAT_IDENTIFIERS, AgentAuthPolicyInputs, AuditToken, PeerCodeIdentity,
    SEC_CODE_SIGNATURE_ADHOC, SeatAuthPolicy, SeatHolderInfo, SeatLease, SeatLockError,
    VerifiedUnixPeer, cleanup_stale_bench_processes, current_process_team_identifier,
    ensure_private_dir, evaluate_macos_seat_auth_policy, is_allowed_macos_seat_identifier,
    macos_release_requirement_text, resolve_agent_auth_policy, resolve_auth_policy_for_allowlist,
    resolve_auth_policy_for_allowlist_from, resolve_auth_policy_from, seat_lock_path,
    seat_runtime_dir, seat_socket_path,
};
#[cfg(unix)]
pub use seat_lease::{
    bind_private_unix_listener, take_systemd_unix_listener, verify_unix_peer_authorized,
    verify_unix_peer_credentials, verify_unix_peer_uid, verify_unix_peer_with_policy,
};
#[cfg(target_os = "macos")]
pub use seat_lease::{inspect_peer_code_identity, query_peer_audit_token};
#[cfg(target_os = "linux")]
pub use source_probe::arm_display;
pub use source_probe::{
    ArmSourceResult, ArmUnattendedReport, PHYSICAL_WAKE_ENV, SourceProbeFacts,
    arm_unattended_sources, probe_source_statuses, statuses_from_facts,
};
pub use text_commit::{
    LinuxKeyStep, MACOS_MAX_UNICODE_EVENT_UTF16_UNITS, MacTextStep, plan_linux_text_steps,
    plan_macos_text_steps,
};
pub use traits::{
    CLIPBOARD_MIME_FILE, CLIPBOARD_MIME_PNG, CLIPBOARD_MIME_TEXT_UTF8, CLIPBOARD_MIME_URI_LIST,
    CapturedDisplayGeometry, ClipboardGeneration, ClipboardMeta, ClipboardProvider,
    ClipboardReadError, DisplayBounds, InputInjector, MAX_CLIPBOARD_PAYLOAD_BYTES, NoopInjector,
    PLUGGED_IN_PROBE_TAG, PLUGGED_IN_SELF_TAG, PlatformError, SyntheticMouseDriver,
    create_staged_file, materialize_staged_file, remove_staged_file,
};

/// Process-global monotonic microsecond clock for zero-alloc stage-latency profiling
/// across capture callbacks, synthetic drivers, and async engine loops.
#[inline]
pub fn now_monotonic_us() -> u64 {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed().as_micros() as u64
}

/// Elevate the calling thread to interactive priority (macOS/iOS `QOS_CLASS_USER_INTERACTIVE`
/// for Apple Silicon P-core scheduling; no-op on other OSes).
pub fn elevate_current_thread_interactive() {
    #[cfg(target_os = "macos")]
    {
        macos::elevate_current_thread_interactive();
    }
    #[cfg(target_os = "ios")]
    {
        const QOS_CLASS_USER_INTERACTIVE: u32 = 0x21;
        unsafe extern "C" {
            fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
        }
        // SAFETY: Standard Apple libpthread QoS hint for the current thread.
        let _ = unsafe { pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0) };
    }
}

/// Run `worker` on a background thread while pumping the main-thread macOS `CFRunLoop` so
/// `HIServices` (`AXIsProcessTrusted` TCC change notifications) and `CoreGraphics` display
/// reconfiguration callbacks are delivered in real time inside headless `LSUIElement` agents.
/// On non-macOS platforms, invokes `worker` directly on the current thread.
pub fn run_main_thread_platform_loop<F>(worker: F) -> i32
where
    F: FnOnce() -> i32 + Send + 'static,
{
    #[cfg(target_os = "macos")]
    {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let done = Arc::new(AtomicBool::new(false));
        let done_worker = Arc::clone(&done);
        let handle = std::thread::Builder::new()
            .name("plugged-in-agent-runtime".into())
            .spawn(move || {
                let code = worker();
                done_worker.store(true, Ordering::Release);
                // SAFETY: `CFRunLoopGetMain()` + `CFRunLoopStop` are thread-safe per Apple docs.
                unsafe {
                    let main_rl = macos::ffi::CFRunLoopGetMain();
                    if !main_rl.is_null() {
                        macos::ffi::CFRunLoopStop(main_rl);
                    }
                }
                code
            })
            .expect("spawn plugged-in-agent runtime thread");

        while !done.load(Ordering::Acquire) {
            // SAFETY: Pumps the main thread's default CoreFoundation runloop in 250ms slices so
            // distributed TCC notifications and display reconfig callbacks fire without busy-spin.
            unsafe {
                let _ =
                    macos::ffi::CFRunLoopRunInMode(macos::ffi::kCFRunLoopDefaultMode, 0.25, false);
            }
        }
        handle.join().unwrap_or(1)
    }
    #[cfg(not(target_os = "macos"))]
    {
        worker()
    }
}

/// Create the native OS [`SyntheticMouseDriver`] for the current platform.
pub fn native_synthetic_driver() -> Result<Box<dyn SyntheticMouseDriver>, PlatformError> {
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(macos::MacSyntheticDriver::new()?))
    }
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(linux::LinuxSyntheticDriver::new()?))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Err(PlatformError::Unavailable(
            "unsupported OS for native synthetic mouse driver".into(),
        ))
    }
}

/// Backing scale in milli-units (`1000` = 1x, `2000` = Retina 2x).
#[cfg(target_os = "macos")]
fn scale_milli(scale: f32) -> u32 {
    if scale.is_finite() && scale > 0.0 {
        (scale * 1000.0).round() as u32
    } else {
        1000
    }
}

/// Online macOS displays with their true per-display backing scale (`scale_milli`).
#[cfg(target_os = "macos")]
fn macos_display_rects() -> Vec<plugged_in_protocol::DisplayRect> {
    let displays: Vec<_> = macos::online_display_ids()
        .into_iter()
        .filter_map(|id| {
            let g = macos::display_geometry_for_id(Some(id))?;
            Some(plugged_in_protocol::DisplayRect {
                x: g.origin_x.round() as i32,
                y: g.origin_y.round() as i32,
                width: g.logical_width.round().max(1.0) as u32,
                height: g.logical_height.round().max(1.0) as u32,
                scale_milli: scale_milli(g.backing_scale),
            })
        })
        .collect();
    if !displays.is_empty() {
        return displays;
    }
    let main_scale = scale_milli(macos::display_backing_scale(None));
    macos::online_display_rects()
        .into_iter()
        .map(|r| plugged_in_protocol::DisplayRect {
            x: r.x.round() as i32,
            y: r.y.round() as i32,
            width: r.width.round().max(1.0) as u32,
            height: r.height.round().max(1.0) as u32,
            scale_milli: main_scale,
        })
        .collect()
}

/// Query the captured display's native backing pixel dimensions on macOS (`CGMainDisplayID()`
/// when `display_id` is `None`). Returns `None` on platforms whose capture pipeline reports
/// dimensions directly (such as Linux PipeWire).
pub fn query_captured_display_pixel_size(display_id: Option<u32>) -> Option<(u32, u32)> {
    #[cfg(target_os = "macos")]
    {
        macos::inject::query_display_pixel_size(display_id)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = display_id;
        None
    }
}

/// Query a display's logical bounds and origin in global OS desktop points (`CGDisplayBounds` on
/// macOS). Returns `None` on non-macOS platforms or when the display is offline.
pub fn query_captured_display_bounds(display_id: Option<u32>) -> Option<DisplayBounds> {
    #[cfg(target_os = "macos")]
    {
        let g = macos::display_geometry_for_id(display_id)?;
        Some(DisplayBounds {
            x: g.origin_x,
            y: g.origin_y,
            width: g.logical_width,
            height: g.logical_height,
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = display_id;
        None
    }
}

/// Query the real captured display's identity, logical dimensions, and HiDPI scale factor.
pub fn query_captured_display_geometry(
    display_id: Option<u32>,
    captured_size: Option<(u32, u32)>,
) -> Option<CapturedDisplayGeometry> {
    #[cfg(target_os = "macos")]
    {
        let _ = captured_size;
        macos::inject::query_display_geometry(display_id)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = display_id;
        linux::remote_desktop::query_captured_display_geometry(captured_size)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (display_id, captured_size);
        None
    }
}

/// Query the current host's actual logical display topology (macOS Quartz / Linux Mutter),
/// returning `None` if the OS query failed (never fabricates a synthetic fallback).
pub fn try_native_display_topology() -> Option<plugged_in_protocol::DisplayTopology> {
    #[cfg(target_os = "macos")]
    {
        let displays = macos_display_rects();
        if displays.is_empty() {
            None
        } else {
            Some(plugged_in_protocol::DisplayTopology {
                generation: 1,
                displays,
            })
        }
    }
    #[cfg(target_os = "linux")]
    {
        linux::try_query_mutter_displays()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

/// Query the current host's actual logical display topology (macOS Quartz / Linux Mutter).
pub fn native_display_topology() -> plugged_in_protocol::DisplayTopology {
    #[cfg(target_os = "macos")]
    {
        let displays = macos_display_rects();
        plugged_in_protocol::DisplayTopology {
            generation: 1,
            displays,
        }
    }
    #[cfg(target_os = "linux")]
    {
        linux::query_mutter_displays()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        plugged_in_protocol::DisplayTopology {
            generation: 1,
            displays: Vec::new(),
        }
    }
}

/// Create the native OS [`InputInjector`] while proving single-owner seat custody via [`SeatLease`].
pub fn native_injector_with_lease(
    _lease: &SeatLease,
    policy: ModifierPolicy,
) -> Result<Box<dyn InputInjector>, PlatformError> {
    native_injector(policy)
}

/// Create the native OS [`InputInjector`] for the current platform.
/// On Linux, automatically uses `RemoteDesktop.ConnectToEIS` (`ei_pointer_absolute`) if
/// `PLUGGED_IN_LINUX_BACKEND=eis` is set OR a persisted portal token exists; otherwise
/// falls back cleanly to dual-device `/dev/uinput`.
pub fn native_injector(policy: ModifierPolicy) -> Result<Box<dyn InputInjector>, PlatformError> {
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(macos::MacInputInjector::new(policy)?))
    }
    #[cfg(target_os = "linux")]
    {
        let backend = std::env::var("PLUGGED_IN_LINUX_BACKEND").unwrap_or_default();
        let try_eis = backend == "eis"
            || (backend != "uinput" && linux::has_persisted_remote_desktop_token());
        if try_eis {
            match linux::LinuxRemoteDesktopInjector::new(policy) {
                Ok(eis) => return Ok(Box::new(eis)),
                Err(e) if backend == "eis" => return Err(e),
                Err(_) => {}
            }
        }
        Ok(Box::new(linux::LinuxUinputInjector::new(policy)?))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = policy;
        Err(PlatformError::Unavailable(
            "unsupported OS for native input injection".into(),
        ))
    }
}

/// Compute the desired `AMD_DEBUG` environment value to enable Mesa RadeonSI low-latency VCN
/// encoding (`lowlatencyenc`), returning `None` when disabled via
/// `PLUGGED_IN_DISABLE_AMD_LOWLATENCY` or when `lowlatencyenc` is already present.
#[must_use]
pub fn resolve_amd_debug_lowlatency(
    current: Option<&str>,
    disable_flag: Option<&str>,
) -> Option<String> {
    if disable_flag.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    }) {
        return None;
    }
    let trimmed = current.map(str::trim).unwrap_or_default();
    if trimmed.is_empty() {
        return Some("lowlatencyenc".to_string());
    }
    if trimmed
        .split(',')
        .any(|tok| tok.trim().eq_ignore_ascii_case("lowlatencyenc"))
    {
        return None;
    }
    Some(format!("{trimmed},lowlatencyenc"))
}

/// Enable OS-specific low-latency GPU encoder environment defaults before worker threads or
/// graphics/VA-API drivers are initialised.
///
/// Must be called early in single-threaded `main()` before spawning any threads. On Linux, this
/// adds `lowlatencyenc` to `AMD_DEBUG` unless `PLUGGED_IN_DISABLE_AMD_LOWLATENCY` is set, cutting
/// AMD VCN 1080p120 encode latency by ~20% (`4.01 -> 3.19 ms` P50, `4.46 -> 3.44 ms` P99).
pub fn configure_low_latency_gpu_env() {
    #[cfg(target_os = "linux")]
    {
        let current = std::env::var("AMD_DEBUG").ok();
        let disable = std::env::var("PLUGGED_IN_DISABLE_AMD_LOWLATENCY").ok();
        if let Some(next) = resolve_amd_debug_lowlatency(current.as_deref(), disable.as_deref()) {
            // SAFETY: Documented to run at single-threaded process startup before spawning any
            // worker threads or loading Mesa/VA-API drivers.
            unsafe {
                std::env::set_var("AMD_DEBUG", next);
            }
        }
    }
}

/// Create the native OS [`ClipboardProvider`] for the current platform.
pub fn native_clipboard() -> Box<dyn ClipboardProvider> {
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacClipboard::new())
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxClipboard::new())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Box::new(NoopClipboard)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
struct NoopClipboard;

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
impl ClipboardProvider for NoopClipboard {
    fn poll_change(&mut self) -> Option<traits::ClipboardMeta> {
        None
    }

    fn read_bytes(&mut self, _mime: &str) -> Result<Vec<u8>, PlatformError> {
        Err(PlatformError::Unavailable(
            "clipboard not implemented on this OS".into(),
        ))
    }

    fn write_bytes(&mut self, _mime: &str, _bytes: &[u8]) -> Result<(), PlatformError> {
        Err(PlatformError::Unavailable(
            "clipboard not implemented on this OS".into(),
        ))
    }
}

#[cfg(test)]
mod amd_lowlatency_tests {
    use super::resolve_amd_debug_lowlatency;

    #[test]
    fn enables_lowlatencyenc_when_unset_or_empty() {
        assert_eq!(
            resolve_amd_debug_lowlatency(None, None).as_deref(),
            Some("lowlatencyenc")
        );
        assert_eq!(
            resolve_amd_debug_lowlatency(Some("   "), None).as_deref(),
            Some("lowlatencyenc")
        );
    }

    #[test]
    fn merges_without_clobbering_existing_amd_debug_tokens() {
        assert_eq!(
            resolve_amd_debug_lowlatency(Some("nodcc,check_vm"), None).as_deref(),
            Some("nodcc,check_vm,lowlatencyenc")
        );
        assert_eq!(
            resolve_amd_debug_lowlatency(Some("nodcc, lowlatencyenc ,check_vm"), None),
            None
        );
        assert_eq!(
            resolve_amd_debug_lowlatency(Some("LOWLATENCYENC"), None),
            None
        );
    }

    #[test]
    fn respects_explicit_disable_flag() {
        for flag in ["1", "true", "YES", " on "] {
            assert_eq!(resolve_amd_debug_lowlatency(None, Some(flag)), None);
            assert_eq!(
                resolve_amd_debug_lowlatency(Some("nodcc"), Some(flag)),
                None
            );
        }
        assert_eq!(
            resolve_amd_debug_lowlatency(None, Some("0")).as_deref(),
            Some("lowlatencyenc")
        );
    }
}
