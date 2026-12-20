#![forbid(unsafe_code)]

//! Unprivileged headless Wayland compositor discovery, launch planning, and lifecycle management.
//!
//! Avoids kernel virtual-display modules (`VKMS`, `evdi-dkms`) by running a dedicated headless
//! Wayland compositor directly on a DRM render node (for example `/dev/dri/renderD128`).

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const MIN_WIDTH: u32 = 320;
const MAX_WIDTH: u32 = 7680;
const MIN_HEIGHT: u32 = 240;
const MAX_HEIGHT: u32 = 4320;
const MIN_REFRESH_HZ: u32 = 24;
const MAX_REFRESH_HZ: u32 = 240;
const MAX_SOCKET_NAME_LEN: usize = 64;
const RENDER_NODE_PREFIX: &str = "/dev/dri/renderD";
const DRI_DIR: &str = "/dev/dri";
const SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

const INHERITED_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "TERM",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "LIBVA_DRIVER_NAME",
    "AMD_DEBUG",
    "MESA_LOADER_DRIVER_OVERRIDE",
    "DBUS_SESSION_BUS_ADDRESS",
];

/// Supported unprivileged headless Wayland compositor backends, ordered by default preference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadlessWaylandCompositor {
    Gamescope,
    Sway,
    Labwc,
    Cage,
    Weston,
    GnomeRemoteDesktop,
}

impl HeadlessWaylandCompositor {
    /// Priority-ordered list of supported compositor backends.
    pub const PRIORITY_ORDER: [Self; 6] = [
        Self::Gamescope,
        Self::Sway,
        Self::Labwc,
        Self::Cage,
        Self::Weston,
        Self::GnomeRemoteDesktop,
    ];

    /// Expected executable filename for this compositor backend.
    #[must_use]
    pub const fn binary_name(self) -> &'static str {
        match self {
            Self::Gamescope => "gamescope",
            Self::Sway => "sway",
            Self::Labwc => "labwc",
            Self::Cage => "cage",
            Self::Weston => "weston",
            Self::GnomeRemoteDesktop => "gnome-remote-desktop-daemon",
        }
    }

    /// Returns `true` if this compositor exposes a Wayland client socket inside `XDG_RUNTIME_DIR`.
    #[must_use]
    pub const fn supports_wayland_socket(self) -> bool {
        matches!(
            self,
            Self::Gamescope | Self::Sway | Self::Labwc | Self::Cage | Self::Weston
        )
    }

    const fn uses_dynamic_socket_discovery(self) -> bool {
        matches!(
            self,
            Self::Sway | Self::Labwc | Self::Cage | Self::Gamescope
        )
    }

    const fn is_wlroots(self) -> bool {
        matches!(self, Self::Sway | Self::Labwc | Self::Cage)
    }
}

/// Requested geometry, refresh rate, render node, and socket name for a headless Wayland output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadlessDisplaySpec {
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub render_node: Option<PathBuf>,
    pub socket_name: String,
}

impl HeadlessDisplaySpec {
    /// Validate display dimensions, refresh rate, socket name, and optional DRM render node path.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_WIDTH..=MAX_WIDTH).contains(&self.width) {
            return Err(format!(
                "width {} out of allowed range {MIN_WIDTH}..={MAX_WIDTH}",
                self.width
            ));
        }
        if !(MIN_HEIGHT..=MAX_HEIGHT).contains(&self.height) {
            return Err(format!(
                "height {} out of allowed range {MIN_HEIGHT}..={MAX_HEIGHT}",
                self.height
            ));
        }
        if !(MIN_REFRESH_HZ..=MAX_REFRESH_HZ).contains(&self.refresh_hz) {
            return Err(format!(
                "refresh_hz {} out of allowed range {MIN_REFRESH_HZ}..={MAX_REFRESH_HZ}",
                self.refresh_hz
            ));
        }
        validate_socket_name(&self.socket_name)?;
        if let Some(render_node) = &self.render_node {
            validate_render_node(render_node)?;
        }
        Ok(())
    }
}

/// Result of probing DRM render nodes and installed headless Wayland compositors on the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadlessWaylandProbe {
    pub render_nodes: Vec<PathBuf>,
    pub available: Vec<(HeadlessWaylandCompositor, PathBuf)>,
    pub recommended: Option<HeadlessWaylandCompositor>,
}

/// Pure, auditable subprocess launch plan for a headless Wayland compositor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompositorLaunchPlan {
    pub compositor: HeadlessWaylandCompositor,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub runtime_dir: PathBuf,
    pub wayland_display: Option<String>,
}

/// Probe accessible `/dev/dri/renderD*` nodes and executable compositor binaries.
#[must_use]
pub fn probe_headless_wayland_backends() -> HeadlessWaylandProbe {
    let render_nodes = scan_render_nodes(Path::new(DRI_DIR));
    let search_dirs = compositor_search_dirs();
    let mut available = Vec::new();
    for compositor in HeadlessWaylandCompositor::PRIORITY_ORDER {
        let binary_name = compositor.binary_name();
        let extra_dirs: &[&str] = if compositor == HeadlessWaylandCompositor::GnomeRemoteDesktop {
            &["/usr/libexec"]
        } else {
            &[]
        };
        if let Some(path) = find_executable(binary_name, &search_dirs, extra_dirs) {
            available.push((compositor, path));
        }
    }
    let recommended = available.first().map(|(compositor, _)| *compositor);
    HeadlessWaylandProbe {
        render_nodes,
        available,
        recommended,
    }
}

/// Build the post-start `swaymsg` command that configures `HEADLESS-1` to match `spec`.
pub fn sway_mode_command(spec: &HeadlessDisplaySpec) -> Result<String, String> {
    spec.validate()?;
    Ok(format!(
        "output HEADLESS-1 mode {}x{}@{}Hz",
        spec.width, spec.height, spec.refresh_hz
    ))
}

/// Build a validated, shell-free launch plan for the requested headless Wayland compositor.
pub fn build_launch_plan(
    compositor: HeadlessWaylandCompositor,
    binary: &Path,
    spec: &HeadlessDisplaySpec,
    runtime_dir: &Path,
) -> Result<CompositorLaunchPlan, String> {
    spec.validate()?;
    validate_program_path(binary)?;
    let runtime_dir_str = validate_runtime_dir_path(runtime_dir)?;

    let width = spec.width.to_string();
    let height = spec.height.to_string();
    let refresh_hz = spec.refresh_hz.to_string();

    let mut env = vec![("XDG_RUNTIME_DIR".to_string(), runtime_dir_str)];
    let args = match compositor {
        HeadlessWaylandCompositor::Gamescope => vec![
            "--headless".to_string(),
            "-W".to_string(),
            width,
            "-H".to_string(),
            height,
            "-r".to_string(),
            refresh_hz,
            "--expose-wayland".to_string(),
        ],
        HeadlessWaylandCompositor::Sway => {
            push_wlroots_env(&mut env, spec);
            vec![
                "--unsupported-gpu".to_string(),
                "-c".to_string(),
                "/dev/null".to_string(),
            ]
        }
        HeadlessWaylandCompositor::Labwc | HeadlessWaylandCompositor::Cage => {
            push_wlroots_env(&mut env, spec);
            Vec::new()
        }
        HeadlessWaylandCompositor::Weston => vec![
            "--backend=headless-backend.so".to_string(),
            format!("--width={width}"),
            format!("--height={height}"),
            format!("--socket={}", spec.socket_name),
            "--idle-time=0".to_string(),
        ],
        HeadlessWaylandCompositor::GnomeRemoteDesktop => vec!["--headless".to_string()],
    };

    if compositor.is_wlroots() {
        debug_assert!(env.iter().any(|(k, _)| k == "WLR_BACKENDS"));
    }

    // Weston honours `--socket=<name>`. Sway starts at `wayland-1`, and Labwc/Cage/Gamescope
    // pick their socket automatically inside the isolated `XDG_RUNTIME_DIR`, so leave
    // `wayland_display` unset until discovered dynamically at spawn time.
    // `gnome-remote-desktop-daemon` exposes D-Bus/PipeWire/RDP rather than a Wayland client socket.
    let wayland_display = match compositor {
        HeadlessWaylandCompositor::Weston => Some(spec.socket_name.clone()),
        HeadlessWaylandCompositor::Sway
        | HeadlessWaylandCompositor::Labwc
        | HeadlessWaylandCompositor::Cage
        | HeadlessWaylandCompositor::Gamescope
        | HeadlessWaylandCompositor::GnomeRemoteDesktop => None,
    };

    Ok(CompositorLaunchPlan {
        compositor,
        program: binary.to_path_buf(),
        args,
        env,
        runtime_dir: runtime_dir.to_path_buf(),
        wayland_display,
    })
}

/// Managed subprocess handle for a running headless Wayland compositor session.
pub struct HeadlessWaylandSession {
    plan: CompositorLaunchPlan,
    child: Option<Child>,
    owned_runtime_dir: bool,
}

impl HeadlessWaylandSession {
    /// Spawn a compositor from a validated [`CompositorLaunchPlan`].
    ///
    /// When `runtime_dir` does not exist, creates it with private `0o700` permissions and removes
    /// it on shutdown if empty. Rejects symlink `runtime_dir` targets.
    pub fn spawn_plan(
        plan: CompositorLaunchPlan,
        wait_for_socket: bool,
        startup_timeout: Duration,
    ) -> Result<Self, String> {
        validate_program_path(&plan.program)?;
        if let Some(display) = plan.wayland_display.as_deref() {
            validate_socket_name(display)?;
        }
        validate_runtime_dir_path(&plan.runtime_dir)?;

        let preexisting_entries = if wait_for_socket {
            if !plan.compositor.supports_wayland_socket() {
                return Err(format!(
                    "cannot wait for a Wayland socket for compositor {:?}: backend does not expose a Wayland client socket in XDG_RUNTIME_DIR",
                    plan.compositor
                ));
            }
            if plan.compositor.uses_dynamic_socket_discovery() {
                snapshot_dir_entries(&plan.runtime_dir)?
            } else {
                let Some(expected_display) = plan.wayland_display.as_deref() else {
                    return Err(format!(
                        "cannot wait for a Wayland socket for compositor {:?}: no socket configured",
                        plan.compositor
                    ));
                };
                let expected_path = plan.runtime_dir.join(expected_display);
                match fs::symlink_metadata(&expected_path) {
                    Ok(_) => {
                        return Err(format!(
                            "refusing to attach to pre-existing socket or path at {}",
                            expected_path.display()
                        ));
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(format!(
                            "failed to inspect expected socket path {}: {err}",
                            expected_path.display()
                        ));
                    }
                }
                HashSet::new()
            }
        } else {
            HashSet::new()
        };

        let owned_runtime_dir = ensure_runtime_dir(&plan.runtime_dir)?;

        let mut command = Command::new(&plan.program);
        command.args(&plan.args);
        command.env_clear();
        for key in INHERITED_ENV_ALLOWLIST {
            if let Some(val) = std::env::var_os(key) {
                command.env(key, val);
            }
        }
        for (key, val) in &plan.env {
            command.env(key, val);
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let child = match command.spawn() {
            Ok(child) => child,
            Err(err) => {
                if owned_runtime_dir {
                    let _ = fs::remove_dir(&plan.runtime_dir);
                }
                return Err(format!("failed to spawn {}: {err}", plan.program.display()));
            }
        };

        let mut session = Self {
            plan,
            child: Some(child),
            owned_runtime_dir,
        };

        if wait_for_socket {
            session.wait_for_wayland_socket(startup_timeout, &preexisting_entries)?;
        }

        Ok(session)
    }

    /// Return the launch plan used to start this session.
    #[must_use]
    pub fn plan(&self) -> &CompositorLaunchPlan {
        &self.plan
    }

    /// Return `true` if the compositor subprocess is still running.
    pub fn is_running(&mut self) -> bool {
        let Some(child) = self.child.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(None) => true,
            Ok(Some(_)) => {
                self.child = None;
                false
            }
            Err(_) => false,
        }
    }

    /// Full path to the expected Wayland socket inside `runtime_dir`, if the backend exposes one.
    #[must_use]
    pub fn wayland_socket_path(&self) -> Option<PathBuf> {
        self.plan
            .wayland_display
            .as_ref()
            .map(|display| self.plan.runtime_dir.join(display))
    }

    /// Terminate the compositor subprocess with a bounded wait and clean up any owned runtime dir.
    ///
    /// Leaves `self.child` intact and skips runtime-dir removal if the child cannot be reaped, so
    /// callers can safely retry `shutdown()`.
    pub fn shutdown(&mut self) -> Result<(), String> {
        let mut exit_err = None;
        let mut reaped = false;
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(Some(_)) => {
                    reaped = true;
                }
                Ok(None) | Err(_) => {
                    if let Err(err) = child.kill()
                        && err.kind() != ErrorKind::InvalidInput
                    {
                        exit_err = Some(format!("failed to kill compositor: {err}"));
                    }
                    let deadline = Instant::now() + SHUTDOWN_WAIT_TIMEOUT;
                    loop {
                        match child.try_wait() {
                            Ok(Some(_)) => {
                                reaped = true;
                                break;
                            }
                            Ok(None) => {
                                if Instant::now() >= deadline {
                                    exit_err = Some(format!(
                                        "timed out waiting {SHUTDOWN_WAIT_TIMEOUT:?} for compositor pid {} to exit",
                                        child.id()
                                    ));
                                    break;
                                }
                                let remaining = deadline.saturating_duration_since(Instant::now());
                                thread::sleep(POLL_INTERVAL.min(remaining));
                            }
                            Err(err) => {
                                exit_err = Some(format!("failed waiting for compositor: {err}"));
                                break;
                            }
                        }
                    }
                }
            }
        }

        if reaped {
            self.child = None;
        }

        if self.child.is_none() && self.owned_runtime_dir {
            self.cleanup_owned_runtime_dir();
            self.owned_runtime_dir = false;
        }

        match exit_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn wait_for_wayland_socket(
        &mut self,
        startup_timeout: Duration,
        preexisting_entries: &HashSet<OsString>,
    ) -> Result<(), String> {
        let dynamic_discovery = self.plan.compositor.uses_dynamic_socket_discovery();
        let exact_socket_path = if dynamic_discovery {
            None
        } else {
            let Some(socket_path) = self.wayland_socket_path() else {
                return Err(format!(
                    "cannot wait for a Wayland socket for compositor {:?}: no socket configured",
                    self.plan.compositor
                ));
            };
            Some(socket_path)
        };
        let deadline = Instant::now() + startup_timeout;
        loop {
            if let Some(child) = self.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        self.child = None;
                        if let Some(socket_path) = &exact_socket_path {
                            return Err(format!(
                                "compositor exited before socket {} appeared: {status}",
                                socket_path.display()
                            ));
                        }
                        return Err(format!(
                            "compositor {:?} exited before a Wayland socket appeared in {}: {status}",
                            self.plan.compositor,
                            self.plan.runtime_dir.display()
                        ));
                    }
                    Err(err) => {
                        return Err(format!("failed to poll compositor exit status: {err}"));
                    }
                    Ok(None) => {}
                }
            } else if let Some(socket_path) = &exact_socket_path {
                return Err(format!(
                    "compositor is not running while waiting for socket {}",
                    socket_path.display()
                ));
            } else {
                return Err(format!(
                    "compositor {:?} is not running while waiting for a Wayland socket in {}",
                    self.plan.compositor,
                    self.plan.runtime_dir.display()
                ));
            }

            if dynamic_discovery {
                if let Some(discovered) = discover_new_wayland_socket(
                    self.plan.compositor,
                    &self.plan.runtime_dir,
                    preexisting_entries,
                ) {
                    self.plan.wayland_display = Some(discovered);
                    return Ok(());
                }
            } else if let Some(socket_path) = &exact_socket_path
                && is_socket_path_ready(socket_path)
            {
                return Ok(());
            }

            let now = Instant::now();
            if now >= deadline {
                if let Some(socket_path) = &exact_socket_path {
                    return Err(format!(
                        "timed out after {startup_timeout:?} waiting for Wayland socket {}",
                        socket_path.display()
                    ));
                }
                return Err(format!(
                    "timed out after {startup_timeout:?} waiting for a Wayland socket in {}",
                    self.plan.runtime_dir.display()
                ));
            }
            thread::sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(now)));
        }
    }

    fn cleanup_owned_runtime_dir(&self) {
        if let Some(display) = self.plan.wayland_display.as_deref() {
            remove_if_not_symlink(&self.plan.runtime_dir.join(display));
            remove_if_not_symlink(&self.plan.runtime_dir.join(format!("{display}.lock")));
        }
        let _ = fs::remove_dir(&self.plan.runtime_dir);
    }
}

impl Drop for HeadlessWaylandSession {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn push_wlroots_env(env: &mut Vec<(String, String)>, spec: &HeadlessDisplaySpec) {
    env.push(("WLR_BACKENDS".to_string(), "headless".to_string()));
    env.push(("WLR_LIBINPUT_NO_DEVICES".to_string(), "1".to_string()));
    env.push(("WLR_RENDERER".to_string(), "gles2".to_string()));
    if let Some(render_node) = &spec.render_node {
        env.push((
            "WLR_RENDER_DRM_DEVICE".to_string(),
            render_node.to_string_lossy().into_owned(),
        ));
    }
}

fn validate_socket_name(socket_name: &str) -> Result<(), String> {
    if socket_name.is_empty() {
        return Err("socket_name must not be empty".to_string());
    }
    if socket_name.len() > MAX_SOCKET_NAME_LEN {
        return Err(format!(
            "socket_name length {} exceeds max {MAX_SOCKET_NAME_LEN} bytes",
            socket_name.len()
        ));
    }
    if !socket_name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "socket_name {socket_name:?} must contain only ASCII alphanumeric, '-', or '_' characters"
        ));
    }
    Ok(())
}

fn validate_render_node(render_node: &Path) -> Result<(), String> {
    let Some(s) = render_node.to_str() else {
        return Err("render_node must be valid UTF-8".to_string());
    };
    let Some(suffix) = s.strip_prefix(RENDER_NODE_PREFIX) else {
        return Err(format!(
            "render_node {s:?} must start with {RENDER_NODE_PREFIX}"
        ));
    };
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "render_node {s:?} must match {RENDER_NODE_PREFIX}<digits>"
        ));
    }
    Ok(())
}

fn validate_program_path(program: &Path) -> Result<(), String> {
    if program.as_os_str().is_empty() {
        return Err("compositor binary path must not be empty".to_string());
    }
    if !program.is_absolute() {
        return Err(format!(
            "compositor binary path must be absolute: {}",
            program.display()
        ));
    }
    if program.as_os_str().as_bytes().contains(&0) {
        return Err("compositor binary path must not contain NUL bytes".to_string());
    }
    Ok(())
}

fn validate_runtime_dir_path(runtime_dir: &Path) -> Result<String, String> {
    if runtime_dir.as_os_str().is_empty() {
        return Err("runtime_dir must not be empty".to_string());
    }
    if !runtime_dir.is_absolute() {
        return Err(format!(
            "runtime_dir must be absolute: {}",
            runtime_dir.display()
        ));
    }
    if runtime_dir.as_os_str().as_bytes().contains(&0) {
        return Err("runtime_dir must not contain NUL bytes".to_string());
    }
    if runtime_dir
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "runtime_dir must not contain parent-directory traversal: {}",
            runtime_dir.display()
        ));
    }
    match fs::symlink_metadata(runtime_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "runtime_dir must not be a symlink: {}",
                    runtime_dir.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "runtime_dir exists and is not a directory: {}",
                    runtime_dir.display()
                ));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "failed to inspect runtime_dir {}: {err}",
                runtime_dir.display()
            ));
        }
    }
    runtime_dir
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| "runtime_dir must be valid UTF-8".to_string())
}

fn ensure_runtime_dir(runtime_dir: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(runtime_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "runtime_dir must not be a symlink: {}",
                    runtime_dir.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "runtime_dir exists and is not a directory: {}",
                    runtime_dir.display()
                ));
            }
            Ok(false)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(runtime_dir)
                .map_err(|create_err| {
                    format!(
                        "failed to create runtime_dir {}: {create_err}",
                        runtime_dir.display()
                    )
                })?;
            let meta = fs::symlink_metadata(runtime_dir).map_err(|meta_err| {
                format!(
                    "failed to verify runtime_dir {}: {meta_err}",
                    runtime_dir.display()
                )
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "runtime_dir must be a real directory: {}",
                    runtime_dir.display()
                ));
            }
            fs::set_permissions(runtime_dir, Permissions::from_mode(0o700)).map_err(
                |perm_err| {
                    format!(
                        "failed to secure runtime_dir {} to mode 0700: {perm_err}",
                        runtime_dir.display()
                    )
                },
            )?;
            Ok(true)
        }
        Err(err) => Err(format!(
            "failed to inspect runtime_dir {}: {err}",
            runtime_dir.display()
        )),
    }
}

fn snapshot_dir_entries(dir: &Path) -> Result<HashSet<OsString>, String> {
    let mut entries = HashSet::new();
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(entries),
        Err(err) => {
            return Err(format!(
                "failed to read runtime_dir {}: {err}",
                dir.display()
            ));
        }
    };
    for entry in rd {
        let entry =
            entry.map_err(|err| format!("failed to read entry in {}: {err}", dir.display()))?;
        entries.insert(entry.file_name());
    }
    Ok(entries)
}

fn discover_new_wayland_socket(
    compositor: HeadlessWaylandCompositor,
    runtime_dir: &Path,
    preexisting_entries: &HashSet<OsString>,
) -> Option<String> {
    let rd = fs::read_dir(runtime_dir).ok()?;
    let mut candidates = Vec::new();
    for entry in rd.flatten() {
        let file_name = entry.file_name();
        if preexisting_entries.contains(&file_name) {
            continue;
        }
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let matches_prefix = match compositor {
            HeadlessWaylandCompositor::Gamescope => {
                name.starts_with("gamescope-") || name.starts_with("wayland-")
            }
            HeadlessWaylandCompositor::Sway
            | HeadlessWaylandCompositor::Labwc
            | HeadlessWaylandCompositor::Cage => name.starts_with("wayland-"),
            HeadlessWaylandCompositor::Weston | HeadlessWaylandCompositor::GnomeRemoteDesktop => {
                false
            }
        };
        if !matches_prefix {
            continue;
        }
        if validate_socket_name(name).is_err() {
            continue;
        }
        candidates.push(name.to_string());
    }
    candidates.sort();
    candidates
        .into_iter()
        .find(|name| is_socket_path_ready(&runtime_dir.join(name)))
}

fn is_socket_path_ready(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let ft = meta.file_type();
            !ft.is_symlink() && ft.is_socket() && UnixStream::connect(path).is_ok()
        }
        Err(_) => false,
    }
}

fn remove_if_not_symlink(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_symlink()
        && !meta.is_dir()
    {
        let _ = fs::remove_file(path);
    }
}

fn scan_render_nodes(dri_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dri_dir) else {
        return Vec::new();
    };
    let mut nodes = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(suffix) = name_str.strip_prefix("renderD") else {
            continue;
        };
        if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let path = entry.path();
        let accessible = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&path)
            .is_ok();
        if accessible {
            nodes.push(path);
        }
    }
    nodes.sort();
    nodes
}

fn compositor_search_dirs() -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut dirs = Vec::new();
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.is_absolute() && seen.insert(dir.clone()) {
                dirs.push(dir);
            }
        }
    }
    for fallback in ["/usr/bin", "/usr/local/bin"] {
        let dir = PathBuf::from(fallback);
        if seen.insert(dir.clone()) {
            dirs.push(dir);
        }
    }
    dirs
}

fn find_executable(name: &str, search_dirs: &[PathBuf], extra_dirs: &[&str]) -> Option<PathBuf> {
    let file_name = OsStr::new(name);
    for dir in search_dirs
        .iter()
        .map(PathBuf::as_path)
        .chain(extra_dirs.iter().map(Path::new))
    {
        let candidate = dir.join(file_name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_temp_path(label: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "plugged-in-headless-wl-{label}-{}-{n}",
            std::process::id()
        ))
    }

    fn valid_spec() -> HeadlessDisplaySpec {
        HeadlessDisplaySpec {
            width: 1920,
            height: 1080,
            refresh_hz: 120,
            render_node: Some(PathBuf::from("/dev/dri/renderD128")),
            socket_name: "pi-headless-0".to_string(),
        }
    }

    fn env_lookup<'a>(plan: &'a CompositorLaunchPlan, key: &str) -> Option<&'a str> {
        plan.env
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn spec_validation_enforces_bounds_socket_and_render_node() {
        assert!(valid_spec().validate().is_ok());

        let mut s = valid_spec();
        s.render_node = None;
        assert!(s.validate().is_ok());

        for bad_width in [0, 319, 7681] {
            let mut bad = valid_spec();
            bad.width = bad_width;
            assert!(bad.validate().is_err(), "width {bad_width} should fail");
        }
        for bad_height in [0, 239, 4321] {
            let mut bad = valid_spec();
            bad.height = bad_height;
            assert!(bad.validate().is_err(), "height {bad_height} should fail");
        }
        for bad_hz in [0, 23, 241] {
            let mut bad = valid_spec();
            bad.refresh_hz = bad_hz;
            assert!(bad.validate().is_err(), "refresh_hz {bad_hz} should fail");
        }

        let long_name = "a".repeat(MAX_SOCKET_NAME_LEN + 1);
        for bad_socket in [
            "",
            "../evil",
            "a/b",
            "way land",
            "wayland.0",
            "bad\0name",
            long_name.as_str(),
        ] {
            let mut bad = valid_spec();
            bad.socket_name = bad_socket.to_string();
            assert!(bad.validate().is_err(), "socket {bad_socket:?} should fail");
        }

        for bad_node in [
            "/etc/passwd",
            "/dev/dri/renderD",
            "/dev/dri/renderD128/../card0",
            "/dev/dri/renderDabc",
            "/dev/dri/card0",
        ] {
            let mut bad = valid_spec();
            bad.render_node = Some(PathBuf::from(bad_node));
            assert!(
                bad.validate().is_err(),
                "render_node {bad_node:?} should fail"
            );
        }
    }

    #[test]
    fn build_launch_plan_covers_all_six_compositors() {
        let spec = valid_spec();
        let runtime_dir = unique_temp_path("plan-dir");

        let gamescope = build_launch_plan(
            HeadlessWaylandCompositor::Gamescope,
            Path::new("/usr/bin/gamescope"),
            &spec,
            &runtime_dir,
        )
        .unwrap();
        assert_eq!(
            gamescope.args,
            vec![
                "--headless",
                "-W",
                "1920",
                "-H",
                "1080",
                "-r",
                "120",
                "--expose-wayland"
            ]
        );
        assert_eq!(
            env_lookup(&gamescope, "XDG_RUNTIME_DIR"),
            runtime_dir.to_str()
        );
        assert_eq!(env_lookup(&gamescope, "WLR_DRM_DEVICES"), None);
        assert_eq!(gamescope.wayland_display, None);
        assert!(HeadlessWaylandCompositor::Gamescope.supports_wayland_socket());

        let sway = build_launch_plan(
            HeadlessWaylandCompositor::Sway,
            Path::new("/usr/bin/sway"),
            &spec,
            &runtime_dir,
        )
        .unwrap();
        assert_eq!(sway.args, vec!["--unsupported-gpu", "-c", "/dev/null"]);
        assert_eq!(env_lookup(&sway, "WLR_BACKENDS"), Some("headless"));
        assert_eq!(env_lookup(&sway, "WLR_LIBINPUT_NO_DEVICES"), Some("1"));
        assert_eq!(env_lookup(&sway, "WLR_RENDERER"), Some("gles2"));
        assert_eq!(env_lookup(&sway, "WAYLAND_DISPLAY"), None);
        assert_eq!(sway.wayland_display, None);
        assert!(HeadlessWaylandCompositor::Sway.supports_wayland_socket());
        assert_eq!(
            env_lookup(&sway, "WLR_RENDER_DRM_DEVICE"),
            Some("/dev/dri/renderD128")
        );
        assert_eq!(
            sway_mode_command(&spec).unwrap(),
            "output HEADLESS-1 mode 1920x1080@120Hz"
        );

        for wlroots in [
            HeadlessWaylandCompositor::Labwc,
            HeadlessWaylandCompositor::Cage,
        ] {
            let plan = build_launch_plan(
                wlroots,
                Path::new("/usr/bin/wlroots-comp"),
                &spec,
                &runtime_dir,
            )
            .unwrap();
            assert_eq!(env_lookup(&plan, "WLR_BACKENDS"), Some("headless"));
            assert_eq!(env_lookup(&plan, "WLR_LIBINPUT_NO_DEVICES"), Some("1"));
            assert_eq!(env_lookup(&plan, "WLR_RENDERER"), Some("gles2"));
            assert_eq!(env_lookup(&plan, "WAYLAND_DISPLAY"), None);
            assert_eq!(plan.wayland_display, None);
            assert!(wlroots.supports_wayland_socket());
            assert_eq!(
                env_lookup(&plan, "WLR_RENDER_DRM_DEVICE"),
                Some("/dev/dri/renderD128")
            );
        }

        let weston = build_launch_plan(
            HeadlessWaylandCompositor::Weston,
            Path::new("/usr/bin/weston"),
            &spec,
            &runtime_dir,
        )
        .unwrap();
        assert_eq!(
            weston.args,
            vec![
                "--backend=headless-backend.so",
                "--width=1920",
                "--height=1080",
                "--socket=pi-headless-0",
                "--idle-time=0"
            ]
        );
        assert_eq!(env_lookup(&weston, "XDG_RUNTIME_DIR"), runtime_dir.to_str());
        assert_eq!(weston.wayland_display.as_deref(), Some("pi-headless-0"));
        assert!(HeadlessWaylandCompositor::Weston.supports_wayland_socket());

        let grd = build_launch_plan(
            HeadlessWaylandCompositor::GnomeRemoteDesktop,
            Path::new("/usr/libexec/gnome-remote-desktop-daemon"),
            &spec,
            &runtime_dir,
        )
        .unwrap();
        assert_eq!(grd.args, vec!["--headless"]);
        assert_eq!(env_lookup(&grd, "XDG_RUNTIME_DIR"), runtime_dir.to_str());
        assert_eq!(grd.wayland_display, None);
        assert!(!HeadlessWaylandCompositor::GnomeRemoteDesktop.supports_wayland_socket());
    }

    #[test]
    fn build_launch_plan_rejects_relative_and_symlink_runtime_dir() {
        let spec = valid_spec();
        assert!(
            build_launch_plan(
                HeadlessWaylandCompositor::Weston,
                Path::new("/usr/bin/weston"),
                &spec,
                Path::new("relative/runtime"),
            )
            .is_err()
        );

        let target = unique_temp_path("symlink-target");
        let link = unique_temp_path("symlink-link");
        fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let res = build_launch_plan(
            HeadlessWaylandCompositor::Weston,
            Path::new("/usr/bin/weston"),
            &spec,
            &link,
        );
        let _ = fs::remove_file(&link);
        let _ = fs::remove_dir(&target);
        assert!(res.is_err());
    }

    #[test]
    fn live_probe_reports_render_nodes_and_compositors() {
        let probe = probe_headless_wayland_backends();
        println!(
            "live probe: render_nodes={:?} available={:?} recommended={:?}",
            probe.render_nodes, probe.available, probe.recommended
        );
        assert_eq!(
            probe.recommended,
            probe.available.first().map(|(compositor, _)| *compositor)
        );
        for node in &probe.render_nodes {
            assert!(validate_render_node(node).is_ok());
        }
        for (_, bin) in &probe.available {
            assert!(bin.is_absolute());
            assert!(is_executable_file(bin));
        }
    }

    #[test]
    fn gnome_remote_desktop_wait_for_socket_rejected_before_spawn() {
        let runtime_dir = unique_temp_path("grd-no-socket");
        let plan = build_launch_plan(
            HeadlessWaylandCompositor::GnomeRemoteDesktop,
            Path::new("/nonexistent/gnome-remote-desktop-daemon"),
            &valid_spec(),
            &runtime_dir,
        )
        .unwrap();
        assert_eq!(plan.wayland_display, None);
        let err = HeadlessWaylandSession::spawn_plan(plan, true, Duration::from_secs(1))
            .err()
            .expect("waiting for socket on GnomeRemoteDesktop must fail before spawn");
        assert!(
            err.contains("does not expose a Wayland client socket"),
            "unexpected err: {err}"
        );
        assert!(!runtime_dir.exists(), "runtime_dir must not be created");
    }

    #[test]
    fn dead_unlistening_socket_fails_readiness() {
        let dir = unique_temp_path("dead-sock");
        fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("dead-0");
        {
            let _listener = UnixListener::bind(&sock_path).unwrap();
        }
        assert!(
            fs::symlink_metadata(&sock_path)
                .unwrap()
                .file_type()
                .is_socket()
        );
        assert!(
            !is_socket_path_ready(&sock_path),
            "dead unlistening socket file must not pass readiness"
        );
        let _ = fs::remove_file(&sock_path);
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn preexisting_socket_rejected_before_spawn() {
        let runtime_dir = unique_temp_path("preexisting-sock");
        fs::create_dir_all(&runtime_dir).unwrap();
        let socket_name = "existing-0";
        let socket_path = runtime_dir.join(socket_name);
        let _listener = UnixListener::bind(&socket_path).unwrap();

        let plan = CompositorLaunchPlan {
            compositor: HeadlessWaylandCompositor::Weston,
            program: PathBuf::from("/nonexistent/should-not-spawn"),
            args: Vec::new(),
            env: vec![(
                "XDG_RUNTIME_DIR".to_string(),
                runtime_dir.to_str().unwrap().to_string(),
            )],
            runtime_dir: runtime_dir.clone(),
            wayland_display: Some(socket_name.to_string()),
        };

        let err = HeadlessWaylandSession::spawn_plan(plan, true, Duration::from_secs(1))
            .err()
            .expect("pre-existing socket must fail before spawn");
        assert!(err.contains("pre-existing"), "unexpected err: {err}");
        assert!(
            socket_path.exists(),
            "pre-existing socket must be untouched"
        );

        drop(_listener);
        let _ = fs::remove_file(&socket_path);
        let _ = fs::remove_dir(&runtime_dir);
    }

    #[test]
    fn gamescope_discovers_newly_created_socket_and_skips_preexisting() {
        let runtime_dir = unique_temp_path("gamescope-discover");
        fs::create_dir_all(&runtime_dir).unwrap();
        let stale_path = runtime_dir.join("wayland-0");
        let _stale_listener = UnixListener::bind(&stale_path).unwrap();

        let new_socket_name = "gamescope-0";
        let new_socket_path = runtime_dir.join(new_socket_name);
        let script = r#"
import os, socket, sys, time
sock_path = os.path.join(os.environ["XDG_RUNTIME_DIR"], sys.argv[1])
time.sleep(0.03)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(16)
srv.settimeout(0.2)
deadline = time.monotonic() + 30.0
try:
    while time.monotonic() < deadline:
        try:
            conn, _ = srv.accept()
            conn.close()
        except TimeoutError:
            pass
finally:
    srv.close()
"#;
        let plan = CompositorLaunchPlan {
            compositor: HeadlessWaylandCompositor::Gamescope,
            program: PathBuf::from("/usr/bin/python3"),
            args: vec![
                "-c".to_string(),
                script.to_string(),
                new_socket_name.to_string(),
            ],
            env: vec![(
                "XDG_RUNTIME_DIR".to_string(),
                runtime_dir.to_str().unwrap().to_string(),
            )],
            runtime_dir: runtime_dir.clone(),
            wayland_display: Some("wayland-0".to_string()),
        };

        let mut session =
            HeadlessWaylandSession::spawn_plan(plan, true, Duration::from_secs(3)).unwrap();
        assert_eq!(
            session.plan().wayland_display.as_deref(),
            Some(new_socket_name)
        );
        assert_eq!(session.wayland_socket_path(), Some(new_socket_path.clone()));
        assert!(session.is_running());
        session.shutdown().unwrap();
        assert!(!session.is_running());

        drop(_stale_listener);
        let _ = fs::remove_file(&new_socket_path);
        let _ = fs::remove_file(&stale_path);
        let _ = fs::remove_dir(&runtime_dir);
    }

    #[test]
    fn sway_discovers_wayland_1_and_skips_preexisting_wayland_0() {
        let runtime_dir = unique_temp_path("sway-discover");
        fs::create_dir_all(&runtime_dir).unwrap();
        let decoy_path = runtime_dir.join("wayland-0");
        let _decoy_listener = UnixListener::bind(&decoy_path).unwrap();

        let new_socket_name = "wayland-1";
        let new_socket_path = runtime_dir.join(new_socket_name);
        let script = r#"
import os, socket, sys, time
sock_path = os.path.join(os.environ["XDG_RUNTIME_DIR"], sys.argv[1])
time.sleep(0.03)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(16)
srv.settimeout(0.2)
deadline = time.monotonic() + 30.0
try:
    while time.monotonic() < deadline:
        try:
            conn, _ = srv.accept()
            conn.close()
        except TimeoutError:
            pass
finally:
    srv.close()
"#;
        let plan = CompositorLaunchPlan {
            compositor: HeadlessWaylandCompositor::Sway,
            program: PathBuf::from("/usr/bin/python3"),
            args: vec![
                "-c".to_string(),
                script.to_string(),
                new_socket_name.to_string(),
            ],
            env: vec![(
                "XDG_RUNTIME_DIR".to_string(),
                runtime_dir.to_str().unwrap().to_string(),
            )],
            runtime_dir: runtime_dir.clone(),
            wayland_display: None,
        };

        let start = Instant::now();
        let mut session =
            HeadlessWaylandSession::spawn_plan(plan, true, Duration::from_secs(3)).unwrap();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(
            session.plan().wayland_display.as_deref(),
            Some(new_socket_name)
        );
        assert_eq!(session.wayland_socket_path(), Some(new_socket_path.clone()));
        assert!(session.is_running());
        session.shutdown().unwrap();
        assert!(!session.is_running());

        drop(_decoy_listener);
        let _ = fs::remove_file(&new_socket_path);
        let _ = fs::remove_file(&decoy_path);
        let _ = fs::remove_dir(&runtime_dir);
    }

    #[test]
    fn early_crash_returns_immediately_without_waiting_full_timeout() {
        let runtime_dir = unique_temp_path("early-crash");
        let plan = CompositorLaunchPlan {
            compositor: HeadlessWaylandCompositor::Weston,
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".to_string(), "exit 7".to_string()],
            env: vec![(
                "XDG_RUNTIME_DIR".to_string(),
                runtime_dir.to_str().unwrap().to_string(),
            )],
            runtime_dir: runtime_dir.clone(),
            wayland_display: Some("crash-0".to_string()),
        };

        let start = Instant::now();
        let err = HeadlessWaylandSession::spawn_plan(plan, true, Duration::from_secs(5))
            .err()
            .expect("early exit should return error");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "early crash took too long: {:?}",
            start.elapsed()
        );
        assert!(
            err.contains("exited before socket"),
            "unexpected err: {err}"
        );
        assert!(!runtime_dir.exists(), "owned runtime dir should be removed");
    }

    #[test]
    fn socket_readiness_succeeds_promptly_and_rejects_plain_files() {
        let runtime_dir = unique_temp_path("ready");
        let socket_name = "ready-0";
        let socket_path = runtime_dir.join(socket_name);
        let script = r#"
import os, socket, sys, time
sock_path = os.path.join(os.environ["XDG_RUNTIME_DIR"], sys.argv[1])
time.sleep(0.03)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(16)
srv.settimeout(0.2)
deadline = time.monotonic() + 30.0
try:
    while time.monotonic() < deadline:
        try:
            conn, _ = srv.accept()
            conn.close()
        except TimeoutError:
            pass
finally:
    srv.close()
"#;
        let plan = CompositorLaunchPlan {
            compositor: HeadlessWaylandCompositor::Weston,
            program: PathBuf::from("/usr/bin/python3"),
            args: vec![
                "-c".to_string(),
                script.to_string(),
                socket_name.to_string(),
            ],
            env: vec![(
                "XDG_RUNTIME_DIR".to_string(),
                runtime_dir.to_str().unwrap().to_string(),
            )],
            runtime_dir: runtime_dir.clone(),
            wayland_display: Some(socket_name.to_string()),
        };

        // Plain regular file must NOT satisfy Unix socket readiness.
        let decoy_dir = unique_temp_path("decoy");
        fs::create_dir_all(&decoy_dir).unwrap();
        let decoy_file = decoy_dir.join("not-a-socket");
        fs::write(&decoy_file, b"decoy").unwrap();
        assert!(!is_socket_path_ready(&decoy_file));
        let _ = fs::remove_file(&decoy_file);
        let _ = fs::remove_dir(&decoy_dir);

        let start = Instant::now();
        let mut session =
            HeadlessWaylandSession::spawn_plan(plan, true, Duration::from_secs(3)).unwrap();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(session.is_running());
        assert_eq!(session.wayland_socket_path(), Some(socket_path));
        let mode = fs::symlink_metadata(&runtime_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        session.shutdown().unwrap();
        assert!(!session.is_running());
        assert!(session.child.is_none());
        assert!(!runtime_dir.exists());
        // Calling shutdown again after reaping is idempotent.
        session.shutdown().unwrap();
    }

    #[test]
    fn drop_terminates_child_and_removes_owned_runtime_dir_and_unix_socket() {
        let runtime_dir = unique_temp_path("drop-cleanup");
        let socket_name = "drop-0";
        let socket_path = runtime_dir.join(socket_name);
        let plan = CompositorLaunchPlan {
            compositor: HeadlessWaylandCompositor::Labwc,
            program: PathBuf::from("/bin/sleep"),
            args: vec!["60".to_string()],
            env: vec![(
                "XDG_RUNTIME_DIR".to_string(),
                runtime_dir.to_str().unwrap().to_string(),
            )],
            runtime_dir: runtime_dir.clone(),
            wayland_display: Some(socket_name.to_string()),
        };

        let pid;
        {
            let session =
                HeadlessWaylandSession::spawn_plan(plan, false, Duration::from_secs(1)).unwrap();
            let _listener = UnixListener::bind(&socket_path).unwrap();
            pid = session.child.as_ref().unwrap().id();
            assert!(Path::new(&format!("/proc/{pid}")).exists());
        }

        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "child pid {pid} should be reaped on drop"
        );
        assert!(!socket_path.exists(), "socket file should be removed");
        assert!(!runtime_dir.exists(), "owned runtime dir should be removed");
    }
}
