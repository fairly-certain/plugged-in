//! A one-shot local approval or an owner-pinned peer and output authorise a share.
//! No network message can open the window, select an output or renew consent.
use plugged_in_platform::{SeatAuthPolicy, verify_unix_peer_with_policy};
use plugged_in_session::{
    HostSourceMode, PinnedHostConfig, PrestartedMonitorCapture,
    audio::{AudioSource, desktop_mic_sink, desktop_mic_track_for_binding, desktop_track},
    camera::{desktop_camera_sink, desktop_camera_track_for_binding},
    linux_audio, run_desktop_host, run_desktop_host_with_camera,
};
use plugged_in_transport::TransportSession;
use std::fs::{self, Metadata};
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
#[cfg(test)]
use std::os::unix::fs::PermissionsExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::{Instant, sleep, timeout};

const LIVE: &str = "plugged-in-live-sound.sock";
const PROMPT: Duration = Duration::from_secs(90);
const START: Duration = Duration::from_secs(88);

fn private_dir(dir: &Path) -> Option<u32> {
    let meta = dir.symlink_metadata().ok()?;
    let uid = fs::metadata("/proc/self").ok()?.uid();
    (dir.is_absolute() && meta.is_dir() && meta.uid() == uid && meta.mode() & 0o077 == 0)
        .then_some(uid)
}

fn trusted(socket: &UnixStream, policy: &SeatAuthPolicy) -> bool {
    verify_unix_peer_with_policy(socket.as_raw_fd(), policy).is_ok_and(|peer| {
        !policy.enforces_client_allowlist()
            || peer
                .exe_path
                .as_deref()
                .and_then(Path::file_name)
                .is_some_and(|name| name == "plugged-in-desktop")
    })
}

struct SocketPath(PathBuf, Metadata);

impl SocketPath {
    fn current(&self) -> bool {
        self.0.symlink_metadata().is_ok_and(|m| {
            m.file_type().is_socket() && m.dev() == self.1.dev() && m.ino() == self.1.ino()
        })
    }
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        if self.current() {
            let _ = fs::remove_file(&self.0);
        }
    }
}

struct Live {
    // Unpublish before releasing the listener, even if the task is aborted.
    _path: SocketPath,
    listener: UnixListener,
}

impl Live {
    fn bind(dir: &Path) -> Option<Self> {
        let uid = private_dir(dir)?;
        // Serialise competing recoveries. Never wait for a lock on the video path.
        let directory = fs::File::open(dir).ok()?;
        directory.try_lock().ok()?;
        let path = dir.join(LIVE);
        if let Ok(old) = path.symlink_metadata() {
            // A datagram probe refuses a dead inode without consuming an accept
            // on a live stream listener (which returns EPROTOTYPE).
            if !old.file_type().is_socket()
                || old.uid() != uid
                || UnixDatagram::unbound().ok()?.connect(&path).err()?.kind()
                    != ErrorKind::ConnectionRefused
            {
                return None;
            }
            drop(SocketPath(path.clone(), old));
        }
        let listener = UnixListener::bind(&path).ok()?;
        let meta = path.symlink_metadata().ok()?;
        if !meta.file_type().is_socket() || meta.uid() != uid {
            return None;
        }
        let guard = SocketPath(path, meta);
        plugged_in_platform::linux::restrict_socket(&guard.0, &guard.1).ok()?;
        guard.current().then_some(Self {
            _path: guard,
            listener,
        })
    }

    async fn wait(&self, greeting: &[u8], policy: &SeatAuthPolicy) -> Option<(UnixStream, String)> {
        loop {
            let (mut socket, _) = self.listener.accept().await.ok()?;
            if trusted(&socket, policy) {
                let prompt = async {
                    socket.write_all(greeting).await.ok()?;
                    selected_output(&mut socket).await
                };
                match timeout(PROMPT, prompt).await {
                    Ok(Some(sink)) if connected(&socket) => return Some((socket, sink)),
                    Err(_) => {
                        let _ = socket.write_all(b"T").await;
                    }
                    _ => {}
                }
            }
            // Abandoned, expired and malformed prompts consume no authority.
            tokio::task::yield_now().await;
        }
    }
}

fn greeting(id: &str) -> Option<String> {
    (!id.is_empty() && id.len() <= 256 && !id.chars().any(|c| c.is_whitespace() || c.is_control()))
        .then(|| format!("LIVE1 {id}\n"))
}

fn connected(socket: &UnixStream) -> bool {
    matches!(socket.try_read(&mut [0]), Err(e) if e.kind() == ErrorKind::WouldBlock)
}

async fn legacy(dir: &Path, policy: &SeatAuthPolicy) -> Option<(UnixStream, String)> {
    let uid = private_dir(dir)?;
    let path = dir.join("plugged-in-sound.sock");
    let file = path.symlink_metadata().ok()?;
    if !file.file_type().is_socket() || file.uid() != uid || file.mode() & 0o077 != 0 {
        return None;
    }
    let mut socket = UnixStream::connect(path).await.ok()?;
    if !trusted(&socket, policy) {
        return None;
    }
    let sink = selected_output(&mut socket).await?;
    connected(&socket).then_some((socket, sink))
}

async fn selected_output(socket: &mut UnixStream) -> Option<String> {
    let mut name = String::new();
    let mut reader = BufReader::new(socket.take(264));
    reader.read_line(&mut name).await.ok()?;
    let sink = name.strip_prefix("SOUND1 ")?.strip_suffix('\n')?;
    (reader.buffer().is_empty() && valid_sink(sink)).then(|| sink.to_owned())
}

fn valid_sink(sink: &str) -> bool {
    linux_audio::valid_sink_name(sink)
}

fn parse_trusted_target(token: &str) -> Option<linux_audio::SinkTarget> {
    if token == linux_audio::FOLLOW_DEFAULT_TOKEN {
        Some(linux_audio::SinkTarget::FollowDefault)
    } else if valid_sink(token) {
        Some(linux_audio::SinkTarget::Pinned(token.to_owned()))
    } else {
        None
    }
}

// Only use this after verify_unix_peer_with_policy. Require the active
// installation as well as the release path allowlist (old builds can linger).
pub(super) fn installed_daemon(policy: &SeatAuthPolicy, exe: Option<&Path>) -> bool {
    let Some(exe) = exe else { return false };
    policy.enforces_client_allowlist()
        && exe.file_name().is_some_and(|name| name == "swd")
        && std::env::var_os("HOME").is_some_and(|home| {
            fs::canonicalize(PathBuf::from(home).join(".local/bin/swd"))
                .is_ok_and(|active| active == exe)
        })
}

// The normal View Screen action requests Auto. Gate trust on what the
// host actually selected, without granting Auto any physical wake rights.
pub(super) fn eligible(from_daemon: bool, requested: &str, resolved: &str) -> bool {
    use super::SourceMode;
    from_daemon
        && matches!(
            SourceMode::parse(requested),
            Some(SourceMode::Display | SourceMode::Auto)
        )
        && SourceMode::parse(resolved) == Some(SourceMode::Display)
}

// ~/.config/plugged-in/trusted-sound (0600 in a private directory):
// one line "dmn_<ULID> <PipeWire sink name | follow-default>\n".
// No network request can choose a device or alter consent. Pin the open inode so
// unlink + recreate cannot silently extend permission for this session.
struct TrustedOutput {
    path: PathBuf,
    file: fs::File,
    original: Metadata,
    target: linux_audio::SinkTarget,
}

impl TrustedOutput {
    fn for_peer(peer: &str) -> Option<Self> {
        let home = PathBuf::from(std::env::var_os("HOME")?);
        Self::load(home.join(".config/plugged-in/trusted-sound"), peer)
    }

    fn load(path: PathBuf, peer: &str) -> Option<Self> {
        let id = peer.strip_prefix("dmn_")?;
        if id.len() != 26
            || !id
                .bytes()
                .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
        {
            return None;
        }
        let uid = private_dir(path.parent()?)?;
        let original = path.symlink_metadata().ok()?;
        if !original.is_file()
            || original.uid() != uid
            || original.mode() & 0o7777 != 0o600
            || original.nlink() != 1
            || original.len() > 287
        {
            return None;
        }
        let file = fs::File::open(&path).ok()?;
        let opened = file.metadata().ok()?;
        if opened.dev() != original.dev() || opened.ino() != original.ino() {
            return None;
        }
        let mut line = String::new();
        std::io::Read::read_to_string(&mut std::io::Read::take(&file, 288), &mut line).ok()?;
        let (expected, sink_token) = line.strip_suffix('\n')?.split_once(' ')?;
        if expected != peer {
            return None;
        }
        let target = parse_trusted_target(sink_token)?;
        let output = Self {
            path,
            file,
            original,
            target,
        };
        output.current().then_some(output)
    }

    fn current(&self) -> bool {
        let original = &self.original;
        self.path.parent().and_then(private_dir) == Some(original.uid())
            && self.file.metadata().is_ok_and(|m| m.nlink() == 1)
            && self.path.symlink_metadata().is_ok_and(|m| {
                m.dev() == original.dev()
                    && m.ino() == original.ino()
                    && m.ctime() == original.ctime()
                    && m.ctime_nsec() == original.ctime_nsec()
                    && m.mode() == original.mode()
                    && m.uid() == original.uid()
            })
    }

    async fn hold(self, source: AudioSource, binding: &str, runtime_dir: &Path) {
        if !self.current() || !source.authorise() {
            return;
        }
        // Only a live viewer request for this track can start capture.
        while !source.requested() {
            if source.revoked() || !self.current() {
                return;
            }
            sleep(Duration::from_millis(25)).await;
        }
        if !self.current() {
            return;
        }
        let virtual_sink = if silent_host_sink_enabled() {
            let dir_owned = runtime_dir.to_path_buf();
            tokio::task::spawn_blocking(move || {
                let mut vs = linux_audio::EphemeralVirtualSink::spawn(&dir_owned)?;
                vs.activate_as_default()?;
                Ok::<_, String>(vs)
            })
            .await
            .ok()
            .and_then(|res| match res {
                Ok(vs) => Some(vs),
                Err(err) => {
                    eprintln!("[plugged-in-seat] silent-host virtual sink unavailable: {err}");
                    None
                }
            })
        } else {
            None
        };
        // Re-verify trusted-sound consent after potentially waiting up to 2 s for virtual sink activation.
        if !self.current() {
            if let Some(vs) = virtual_sink {
                let _ = tokio::task::spawn_blocking(move || drop(vs)).await;
            }
            return;
        }
        let target = if let Some(ref vs) = virtual_sink {
            linux_audio::SinkTarget::Pinned(vs.node_name().to_owned())
        } else {
            self.target.clone()
        };
        let Ok(capture) = linux_audio::start_target(source, desktop_track(binding), target) else {
            if let Some(vs) = virtual_sink {
                let _ = tokio::task::spawn_blocking(move || drop(vs)).await;
            }
            return;
        };
        while !capture.is_finished() && self.current() {
            sleep(Duration::from_millis(100)).await;
        }
        drop(capture);
        if let Some(vs) = virtual_sink {
            let _ = tokio::task::spawn_blocking(move || drop(vs)).await;
        }
    }
}

fn silent_host_sink_enabled() -> bool {
    matches!(
        std::env::var("PLUGGED_IN_SILENT_HOST_SINK").ok().as_deref(),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

async fn hold(mut socket: UnixStream, sink: String, source: AudioSource, binding: &str) {
    if !connected(&socket) || !source.authorise() {
        return;
    }
    let deadline = Instant::now() + START;
    let mut byte = [0];
    // EOF and unexpected input both withdraw permission. Never retain the
    // grant across a reconnect, a new screen share or a closed window.
    while !source.requested() {
        if source.revoked() {
            return;
        }
        tokio::select! {
            biased;
            _ = socket.read(&mut byte) => return,
            () = tokio::time::sleep_until(deadline) => {
                let _ = socket.write_all(b"T").await;
                return;
            }
            () = sleep(Duration::from_millis(10)) => {}
        }
    }
    if !connected(&socket) {
        return;
    }
    let Ok(capture) = linux_audio::start(source, desktop_track(binding), sink) else {
        let _ = socket.write_all(b"E").await;
        return;
    };
    let mut started = false;
    loop {
        tokio::select! {
            biased;
            _ = socket.read(&mut byte) => return,
            () = sleep(Duration::from_millis(if started { 100 } else { 10 })) => {
                if capture.is_finished() {
                    if capture.failed() {
                        let _ = socket.write_all(b"E").await;
                    }
                    return;
                }
                if !started && capture.started() {
                    if socket.write_all(b"1").await.is_err() {
                        return;
                    }
                    started = true;
                } else if !started && Instant::now() >= deadline {
                    let _ = socket.write_all(b"T").await;
                    return;
                }
            }
        }
    }
}

/// Session permission gate for uplink microphone capture/virtual mic.
/// View-only sessions (`!allow_input`) and explicit `Some(false)` ALWAYS deny.
pub(super) const fn mic_permitted(allow_input: bool, allow_mic: Option<bool>) -> bool {
    allow_input
        && match allow_mic {
            Some(v) => v,
            None => true,
        }
}

/// Session permission gate for uplink camera capture/virtual camera.
/// View-only sessions (`!allow_input`) and explicit `Some(false)` ALWAYS deny.
pub(super) const fn camera_permitted(allow_input: bool, allow_camera: Option<bool>) -> bool {
    allow_input
        && match allow_camera {
            Some(v) => v,
            None => true,
        }
}

fn parse_linux_default_enabled(value: Option<&str>) -> bool {
    !matches!(value, Some("0" | "false" | "FALSE" | "no" | "NO"))
}

/// Linux PipeWire virtual microphone defaults to **enabled** when available and the
/// session permits `allow_mic`. Set `PLUGGED_IN_HOST_VIRTUAL_MIC=0` to disable.
/// (macOS HAL remains opt-in until Developer ID notarisation is wired; see `mac_sound.rs`.)
fn virtual_mic_enabled() -> bool {
    parse_linux_default_enabled(std::env::var("PLUGGED_IN_HOST_VIRTUAL_MIC").ok().as_deref())
}

fn open_virtual_mic(
    binding: &str,
    allow_input: bool,
    allow_mic: Option<bool>,
) -> Option<plugged_in_session::audio::MicSink> {
    if !mic_permitted(allow_input, allow_mic) || !virtual_mic_enabled() {
        return None;
    }
    let track = desktop_mic_track_for_binding(binding);
    match desktop_mic_sink(track) {
        Ok(sink) => {
            let mut sink = sink;
            sink.set_mic_enabled(true);
            Some(sink)
        }
        Err(err) => {
            eprintln!("[plugged-in-seat] virtual microphone unavailable: {err}");
            None
        }
    }
}

/// Linux PipeWire virtual camera defaults to **enabled** when available and the
/// session permits `allow_camera`. Set `PLUGGED_IN_HOST_VIRTUAL_CAMERA=0` (or legacy
/// `PLUGGED_IN_HOST_VIRTUAL_CAM=0`) to disable.
/// (macOS CMIOExtension remains opt-in until Developer ID notarisation is wired; see `mac_sound.rs`.)
fn virtual_cam_enabled() -> bool {
    let val = std::env::var("PLUGGED_IN_HOST_VIRTUAL_CAMERA")
        .ok()
        .or_else(|| std::env::var("PLUGGED_IN_HOST_VIRTUAL_CAM").ok());
    parse_linux_default_enabled(val.as_deref())
}

fn open_virtual_cam(
    binding: &str,
    allow_input: bool,
    allow_camera: Option<bool>,
) -> Option<plugged_in_session::camera::CameraSink> {
    if !camera_permitted(allow_input, allow_camera) || !virtual_cam_enabled() {
        return None;
    }
    let track = desktop_camera_track_for_binding(binding);
    match desktop_camera_sink(track) {
        Ok(mut sink) => {
            sink.set_camera_enabled(true);
            Some(sink)
        }
        Err(err) => {
            eprintln!("[plugged-in-seat] virtual camera unavailable: {err}");
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    cfg: PinnedHostConfig,
    prestarted: Option<PrestartedMonitorCapture>,
    binding: &str,
    session: &str,
    policy: &SeatAuthPolicy,
    authenticated_peer: Option<&str>,
    allow_mic: Option<bool>,
    allow_camera: Option<bool>,
) -> Result<(), String> {
    if cfg.source != HostSourceMode::Display
        || cfg.media_session.as_quinn().is_none()
        || cfg.control_session.as_quinn().is_none()
        || cfg.media_session.network_path().is_relayed()
    {
        return run_desktop_host(cfg, prestarted, None).await;
    }
    let allow_input = cfg.permissions == plugged_in_protocol::ScreenPermission::Interactive;
    let mic = open_virtual_mic(binding, allow_input, allow_mic);
    let cam = open_virtual_cam(binding, allow_input, allow_camera);
    let (Some(dir), Some(hello)) = (std::env::var_os("XDG_RUNTIME_DIR"), greeting(session)) else {
        return run_desktop_host_with_camera(cfg, prestarted, None, mic, cam).await;
    };
    let dir = PathBuf::from(dir);
    if private_dir(&dir).is_some() {
        let dir_reconcile = dir.clone();
        let _ = tokio::task::spawn_blocking(move || {
            linux_audio::reconcile_stale_virtual_sink_states(&dir_reconcile);
        })
        .await;
    }
    let mut shutdown = cfg.shutdown.clone();
    let media = cfg.media_session.clone();
    let (source, grant) = AudioSource::pending(desktop_track(binding));
    let video = run_desktop_host_with_camera(cfg, prestarted, Some(grant), mic, cam);
    tokio::pin!(video);
    let sound = async {
        let live = Live::bind(&dir);
        // Probe legacy consent once at startup. Never claim a pre-grant
        // intended for the next share once this session is underway.
        let approval = timeout(Duration::from_secs(1), legacy(&dir, policy)).await;
        let (socket, sink) = match approval {
            Ok(Some(approval)) => {
                drop(live);
                approval
            }
            _ => {
                if let Some(output) = authenticated_peer.and_then(TrustedOutput::for_peer) {
                    drop(live);
                    return output.hold(source, binding, &dir).await;
                }
                let Some(listener) = live else { return };
                let Some(approval) = listener.wait(hello.as_bytes(), policy).await else {
                    return;
                };
                approval
            }
        };
        hold(socket, sink, source, binding).await;
    };
    tokio::select! {
        biased;
        result = &mut video => result,
        () = super::wait_for_shutdown(&mut shutdown) => video.await,
        () = async {
            while !media.network_path().is_relayed() {
                sleep(Duration::from_millis(200)).await;
            }
        } => video.await,
        () = sound => video.await,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn view_only_or_denied_sessions_refuse_virtual_mic_and_camera_even_direct() {
        // View-only sessions NEVER start uplink mic or camera even with explicit Some(true).
        assert!(!mic_permitted(false, None));
        assert!(!mic_permitted(false, Some(false)));
        assert!(!mic_permitted(false, Some(true)));
        assert!(open_virtual_mic("direct-binding", false, None).is_none());
        assert!(open_virtual_mic("direct-binding", false, Some(true)).is_none());

        assert!(!camera_permitted(false, None));
        assert!(!camera_permitted(false, Some(false)));
        assert!(!camera_permitted(false, Some(true)));
        assert!(open_virtual_cam("direct-binding", false, None).is_none());
        assert!(open_virtual_cam("direct-binding", false, Some(true)).is_none());

        // Interactive sessions deny when explicitly set to Some(false).
        assert!(!mic_permitted(true, Some(false)));
        assert!(open_virtual_mic("direct-binding", true, Some(false)).is_none());
        assert!(!camera_permitted(true, Some(false)));
        assert!(open_virtual_cam("direct-binding", true, Some(false)).is_none());

        // Interactive sessions permit when omitted (None) or Some(true).
        assert!(mic_permitted(true, None));
        assert!(mic_permitted(true, Some(true)));
        assert!(camera_permitted(true, None));
        assert!(camera_permitted(true, Some(true)));
    }

    #[test]
    fn linux_virtual_mic_and_camera_default_enabled_with_zero_opt_out() {
        for value in [None, Some(""), Some("1"), Some("true"), Some("yes")] {
            assert!(parse_linux_default_enabled(value));
        }
        for value in [
            Some("0"),
            Some("false"),
            Some("FALSE"),
            Some("no"),
            Some("NO"),
        ] {
            assert!(!parse_linux_default_enabled(value));
        }
    }

    #[test]
    fn auto_must_resolve_to_the_authorised_physical_display() {
        for requested in ["display", "auto"] {
            assert!(eligible(true, requested, "display"));
            assert!(!eligible(false, requested, "display"));
            for resolved in ["auto", "virtual", "synthetic", "", "unknown"] {
                assert!(!eligible(true, requested, resolved));
            }
        }
        for requested in ["virtual", "synthetic", "", "unknown"] {
            assert!(!eligible(true, requested, "display"));
        }
    }

    use super::*;
    #[tokio::test]
    async fn one_shot_local_grant_requires_a_complete_output_name() {
        for (msg, expected) in [
            ("SOUND1 test-speaker\n", Some("test-speaker")),
            ("SOUND1 \n", None),
            ("SOUND1 -option\n", None),
            ("SOUND1 sink name\n", None),
            ("SOUND1 speaker\0\n", None),
            ("SOUND1 speaker\nSTOP\n", None),
            ("SOUND1 speaker", None),
            ("speaker\n", None),
        ] {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            client.write_all(msg.as_bytes()).await.unwrap();
            drop(client);
            assert_eq!(selected_output(&mut server).await.as_deref(), expected);
        }
    }

    #[test]
    fn only_a_single_bounded_session_identifier_is_announced() {
        assert_eq!(greeting("abc-123").unwrap(), "LIVE1 abc-123\n");
        assert!(greeting(&"x".repeat(256)).is_some());
        for id in ["", "a b", "abc\n", "a\0b", "a\u{85}", &"a".repeat(257)] {
            assert!(greeting(id).is_none());
        }
    }

    struct Runtime(PathBuf);
    impl Runtime {
        fn new(tag: &str) -> Self {
            use std::os::unix::fs::DirBuilderExt;
            let path = std::env::temp_dir().join(format!("pi-sound-{}-{tag}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Runtime {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const PEER: &str = "dmn_01JBQB3C4D5E6F7G8H9J0K1M2N";

    fn config(dir: &Runtime) -> PathBuf {
        let path = dir.0.join("trusted-sound");
        fs::write(&path, format!("{PEER} alsa_output.test-1\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    #[test]
    fn only_a_release_daemon_can_attest_a_peer() {
        let release = SeatAuthPolicy::Release {
            team_id: String::new(),
        };
        assert!(!installed_daemon(&release, None));
        assert!(!installed_daemon(
            &release,
            Some(Path::new("/tmp/plugged-in-desktop"))
        ));
        assert!(!installed_daemon(
            &SeatAuthPolicy::DevSameUid,
            Some(Path::new("/tmp/swd"))
        ));
    }

    #[test]
    fn exact_peer_and_single_pinned_or_follow_default_output_only() {
        let dir = Runtime::new("pins");
        let path = config(&dir);
        assert_eq!(
            TrustedOutput::load(path.clone(), PEER).unwrap().target,
            linux_audio::SinkTarget::Pinned("alsa_output.test-1".to_owned())
        );
        fs::write(&path, format!("{PEER} follow-default\n")).unwrap();
        assert_eq!(
            TrustedOutput::load(path.clone(), PEER).unwrap().target,
            linux_audio::SinkTarget::FollowDefault
        );
        assert!(TrustedOutput::load(path.clone(), "dmn_01JBQB3C4D5E6F7G8H9J0K1M2P").is_none());
        for peer in ["*", "my-mac", "dmn_", ""] {
            fs::write(&path, format!("{peer} speaker\n")).unwrap();
            assert!(TrustedOutput::load(path.clone(), peer).is_none());
        }
        for sink in [
            "",
            "*",
            "-a",
            "foo bar",
            "foo\npeer output",
            "foo\0",
            "@DEFAULT_SINK@",
            "PluggedInMic",
            "PluggedInMic-123-1",
        ] {
            fs::write(&path, format!("{PEER} {sink}\n")).unwrap();
            assert!(TrustedOutput::load(path.clone(), PEER).is_none());
        }
    }

    #[test]
    fn replacement_and_permission_changes_revoke_trust() {
        let dir = Runtime::new("revocation");
        let path = config(&dir);
        let first = TrustedOutput::load(path.clone(), PEER).unwrap();
        fs::remove_file(&path).unwrap();
        config(&dir);
        assert!(!first.current());
        let next = TrustedOutput::load(path.clone(), PEER).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!next.current());
        assert!(TrustedOutput::load(path.clone(), PEER).is_none());
        config(&dir);
        let link = dir.0.join("alias");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(TrustedOutput::load(link, PEER).is_none());
        fs::hard_link(&path, dir.0.join("hard")).unwrap();
        assert!(TrustedOutput::load(path, PEER).is_none());
    }

    #[tokio::test]
    async fn idle_peer_waits_for_request_and_honours_removal() {
        let dir = Runtime::new("idle");
        let path = config(&dir);
        let output = TrustedOutput::load(path.clone(), PEER).unwrap();
        let (source, _grant) = AudioSource::pending(desktop_track("test"));
        let hold = output.hold(source, "test", &dir.0);
        tokio::pin!(hold);
        tokio::select! {
            biased;
            () = &mut hold => panic!("idle approval must wait for the viewer"),
            () = tokio::task::yield_now() => {}
        }
        fs::remove_file(&path).unwrap();
        timeout(Duration::from_secs(2), hold).await.unwrap();
    }

    #[tokio::test]
    async fn recover_only_a_dead_socket_and_never_unlink_a_replacement() {
        let dir = Runtime::new("recover");
        let path = dir.0.join(LIVE);
        drop(UnixListener::bind(&path).unwrap()); // Crash left an inode.
        let first = Live::bind(&dir.0).unwrap();
        assert_eq!(path.symlink_metadata().unwrap().mode() & 0o777, 0o600);
        assert!(Live::bind(&dir.0).is_none());
        fs::remove_file(&path).unwrap();
        let second = Live::bind(&dir.0).unwrap();
        drop(first);
        assert!(UnixStream::connect(&path).await.is_ok());
        drop(second);
        assert!(!path.exists());
        fs::write(&path, "keep").unwrap();
        assert!(Live::bind(&dir.0).is_none());
        assert_eq!(fs::read(&path).unwrap(), b"keep");
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(dir.0.join("missing"), &path).unwrap();
        assert!(Live::bind(&dir.0).is_none());
        assert!(path.is_symlink());
        fs::remove_file(&path).unwrap();
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Live::bind(&dir.0).is_none());
    }

    async fn prompt(path: &Path) -> UnixStream {
        let mut client = UnixStream::connect(path).await.unwrap();
        let mut line = [0; 14];
        client.read_exact(&mut line).await.unwrap();
        assert_eq!(&line, b"LIVE1 current\n");
        client
    }

    #[tokio::test]
    async fn cancelled_prompts_can_retry_but_never_reach_a_replacement_listener() {
        let dir = Runtime::new("cancel");
        let path = dir.0.join(LIVE);
        let live = Live::bind(&dir.0).unwrap();
        let server = tokio::spawn(async move {
            live.wait(b"LIVE1 current\n", &SeatAuthPolicy::DevSameUid)
                .await
                .unwrap()
        });
        timeout(Duration::from_secs(3), async {
            drop(prompt(&path).await);
            let mut invalid = prompt(&path).await;
            invalid.write_all(b"SOUND1 -bad\n").await.unwrap();
            assert_eq!(invalid.read(&mut [0]).await.unwrap(), 0);
            let mut client = prompt(&path).await;
            client.write_all(b"SOUND1 test\n").await.unwrap();
            let (socket, sink) = server.await.unwrap();
            assert_eq!(sink, "test");
            assert!(!path.exists());
            let _next = Live::bind(&dir.0).unwrap();
            drop(socket);
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn abandoning_the_share_closes_a_pinned_prompt() {
        let dir = Runtime::new("abort");
        let path = dir.0.join(LIVE);
        let live = Live::bind(&dir.0).unwrap();
        let server = tokio::spawn(async move {
            live.wait(b"LIVE1 current\n", &SeatAuthPolicy::DevSameUid)
                .await
        });
        let mut client = timeout(Duration::from_secs(3), prompt(&path))
            .await
            .unwrap();
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        assert!(!path.exists());
        let _next = Live::bind(&dir.0).unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert!(client.write_all(b"SOUND1 old\n").await.is_err());
    }

    #[tokio::test]
    async fn legacy_consent_waits_for_a_viewer_and_closes_on_revocation() {
        let dir = Runtime::new("legacy");
        let path = dir.0.join("plugged-in-sound.sock");
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let (source, grant) = AudioSource::pending(desktop_track("binding"));
        let host = async {
            let (socket, sink) = legacy(&dir.0, &SeatAuthPolicy::DevSameUid).await.unwrap();
            assert_eq!(sink, "test");
            hold(socket, sink, source, "binding").await;
        };
        let ui = async {
            let (mut client, _) = listener.accept().await.unwrap();
            client.write_all(b"SOUND1 test\n").await.unwrap();
            assert!(
                timeout(Duration::from_millis(40), client.read_u8())
                    .await
                    .is_err()
            );
            drop(grant);
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        };
        timeout(Duration::from_secs(3), async { tokio::join!(host, ui) })
            .await
            .unwrap();
    }
}
