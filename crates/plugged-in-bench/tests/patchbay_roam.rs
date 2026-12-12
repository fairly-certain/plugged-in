//! `W3-06`: real-kernel NAT, roaming, MTU and link-degradation lab for the dual `VO`/`VI` QUIC
//! transport (provenance: `permissive-with-attribution`).
//!
//! Built on [`patchbay` 0.8](https://github.com/n0-computer/patchbay) (MIT OR Apache-2.0,
//! n0-computer). Every node is a real Linux network namespace wired with veth pairs, `nftables`
//! NAT/firewall rules and `tc netem`/`tbf` qdiscs, so `plugged-in-transport` sees exactly what it
//! would see on separate machines. The degraded-link rung names (congested Wi-Fi, weak LTE,
//! bufferbloated cellular) follow `iroh/tests/patchbay/degrade.rs` (MIT OR Apache-2.0,
//! n0-computer); the link parameters are patchbay's own `LinkCondition` presets.
//!
//! Six scenarios drive the REAL production stack (`QuicPeer` / `PeerSession` with
//! `SessionRole::Input` (`VO`) and `SessionRole::Media` (`VI`), `rebind_and_flush()`,
//! `TransportError::OversizedDatagram`, `TwoLanePacker`, `ReceiverKeyState`,
//! `slice_encoded_frame` / `FrameReassembler`):
//!
//! 1. Full-cone vs symmetric vs double NAT mapping/filtering, then conntrack flush (forced
//!    mapping expiry) recovered via `rebind_and_flush()`.
//! 2. Client-side (viewer, dual-NIC Wi-Fi -> Ethernet default-route switch) and server-side
//!    (host, `HostDialsViewer`, Wi-Fi router -> wired router replug) uplink switches, plus an
//!    IPv4 -> IPv6 -> dual-stack transition.
//! 3. Temporary no-WAN isolation with keys held/released during the outage: `0` stuck keys
//!    after recovery and live session resumption.
//! 4. Mid-stream kernel MTU collapse (`1500 -> 1248` link MTU, `~1452 -> 1200` QUIC payload)
//!    during 120 Hz `VI` streaming with uninterrupted `VO` input.
//! 5. Gilbert-Elliott degraded links across the three rungs.
//! 6. Dual `VO`/`VI` socket isolation under load, then fixed-port recovery after a NAT rebind.
//!
//! `harness = false`: `main()` enters the user namespace with `patchbay::init_userns()` BEFORE
//! any thread (and so any Tokio runtime) exists, because `unshare(CLONE_NEWUSER)` fails with
//! `EINVAL` in a multi-threaded process. Unsupported hosts fail loudly; nothing is skipped.
//!
//! Run: `cargo test --release -p plugged-in-bench --test patchbay_roam -- --nocapture [FILTER]`

#[cfg(not(target_os = "linux"))]
fn main() {
    // `--list` must stay machine-readable for test runners: an empty listing.
    if std::env::args().any(|arg| arg == "--list") {
        return;
    }
    println!(
        "patchbay_roam: not run on {}: the real-kernel NAT/roaming lab needs Linux network and \
         user namespaces (unshare(CLONE_NEWUSER|CLONE_NEWNET)) plus `nft`, `tc`, `ip` and \
         `conntrack`. It runs in Linux CI (.github/workflows/ci-test.yml) or on any Linux host.",
        std::env::consts::OS
    );
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(target_os = "linux")]
mod linux {
    use std::future::Future;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::pin::Pin;
    use std::process::{ExitCode, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use patchbay::{
        Device, IfaceConfig, IpSupport, Lab, LinkCondition, LinkDirection, Nat, Router,
    };
    use plugged_in_core::TwoLanePacker;
    use plugged_in_media::{
        EncodedFrame, FrameReassembler, SliceConfig, VideoCodec, slice_encoded_frame,
    };
    use plugged_in_platform::BufferProfile;
    use plugged_in_protocol::hid::{HidKey, KEY_A, KEY_LEFT_CTRL, KEY_LEFT_SHIFT, KEY_TAB};
    use plugged_in_protocol::{
        ControlMessage, INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, MouseAccumulator, PressedKeys,
        ReceiverKeyState, SeqWindow,
    };
    use plugged_in_transport::{
        InputSender, PathKind, PeerSession, QuicPeer, SessionRole, TrafficClass, TransportError,
    };
    use rand::{Rng, SeedableRng};
    use rand_chacha::ChaCha8Rng;
    use tokio::task::JoinHandle;
    use tokio::time::{Interval, MissedTickBehavior};

    type BoxError = Box<dyn std::error::Error + Send + Sync>;
    type Res<T> = Result<T, BoxError>;
    type BoxFut = Pin<Box<dyn Future<Output = Res<String>>>>;

    macro_rules! bail {
        ($($arg:tt)+) => {
            return Err(BoxError::from(format!($($arg)+)))
        };
    }

    macro_rules! ensure {
        ($cond:expr, $($arg:tt)+) => {
            if !$cond {
                bail!($($arg)+);
            }
        };
    }

    /// QUIC handshake budget (ML-DSA-65 RPK, debug builds included).
    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
    /// Recovery budget after a NAT flush, uplink switch or WAN restore. Stays below the `VO`
    /// 4 s idle timeout so a "recovery" can never be a silent reconnect.
    const RECOVERY_DEADLINE: Duration = Duration::from_secs(3);
    /// Per-scenario wall-clock cap (release builds finish far below it).
    const SCENARIO_TIMEOUT: Duration = Duration::from_secs(90);
    /// 120 Hz input / video cadence.
    const TICK_120HZ: Duration = Duration::from_micros(8_333);
    /// Focus epoch stamped on every input event.
    const INPUT_EPOCH: u32 = 1;
    /// This lab binds and connects with DirectLan. The 48 KiB queue is for Tailscale.
    const LAN_VI_DATAGRAM_QUEUE: usize = 128 * 1024;
    /// `SessionRole::Input` QUIC datagram send queue (invariant 1).
    const VO_DATAGRAM_QUEUE: usize = 1024 * 1024;
    /// QUIC base UDP payload (`initial_mtu`) that black-hole detection falls back to.
    const QUIC_BASE_UDP_PAYLOAD: u16 = 1200;
    /// Probe datagram tag.
    const PROBE_MAGIC: [u8; 4] = *b"PBRP";
    /// Viewer -> host keyframe request on the `VI` session (stands in for `VACK`
    /// `needs_keyframe`).
    const KEYFRAME_REQUEST: &[u8; 4] = b"PIKR";
    /// Minimum spacing between keyframe requests.
    const KEYFRAME_REQUEST_SPACING: Duration = Duration::from_millis(50);

    // -----------------------------------------------------------------------------------------
    // Entry point: userns bootstrap, prerequisite checks, libtest-compatible CLI
    // -----------------------------------------------------------------------------------------

    struct Scenario {
        name: &'static str,
        run: fn() -> BoxFut,
    }

    const SCENARIOS: [Scenario; 6] = [
        Scenario {
            name: "s1_nat_cone_symmetric_double_nat_conntrack_rebind",
            run: run_s1,
        },
        Scenario {
            name: "s2_uplink_switch_wifi_ethernet_and_ip_family",
            run: run_s2,
        },
        Scenario {
            name: "s3_no_wan_isolation_zero_stuck_keys",
            run: run_s3,
        },
        Scenario {
            name: "s4_mid_stream_mtu_drop_120hz",
            run: run_s4,
        },
        Scenario {
            name: "s5_gilbert_elliott_degraded_links",
            run: run_s5,
        },
        Scenario {
            name: "s6_dual_vo_vi_sockets_fixed_port_recovery",
            run: run_s6,
        },
    ];

    fn run_s1() -> BoxFut {
        Box::pin(scenario_nat_conntrack())
    }
    fn run_s2() -> BoxFut {
        Box::pin(scenario_uplink_switch())
    }
    fn run_s3() -> BoxFut {
        Box::pin(scenario_no_wan_isolation())
    }
    fn run_s4() -> BoxFut {
        Box::pin(scenario_mtu_drop())
    }
    fn run_s5() -> BoxFut {
        Box::pin(scenario_degraded_links())
    }
    fn run_s6() -> BoxFut {
        Box::pin(scenario_dual_socket_fixed_port())
    }

    #[derive(Default)]
    struct Cli {
        filters: Vec<String>,
        skips: Vec<String>,
        exact: bool,
        list: bool,
        ignored_only: bool,
    }

    impl Cli {
        /// Accept the libtest flags `cargo test` forwards to a `harness = false` binary
        /// (`--nocapture`, `--exact`, `--skip`, `--list`, ...) plus positional name filters.
        fn parse() -> Self {
            let mut cli = Self::default();
            let mut args = std::env::args().skip(1);
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--list" => cli.list = true,
                    "--exact" => cli.exact = true,
                    "--ignored" => cli.ignored_only = true,
                    "--skip" => cli.skips.extend(args.next()),
                    "--test-threads" | "--format" | "--color" | "--logfile" | "--shuffle-seed"
                    | "-Z" => {
                        let _ = args.next();
                    }
                    flag if flag.starts_with("--skip=") => {
                        cli.skips.push(flag["--skip=".len()..].to_owned());
                    }
                    flag if flag.starts_with('-') => {}
                    filter => cli.filters.push(filter.to_owned()),
                }
            }
            cli
        }

        fn selects(&self, name: &str) -> bool {
            if self.ignored_only || self.skips.iter().any(|s| name.contains(s.as_str())) {
                return false;
            }
            self.filters.is_empty()
                || self.filters.iter().any(|f| {
                    if self.exact {
                        f == name
                    } else {
                        name.contains(f.as_str())
                    }
                })
        }
    }

    pub(crate) fn main() -> ExitCode {
        // MUST be the first thing the process does: no thread may exist yet.
        let userns = patchbay::init_userns();
        let _ = clock();
        let cli = Cli::parse();

        if cli.list {
            for s in SCENARIOS.iter().filter(|s| cli.selects(s.name)) {
                println!("{}: test", s.name);
            }
            return ExitCode::SUCCESS;
        }

        if let Err(err) = userns {
            eprintln!(
                "patchbay_roam: FAILED: cannot enter an unprivileged user namespace: {err:#}\n\
                 {}\n\
                 This gate is never skipped silently: a pass without real namespaces would hide \
                 NAT/roaming regressions.",
                userns_fix_hint()
            );
            return ExitCode::FAILURE;
        }
        if let Err(err) = patchbay::check_caps() {
            eprintln!(
                "patchbay_roam: FAILED: user namespace lacks CAP_NET_ADMIN/CAP_NET_RAW/\
                 CAP_SYS_ADMIN: {err:#}\n{}",
                userns_fix_hint()
            );
            return ExitCode::FAILURE;
        }
        if let Err(missing) = check_tools() {
            eprintln!(
                "patchbay_roam: FAILED: missing host tools: {missing}.\n\
                 Install them, e.g. `sudo apt-get install -y nftables iproute2 conntrack`. \
                 patchbay applies tc impairments best-effort, so a missing `tc` would otherwise \
                 turn every degraded-link scenario into a silent clean-link pass."
            );
            return ExitCode::FAILURE;
        }

        let selected: Vec<&Scenario> = SCENARIOS.iter().filter(|s| cli.selects(s.name)).collect();
        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                eprintln!("patchbay_roam: FAILED: cannot build the Tokio runtime: {err}");
                return ExitCode::FAILURE;
            }
        };

        println!("\nrunning {} tests", selected.len());
        let suite_start = Instant::now();
        let mut failed = Vec::new();
        for scenario in &selected {
            let start = Instant::now();
            let outcome = runtime
                .block_on(async { tokio::time::timeout(SCENARIO_TIMEOUT, (scenario.run)()).await });
            let elapsed = start.elapsed();
            match outcome {
                Ok(Ok(report)) => {
                    println!(
                        "test {} ... ok ({elapsed:.2?})\n    {report}",
                        scenario.name
                    );
                }
                Ok(Err(err)) => {
                    println!(
                        "test {} ... FAILED ({elapsed:.2?})\n    {err}",
                        scenario.name
                    );
                    failed.push(scenario.name);
                }
                Err(_) => {
                    println!(
                        "test {} ... FAILED (timed out after {SCENARIO_TIMEOUT:?})",
                        scenario.name
                    );
                    failed.push(scenario.name);
                }
            }
        }
        let verdict = if failed.is_empty() { "ok" } else { "FAILED" };
        println!(
            "\ntest result: {verdict}. {} passed; {} failed; finished in {:.2?}\n",
            selected.len() - failed.len(),
            failed.len(),
            suite_start.elapsed()
        );
        if failed.is_empty() {
            ExitCode::SUCCESS
        } else {
            println!("failures: {}", failed.join(", "));
            ExitCode::FAILURE
        }
    }

    fn userns_fix_hint() -> String {
        let read = |path: &str| {
            std::fs::read_to_string(path)
                .map(|v| v.trim().to_owned())
                .unwrap_or_else(|_| "n/a".to_owned())
        };
        format!(
            "Host settings: kernel.apparmor_restrict_unprivileged_userns={}, \
             kernel.unprivileged_userns_clone={}, user.max_user_namespaces={}.\n\
             Fix: Ubuntu 23.10+/24.04: `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`; \
             Debian/older kernels: `sudo sysctl -w kernel.unprivileged_userns_clone=1`; \
             containers: allow unshare(CLONE_NEWUSER) in the seccomp profile.",
            read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
            read("/proc/sys/kernel/unprivileged_userns_clone"),
            read("/proc/sys/user/max_user_namespaces"),
        )
    }

    /// patchbay runs `nft` from `/usr/sbin` or `PATH`, and `tc` / `conntrack` from `PATH`;
    /// this test runs `ip` from `PATH`.
    fn check_tools() -> Result<(), String> {
        let runs = |program: &str, arg: &str| {
            std::process::Command::new(program)
                .arg(arg)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };
        let mut missing = Vec::new();
        if !(runs("/usr/sbin/nft", "--version") || runs("nft", "--version")) {
            missing.push("`nft` (nftables)");
        }
        if !runs("tc", "-V") {
            missing.push("`tc` (iproute2)");
        }
        if !runs("ip", "-V") {
            missing.push("`ip` (iproute2)");
        }
        if !runs("conntrack", "--version") {
            missing.push("`conntrack` (conntrack)");
        }
        if missing.is_empty() {
            Ok(())
        } else {
            Err(missing.join(", "))
        }
    }

    // -----------------------------------------------------------------------------------------
    // Shared helpers
    // -----------------------------------------------------------------------------------------

    /// Process-wide monotonic clock shared by every namespace thread, so input `ts_us` stamps
    /// give exact one-way latency.
    fn clock() -> Instant {
        static T0: OnceLock<Instant> = OnceLock::new();
        *T0.get_or_init(Instant::now)
    }

    fn now_us() -> u64 {
        u64::try_from(clock().elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn any_v4() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    }

    fn any_v6() -> SocketAddr {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    }

    fn v4_of(dev: &Device) -> Res<IpAddr> {
        dev.ip()
            .map(IpAddr::V4)
            .ok_or_else(|| BoxError::from(format!("{} has no IPv4 address", dev.name())))
    }

    fn uplink_of(router: &Router) -> Res<IpAddr> {
        router
            .uplink_ip()
            .map(IpAddr::V4)
            .ok_or_else(|| BoxError::from(format!("router {} has no IPv4 uplink", router.name())))
    }

    fn ticker(period: Duration) -> Interval {
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        interval
    }

    async fn wait_until(deadline: Duration, mut done: impl FnMut() -> bool) -> bool {
        let start = Instant::now();
        loop {
            if done() {
                return true;
            }
            if start.elapsed() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn percentile(sorted: &[u64], pct: usize) -> u64 {
        if sorted.is_empty() {
            return 0;
        }
        let idx = (sorted.len() * pct).div_ceil(100).saturating_sub(1);
        sorted[idx.min(sorted.len() - 1)]
    }

    /// Run `f` on the device's namespace runtime: sockets bound and tasks spawned there live in
    /// that device's network stack.
    async fn in_ns<T, F, Fut>(dev: &Device, f: F) -> Res<T>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Res<T>> + Send + 'static,
        T: Send + 'static,
    {
        dev.spawn(move |_dev| f())?.await?
    }

    fn command(program: &str, args: &[&str]) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new(program);
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd
    }

    async fn collect(child: tokio::process::Child, what: &str) -> Res<String> {
        let out = child.wait_with_output().await?;
        ensure!(
            out.status.success(),
            "`{what}` failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Confirm the impairment really landed in the kernel (patchbay applies `tc` best-effort).
    async fn require_netem(router: &Router, needle: &str) -> Res<()> {
        let qdiscs = collect(
            router.spawn_command(command("tc", &["qdisc", "show"]))?,
            "tc qdisc show",
        )
        .await?;
        ensure!(
            qdiscs.contains("netem") && qdiscs.contains(needle),
            "router {} has no `netem ... {needle}` qdisc; tc impairment was not applied:\n{qdiscs}",
            router.name()
        );
        Ok(())
    }

    /// Confirm every `needles` qdisc kind is installed on `dev:ifname` (patchbay applies `tc`
    /// best-effort and only logs failures).
    async fn require_device_qdiscs(dev: &Device, ifname: &str, needles: &[&str]) -> Res<String> {
        let qdiscs = collect(
            dev.spawn_command(command("tc", &["qdisc", "show", "dev", ifname]))?,
            "tc qdisc show",
        )
        .await?;
        let missing: Vec<&str> = needles
            .iter()
            .copied()
            .filter(|kind| !qdiscs.contains(kind))
            .collect();
        ensure!(
            missing.is_empty(),
            "{}:{ifname} lacks {missing:?} qdisc(s); tc impairment was not applied:\n{qdiscs}",
            dev.name()
        );
        Ok(qdiscs)
    }

    // -----------------------------------------------------------------------------------------
    // QUIC endpoints and sessions
    // -----------------------------------------------------------------------------------------

    const fn role_profile(role: SessionRole) -> (TrafficClass, BufferProfile) {
        match role {
            SessionRole::Input => (TrafficClass::InteractiveVoice, BufferProfile::Input),
            SessionRole::Media => (TrafficClass::InteractiveVideo, BufferProfile::Media),
        }
    }

    /// Bind a symmetric `QuicPeer` inside `dev`'s namespace with the production role tuning.
    async fn bind_peer(dev: &Device, bind: SocketAddr, role: SessionRole) -> Res<Arc<QuicPeer>> {
        in_ns(dev, move || async move {
            let (class, profile) = role_profile(role);
            let peer = QuicPeer::bind_with_options(bind, PathKind::DirectLan, class, profile)?;
            Ok(Arc::new(peer))
        })
        .await
    }

    /// Dial `listener` from `dialer`, pinning the listener's `ML-DSA-65` `NodeId`.
    /// Returns `(dialer_session, listener_session)`.
    async fn dial(
        dialer_dev: &Device,
        dialer: &Arc<QuicPeer>,
        listener_dev: &Device,
        listener: &Arc<QuicPeer>,
        target: SocketAddr,
        role: SessionRole,
    ) -> Res<(Arc<PeerSession>, Arc<PeerSession>)> {
        let acceptor = Arc::clone(listener);
        let accept = listener_dev.spawn(move |_dev| async move {
            match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept()).await {
                Ok(Ok(Some(session))) => Ok(Arc::new(session)),
                Ok(Ok(None)) => Err(BoxError::from("listener closed before accepting")),
                Ok(Err(err)) => Err(BoxError::from(err)),
                Err(_) => Err(BoxError::from(format!(
                    "accept timed out after {HANDSHAKE_TIMEOUT:?}"
                ))),
            }
        })?;
        let connector = Arc::clone(dialer);
        let expected = listener.node_id();
        let connect = dialer_dev.spawn(move |_dev| async move {
            let dialing =
                connector.connect_pinned_with_role(target, PathKind::DirectLan, role, expected);
            match tokio::time::timeout(HANDSHAKE_TIMEOUT, dialing).await {
                Ok(Ok(session)) => Ok(Arc::new(session)),
                Ok(Err(err)) => Err(BoxError::from(format!("dial {target} failed: {err}"))),
                Err(_) => Err(BoxError::from(format!(
                    "dial {target} timed out after {HANDSHAKE_TIMEOUT:?}"
                ))),
            }
        })?;
        let (accepted, connected) = tokio::join!(accept, connect);
        let dialer_session = connected??;
        let listener_session = accepted??;
        Ok((dialer_session, listener_session))
    }

    /// `rebind_and_flush()` inside the owning namespace; asserts the fixed local port survives.
    async fn rebind_fixed_port(dev: &Device, peer: &Arc<QuicPeer>) -> Res<SocketAddr> {
        let before = peer.local_addr()?;
        let rebinding = Arc::clone(peer);
        in_ns(dev, move || async move {
            rebinding.rebind_and_flush().await?;
            Ok(())
        })
        .await?;
        let after = peer.local_addr()?;
        ensure!(
            after.port() == before.port(),
            "rebind_and_flush must keep the fixed local port ({before} -> {after})"
        );
        Ok(after)
    }

    /// `VO` + `VI` endpoint pair on both peers with both sessions dialled (separate sockets).
    struct DualPair {
        dial_vo: Arc<QuicPeer>,
        dial_vi: Arc<QuicPeer>,
        listen_vo: Arc<QuicPeer>,
        listen_vi: Arc<QuicPeer>,
        vo_dialer: Arc<PeerSession>,
        vo_listener: Arc<PeerSession>,
        vi_dialer: Arc<PeerSession>,
        vi_listener: Arc<PeerSession>,
    }

    impl DualPair {
        async fn establish(
            dialer_dev: &Device,
            listener_dev: &Device,
            target: IpAddr,
        ) -> Res<Self> {
            let bind = match target {
                IpAddr::V4(_) => any_v4(),
                IpAddr::V6(_) => any_v6(),
            };
            let listen_vo = bind_peer(listener_dev, bind, SessionRole::Input).await?;
            let listen_vi = bind_peer(listener_dev, bind, SessionRole::Media).await?;
            let dial_vo = bind_peer(dialer_dev, bind, SessionRole::Input).await?;
            let dial_vi = bind_peer(dialer_dev, bind, SessionRole::Media).await?;
            let vo_target = SocketAddr::new(target, listen_vo.local_addr()?.port());
            let vi_target = SocketAddr::new(target, listen_vi.local_addr()?.port());
            let (vo_dialer, vo_listener) = dial(
                dialer_dev,
                &dial_vo,
                listener_dev,
                &listen_vo,
                vo_target,
                SessionRole::Input,
            )
            .await?;
            let (vi_dialer, vi_listener) = dial(
                dialer_dev,
                &dial_vi,
                listener_dev,
                &listen_vi,
                vi_target,
                SessionRole::Media,
            )
            .await?;
            Ok(Self {
                dial_vo,
                dial_vi,
                listen_vo,
                listen_vi,
                vo_dialer,
                vo_listener,
                vi_dialer,
                vi_listener,
            })
        }

        fn any_closed(&self) -> bool {
            self.vo_dialer.is_closed()
                || self.vo_listener.is_closed()
                || self.vi_dialer.is_closed()
                || self.vi_listener.is_closed()
        }
    }

    // -----------------------------------------------------------------------------------------
    // Probe / echo plane
    // -----------------------------------------------------------------------------------------

    fn probe(tag: u32, n: u32) -> Bytes {
        let mut buf = [0u8; 20];
        buf[..4].copy_from_slice(&PROBE_MAGIC);
        buf[4..8].copy_from_slice(&tag.to_le_bytes());
        buf[8..12].copy_from_slice(&n.to_le_bytes());
        buf[12..20].copy_from_slice(&now_us().to_le_bytes());
        Bytes::copy_from_slice(&buf)
    }

    /// `(tag, n, sent_us)` of an echoed probe.
    fn parse_probe(pkt: &[u8]) -> Option<(u32, u32, u64)> {
        if pkt.len() != 20 || pkt[..4] != PROBE_MAGIC {
            return None;
        }
        Some((
            u32::from_le_bytes(pkt[4..8].try_into().ok()?),
            u32::from_le_bytes(pkt[8..12].try_into().ok()?),
            u64::from_le_bytes(pkt[12..20].try_into().ok()?),
        ))
    }

    /// Echo every datagram back on the same session until it closes.
    fn spawn_echo(dev: &Device, session: Arc<PeerSession>) -> Res<JoinHandle<u64>> {
        Ok(dev.spawn(move |_dev| async move {
            let mut echoed = 0u64;
            while let Ok(pkt) = session.recv_raw_datagram().await {
                if session.send_raw_datagram(pkt).is_ok() {
                    echoed += 1;
                }
            }
            echoed
        })?)
    }

    /// Send a probe every 10 ms until one tagged `tag` comes back; returns time to first echo.
    async fn await_echo(session: &PeerSession, tag: u32, deadline: Duration) -> Res<Duration> {
        let start = Instant::now();
        let mut n = 0u32;
        while start.elapsed() < deadline {
            if let Err(err @ TransportError::Connection(_)) =
                session.send_raw_datagram(probe(tag, n))
            {
                bail!("session lost while probing (tag {tag:#x}): {err}");
            }
            n = n.wrapping_add(1);
            let waited =
                tokio::time::timeout(Duration::from_millis(10), session.recv_raw_datagram()).await;
            match waited {
                Ok(Ok(pkt)) if parse_probe(&pkt).is_some_and(|(t, _, _)| t == tag) => {
                    return Ok(start.elapsed());
                }
                Ok(Err(err)) => bail!("session lost while probing (tag {tag:#x}): {err}"),
                Ok(Ok(_)) | Err(_) => {}
            }
        }
        bail!(
            "no echo for probe tag {tag:#x} within {deadline:?} (session closed: {})",
            session.is_closed()
        )
    }

    // -----------------------------------------------------------------------------------------
    // VO input lane: TwoLanePacker sender, ReceiverKeyState receiver (real QUIC datagrams)
    // -----------------------------------------------------------------------------------------

    struct InputRx {
        seen: SeqWindow,
        keys: ReceiverKeyState,
        acc: MouseAccumulator,
        recv_dx: i64,
        recv_dy: i64,
        unique: u64,
        datagrams: u64,
        release_all: u32,
        released_through: u64,
        key_syncs: u32,
        /// `(seq, arrival)` of every first-seen event.
        rx_log: Vec<(u64, Instant)>,
        /// One-way latency (shared process clock) of every first-seen event.
        latency_us: Vec<u64>,
    }

    impl InputRx {
        fn new() -> Self {
            Self {
                seen: SeqWindow::new(),
                keys: ReceiverKeyState::new(),
                acc: MouseAccumulator::new(),
                recv_dx: 0,
                recv_dy: 0,
                unique: 0,
                datagrams: 0,
                release_all: 0,
                released_through: 0,
                key_syncs: 0,
                rx_log: Vec::with_capacity(4096),
                latency_us: Vec::with_capacity(4096),
            }
        }

        fn apply_bundle(&mut self, pkt: &[u8], at: Instant, rx_us: u64) {
            self.datagrams += 1;
            // TwoLanePacker puts the primary first. Replay older backups first,
            // just like the engine, so a recovered press precedes its release.
            for slot in pkt.as_chunks::<INPUT_EVENT_WIRE_LEN>().0.iter().rev() {
                if let Some(ev) = InputEvent::decode(slot) {
                    self.apply(ev, at, rx_us);
                }
            }
        }

        fn apply(&mut self, ev: InputEvent, at: Instant, rx_us: u64) {
            if ev.epoch != INPUT_EPOCH {
                return;
            }
            if !self.seen.mark_seen(ev.seq) {
                return;
            }
            self.unique += 1;
            self.rx_log.push((ev.seq, at));
            self.latency_us.push(rx_us.saturating_sub(ev.ts_us));
            // This lab uses a single epoch and sequence space. A delayed backup
            // may count as delivered but cannot resurrect input after ReleaseAll.
            if ev.seq <= self.released_through
                && matches!(
                    ev.kind,
                    InputKind::MouseButton | InputKind::KeyDown | InputKind::KeyUp
                )
            {
                return;
            }
            match ev.kind {
                InputKind::MouseAccum => {
                    if let Some((dx, dy)) = self.acc.apply_remote(ev.seq, ev.val_a, ev.val_b) {
                        self.recv_dx += i64::from(dx);
                        self.recv_dy += i64::from(dy);
                    }
                }
                InputKind::KeyDown => {
                    if let Ok(key) = HidKey::try_from(ev.code) {
                        let _ = self.keys.on_key_down(key, ev.ts_us);
                    }
                }
                InputKind::KeyUp => {
                    if let Ok(key) = HidKey::try_from(ev.code) {
                        let _ = self.keys.on_key_up(key, ev.ts_us);
                    }
                }
                InputKind::MouseButton => {
                    if let Ok(button) = u8::try_from(ev.code) {
                        let _ = self.keys.on_button(button, ev.val_a != 0, ev.ts_us);
                    }
                }
                InputKind::ReleaseAll => {
                    self.release_all += 1;
                    self.released_through = self.released_through.max(ev.seq);
                    self.keys.release_all(|_| {});
                }
                _ => {}
            }
        }

        fn stuck(&self) -> u32 {
            self.keys.pressed_keys().count() + self.keys.pressed_buttons().count_ones()
        }

        fn delivered_after(&self, seq: u64) -> u64 {
            self.rx_log.iter().filter(|(s, _)| *s > seq).count() as u64
        }

        fn first_arrival_after(&self, t: Instant) -> Option<Instant> {
            self.rx_log
                .iter()
                .map(|(_, at)| *at)
                .filter(|at| *at >= t)
                .min()
        }

        /// Longest arrival gap between consecutive first-seen events inside `[from, to]`.
        fn max_gap(&self, from: Instant, to: Instant) -> Duration {
            let mut arrivals: Vec<Instant> = self
                .rx_log
                .iter()
                .map(|(_, at)| *at)
                .filter(|at| *at >= from && *at <= to)
                .collect();
            arrivals.sort_unstable();
            arrivals
                .windows(2)
                .map(|w| w[1] - w[0])
                .max()
                .unwrap_or(Duration::ZERO)
        }

        fn latency_percentiles_ms(&self) -> (f64, f64) {
            let mut sorted = self.latency_us.clone();
            sorted.sort_unstable();
            (
                percentile(&sorted, 50) as f64 / 1000.0,
                percentile(&sorted, 99) as f64 / 1000.0,
            )
        }
    }

    /// Host-side receiver: datagram lane + reliable `KeyStateSync` control lane.
    struct InputSink {
        state: Arc<Mutex<InputRx>>,
        tasks: [JoinHandle<()>; 2],
    }

    impl InputSink {
        fn spawn(dev: &Device, session: &Arc<PeerSession>) -> Res<Self> {
            let state = Arc::new(Mutex::new(InputRx::new()));
            let (dgram_session, dgram_state) = (Arc::clone(session), Arc::clone(&state));
            let datagrams = dev.spawn(move |_dev| async move {
                while let Ok(pkt) = dgram_session.recv_raw_datagram().await {
                    let (at, rx_us) = (Instant::now(), now_us());
                    let mut rx = lock(&dgram_state);
                    rx.apply_bundle(&pkt, at, rx_us);
                }
            })?;
            let (ctrl_session, ctrl_state) = (Arc::clone(session), Arc::clone(&state));
            let control = dev.spawn(move |_dev| async move {
                while let Ok(msg) = ctrl_session.recv_control().await {
                    if let ControlMessage::KeyStateSync { keys, buttons } = msg {
                        let mut rx = lock(&ctrl_state);
                        rx.key_syncs += 1;
                        rx.keys.reconcile(keys, buttons, now_us(), |_| {});
                    }
                }
            })?;
            Ok(Self {
                state,
                tasks: [datagrams, control],
            })
        }

        fn rx(&self) -> MutexGuard<'_, InputRx> {
            lock(&self.state)
        }

        fn stop(&self) {
            for task in &self.tasks {
                task.abort();
            }
        }
    }

    /// Viewer-side sender: production `TwoLanePacker` bundles over `InputSender`.
    struct InputTx {
        session: Arc<PeerSession>,
        sender: InputSender,
        packer: TwoLanePacker,
        acc: MouseAccumulator,
        rng: ChaCha8Rng,
        next_seq: u64,
        sent_dx: i64,
        sent_dy: i64,
        sent_events: u64,
        local_send_errors: u64,
        held: PressedKeys,
        held_buttons: u16,
    }

    impl InputTx {
        fn new(session: &Arc<PeerSession>, seed: u64) -> Self {
            Self {
                session: Arc::clone(session),
                sender: session.input_sender(),
                packer: TwoLanePacker::default(),
                acc: MouseAccumulator::new(),
                rng: ChaCha8Rng::seed_from_u64(seed),
                next_seq: 1,
                sent_dx: 0,
                sent_dy: 0,
                sent_events: 0,
                local_send_errors: 0,
                held: PressedKeys::EMPTY,
                held_buttons: 0,
            }
        }

        fn last_seq(&self) -> u64 {
            self.next_seq - 1
        }

        fn emit(&mut self, kind: InputKind, code: u16, val_a: i32, val_b: i32) -> Res<u64> {
            let now = now_us();
            let ev =
                InputEvent::new_in_epoch(self.next_seq, now, INPUT_EPOCH, kind, code, val_a, val_b);
            self.next_seq += 1;
            let mut out = [ev; 4];
            let n = self.packer.pack(ev, now, &mut out);
            match self.sender.send_bundle(&out[..n]) {
                Ok(()) => {}
                Err(err @ TransportError::Connection(_)) => {
                    bail!("VO session lost while sending input: {err}")
                }
                Err(_) => self.local_send_errors += 1,
            }
            self.sent_events += 1;
            Ok(ev.seq)
        }

        fn mouse(&mut self) -> Res<u64> {
            let dx = self.rng.random_range(-12..=12);
            let dy = self.rng.random_range(-9..=9);
            self.mouse_delta(dx, dy)
        }

        fn mouse_delta(&mut self, dx: i32, dy: i32) -> Res<u64> {
            let (ax, ay) = self.acc.push_delta(dx, dy);
            self.sent_dx += i64::from(dx);
            self.sent_dy += i64::from(dy);
            self.emit(InputKind::MouseAccum, 0, ax, ay)
        }

        fn key(&mut self, key: HidKey, down: bool) -> Res<u64> {
            let kind = if down {
                self.held.insert(key);
                InputKind::KeyDown
            } else {
                self.held.remove(key);
                InputKind::KeyUp
            };
            self.emit(kind, u16::from(key), 0, 0)
        }

        fn button(&mut self, button: u8, down: bool) -> Res<u64> {
            let mask = 1u16 << button;
            if down {
                self.held_buttons |= mask;
            } else {
                self.held_buttons &= !mask;
            }
            self.emit(
                InputKind::MouseButton,
                u16::from(button),
                i32::from(down),
                0,
            )
        }

        /// `ReleaseAll` on the datagram lane plus the authoritative reliable all-released
        /// `KeyStateSync` on the control stream (the zero-stuck-keys recovery discipline).
        async fn release_all(&mut self) -> Res<u64> {
            self.held = PressedKeys::EMPTY;
            self.held_buttons = 0;
            let seq = self.emit(InputKind::ReleaseAll, 0, 0, 0)?;
            let sync = ControlMessage::KeyStateSync {
                keys: self.held,
                buttons: self.held_buttons,
            };
            self.session.send_control(&sync).await?;
            Ok(seq)
        }

        /// Trailing zero-delta accumulator refreshes so the receiver converges on the final
        /// cumulative cursor position even if the last motion datagrams were lost.
        async fn flush_motion(&mut self, count: u32, spacing: Duration) -> Res<()> {
            for _ in 0..count {
                self.mouse_delta(0, 0)?;
                tokio::time::sleep(spacing).await;
            }
            Ok(())
        }
    }

    #[derive(Clone, Copy)]
    enum ChordStep {
        Key(HidKey, bool),
        Button(u8, bool),
    }

    /// Ctrl+Shift+Tab chord followed by a left click, one step per call.
    const CHORD: [ChordStep; 8] = [
        ChordStep::Key(KEY_LEFT_CTRL, true),
        ChordStep::Key(KEY_LEFT_SHIFT, true),
        ChordStep::Key(KEY_TAB, true),
        ChordStep::Key(KEY_TAB, false),
        ChordStep::Key(KEY_LEFT_SHIFT, false),
        ChordStep::Key(KEY_LEFT_CTRL, false),
        ChordStep::Button(0, true),
        ChordStep::Button(0, false),
    ];

    #[derive(Default)]
    struct Chord {
        step: usize,
    }

    impl Chord {
        fn advance(&mut self, tx: &mut InputTx) -> Res<()> {
            match CHORD[self.step % CHORD.len()] {
                ChordStep::Key(key, down) => tx.key(key, down)?,
                ChordStep::Button(button, down) => tx.button(button, down)?,
            };
            self.step += 1;
            Ok(())
        }

        /// Finish the current chord so the sender ends fully released.
        fn finish(&mut self, tx: &mut InputTx) -> Res<()> {
            while !self.step.is_multiple_of(CHORD.len()) {
                self.advance(tx)?;
            }
            Ok(())
        }
    }

    // -----------------------------------------------------------------------------------------
    // VI media lane: live-MTU slicing on the host, FrameReassembler on the viewer
    // -----------------------------------------------------------------------------------------

    fn make_frame(frame_id: u32, payload_len: usize, keyframe: bool) -> EncodedFrame {
        let ts = now_us();
        EncodedFrame {
            frame_id,
            capture_seq: 0,
            capture_ts_us: ts,
            source_pts_us: 0,
            encode_done_us: ts,
            last_injected_input_seq: 0,
            send_ts_us: 0,
            first_slice_rx_us: 0,
            fec_recovered: false,
            width: 1920,
            height: 1080,
            codec: VideoCodec::Hevc,
            is_keyframe: keyframe,
            param_sets: None,
            hvcc_payload: vec![(frame_id & 0xFF) as u8; payload_len],
        }
    }

    struct PreparedFrame {
        frame_id: u32,
        keyframe: bool,
        max_dgram: usize,
        slices: Vec<Bytes>,
    }

    #[derive(Clone, Copy, Debug)]
    struct Oversized {
        frame_id: u32,
        attempted: usize,
        max_allowed: Option<usize>,
    }

    struct MediaTx {
        session: Arc<PeerSession>,
        next_frame: u32,
        force_keyframe: bool,
        last_max: Option<usize>,
        frames_sent: u32,
        keyframes_sent: u32,
        oversized: Vec<Oversized>,
        keyframe_requested: Arc<AtomicBool>,
    }

    impl MediaTx {
        /// Host-side `VI` sender; `keyframe_requested` is raised by [`spawn_keyframe_listener`].
        fn new(session: &Arc<PeerSession>, keyframe_requested: Arc<AtomicBool>) -> Self {
            Self {
                session: Arc::clone(session),
                next_frame: 1,
                force_keyframe: true,
                last_max: None,
                frames_sent: 0,
                keyframes_sent: 0,
                oversized: Vec::new(),
                keyframe_requested,
            }
        }

        /// Slice the next frame against the LIVE `max_datagram_size()` (never cached). A shrunken
        /// ceiling forces a recovery keyframe at the next decodable boundary.
        fn prepare(&mut self, payload_len: usize) -> Res<PreparedFrame> {
            let max_dgram = self
                .session
                .max_datagram_size()
                .ok_or_else(|| BoxError::from("peer disabled QUIC datagrams"))?;
            if self.last_max.is_some_and(|prev| max_dgram < prev) {
                self.force_keyframe = true;
            }
            self.last_max = Some(max_dgram);
            if self.keyframe_requested.swap(false, Ordering::AcqRel) {
                self.force_keyframe = true;
            }
            let frame_id = self.next_frame;
            self.next_frame += 1;
            let keyframe = std::mem::take(&mut self.force_keyframe);
            let frame = make_frame(frame_id, payload_len, keyframe);
            let slices = slice_encoded_frame(&frame, max_dgram, SliceConfig::default());
            self.frames_sent += 1;
            self.keyframes_sent += u32::from(keyframe);
            Ok(PreparedFrame {
                frame_id,
                keyframe,
                max_dgram,
                slices,
            })
        }

        /// Hand slices to QUIC. `OversizedDatagram` aborts ONLY this frame (never the session)
        /// and forces the next frame to be a keyframe.
        fn send_slices(&mut self, frame_id: u32, slices: &[Bytes]) -> Res<Option<Oversized>> {
            for slice in slices {
                match self.session.send_raw_datagram(slice.clone()) {
                    Ok(()) => {}
                    Err(TransportError::OversizedDatagram {
                        attempted,
                        max_allowed,
                    }) => {
                        self.force_keyframe = true;
                        let abort = Oversized {
                            frame_id,
                            attempted,
                            max_allowed,
                        };
                        self.oversized.push(abort);
                        return Ok(Some(abort));
                    }
                    Err(err) => bail!("VI media send failed on frame {frame_id}: {err}"),
                }
            }
            Ok(None)
        }

        fn send_frame(&mut self, payload_len: usize) -> Res<PreparedFrame> {
            let frame = self.prepare(payload_len)?;
            self.send_slices(frame.frame_id, &frame.slices)?;
            Ok(frame)
        }
    }

    /// Host side of the keyframe-request path: any `KEYFRAME_REQUEST` datagram on the `VI`
    /// session forces the next frame to be a keyframe.
    fn spawn_keyframe_listener(
        dev: &Device,
        session: &Arc<PeerSession>,
    ) -> Res<(Arc<AtomicBool>, JoinHandle<()>)> {
        let flag = Arc::new(AtomicBool::new(false));
        let (rx_session, rx_flag) = (Arc::clone(session), Arc::clone(&flag));
        let task = dev.spawn(move |_dev| async move {
            while let Ok(pkt) = rx_session.recv_raw_datagram().await {
                if pkt.as_ref() == KEYFRAME_REQUEST {
                    rx_flag.store(true, Ordering::Release);
                }
            }
        })?;
        Ok((flag, task))
    }

    struct MediaRx {
        reasm: FrameReassembler,
        /// `(frame_id, keyframe, arrival)` of every completed frame.
        completed: Vec<(u32, bool, Instant)>,
        datagrams: u64,
        bytes: u64,
        max_datagram: usize,
        keyframe_requests: u32,
    }

    /// Viewer-side `VI` receiver: reassembles frames and, while the reassembler waits for a
    /// keyframe, asks the host for one over the same session (the `VACK` `needs_keyframe` path).
    struct MediaSink {
        state: Arc<Mutex<MediaRx>>,
        task: JoinHandle<()>,
    }

    impl MediaSink {
        fn spawn(dev: &Device, session: &Arc<PeerSession>, max_in_flight: usize) -> Res<Self> {
            let state = Arc::new(Mutex::new(MediaRx {
                reasm: FrameReassembler::new(max_in_flight),
                completed: Vec::with_capacity(1024),
                datagrams: 0,
                bytes: 0,
                max_datagram: 0,
                keyframe_requests: 0,
            }));
            let (rx_session, rx_state) = (Arc::clone(session), Arc::clone(&state));
            let task = dev.spawn(move |_dev| async move {
                let mut last_request: Option<Instant> = None;
                while let Ok(pkt) = rx_session.recv_raw_datagram().await {
                    let at = Instant::now();
                    let wants_keyframe = {
                        let mut rx = lock(&rx_state);
                        rx.datagrams += 1;
                        rx.bytes += pkt.len() as u64;
                        rx.max_datagram = rx.max_datagram.max(pkt.len());
                        if let Ok(Some(frame)) = rx.reasm.push_datagram_bytes(pkt) {
                            rx.completed.push((frame.frame_id, frame.is_keyframe, at));
                        }
                        let due =
                            last_request.is_none_or(|prev| at - prev >= KEYFRAME_REQUEST_SPACING);
                        let wants = rx.reasm.needs_keyframe() && due;
                        if wants {
                            rx.keyframe_requests += 1;
                        }
                        wants
                    };
                    if wants_keyframe {
                        last_request = Some(at);
                        let _ = rx_session.send_raw_datagram(Bytes::from_static(KEYFRAME_REQUEST));
                    }
                }
            })?;
            Ok(Self { state, task })
        }

        fn rx(&self) -> MutexGuard<'_, MediaRx> {
            lock(&self.state)
        }

        fn completed(&self, frame_id: u32) -> bool {
            self.rx().completed.iter().any(|(id, _, _)| *id == frame_id)
        }
    }

    // -----------------------------------------------------------------------------------------
    // Scenario 1: cone vs symmetric vs double NAT, conntrack flush, rebind_and_flush recovery
    // -----------------------------------------------------------------------------------------

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum NatCase {
        /// `Nat::Open`: RFC 4787 EIM + EIF (RFC 3489 full cone).
        FullCone,
        /// `Nat::Strict`: EDM (random ports) + APDF (RFC 3489 symmetric).
        Symmetric,
        /// Home `Nat::Moderate` (EIM + APDF) behind a symmetric carrier-grade NAT.
        DoubleNat,
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Inbound {
        Reachable,
        Dropped,
        Failed(String),
    }

    impl std::fmt::Display for Inbound {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Reachable => f.write_str("reachable"),
                Self::Dropped => f.write_str("silently dropped"),
                Self::Failed(why) => write!(f, "failed ({why})"),
            }
        }
    }

    async fn scenario_nat_conntrack() -> Res<String> {
        let mut notes = Vec::new();
        for case in [NatCase::FullCone, NatCase::Symmetric, NatCase::DoubleNat] {
            let note = nat_case(case)
                .await
                .map_err(|err| BoxError::from(format!("{case:?}: {err}")))?;
            notes.push(note);
        }
        Ok(notes.join("\n    "))
    }

    /// Unsolicited inbound QUIC handshake from a fresh host endpoint to the viewer's reflexive
    /// address: only endpoint-independent filtering lets it through.
    async fn inbound_probe(
        host: &Device,
        prober: &Arc<QuicPeer>,
        viewer: &Device,
        viewer_peer: &Arc<QuicPeer>,
        reflexive: SocketAddr,
    ) -> Res<Inbound> {
        const BUDGET: Duration = Duration::from_millis(1500);
        let acceptor = Arc::clone(viewer_peer);
        let accept = viewer.spawn(move |_dev| async move {
            tokio::time::timeout(BUDGET, acceptor.accept())
                .await
                .is_ok_and(|res| matches!(res, Ok(Some(_))))
        })?;
        let connector = Arc::clone(prober);
        let expected = viewer_peer.node_id();
        let connect = host.spawn(move |_dev| async move {
            let dialing = connector.connect_pinned_with_role(
                reflexive,
                PathKind::DirectLan,
                SessionRole::Input,
                expected,
            );
            match tokio::time::timeout(BUDGET, dialing).await {
                Ok(Ok(_session)) => Inbound::Reachable,
                Ok(Err(err)) => Inbound::Failed(err.to_string()),
                Err(_) => Inbound::Dropped,
            }
        })?;
        let (accepted, outcome) = tokio::join!(accept, connect);
        let outcome = outcome?;
        if outcome == Inbound::Reachable {
            ensure!(
                accepted?,
                "inbound handshake completed but the viewer never accepted it"
            );
        }
        Ok(outcome)
    }

    async fn nat_case(case: NatCase) -> Res<String> {
        let lab = Lab::new().await?;
        let dc = lab.add_router("dc").build().await?;
        // `nat_routers[0]` is the viewer's first hop; the last entry is the public-facing NAT.
        let nat_routers: Vec<Router> = match case {
            NatCase::FullCone => vec![lab.add_router("cone").nat(Nat::Open).build().await?],
            NatCase::Symmetric => vec![lab.add_router("sym").nat(Nat::Strict).build().await?],
            NatCase::DoubleNat => {
                let cgnat = lab.add_router("cgnat").nat(Nat::Strict).build().await?;
                let home = lab
                    .add_router("home")
                    .nat(Nat::Moderate)
                    .upstream(cgnat.id())
                    .build()
                    .await?;
                vec![home, cgnat]
            }
        };
        let first_hop = nat_routers
            .first()
            .ok_or_else(|| BoxError::from("no NAT router"))?;
        let public_nat = nat_routers
            .last()
            .ok_or_else(|| BoxError::from("no NAT router"))?;
        let public_ip = uplink_of(public_nat)?;
        let viewer = lab
            .add_device("viewer")
            .iface("eth0", first_hop.id())
            .build()
            .await?;
        let host = lab
            .add_device("host")
            .iface("eth0", dc.id())
            .build()
            .await?;
        let host_ip = v4_of(&host)?;

        // One viewer socket dials two host destinations: EIM shares one external port, EDM
        // allocates one per destination.
        let listen_a = bind_peer(&host, any_v4(), SessionRole::Input).await?;
        let listen_b = bind_peer(&host, any_v4(), SessionRole::Input).await?;
        let client = bind_peer(&viewer, any_v4(), SessionRole::Input).await?;
        let target_a = SocketAddr::new(host_ip, listen_a.local_addr()?.port());
        let target_b = SocketAddr::new(host_ip, listen_b.local_addr()?.port());
        let (c_a, s_a) = dial(
            &viewer,
            &client,
            &host,
            &listen_a,
            target_a,
            SessionRole::Input,
        )
        .await?;
        let (c_b, s_b) = dial(
            &viewer,
            &client,
            &host,
            &listen_b,
            target_b,
            SessionRole::Input,
        )
        .await?;
        let (refl_a, refl_b) = (s_a.remote_addr(), s_b.remote_addr());
        ensure!(
            refl_a.ip() == public_ip && refl_b.ip() == public_ip,
            "host must see the public NAT address {public_ip}, got {refl_a} / {refl_b}"
        );
        let eim = refl_a.port() == refl_b.port();
        match case {
            NatCase::FullCone => ensure!(
                eim,
                "full-cone (EIM) must reuse one external port for both destinations: \
                 {refl_a} vs {refl_b}"
            ),
            NatCase::Symmetric | NatCase::DoubleNat => ensure!(
                !eim,
                "symmetric (EDM) NAT must allocate a fresh external port per destination: \
                 {refl_a} vs {refl_b}"
            ),
        }

        let prober = bind_peer(&host, any_v4(), SessionRole::Input).await?;
        let inbound = inbound_probe(&host, &prober, &viewer, &client, refl_a).await?;
        match case {
            NatCase::FullCone => ensure!(
                inbound == Inbound::Reachable,
                "endpoint-independent filtering must admit an unsolicited inbound handshake to \
                 {refl_a}, got {inbound}"
            ),
            NatCase::Symmetric | NatCase::DoubleNat => ensure!(
                inbound == Inbound::Dropped,
                "address-and-port-dependent filtering must silently drop an unsolicited inbound \
                 handshake to {refl_a}, got {inbound}"
            ),
        }

        let echo_a = spawn_echo(&host, Arc::clone(&s_a))?;
        let echo_b = spawn_echo(&host, Arc::clone(&s_b))?;
        let baseline = await_echo(&c_a, 0x5101, RECOVERY_DEADLINE).await?;

        // Forced conntrack expiry on every NAT hop (double NAT: both tables), then the
        // production network-change response: a port-preserving rebind.
        for router in &nat_routers {
            router.flush_nat_state().await?;
        }
        let flushed_at = Instant::now();
        rebind_fixed_port(&viewer, &client).await?;
        let rec_a = await_echo(&c_a, 0x5102, RECOVERY_DEADLINE).await?;
        let rec_b = await_echo(&c_b, 0x5103, RECOVERY_DEADLINE).await?;
        let recovered_in = flushed_at.elapsed();
        ensure!(
            !(c_a.is_closed() || c_b.is_closed() || s_a.is_closed() || s_b.is_closed()),
            "a session closed across the conntrack flush"
        );
        let refl_after = s_a.remote_addr();
        ensure!(
            refl_after.ip() == public_ip,
            "post-flush reflexive address left the public NAT: {refl_after}"
        );
        echo_a.abort();
        echo_b.abort();
        Ok(format!(
            "{case:?}: reflexive {refl_a} / {refl_b} (EIM={eim}), unsolicited inbound {inbound}, \
             baseline echo {baseline:.2?}; conntrack flush -> both sessions echo again in \
             {recovered_in:.2?} (A {rec_a:.2?}, B {rec_b:.2?}), reflexive now {refl_after}"
        ))
    }

    // -----------------------------------------------------------------------------------------
    // Scenario 2: uplink switches (client and server side) and IPv4 -> IPv6 -> dual-stack
    // -----------------------------------------------------------------------------------------

    #[derive(Clone, Copy, Debug)]
    enum Roamer {
        /// Viewer dials the host and switches its default route Wi-Fi -> Ethernet (dual NIC).
        Viewer,
        /// Host dials the viewer (`HostDialsViewer`) and is replugged Wi-Fi router -> wired.
        Host,
    }

    async fn scenario_uplink_switch() -> Res<String> {
        let viewer_side = uplink_switch(Roamer::Viewer)
            .await
            .map_err(|err| BoxError::from(format!("viewer-side Wi-Fi -> Ethernet: {err}")))?;
        let host_side = uplink_switch(Roamer::Host)
            .await
            .map_err(|err| BoxError::from(format!("host-side router replug: {err}")))?;
        let family = family_transition()
            .await
            .map_err(|err| BoxError::from(format!("IPv4 -> IPv6 -> dual-stack: {err}")))?;
        Ok(format!("{viewer_side}\n    {host_side}\n    {family}"))
    }

    async fn uplink_switch(roamer_side: Roamer) -> Res<String> {
        let lab = Lab::new().await?;
        let dc = lab.add_router("dc").build().await?;
        let wifi = lab.add_router("wifi").nat(Nat::Moderate).build().await?;
        let wired = lab.add_router("wired").nat(Nat::Moderate).build().await?;
        let wifi_link =
            IfaceConfig::routed(wifi.id()).condition(LinkCondition::wifi(), LinkDirection::Both);
        let roamer = match roamer_side {
            Roamer::Viewer => {
                lab.add_device("roamer")
                    .iface("wlan0", wifi_link)
                    .iface("eth0", wired.id())
                    .default_via("wlan0")
                    .build()
                    .await?
            }
            Roamer::Host => {
                lab.add_device("roamer")
                    .iface("eth0", wifi_link)
                    .build()
                    .await?
            }
        };
        let fixed = lab
            .add_device("fixed")
            .iface("eth0", dc.id())
            .build()
            .await?;
        let pair = DualPair::establish(&roamer, &fixed, v4_of(&fixed)?).await?;
        let echo_vo = spawn_echo(&fixed, Arc::clone(&pair.vo_listener))?;
        let echo_vi = spawn_echo(&fixed, Arc::clone(&pair.vi_listener))?;
        await_echo(&pair.vo_dialer, 0x5201, RECOVERY_DEADLINE).await?;
        await_echo(&pair.vi_dialer, 0x5202, RECOVERY_DEADLINE).await?;
        let (wifi_ip, wired_ip) = (uplink_of(&wifi)?, uplink_of(&wired)?);
        let before = pair.vo_listener.remote_addr();
        ensure!(
            before.ip() == wifi_ip,
            "VO must start on the Wi-Fi uplink {wifi_ip}, got {before}"
        );

        let switched_at = Instant::now();
        match roamer_side {
            Roamer::Viewer => roamer.set_default_route("eth0").await?,
            Roamer::Host => {
                roamer
                    .iface("eth0")
                    .ok_or_else(|| BoxError::from("roamer has no eth0"))?
                    .replug(wired.id())
                    .await?;
            }
        }
        rebind_fixed_port(&roamer, &pair.dial_vo).await?;
        rebind_fixed_port(&roamer, &pair.dial_vi).await?;
        let vo_rec = await_echo(&pair.vo_dialer, 0x5203, RECOVERY_DEADLINE).await?;
        let vi_rec = await_echo(&pair.vi_dialer, 0x5204, RECOVERY_DEADLINE).await?;
        let recovered_in = switched_at.elapsed();
        let (vo_after, vi_after) = (
            pair.vo_listener.remote_addr(),
            pair.vi_listener.remote_addr(),
        );
        ensure!(
            vo_after.ip() == wired_ip && vi_after.ip() == wired_ip,
            "both VO and VI must migrate to the wired uplink {wired_ip}: VO {before} -> \
             {vo_after}, VI -> {vi_after}"
        );
        ensure!(
            !pair.any_closed(),
            "a session closed across the uplink switch"
        );
        echo_vo.abort();
        echo_vi.abort();
        Ok(format!(
            "{roamer_side:?} roams Wi-Fi {before} -> wired {vo_after} (VI {vi_after}): both \
             sessions migrated, recovered in {recovered_in:.2?} (VO {vo_rec:.2?}, VI {vi_rec:.2?})"
        ))
    }

    async fn family_transition() -> Res<String> {
        let lab = Lab::new().await?;
        let dc = lab
            .add_router("dc")
            .ip_support(IpSupport::DualStack)
            .build()
            .await?;
        let v4_net = lab.add_router("v4net").build().await?;
        let v6_net = lab
            .add_router("v6net")
            .ip_support(IpSupport::V6Only)
            .build()
            .await?;
        let ds_net = lab
            .add_router("dsnet")
            .ip_support(IpSupport::DualStack)
            .build()
            .await?;
        let viewer = lab
            .add_device("viewer")
            .iface("eth0", v4_net.id())
            .build()
            .await?;
        let host = lab
            .add_device("host")
            .iface("eth0", dc.id())
            .build()
            .await?;
        let host_v4 = v4_of(&host)?;
        let host_v6 = host
            .ip6()
            .map(IpAddr::V6)
            .ok_or_else(|| BoxError::from("dual-stack host has no IPv6 address"))?;

        // Dual-stack `[::]` sockets on both sides: one socket serves both families.
        let listener = bind_peer(&host, any_v6(), SessionRole::Input).await?;
        let client = bind_peer(&viewer, any_v6(), SessionRole::Input).await?;
        ensure!(
            listener.supports_ipv4() && listener.supports_ipv6() && client.supports_ipv4(),
            "expected dual-stack sockets (listener {:?}, client {:?})",
            listener.socket_family(),
            client.socket_family()
        );
        let port = listener.local_addr()?.port();
        let eth0 = viewer
            .iface("eth0")
            .ok_or_else(|| BoxError::from("viewer has no eth0"))?;

        // Stage 1: IPv4-only access network.
        let (c4, s4) = dial(
            &viewer,
            &client,
            &host,
            &listener,
            SocketAddr::new(host_v4, port),
            SessionRole::Input,
        )
        .await?;
        let echo4 = spawn_echo(&host, Arc::clone(&s4))?;
        await_echo(&c4, 0x5211, RECOVERY_DEADLINE).await?;

        // Stage 2: IPv6-only access network. IPv4 has no route any more: re-dial over IPv6
        // from the same fixed-port socket.
        let to_v6_at = Instant::now();
        eth0.replug(v6_net.id()).await?;
        rebind_fixed_port(&viewer, &client).await?;
        let (c6, s6) = dial(
            &viewer,
            &client,
            &host,
            &listener,
            SocketAddr::new(host_v6, port),
            SessionRole::Input,
        )
        .await?;
        let echo6 = spawn_echo(&host, Arc::clone(&s6))?;
        await_echo(&c6, 0x5212, RECOVERY_DEADLINE).await?;
        let v6_ready = to_v6_at.elapsed();
        let v6_peer_before = s6.remote_addr();
        ensure!(
            v6_peer_before.is_ipv6(),
            "IPv6-only stage must reach the host over IPv6, got {v6_peer_before}"
        );
        c4.close();
        echo4.abort();

        // Stage 3: dual-stack access network. The IPv6 session migrates to the new prefix and
        // a fresh IPv4 session works side by side.
        let to_ds_at = Instant::now();
        eth0.replug(ds_net.id()).await?;
        rebind_fixed_port(&viewer, &client).await?;
        let v6_migrated = await_echo(&c6, 0x5213, RECOVERY_DEADLINE).await?;
        let v6_peer_after = s6.remote_addr();
        ensure!(
            v6_peer_after.is_ipv6() && v6_peer_after.ip() != v6_peer_before.ip(),
            "IPv6 session must migrate to the dual-stack prefix: {v6_peer_before} -> {v6_peer_after}"
        );
        let (c4b, s4b) = dial(
            &viewer,
            &client,
            &host,
            &listener,
            SocketAddr::new(host_v4, port),
            SessionRole::Input,
        )
        .await?;
        let echo4b = spawn_echo(&host, Arc::clone(&s4b))?;
        await_echo(&c4b, 0x5214, RECOVERY_DEADLINE).await?;
        let ds_ready = to_ds_at.elapsed();
        ensure!(
            !(c6.is_closed() || c4b.is_closed()),
            "a session closed in the dual-stack stage"
        );
        echo6.abort();
        echo4b.abort();
        Ok(format!(
            "fixed port {port}: v4 -> v6-only re-dial ready in {v6_ready:.2?}; v6-only -> \
             dual-stack: v6 session migrated {v6_peer_before} -> {v6_peer_after} in \
             {v6_migrated:.2?}, fresh v4 session up, both live after {ds_ready:.2?}"
        ))
    }

    // -----------------------------------------------------------------------------------------
    // Scenario 3: temporary no-WAN isolation, zero stuck keys, live session resumption
    // -----------------------------------------------------------------------------------------

    async fn scenario_no_wan_isolation() -> Res<String> {
        /// 1.2 s outage at 120 Hz: well inside the 4 s `VO` idle timeout.
        const ISOLATION_TICKS: u32 = 144;
        const RESUME_TICKS: u32 = 90;

        let lab = Lab::new().await?;
        let dc = lab.add_router("dc").build().await?;
        let isp = lab.add_router("isp").nat(Nat::Moderate).build().await?;
        let home = lab
            .add_router("home")
            .nat(Nat::Moderate)
            .upstream(isp.id())
            .build()
            .await?;
        let viewer = lab
            .add_device("viewer")
            .iface("eth0", home.id())
            .build()
            .await?;
        let host = lab
            .add_device("host")
            .iface("eth0", dc.id())
            .build()
            .await?;
        let listener = bind_peer(&host, any_v4(), SessionRole::Input).await?;
        let client = bind_peer(&viewer, any_v4(), SessionRole::Input).await?;
        let target = SocketAddr::new(v4_of(&host)?, listener.local_addr()?.port());
        let (vo_viewer, vo_host) = dial(
            &viewer,
            &client,
            &host,
            &listener,
            target,
            SessionRole::Input,
        )
        .await?;
        let sink = InputSink::spawn(&host, &vo_host)?;
        let mut tx = InputTx::new(&vo_viewer, 0x5301);
        let mut tick = ticker(TICK_120HZ);

        // Warm-up motion, then hold Ctrl.
        for _ in 0..30 {
            tick.tick().await;
            tx.mouse()?;
        }
        tx.key(KEY_LEFT_CTRL, true)?;
        ensure!(
            wait_until(Duration::from_secs(1), || sink
                .rx()
                .keys
                .pressed_keys()
                .contains(KEY_LEFT_CTRL))
            .await,
            "Ctrl down never reached the host before the outage"
        );
        let delivered_before = sink.rx().unique;

        // Cut the WAN in both directions: home router's uplink egress and the ISP downlink.
        let blackhole = LinkCondition::new().loss_pct(100.0);
        lab.set_link_condition(home.id(), isp.id(), Some(blackhole))
            .await?;
        isp.set_downlink_condition(Some(blackhole)).await?;
        require_netem(&home, "loss").await?;
        require_netem(&isp, "loss").await?;

        // Keys pressed and released while isolated: every edge is lost on the wire.
        for t in 0..ISOLATION_TICKS {
            tick.tick().await;
            tx.mouse()?;
            match t {
                10 => tx.key(KEY_LEFT_SHIFT, true)?,
                30 => tx.key(KEY_A, true)?,
                50 => tx.key(KEY_A, false)?,
                70 => tx.key(KEY_LEFT_SHIFT, false)?,
                90 => tx.key(KEY_LEFT_CTRL, false)?,
                110 => tx.button(0, true)?,
                _ => 0,
            };
        }
        let (leaked, stuck_while_isolated) = {
            let rx = sink.rx();
            (rx.unique - delivered_before, rx.stuck())
        };
        ensure!(
            leaked == 0,
            "{leaked} input events crossed a 100% loss WAN: isolation was not effective"
        );
        ensure!(
            stuck_while_isolated >= 1,
            "the host must still hold Ctrl during the outage (stuck={stuck_while_isolated})"
        );
        ensure!(
            tx.held.is_empty() && tx.held_buttons == 1,
            "sender must end the outage with only the left button held (keys {:?}, buttons \
             {:#06x})",
            tx.held,
            tx.held_buttons
        );

        // Restore the WAN, then the production recovery discipline on the network-change signal.
        lab.set_link_condition(home.id(), isp.id(), None).await?;
        isp.set_downlink_condition(None).await?;
        let restored_at = Instant::now();
        rebind_fixed_port(&viewer, &client).await?;
        let release_seq = tx.release_all().await?;
        for _ in 0..RESUME_TICKS {
            tick.tick().await;
            tx.mouse()?;
        }
        let last_seq = tx.last_seq();
        let resumed_after = last_seq - release_seq;
        let settled = wait_until(RECOVERY_DEADLINE, || {
            let rx = sink.rx();
            rx.stuck() == 0
                && rx.delivered_after(release_seq) >= resumed_after
                && rx.recv_dx == tx.sent_dx
                && rx.recv_dy == tx.sent_dy
        })
        .await;
        let rx = sink.rx();
        let first_back = rx
            .first_arrival_after(restored_at)
            .map(|at| at - restored_at);
        ensure!(
            settled,
            "session did not resume cleanly: stuck={} (keys {:?}, buttons {:#06x}), delivered \
             {}/{resumed_after} post-recovery events, drift ({}, {}), ReleaseAll rx {}, \
             KeyStateSync rx {}, session closed {}",
            rx.stuck(),
            rx.keys.pressed_keys(),
            rx.keys.pressed_buttons(),
            rx.delivered_after(release_seq),
            tx.sent_dx - rx.recv_dx,
            tx.sent_dy - rx.recv_dy,
            rx.release_all,
            rx.key_syncs,
            vo_viewer.is_closed()
        );
        ensure!(
            !(vo_viewer.is_closed() || vo_host.is_closed()),
            "the VO session must survive a temporary no-WAN outage"
        );
        let first_back = first_back.ok_or_else(|| BoxError::from("no input after restore"))?;
        let report = format!(
            "outage {ISOLATION_TICKS} ticks (~1.2 s): 0 leaked events, {stuck_while_isolated} \
             held input(s) stuck on the host while isolated; first input back {first_back:.2?} \
             after WAN restore; ReleaseAll rx {} + KeyStateSync rx {} -> 0 stuck keys, drift \
             0, {}/{} events in {} datagrams delivered overall",
            rx.release_all, rx.key_syncs, rx.unique, tx.sent_events, rx.datagrams
        );
        drop(rx);
        sink.stop();
        Ok(report)
    }

    // -----------------------------------------------------------------------------------------
    // Scenario 4: mid-stream path MTU drop during 120 Hz VI streaming, VO uninterrupted
    // -----------------------------------------------------------------------------------------

    async fn scenario_mtu_drop() -> Res<String> {
        /// Link MTU after the drop: 1248 - 48 (IPv6/UDP) = 1200 B, 1220 B over IPv4.
        const LINK_MTU_AFTER: &str = "1248";
        /// Sized so every slice at 1500 MTU exceeds the 1200 B QUIC `min_mtu` (~1374–1398 B).
        /// On Linux `veth`, UDP GSO (`UDP_SEGMENT`) passes a whole frame's super-skb into the
        /// transit router; if a short trailing slice (`<= 1200 B`) rides in the same GSO batch
        /// and drops with the batch, quinn's `BlackHoleDetector` sees a lost packet `<= min_mtu`
        /// and treats the burst as non-MTU loss.
        const FRAME_BYTES: usize = 5440;
        const MIN_PRE_DROP_FRAMES: u32 = 60;
        const POST_RECOVERY_FRAMES: u32 = 120;
        /// quinn's black-hole detector needs > 3 suspicious loss bursts (`4` PTO rounds ≈ 1.1 s
        /// at 120 Hz -> ~130 frames) before reverting to the 1200 B base MTU; bound matches
        /// `MAX_RECOVERY` (2 s = 240 frames at 120 Hz).
        const MAX_BLACKHOLE_FRAMES: usize = 240;
        const MAX_RECOVERY: Duration = Duration::from_secs(2);
        /// `VO` input counts as uninterrupted if no arrival gap exceeds 12 input ticks.
        const MAX_INPUT_GAP: Duration = Duration::from_millis(100);

        let lab = Lab::new().await?;
        let dc = lab.add_router("dc").build().await?;
        let access = lab.add_router("access").build().await?;
        let host = lab
            .add_device("host")
            .iface("eth0", dc.id())
            .build()
            .await?;
        let viewer = lab
            .add_device("viewer")
            .iface("eth0", access.id())
            .build()
            .await?;
        // ViewerDialsHost: VO carries input viewer -> host, VI carries media host -> viewer.
        let pair = DualPair::establish(&viewer, &host, v4_of(&host)?).await?;
        let media_sink = MediaSink::spawn(&viewer, &pair.vi_dialer, 4)?;
        let (keyframe_flag, keyframe_listener) = spawn_keyframe_listener(&host, &pair.vi_listener)?;
        let input_sink = InputSink::spawn(&host, &pair.vo_listener)?;
        let mut media = MediaTx::new(&pair.vi_listener, keyframe_flag);
        let mut input = InputTx::new(&pair.vo_dialer, 0x5401);
        let mut tick = ticker(TICK_120HZ);
        let stream_start = Instant::now();

        // Phase 1: stream until DPLPMTUD has climbed well above the 1200 B base.
        let mtud_deadline = Instant::now() + Duration::from_secs(4);
        loop {
            tick.tick().await;
            input.mouse()?;
            media.send_frame(FRAME_BYTES)?;
            let max = pair.vi_listener.max_datagram_size().unwrap_or(0);
            if media.frames_sent >= MIN_PRE_DROP_FRAMES && max > 1350 {
                break;
            }
            ensure!(
                Instant::now() < mtud_deadline,
                "DPLPMTUD never climbed above 1350 B on a 1500 MTU link (current_mtu {}, \
                 max_datagram_size {max})",
                pair.vi_listener.stats().path.current_mtu
            );
        }
        let pre_max = pair.vi_listener.max_datagram_size().unwrap_or(0);
        let pre_mtu = pair.vi_listener.stats().path.current_mtu;

        // Phase 2: the link MTU collapses mid-frame K.
        let frame_k = media.prepare(FRAME_BYTES)?;
        ensure!(
            frame_k.slices.len() >= 4,
            "frame K must span several slices, got {}",
            frame_k.slices.len()
        );
        let half = frame_k.slices.len() / 2;
        media.send_slices(frame_k.frame_id, &frame_k.slices[..half])?;
        // Drop the downstream L3 hop MTU mid-frame K (a genuine mid-path bottleneck invisible
        // to the host's local `eth0`, which stays at 1500 MTU).
        // The lab commands can take hundreds of milliseconds in KVM. Keep
        // sending VO while they run, even though frame K is paused mid-slice.
        let change_mtu = async {
            collect(
                access.spawn_command(command(
                    "sh",
                    &[
                        "-c",
                        "for d in $(ip -o link show | awk -F\": \" '{print $2}' | cut -d@ -f1 | grep -v '^lo$'); do ip link set dev \"$d\" mtu 1248; done",
                    ],
                ))?,
                "access router ip link set mtu",
            )
            .await?;
            collect(
                viewer.spawn_command(command(
                    "ip",
                    &["link", "set", "dev", "eth0", "mtu", LINK_MTU_AFTER],
                ))?,
                "viewer ip link set dev eth0 mtu",
            )
            .await
        };
        tokio::pin!(change_mtu);
        loop {
            tokio::select! {
                result = &mut change_mtu => {
                    result?;
                    break;
                }
                _ = tick.tick() => { input.mouse()?; }
            }
        }
        let dropped_at = Instant::now();
        // QUIC still believes ~1452 B: the downstream hop drops >1248 B DF packets, tearing K.
        media.send_slices(frame_k.frame_id, &frame_k.slices[half..])?;

        // Phase 3: keep streaming at 120 Hz; every frame re-reads max_datagram_size().
        let recovery = loop {
            tick.tick().await;
            input.mouse()?;
            let frame = media.send_frame(FRAME_BYTES)?;
            if frame.max_dgram <= usize::from(QUIC_BASE_UDP_PAYLOAD) {
                break frame;
            }
            ensure!(
                dropped_at.elapsed() < MAX_RECOVERY,
                "QUIC never detected the MTU black hole within {MAX_RECOVERY:?} (max_datagram_size \
                 still {}, current_mtu {})",
                frame.max_dgram,
                pair.vi_listener.stats().path.current_mtu
            );
        };
        let recovered_in = dropped_at.elapsed();
        let post_max = recovery.max_dgram;
        let post_mtu = pair.vi_listener.stats().path.current_mtu;
        ensure!(
            recovery.keyframe,
            "the first frame sliced for the shrunken path must be a recovery keyframe"
        );

        // Phase 4: steady streaming at the smaller MTU.
        for _ in 0..POST_RECOVERY_FRAMES {
            tick.tick().await;
            input.mouse()?;
            media.send_frame(FRAME_BYTES)?;
        }
        input.flush_motion(3, Duration::from_millis(10)).await?;
        let stream_end = Instant::now();
        let last_frame = media.next_frame - 1;
        let all_in = wait_until(Duration::from_secs(2), || {
            media_sink.completed(last_frame) && input_sink.rx().unique == input.sent_events
        })
        .await;

        let rx = media_sink.rx();
        let completed: std::collections::BTreeSet<u32> =
            rx.completed.iter().map(|(id, _, _)| *id).collect();
        let missing_pre: Vec<u32> = (1..frame_k.frame_id)
            .filter(|id| !completed.contains(id))
            .collect();
        let window: Vec<u32> = (frame_k.frame_id..recovery.frame_id).collect();
        let lost_in_window: Vec<u32> = window
            .iter()
            .copied()
            .filter(|id| !completed.contains(id))
            .collect();
        let missing_post: Vec<u32> = (recovery.frame_id..=last_frame)
            .filter(|id| !completed.contains(id))
            .collect();
        let needs_keyframe = rx.reasm.needs_keyframe();
        let max_rx_after = rx.max_datagram;
        let keyframe_requests = rx.keyframe_requests;
        drop(rx);

        ensure!(
            missing_pre.is_empty(),
            "frames lost on the clean 1500 MTU path before the drop: {missing_pre:?}"
        );
        ensure!(
            !completed.contains(&frame_k.frame_id),
            "frame K ({}) was torn mid-frame and must not complete",
            frame_k.frame_id
        );
        // OversizedDatagram handling: at most ONE frame (the one in flight when QUIC shrinks
        // its ceiling) is aborted, and the abort reports the new ceiling.
        ensure!(
            media.oversized.len() <= 1,
            "OversizedDatagram aborted more than one frame: {:?}",
            media.oversized
        );
        if let Some(abort) = media.oversized.first() {
            ensure!(
                abort
                    .max_allowed
                    .is_some_and(|m| m <= usize::from(QUIC_BASE_UDP_PAYLOAD))
                    && abort.attempted > abort.max_allowed.unwrap_or(0)
                    && abort.frame_id >= frame_k.frame_id,
                "OversizedDatagram must abort a frame at/after K with the shrunken ceiling: \
                 {abort:?}"
            );
        }
        ensure!(
            lost_in_window.len() <= MAX_BLACKHOLE_FRAMES,
            "{} frames died in the MTU black hole (bound {MAX_BLACKHOLE_FRAMES})",
            lost_in_window.len()
        );
        ensure!(
            post_mtu <= QUIC_BASE_UDP_PAYLOAD + 20,
            "QUIC path MTU must fall back to the 1200 B base, got {post_mtu}"
        );
        ensure!(
            all_in && missing_post.is_empty() && !needs_keyframe,
            "streaming must recover fully at the smaller MTU: missing post-recovery frames \
             {missing_post:?}, reassembler needs_keyframe={needs_keyframe}, all input in={all_in}"
        );

        let irx = input_sink.rx();
        let input_gap = irx.max_gap(stream_start, stream_end);
        let (p50, p99) = irx.latency_percentiles_ms();
        ensure!(
            irx.unique == input.sent_events && input.local_send_errors == 0,
            "VO input was interrupted by the VI MTU drop: {}/{} events delivered, {} local send \
             errors",
            irx.unique,
            input.sent_events,
            input.local_send_errors
        );
        ensure!(
            input_gap <= MAX_INPUT_GAP,
            "VO input stalled for {input_gap:.2?} across the MTU drop (bound {MAX_INPUT_GAP:?})"
        );
        ensure!(
            irx.stuck() == 0 && irx.recv_dx == input.sent_dx && irx.recv_dy == input.sent_dy,
            "VO receiver state diverged: stuck {}, drift ({}, {})",
            irx.stuck(),
            input.sent_dx - irx.recv_dx,
            input.sent_dy - irx.recv_dy
        );
        let report = format!(
            "DPLPMTUD {pre_mtu} B (max dgram {pre_max}) -> link MTU {LINK_MTU_AFTER} mid-frame \
             {}: QUIC reverted to {post_mtu} B (max dgram {post_max}) in {recovered_in:.2?}; \
             OversizedDatagram aborts {} (<= 1) {:?}; black-hole window frames {} ({} lost, \
             incl. torn K); recovery IDR #{} + {POST_RECOVERY_FRAMES} frames all complete \
             (largest VI datagram seen {max_rx_after} B, {keyframe_requests} keyframe requests, \
             {} keyframes sent); VO {}/{} events, max gap {input_gap:.2?}, latency p50 \
             {p50:.2} ms p99 {p99:.2} ms, 0 stuck",
            frame_k.frame_id,
            media.oversized.len(),
            media.oversized.first().map(|a| a.frame_id),
            window.len(),
            lost_in_window.len(),
            recovery.frame_id,
            media.keyframes_sent,
            irx.unique,
            input.sent_events
        );
        drop(irx);
        input_sink.stop();
        media_sink.task.abort();
        keyframe_listener.abort();
        Ok(report)
    }

    // -----------------------------------------------------------------------------------------
    // Scenario 5: Gilbert-Elliott degraded links (iroh degrade.rs rungs)
    // -----------------------------------------------------------------------------------------

    struct Rung {
        name: &'static str,
        cond: LinkCondition,
        /// Share of the bottleneck the 60 Hz VI stream offers.
        media_share: f64,
        min_input_delivery: f64,
        min_media_completion: f64,
    }

    fn rungs() -> [Rung; 3] {
        [
            // 25 Mbit, 25 ms +/- 15 ms, 1.5 % GE loss (mean burst 8), 60 ms buffer.
            Rung {
                name: "congested_wifi",
                cond: LinkCondition::wifi_bad(),
                media_share: 0.35,
                min_input_delivery: 0.88,
                min_media_completion: 0.45,
            },
            // LTE at the cell edge: 8 Mbit, 25 ms +/- 10 ms, 2 % GE loss (burst 6), 100 ms buffer.
            Rung {
                name: "weak_lte",
                cond: LinkCondition::mobile_4g().rate_mbit(8).loss_pct(2.0),
                media_share: 0.35,
                min_input_delivery: 0.85,
                min_media_completion: 0.40,
            },
            // 3 Mbit, 80 ms +/- 25 ms, 0.5 % GE loss (burst 6), 250 ms buffer (bufferbloat).
            // Each GE burst suppresses dependent P-frames for >= 1 full RTT (~200-400 ms) while
            // awaiting a recovery IDR, so a 2.5 s 60 Hz window completes ~35-55 % of frames.
            Rung {
                name: "bufferbloated_cellular",
                cond: LinkCondition::mobile_3g(),
                media_share: 0.35,
                min_input_delivery: 0.90,
                min_media_completion: 0.25,
            },
        ]
    }

    async fn scenario_degraded_links() -> Res<String> {
        // Lose the original press. Both edges first arrive in the release bundle.
        let mut rx = InputRx::new();
        let mut pkt = [0; 2 * INPUT_EVENT_WIRE_LEN];
        for (slot, (seq, down)) in pkt
            .as_chunks_mut::<INPUT_EVENT_WIRE_LEN>()
            .0
            .iter_mut()
            .zip([(2, 0), (1, 1)])
        {
            InputEvent::new_in_epoch(seq, seq, INPUT_EPOCH, InputKind::MouseButton, 0, down, 0)
                .encode(slot);
        }
        rx.apply_bundle(&pkt, Instant::now(), 2);
        ensure!(rx.unique == 2 && rx.stuck() == 0, "recovered click stuck");

        let mut reordered = InputRx::new();
        let release = InputEvent::new_in_epoch(3, 3, INPUT_EPOCH, InputKind::ReleaseAll, 0, 0, 0);
        reordered.apply(release, Instant::now(), 3);
        reordered.apply_bundle(&pkt[INPUT_EVENT_WIRE_LEN..], Instant::now(), 4);
        ensure!(
            reordered.unique == 2 && reordered.stuck() == 0,
            "late press after ReleaseAll"
        );

        let mut notes = Vec::new();
        for rung in rungs() {
            let note = degraded_rung(&rung)
                .await
                .map_err(|err| BoxError::from(format!("{}: {err}", rung.name)))?;
            notes.push(note);
        }
        Ok(notes.join("\n    "))
    }

    async fn degraded_rung(rung: &Rung) -> Res<String> {
        // A single burst can suppress dependent frames for several hundred
        // milliseconds. Sample 600 frames per profile while retaining the
        // independent one-second stall bound and all delivery thresholds.
        const TICKS: u32 = 120 * 10;

        let cond = rung.cond;
        let lab = Lab::new().await?;
        let dc = lab.add_router("dc").build().await?;
        let access = IfaceConfig::routed(dc.id()).condition(cond, LinkDirection::Both);
        let viewer = lab
            .add_device("viewer")
            .iface("eth0", access)
            .build()
            .await?;
        let host = lab
            .add_device("host")
            .iface("eth0", dc.id())
            .build()
            .await?;
        let qdisc = require_device_qdiscs(&viewer, "eth0", &["netem"]).await?;
        ensure!(
            cond.loss_burst_pkts.is_none() || qdisc.contains("loss"),
            "Gilbert-Elliott loss missing from the viewer qdisc:\n{qdisc}"
        );

        let pair = DualPair::establish(&viewer, &host, v4_of(&host)?).await?;
        let media_sink = MediaSink::spawn(&viewer, &pair.vi_dialer, 8)?;
        let (keyframe_flag, keyframe_listener) = spawn_keyframe_listener(&host, &pair.vi_listener)?;
        let input_sink = InputSink::spawn(&host, &pair.vo_listener)?;
        let mut media = MediaTx::new(&pair.vi_listener, keyframe_flag);
        let mut input = InputTx::new(&pair.vo_dialer, 0x5501);
        let mut chord = Chord::default();
        let rate_bytes_per_s = f64::from(cond.rate_kbit.unwrap_or(25_000)) * 1000.0 / 8.0;
        let frame_bytes = (rate_bytes_per_s * rung.media_share / 60.0) as usize;
        let mut tick = ticker(TICK_120HZ);

        for t in 0..TICKS {
            tick.tick().await;
            input.mouse()?;
            if t % 4 == 1 {
                chord.advance(&mut input)?;
            }
            if t % 2 == 0 {
                media.send_frame(frame_bytes)?;
            }
        }
        chord.finish(&mut input)?;
        let release_seq = input.release_all().await?;
        input.flush_motion(5, Duration::from_millis(40)).await?;

        let settle = Duration::from_millis(u64::from(
            2 * (cond.latency_ms + cond.jitter_ms) + cond.buffer_ms.unwrap_or(0),
        )) + Duration::from_secs(1);
        let settled = wait_until(settle, || {
            let rx = input_sink.rx();
            rx.stuck() == 0
                && rx.key_syncs >= 1
                && rx.recv_dx == input.sent_dx
                && rx.recv_dy == input.sent_dy
        })
        .await;

        let rx = input_sink.rx();
        let delivery = rx.unique as f64 / input.sent_events as f64;
        let (p50, p99) = rx.latency_percentiles_ms();
        let p99_budget_ms =
            f64::from(cond.latency_ms + cond.jitter_ms + cond.buffer_ms.unwrap_or(0) + 80);
        ensure!(
            settled,
            "input did not settle: stuck {} (keys {:?}, buttons {:#06x}), KeyStateSync rx {}, \
             ReleaseAll(seq {release_seq}) seen {}, drift ({}, {})",
            rx.stuck(),
            rx.keys.pressed_keys(),
            rx.keys.pressed_buttons(),
            rx.key_syncs,
            rx.release_all,
            input.sent_dx - rx.recv_dx,
            input.sent_dy - rx.recv_dy
        );
        if delivery < rung.min_input_delivery {
            bail!(
                "VO delivered {:.1} % of input events (floor {:.0} %)",
                delivery * 100.0,
                rung.min_input_delivery * 100.0
            );
        }
        if p99 > p99_budget_ms {
            bail!("VO input p99 {p99:.1} ms exceeds the {p99_budget_ms:.0} ms link budget");
        }
        let (input_unique, input_sent) = (rx.unique, input.sent_events);
        drop(rx);

        let mrx = media_sink.rx();
        let completion = mrx.completed.len() as f64 / f64::from(media.frames_sent);
        let mut arrivals: Vec<Instant> = mrx.completed.iter().map(|(_, _, at)| *at).collect();
        arrivals.sort_unstable();
        let media_gap = arrivals
            .windows(2)
            .map(|w| w[1] - w[0])
            .max()
            .unwrap_or(Duration::MAX);
        let (frames_done, fec) = (mrx.completed.len(), mrx.reasm.stats().frames_fec_recovered);
        drop(mrx);
        if completion < rung.min_media_completion {
            bail!(
                "VI completed {:.1} % of frames (floor {:.0} %)",
                completion * 100.0,
                rung.min_media_completion * 100.0
            );
        }
        ensure!(
            media_gap <= Duration::from_secs(1),
            "VI media stalled for {media_gap:.2?} (sustained delivery requires <= 1 s)"
        );
        ensure!(!pair.any_closed(), "a session closed on the degraded link");
        input_sink.stop();
        media_sink.task.abort();
        keyframe_listener.abort();
        Ok(format!(
            "{}: VO {input_unique}/{input_sent} ({:.1} %), p50 {p50:.1} ms p99 {p99:.1} ms \
             (budget {p99_budget_ms:.0}), 0 stuck; VI {frames_done}/{} frames of {frame_bytes} B \
             ({:.1} %, {fec} FEC-recovered, {} keyframes), longest media gap {media_gap:.2?}",
            rung.name,
            delivery * 100.0,
            media.frames_sent,
            completion * 100.0,
            media.keyframes_sent
        ))
    }

    // -----------------------------------------------------------------------------------------
    // Scenario 6: dual VO/VI sockets, isolation under load, fixed-port recovery after rebind
    // -----------------------------------------------------------------------------------------

    #[derive(Default)]
    struct RttStats {
        echoed: u64,
        rtts_us: Vec<u64>,
    }

    async fn scenario_dual_socket_fixed_port() -> Res<String> {
        // Sample about 1,200 probes so a single scheduling burst in the
        // nested lab cannot dominate the loss and p99 measurements.
        const LOAD: Duration = Duration::from_secs(10);
        const BOTTLENECK_MBIT: u32 = 20;
        /// VI offers ~1.8x the bottleneck: 9 KiB frames every 2 ms (~37 Mbit/s).
        const FLOOD_FRAME_BYTES: usize = 9 * 1024;
        const FLOOD_PERIOD: Duration = Duration::from_millis(2);

        let lab = Lab::new().await?;
        let dc = lab.add_router("dc").build().await?;
        let home = lab.add_router("home").nat(Nat::Moderate).build().await?;
        let bottleneck = LinkCondition::new()
            .rate_mbit(BOTTLENECK_MBIT)
            .buffer_ms(30);
        let access = IfaceConfig::routed(home.id()).condition(bottleneck, LinkDirection::Both);
        let viewer = lab
            .add_device("viewer")
            .iface("eth0", access)
            .build()
            .await?;
        let host = lab
            .add_device("host")
            .iface("eth0", dc.id())
            .build()
            .await?;
        require_device_qdiscs(&viewer, "eth0", &["netem", "tbf"]).await?;
        let pair = DualPair::establish(&viewer, &host, v4_of(&host)?).await?;

        // 1. Two sockets, two NAT mappings, role-specific kernel and QUIC queues.
        let (vo_local, vi_local) = (pair.dial_vo.local_addr()?, pair.dial_vi.local_addr()?);
        ensure!(
            vo_local.port() != vi_local.port(),
            "VO and VI must own distinct sockets ({vo_local} / {vi_local})"
        );
        let (vo_seen, vi_seen) = (
            pair.vo_listener.remote_addr(),
            pair.vi_listener.remote_addr(),
        );
        ensure!(
            vo_seen != vi_seen,
            "VO and VI must traverse the NAT as distinct flows ({vo_seen} / {vi_seen})"
        );
        let (vo_buf, vi_buf) = (
            pair.dial_vo.granted_buffers(),
            pair.dial_vi.granted_buffers(),
        );
        ensure!(
            vi_buf.send_bytes < vo_buf.send_bytes && vi_buf.recv_bytes >= vo_buf.recv_bytes,
            "kernel buffers must follow the role profiles (VO {vo_buf:?}, VI {vi_buf:?})"
        );
        let host_vi_buf = pair.listen_vi.granted_buffers();
        ensure!(
            host_vi_buf.send_bytes == vi_buf.send_bytes
                && pair.listen_vo.granted_buffers().send_bytes == vo_buf.send_bytes,
            "listener sockets must carry the same role profiles (host VI {host_vi_buf:?})"
        );
        let (vo_queue, vi_queue) = (
            pair.vo_dialer.datagram_send_buffer_space(),
            pair.vi_listener.datagram_send_buffer_space(),
        );
        ensure!(
            (LAN_VI_DATAGRAM_QUEUE / 2..=LAN_VI_DATAGRAM_QUEUE).contains(&vi_queue)
                && vo_queue >= VO_DATAGRAM_QUEUE / 2,
            "QUIC datagram queues must follow the roles (VO {vo_queue} B, VI {vi_queue} B)"
        );

        // 2. VI saturates the viewer downlink while VO echoes share the same bottleneck.
        let vo_echo = spawn_echo(&host, Arc::clone(&pair.vo_listener))?;
        await_echo(&pair.vo_dialer, 0x5601, RECOVERY_DEADLINE).await?;
        let media_sink = MediaSink::spawn(&viewer, &pair.vi_dialer, 8)?;
        let (keyframe_flag, keyframe_listener) = spawn_keyframe_listener(&host, &pair.vi_listener)?;
        let mut media = MediaTx::new(&pair.vi_listener, keyframe_flag);
        let flood = tokio::spawn(async move {
            let mut tick = ticker(FLOOD_PERIOD);
            let until = Instant::now() + LOAD;
            while Instant::now() < until {
                tick.tick().await;
                media.send_frame(FLOOD_FRAME_BYTES)?;
            }
            Ok::<MediaTx, BoxError>(media)
        });
        let rtt_stats = Arc::new(Mutex::new(RttStats::default()));
        let (rtt_session, rtt_sink) = (Arc::clone(&pair.vo_dialer), Arc::clone(&rtt_stats));
        let rtt = tokio::spawn(async move {
            while let Ok(pkt) = rtt_session.recv_raw_datagram().await {
                if let Some((0x5602, _, sent_us)) = parse_probe(&pkt) {
                    let mut stats = lock(&rtt_sink);
                    stats.echoed += 1;
                    stats.rtts_us.push(now_us().saturating_sub(sent_us));
                }
            }
        });
        let mut tick = ticker(TICK_120HZ);
        let mut probes_sent = 0u32;
        let load_start = Instant::now();
        while load_start.elapsed() < LOAD {
            tick.tick().await;
            pair.vo_dialer
                .send_raw_datagram(probe(0x5602, probes_sent))?;
            probes_sent += 1;
        }
        let mut media = flood.await??;
        let flood_frames = media.frames_sent;
        tokio::time::sleep(Duration::from_millis(200)).await;
        rtt.abort();
        let mut stats = std::mem::take(&mut *lock(&rtt_stats));
        let (vi_bytes, vi_datagrams) = {
            let rx = media_sink.rx();
            (rx.bytes, rx.datagrams)
        };
        let vi_mbit = vi_bytes as f64 * 8.0 / LOAD.as_secs_f64() / 1e6;
        stats.rtts_us.sort_unstable();
        let vo_delivery = stats.echoed as f64 / f64::from(probes_sent);
        let (rtt_p50, rtt_p99) = (
            percentile(&stats.rtts_us, 50) as f64 / 1000.0,
            percentile(&stats.rtts_us, 99) as f64 / 1000.0,
        );
        if vi_mbit < f64::from(BOTTLENECK_MBIT) * 0.4 {
            bail!(
                "VI load never stressed the {BOTTLENECK_MBIT} Mbit bottleneck ({vi_mbit:.1} Mbit/s)"
            );
        }
        if vo_delivery < 0.90 {
            bail!(
                "VO lost {:.1} % of echoes under VI saturation",
                (1.0 - vo_delivery) * 100.0
            );
        }
        if rtt_p99 > 80.0 {
            bail!(
                "VO echo p99 {rtt_p99:.1} ms under VI saturation (bound 80 ms with a 30 ms buffer)"
            );
        }

        // 3. NAT rebind: conntrack flush, then port-preserving rebind of BOTH sockets.
        home.flush_nat_state().await?;
        let rebound_at = Instant::now();
        let vo_after = rebind_fixed_port(&viewer, &pair.dial_vo).await?;
        let vi_after = rebind_fixed_port(&viewer, &pair.dial_vi).await?;
        ensure!(
            vo_after.port() == vo_local.port()
                && vi_after.port() == vi_local.port()
                && vo_after.port() != vi_after.port(),
            "fixed ports must survive and stay distinct: VO {vo_local} -> {vo_after}, VI \
             {vi_local} -> {vi_after}"
        );
        let vo_back = await_echo(&pair.vo_dialer, 0x5603, RECOVERY_DEADLINE).await?;
        let frames_before = media_sink.rx().completed.len();
        let mut tick = ticker(TICK_120HZ);
        // Fresh decodable boundary after the rebind (the viewer's keyframe requests ride the
        // same VI path that is being recovered).
        media.force_keyframe = true;
        let resumed = loop {
            tick.tick().await;
            media.send_frame(4 * 1024)?;
            if media_sink.rx().completed.len() > frames_before {
                break rebound_at.elapsed();
            }
            ensure!(
                rebound_at.elapsed() < RECOVERY_DEADLINE,
                "VI media did not resume within {RECOVERY_DEADLINE:?} of the rebind"
            );
        };
        ensure!(!pair.any_closed(), "a session closed across the NAT rebind");
        let (vo_nat, vi_nat) = (
            pair.vo_listener.remote_addr(),
            pair.vi_listener.remote_addr(),
        );
        vo_echo.abort();
        media_sink.task.abort();
        keyframe_listener.abort();
        Ok(format!(
            "VO {vo_local} / VI {vi_local} (NAT {vo_seen} / {vi_seen}); kernel buffers VO \
             {vo_buf:?} VI {vi_buf:?}; QUIC queues VO {vo_queue} B VI {vi_queue} B; under \
             {flood_frames} VI frames ({vi_datagrams} datagrams, {vi_mbit:.1} Mbit/s through \
             {BOTTLENECK_MBIT} Mbit) VO \
             echo {:.1} % p50 {rtt_p50:.1} ms p99 {rtt_p99:.1} ms; conntrack flush + \
             rebind_and_flush kept ports {} / {}, VO echo back in {vo_back:.2?}, VI frames back \
             in {resumed:.2?} (NAT now {vo_nat} / {vi_nat})",
            vo_delivery * 100.0,
            vo_after.port(),
            vi_after.port()
        ))
    }
}
