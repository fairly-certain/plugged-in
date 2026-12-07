#!/usr/bin/env python3
"""
Multi-Node Agentic Hill-Climbing Session Orchestrator (stdlib Python 3 only).

Orchestrates synchronized live screen-sharing & remote-control benchmark sessions across
heterogeneous desktop and mobile nodes (`local`, `ssh:<host>`, `adb:<serial>`), captures
pre/post device telemetry snapshots, pulls paired host + viewer `schema_version: 1` JSONL
traces, runs `plugged-in-bench analyze-trace`, aggregates multi-run medians, diffs against
a baseline scorecard, optionally records artifacts into `plugged-in-internal/benchmarks/`,
and exits 0 on PASS or 1 on REGRESSION / TELEMETRY_GAP / stuck_keys > 0.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import ipaddress
import json
import os
import platform
import re
import shlex
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
PLUGGED_IN_REPO = SCRIPT_DIR.parent
MONOREPO_ROOT = PLUGGED_IN_REPO.parent
DESKTOP_REPO = MONOREPO_ROOT / "plugged-in-desktop"
INTERNAL_BENCH_DIR = MONOREPO_ROOT / "plugged-in-internal" / "benchmarks"
RUNS_DIR = INTERNAL_BENCH_DIR / "runs"
RESULTS_JSONL = INTERNAL_BENCH_DIR / "results.jsonl"

DEFAULT_ANDROID_BIN = (
    PLUGGED_IN_REPO
    / "target-android"
    / "aarch64-linux-android"
    / "release"
    / "plugged-in-bench"
)
ADB_REMOTE_BIN = "/data/local/tmp/plugged-in-bench"
ADB_REMOTE_TRACE_DIR = "/data/local/tmp/plugged-in-traces"
DIFF_THRESHOLD_PCT = 5.0

DESKTOP_WORKLOADS = {"rapid_mouse_sweep", "burst_scroll_and_type"}


@dataclasses.dataclass(frozen=True)
class NodeSpec:
    kind: str  # "local" | "ssh" | "adb"
    target: str  # label, ssh host, or adb serial ("auto" allowed for adb)
    raw: str


def parse_node_spec(raw: str) -> NodeSpec:
    if raw == "local" or raw.startswith("local:"):
        label = raw.split(":", 1)[1] if ":" in raw else platform.node() or "local"
        return NodeSpec(kind="local", target=label, raw=raw)
    if raw.startswith("ssh:"):
        host = raw.split(":", 1)[1].strip()
        if not host:
            raise ValueError(f"invalid ssh node spec {raw!r}: missing host")
        return NodeSpec(kind="ssh", target=host, raw=raw)
    if raw.startswith("adb:"):
        serial = raw.split(":", 1)[1].strip()
        if not serial:
            raise ValueError(f"invalid adb node spec {raw!r}: missing serial (or use adb:auto)")
        return NodeSpec(kind="adb", target=serial, raw=raw)
    raise ValueError(
        f"unsupported node spec {raw!r} (expected local[:label], ssh:<host>, or adb:<serial>)"
    )


def run_cmd(
    cmd: list[str],
    *,
    timeout: float = 60.0,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=check,
    )


def find_adb(explicit: str | None) -> str:
    if explicit:
        return explicit
    env_adb = os.environ.get("ADB")
    if env_adb and Path(env_adb).exists():
        return env_adb
    which_adb = shutil.which("adb")
    if which_adb:
        return which_adb
    default_sdk = Path.home() / "Library" / "Android" / "sdk" / "platform-tools" / "adb"
    if default_sdk.exists():
        return str(default_sdk)
    raise RuntimeError("adb not found (pass --adb or set ADB)")


def find_tailscale_cli() -> str | None:
    for candidate in (
        shutil.which("tailscale"),
        "/usr/local/bin/tailscale",
        "/opt/homebrew/bin/tailscale",
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
    ):
        if candidate and Path(candidate).exists():
            return candidate
    return None


def find_local_bench_bin(explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit)
        if not p.exists():
            raise RuntimeError(f"plugged-in-bench not found at {p}")
        return p
    for candidate in (
        PLUGGED_IN_REPO / "target" / "release" / "plugged-in-bench",
        PLUGGED_IN_REPO / "target" / "fast" / "plugged-in-bench",
        PLUGGED_IN_REPO / "target" / "debug" / "plugged-in-bench",
        PLUGGED_IN_REPO / "target-android" / "release" / "plugged-in-bench",
    ):
        if candidate.exists():
            return candidate
    raise RuntimeError(
        "local plugged-in-bench binary not found; build with "
        "`cargo build --release -p plugged-in-bench` or pass --bench-bin"
    )


def find_local_desktop_bin(explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit)
        if not p.exists():
            raise RuntimeError(f"plugged-in-desktop not found at {p}")
        return p
    for candidate in (
        DESKTOP_REPO / "target" / "release" / "plugged-in-desktop",
        DESKTOP_REPO / "target" / "debug" / "plugged-in-desktop",
    ):
        if candidate.exists():
            return candidate
    raise RuntimeError(
        "local plugged-in-desktop binary not found; build in plugged-in-desktop or pass --desktop-bin"
    )


def git_head_sha(repo_dir: Path) -> str | None:
    if not repo_dir.exists():
        return None
    res = run_cmd(
        ["git", "-C", str(repo_dir), "rev-parse", "--short=12", "HEAD"],
        timeout=5.0,
        check=False,
    )
    if res.returncode == 0:
        return res.stdout.strip() or None
    return None


# ---------------------------------------------------------------------------
# ADB helpers (reusing verified patterns from scripts/android-probe.py)
# ---------------------------------------------------------------------------


def adb_cmd(adb: str, serial: str | None, *args: str) -> list[str]:
    base = [adb]
    if serial:
        base.extend(["-s", serial])
    base.extend(args)
    return base


def adb_shell(
    adb: str,
    serial: str,
    script: str,
    *,
    timeout: float = 60.0,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    return run_cmd(adb_cmd(adb, serial, "shell", script), timeout=timeout, check=check)


def resolve_adb_serial(adb: str, requested: str) -> str:
    res = run_cmd([adb, "devices", "-l"], timeout=10.0)
    devices: list[str] = []
    for line in res.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            devices.append(parts[0])
    if requested != "auto":
        if requested not in devices:
            raise RuntimeError(
                f"requested ADB serial {requested!r} not online (attached: {devices})"
            )
        return requested
    if not devices:
        raise RuntimeError("no ADB devices attached")
    if len(devices) > 1:
        raise RuntimeError(
            f"multiple ADB devices attached ({devices}); specify adb:<serial>"
        )
    return devices[0]


def parse_thermalservice(raw: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "thermal_status": None,
        "thermal_hal_connected": None,
        "hal_temperatures_c": {},
        "cached_temperatures_c": {},
    }
    if m := re.search(r"Thermal Status:\s*(\d+)", raw):
        out["thermal_status"] = int(m.group(1))
    if m_hal := re.search(r"ThermalHAL\s+[\d.]+\s+connected:\s*(\w+)", raw):
        out["thermal_hal_connected"] = m_hal.group(1).lower() == "yes"

    section: str | None = None
    temp_re = re.compile(
        r"Temperature\{mValue=([-+]?\d+(?:\.\d+)?),\s*mType=\d+,\s*mName=([^,]+),\s*mStatus=(\d+)\}"
    )
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith("Cached temperatures:"):
            section = "cached"
            continue
        if stripped.startswith("Current temperatures from HAL:"):
            section = "hal"
            continue
        if stripped.startswith("Current cooling devices") or stripped.startswith(
            "Temperature static thresholds"
        ):
            section = None
            continue
        tm = temp_re.search(stripped)
        if tm and section in ("cached", "hal"):
            val = float(tm.group(1))
            name = tm.group(2).strip()
            bucket = (
                out["hal_temperatures_c"]
                if section == "hal"
                else out["cached_temperatures_c"]
            )
            bucket[name] = val
    return out


def parse_wifi_dumpsys(raw: str) -> dict[str, Any]:
    info: dict[str, Any] = {
        "rssi_dbm": None,
        "link_speed_mbps": None,
        "tx_link_speed_mbps": None,
        "rx_link_speed_mbps": None,
        "frequency_mhz": None,
        "wifi_standard": None,
    }
    for line in raw.splitlines():
        if "mWifiInfo" not in line:
            continue
        if m := re.search(r"RSSI:\s*(-?\d+)", line):
            info["rssi_dbm"] = int(m.group(1))
        if m := re.search(r"(?<!Tx )(?<!Rx )Link speed:\s*(\d+)Mbps", line):
            info["link_speed_mbps"] = int(m.group(1))
        if m := re.search(r"Tx Link speed:\s*(\d+)Mbps", line):
            info["tx_link_speed_mbps"] = int(m.group(1))
        if m := re.search(r"Rx Link speed:\s*(\d+)Mbps", line):
            info["rx_link_speed_mbps"] = int(m.group(1))
        if m := re.search(r"Frequency:\s*(\d+)MHz", line):
            info["frequency_mhz"] = int(m.group(1))
        if m := re.search(r"Wi-Fi standard:\s*([^,\s]+)", line):
            info["wifi_standard"] = m.group(1)
        break
    return info


def parse_ip_addr_linux(raw: str) -> dict[str, Any]:
    """Parse `ip -4 addr` on Android or Linux, discovering LAN + dynamic Tailscale `tun*`."""
    cgnat = ipaddress.ip_network("100.64.0.0/10")
    interfaces: dict[str, dict[str, Any]] = {}
    cur_iface: str | None = None
    for line in raw.splitlines():
        hdr = re.match(r"^\d+:\s+([^:@]+)(?:@[^:]+)?:\s+<[^>]+>.*mtu\s+(\d+)", line)
        if hdr:
            cur_iface = hdr.group(1).strip()
            interfaces[cur_iface] = {"mtu": int(hdr.group(2)), "ipv4": None}
            continue
        if cur_iface:
            im = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
            if im and interfaces[cur_iface]["ipv4"] is None:
                interfaces[cur_iface]["ipv4"] = im.group(1)

    lan_ip = interfaces.get("wlan0", {}).get("ipv4")
    lan_iface = "wlan0" if lan_ip else None
    ts_iface = None
    ts_ip = None
    ts_mtu = None

    for name, data in interfaces.items():
        ip_str = data.get("ipv4")
        if not ip_str or name == "lo":
            continue
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if (name.startswith("tun") or name.startswith("tailscale")) and ip_obj in cgnat:
            if ts_ip is None:
                ts_iface = name
                ts_ip = ip_str
                ts_mtu = data.get("mtu")
        elif lan_ip is None and ip_obj.is_private and ip_obj not in cgnat:
            lan_iface = name
            lan_ip = ip_str

    return {
        "lan_iface": lan_iface,
        "lan_ip": lan_ip,
        "tailscale_iface": ts_iface,
        "tailscale_ip": ts_ip,
        "tailscale_mtu": ts_mtu,
        "interfaces": interfaces,
    }


def snapshot_adb_node(adb: str, serial: str) -> dict[str, Any]:
    props_raw = adb_shell(
        adb,
        serial,
        (
            "getprop ro.product.model; echo '---';"
            "getprop ro.build.version.release; echo '---';"
            "getprop ro.build.version.sdk; echo '---';"
            "getprop ro.board.platform; echo '---';"
            "getprop ro.product.cpu.abi; echo '---';"
            "cat /proc/sys/net/core/rmem_max; echo '---';"
            "cat /proc/sys/net/core/wmem_max"
        ),
        timeout=10.0,
        check=False,
    ).stdout
    parts = [p.strip() for p in props_raw.split("---")]
    while len(parts) < 7:
        parts.append("")

    ip_raw = adb_shell(adb, serial, "ip -4 addr", timeout=10.0, check=False).stdout
    thermal_raw = adb_shell(
        adb, serial, "dumpsys thermalservice", timeout=15.0, check=False
    ).stdout
    wifi_raw = adb_shell(
        adb, serial, "dumpsys wifi | grep -m 3 'mWifiInfo'", timeout=15.0, check=False
    ).stdout
    return {
        "kind": "adb",
        "serial": serial,
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "model": parts[0],
        "android_release": parts[1],
        "sdk_int": int(parts[2]) if parts[2].isdigit() else None,
        "board_platform": parts[3],
        "abi": parts[4],
        "rmem_max_bytes": int(parts[5]) if parts[5].isdigit() else None,
        "wmem_max_bytes": int(parts[6]) if parts[6].isdigit() else None,
        "network": parse_ip_addr_linux(ip_raw),
        "thermal": parse_thermalservice(thermal_raw),
        "wifi": parse_wifi_dumpsys(wifi_raw),
    }


def get_local_lan_ip() -> str | None:
    if sys.platform == "darwin":
        for iface in ("en0", "en1"):
            res = run_cmd(["ipconfig", "getifaddr", iface], timeout=5.0, check=False)
            ip = res.stdout.strip()
            if res.returncode == 0 and ip:
                return ip
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.168.0.1", 80))
            return s.getsockname()[0]
    except OSError:
        return None


def get_local_tailscale_ip() -> str | None:
    ts_cli = find_tailscale_cli()
    if not ts_cli:
        return None
    res = run_cmd([ts_cli, "ip", "-4"], timeout=5.0, check=False)
    if res.returncode == 0:
        for line in res.stdout.splitlines():
            ip = line.strip()
            if ip:
                return ip
    return None


def snapshot_local_node(label: str) -> dict[str, Any]:
    return {
        "kind": "local",
        "label": label,
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "hostname": platform.node(),
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "git_sha_plugged_in": git_head_sha(PLUGGED_IN_REPO),
        "git_sha_desktop": git_head_sha(DESKTOP_REPO),
        "network": {
            "lan_ip": get_local_lan_ip(),
            "tailscale_ip": get_local_tailscale_ip(),
        },
    }


def ssh_run(
    host: str,
    remote_cmd: str,
    *,
    timeout: float = 30.0,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    return run_cmd(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", host, remote_cmd],
        timeout=timeout,
        check=check,
    )


def snapshot_ssh_node(host: str, ssh_repo: str | None) -> dict[str, Any]:
    repo_probe = (
        f"git -C {shlex.quote(ssh_repo)} rev-parse --short=12 HEAD 2>/dev/null || true"
        if ssh_repo
        else "true"
    )
    script = (
        "uname -srm; echo '---';"
        "hostname; echo '---';"
        "ip -4 addr 2>/dev/null || ifconfig 2>/dev/null; echo '---';"
        "tailscale ip -4 2>/dev/null | head -n 1 || true; echo '---';"
        f"{repo_probe}"
    )
    res = ssh_run(host, script, timeout=15.0, check=False)
    parts = [p.strip() for p in res.stdout.split("---")]
    while len(parts) < 5:
        parts.append("")
    net = parse_ip_addr_linux(parts[2])
    if parts[3] and not net.get("tailscale_ip"):
        net["tailscale_ip"] = parts[3]
    return {
        "kind": "ssh",
        "ssh_host": host,
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "uname": parts[0],
        "hostname": parts[1],
        "git_sha": parts[4] or None,
        "network": net,
    }


def resolve_ssh_remote_bin(
    host: str, mode: str, explicit_bin: str | None, ssh_repo: str | None
) -> str:
    if explicit_bin:
        return explicit_bin
    bin_name = "plugged-in-desktop" if mode == "desktop-app" else "plugged-in-bench"
    candidates: list[str] = []
    if ssh_repo:
        candidates.extend(
            [
                f"{ssh_repo}/target/release/{bin_name}",
                f"{ssh_repo}/target/fast/{bin_name}",
                f"{ssh_repo}/target/debug/{bin_name}",
            ]
        )
    repo_dir_guess = "plugged-in-desktop" if mode == "desktop-app" else "plugged-in"
    candidates.extend(
        [
            f"$HOME/Development/fairly-certain/{repo_dir_guess}/target/release/{bin_name}",
            f"$HOME/Development/fairly-certain/{repo_dir_guess}/target/debug/{bin_name}",
            f"$HOME/{repo_dir_guess}/target/release/{bin_name}",
            f"$HOME/{repo_dir_guess}/target/debug/{bin_name}",
        ]
    )
    probe = " || ".join(f'([ -x "{c}" ] && echo "{c}")' for c in candidates)
    res = ssh_run(host, f"bash -lc {shlex.quote(probe)}", timeout=10.0, check=False)
    found = res.stdout.strip().splitlines()
    if found and found[0].strip():
        return found[0].strip()
    raise RuntimeError(
        f"could not locate {bin_name} on ssh:{host}; pass --ssh-bin or --ssh-repo"
    )


def ensure_adb_binary(adb: str, serial: str, android_bin: Path) -> None:
    if not android_bin.exists():
        raise RuntimeError(
            f"Android binary not found at {android_bin}; build with "
            "`bash plugged-in/scripts/build-android-bench.sh` or pass --android-bin"
        )
    adb_shell(adb, serial, f"mkdir -p {shlex.quote(ADB_REMOTE_TRACE_DIR)}", timeout=10.0)
    run_cmd(
        adb_cmd(adb, serial, "push", str(android_bin), ADB_REMOTE_BIN),
        timeout=60.0,
    )
    adb_shell(adb, serial, f"chmod 755 {shlex.quote(ADB_REMOTE_BIN)}", timeout=10.0)


def wait_for_adb_udp_port(adb: str, serial: str, port: int, timeout_s: float = 5.0) -> bool:
    hex_port = f"{port:04X}"
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        res = adb_shell(
            adb,
            serial,
            f"grep -i ':{hex_port} ' /proc/net/udp /proc/net/udp6 2>/dev/null || true",
            timeout=5.0,
            check=False,
        )
        if res.stdout.strip():
            return True
        time.sleep(0.15)
    return False


def wait_for_ssh_udp_port(host: str, port: int, timeout_s: float = 5.0) -> bool:
    hex_port = f"{port:04X}"
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        res = ssh_run(
            host,
            f"grep -i ':{hex_port} ' /proc/net/udp /proc/net/udp6 2>/dev/null || true",
            timeout=5.0,
            check=False,
        )
        if res.stdout.strip():
            return True
        time.sleep(0.15)
    return False


def pick_node_ip(node: NodeSpec, snap: dict[str, Any], transport: str) -> str:
    net = snap.get("network") or {}
    if transport == "tailscale":
        ip = net.get("tailscale_ip")
        if not ip:
            raise RuntimeError(
                f"node {node.raw} has no discovered Tailscale IPv4 (100.64.0.0/10); "
                "ensure Tailscale is connected or pass --host-ip/--viewer-ip"
            )
        return str(ip)
    ip = net.get("lan_ip")
    if not ip:
        raise RuntimeError(
            f"node {node.raw} has no discovered LAN IPv4; pass --host-ip/--viewer-ip"
        )
    return str(ip)


# ---------------------------------------------------------------------------
# Command construction & remote artifact pulling
# ---------------------------------------------------------------------------


def build_role_command(
    *,
    mode: str,
    role: str,  # "host" | "viewer"
    direction: str,  # "host-dials-viewer" | "viewer-dials-host"
    bin_path: str,
    bind_addr: str,
    dial_addr: str,
    source: str,
    workload: str,
    duration_s: int,
    trace_path: str,
    flight_path: str | None,
    netem: str | None,
    noop_injector: bool,
) -> list[str]:
    if mode == "session-e2e":
        cmd = [
            bin_path,
            "session-e2e",
            "--role",
            role,
            "--source",
            source,
            "--workload",
            workload,
            "--duration-s",
            str(duration_s),
            "--trace-out",
            trace_path,
        ]
        if direction == "host-dials-viewer":
            if role == "viewer":
                cmd.extend(["--listen", bind_addr])
            else:
                cmd.extend(["--dial", dial_addr])
        else:
            if role == "host":
                cmd.extend(["--listen", bind_addr])
            else:
                cmd.extend(["--dial", dial_addr])
        if netem:
            cmd.extend(["--netem", netem])
        return cmd

    # mode == "desktop-app" (`plugged-in-desktop` agentic hooks)
    if direction != "host-dials-viewer":
        raise RuntimeError(
            "desktop-app mode currently supports --direction host-dials-viewer "
            "(host connects via --host <viewer_ip:port>)"
        )
    desktop_source = "synthetic" if source == "reactive" else source
    cmd = [
        bin_path,
        "--listen",
        bind_addr,
        "--trace-out",
        trace_path,
        "--bench-duration",
        str(duration_s),
    ]
    if flight_path:
        cmd.extend(["--flight-out", flight_path])
    if noop_injector:
        cmd.append("--noop-injector")
    if role == "host":
        cmd.extend(["--host", dial_addr, "--source", desktop_source])
    elif workload in DESKTOP_WORKLOADS:
        cmd.extend(["--drive-input", workload])
    return cmd


def spawn_on_node(
    node: NodeSpec,
    argv: list[str],
    *,
    adb_bin: str | None,
    adb_serial: str | None,
) -> subprocess.Popen[str]:
    if node.kind == "local":
        return subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    if node.kind == "ssh":
        remote_cmd = " ".join(shlex.quote(a) for a in argv)
        return subprocess.Popen(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", node.target, remote_cmd],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    if node.kind == "adb":
        assert adb_bin and adb_serial
        remote_cmd = " ".join(shlex.quote(a) for a in argv)
        return subprocess.Popen(
            adb_cmd(adb_bin, adb_serial, "shell", remote_cmd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    raise RuntimeError(f"unsupported node kind: {node.kind}")


def pull_file_from_node(
    node: NodeSpec,
    remote_path: str,
    local_dest: Path,
    *,
    adb_bin: str | None,
    adb_serial: str | None,
) -> bool:
    local_dest.parent.mkdir(parents=True, exist_ok=True)
    if node.kind == "local":
        src = Path(remote_path)
        if not src.exists():
            return False
        if src.resolve() != local_dest.resolve():
            shutil.copy2(src, local_dest)
        return True
    if node.kind == "ssh":
        res = run_cmd(
            ["scp", "-q", "-o", "BatchMode=yes", f"{node.target}:{remote_path}", str(local_dest)],
            timeout=30.0,
            check=False,
        )
        return res.returncode == 0 and local_dest.exists()
    if node.kind == "adb":
        assert adb_bin and adb_serial
        res = run_cmd(
            adb_cmd(adb_bin, adb_serial, "pull", remote_path, str(local_dest)),
            timeout=30.0,
            check=False,
        )
        return res.returncode == 0 and local_dest.exists()
    return False


def cleanup_remote_node(
    node: NodeSpec,
    *,
    adb_bin: str | None,
    adb_serial: str | None,
) -> None:
    if node.kind == "adb" and adb_bin and adb_serial:
        adb_shell(
            adb_bin,
            adb_serial,
            f"pkill -f {shlex.quote(ADB_REMOTE_BIN)} 2>/dev/null || true",
            timeout=5.0,
            check=False,
        )


def terminate_proc(proc: subprocess.Popen[str]) -> tuple[str, str]:
    if proc.poll() is None:
        proc.terminate()
        try:
            return proc.communicate(timeout=4.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            return proc.communicate(timeout=4.0)
    return proc.communicate(timeout=2.0)


# ---------------------------------------------------------------------------
# Multi-run median scorecard aggregation & A/B regression gate
# ---------------------------------------------------------------------------


def median_latency_stats(items: list[dict[str, Any] | None]) -> dict[str, Any] | None:
    present = [x for x in items if isinstance(x, dict) and x.get("samples", 0) > 0]
    if not present:
        return None
    return {
        "p50_ms": round(statistics.median(float(x["p50_ms"]) for x in present), 4),
        "p95_ms": round(statistics.median(float(x["p95_ms"]) for x in present), 4),
        "p99_ms": round(statistics.median(float(x["p99_ms"]) for x in present), 4),
        "mean_ms": round(statistics.median(float(x["mean_ms"]) for x in present), 4),
        "max_ms": round(statistics.median(float(x["max_ms"]) for x in present), 4),
        "samples": int(statistics.median(int(x["samples"]) for x in present)),
    }


def aggregate_median_scorecard(scorecards: list[dict[str, Any]]) -> dict[str, Any]:
    if len(scorecards) == 1:
        return scorecards[0]

    def med_float(key: str, default: float = 0.0) -> float:
        vals = [float(sc.get(key, default)) for sc in scorecards]
        return round(statistics.median(vals), 4)

    def med_domain_float(key: str) -> float:
        vals = [float((sc.get("domain_audit") or {}).get(key, 0.0)) for sc in scorecards]
        return round(statistics.median(vals), 4)

    def med_domain_int(key: str) -> int:
        vals = [int((sc.get("domain_audit") or {}).get(key, 0)) for sc in scorecards]
        return int(round(statistics.median(vals)))

    all_gap_reasons: list[str] = []
    for sc in scorecards:
        for reason in sc.get("gap_reasons") or []:
            if reason not in all_gap_reasons:
                all_gap_reasons.append(reason)

    mid_idx = len(scorecards) // 2
    sorted_by_p95 = sorted(
        scorecards,
        key=lambda sc: float((sc.get("to_present_call_ms") or {}).get("p95_ms", 0.0)),
    )
    rep = sorted_by_p95[mid_idx]
    rep_domain = rep.get("domain_audit") or {}

    return {
        "schema_version": rep.get("schema_version", 1),
        "clock_fit": rep.get("clock_fit", {}),
        "wire_asymmetry_bound_ms": med_float("wire_asymmetry_bound_ms"),
        "to_present_call_ms": median_latency_stats(
            [sc.get("to_present_call_ms") for sc in scorecards]
        )
        or rep.get("to_present_call_ms", {}),
        "to_vsync_ms": median_latency_stats([sc.get("to_vsync_ms") for sc in scorecards]),
        "present_call_to_vsync_ms": median_latency_stats(
            [sc.get("present_call_to_vsync_ms") for sc in scorecards]
        ),
        "wire_span_ms": median_latency_stats([sc.get("wire_span_ms") for sc in scorecards]),
        "pacing_jitter_ms": median_latency_stats(
            [sc.get("pacing_jitter_ms") for sc in scorecards]
        )
        or rep.get("pacing_jitter_ms", {}),
        "passive_input_to_display_ms": median_latency_stats(
            [sc.get("passive_input_to_display_ms") for sc in scorecards]
        ),
        "cursor_plane_ms": median_latency_stats(
            [sc.get("cursor_plane_ms") for sc in scorecards]
        ),
        "true_drop_rate_pct": med_float("true_drop_rate_pct"),
        "max_freeze_ms": med_float("max_freeze_ms"),
        "zero_copy_pct": med_float("zero_copy_pct"),
        "idle_mbps": med_float("idle_mbps"),
        "stuck_keys": max(int(sc.get("stuck_keys", 0)) for sc in scorecards),
        "domain_audit": {
            "host_stages": rep_domain.get("host_stages", {}),
            "viewer_stages": rep_domain.get("viewer_stages", {}),
            "host_total_ms": median_latency_stats(
                [(sc.get("domain_audit") or {}).get("host_total_ms") for sc in scorecards]
            )
            or rep_domain.get("host_total_ms", {}),
            "viewer_total_ms": median_latency_stats(
                [(sc.get("domain_audit") or {}).get("viewer_total_ms") for sc in scorecards]
            )
            or rep_domain.get("viewer_total_ms", {}),
            "host_unexplained_p50_ms": med_domain_float("host_unexplained_p50_ms"),
            "host_unexplained_p95_ms": med_domain_float("host_unexplained_p95_ms"),
            "viewer_unexplained_p50_ms": med_domain_float("viewer_unexplained_p50_ms"),
            "viewer_unexplained_p95_ms": med_domain_float("viewer_unexplained_p95_ms"),
            "host_active_frames": med_domain_int("host_active_frames"),
            "host_idle_keepalives": med_domain_int("host_idle_keepalives"),
            "viewer_received_frames": med_domain_int("viewer_received_frames"),
            "viewer_presented_frames": med_domain_int("viewer_presented_frames"),
            "attributed_drops": med_domain_int("attributed_drops"),
            "unattributed_drops": max(
                int((sc.get("domain_audit") or {}).get("unattributed_drops", 0))
                for sc in scorecards
            ),
            "drops_by_stage": rep_domain.get("drops_by_stage", {}),
            "telemetry_gap": any(bool(sc.get("telemetry_gap")) for sc in scorecards),
            "gap_reasons": all_gap_reasons,
        },
        "bottlenecks": rep.get("bottlenecks", {}),
        "telemetry_gap": any(bool(sc.get("telemetry_gap")) for sc in scorecards),
        "gap_reasons": all_gap_reasons,
        "runs_aggregated": len(scorecards),
    }


def _diff_metric(
    name: str, baseline: float, candidate: float, lower_is_better: bool
) -> dict[str, Any]:
    if abs(baseline) < 1e-9:
        if abs(candidate) < 1e-9:
            delta_pct = 0.0
            status = "NOISE"
        else:
            delta_pct = 100.0 if candidate > 0 else -100.0
            improved = (candidate < baseline) if lower_is_better else (candidate > baseline)
            status = "WIN" if improved else "REGRESSION"
    else:
        delta_pct = ((candidate - baseline) / abs(baseline)) * 100.0
        if abs(delta_pct) <= DIFF_THRESHOLD_PCT:
            status = "NOISE"
        else:
            improved = (candidate < baseline) if lower_is_better else (candidate > baseline)
            status = "WIN" if improved else "REGRESSION"
    return {
        "metric": name,
        "baseline": round(baseline, 4),
        "candidate": round(candidate, 4),
        "delta_pct": round(delta_pct, 2),
        "status": status,
    }


def compare_scorecards(
    baseline: dict[str, Any], candidate: dict[str, Any]
) -> dict[str, Any]:
    metrics: list[dict[str, Any]] = []

    def add_nested(label: str, group: str, field: str, lower_is_better: bool = True) -> None:
        b = baseline.get(group)
        c = candidate.get(group)
        if isinstance(b, dict) and isinstance(c, dict) and field in b and field in c:
            metrics.append(_diff_metric(label, float(b[field]), float(c[field]), lower_is_better))

    add_nested("to_present_call_p50_ms", "to_present_call_ms", "p50_ms", True)
    add_nested("to_present_call_p95_ms", "to_present_call_ms", "p95_ms", True)
    add_nested("to_vsync_p50_ms", "to_vsync_ms", "p50_ms", True)
    add_nested("to_vsync_p95_ms", "to_vsync_ms", "p95_ms", True)
    add_nested("pacing_jitter_p99_ms", "pacing_jitter_ms", "p99_ms", True)
    add_nested(
        "passive_input_to_display_p95_ms", "passive_input_to_display_ms", "p95_ms", True
    )
    add_nested("cursor_plane_p99_ms", "cursor_plane_ms", "p99_ms", True)

    metrics.append(
        _diff_metric(
            "true_drop_rate_pct",
            float(baseline.get("true_drop_rate_pct", 0.0)),
            float(candidate.get("true_drop_rate_pct", 0.0)),
            True,
        )
    )
    metrics.append(
        _diff_metric(
            "max_freeze_ms",
            float(baseline.get("max_freeze_ms", 0.0)),
            float(candidate.get("max_freeze_ms", 0.0)),
            True,
        )
    )
    b_recv = int((baseline.get("domain_audit") or {}).get("viewer_received_frames", 0))
    c_recv = int((candidate.get("domain_audit") or {}).get("viewer_received_frames", 0))
    if b_recv > 0 and c_recv > 0:
        metrics.append(
            _diff_metric(
                "zero_copy_pct",
                float(baseline.get("zero_copy_pct", 0.0)),
                float(candidate.get("zero_copy_pct", 0.0)),
                False,
            )
        )
    metrics.append(
        _diff_metric(
            "stuck_keys",
            float(baseline.get("stuck_keys", 0)),
            float(candidate.get("stuck_keys", 0)),
            True,
        )
    )

    has_regression = any(m["status"] == "REGRESSION" for m in metrics) or (
        int(candidate.get("stuck_keys", 0)) > 0
    )
    return {
        "metrics": metrics,
        "has_regression": has_regression,
        "candidate_telemetry_gap": bool(candidate.get("telemetry_gap", False)),
    }


def print_diff_table(diff: dict[str, Any]) -> None:
    print("\n=== Multi-Run Median A/B Diff ===")
    for m in diff["metrics"]:
        print(
            f"  {m['metric']:<32} {m['baseline']:>8.2f} -> {m['candidate']:>8.2f} "
            f"({m['delta_pct']:>+7.2f}%)  [{m['status']}]"
        )


def build_results_jsonl_row(
    *,
    args: argparse.Namespace,
    scorecard: dict[str, Any],
    verdict: str,
    run_dir: Path,
    git_sha: str | None,
) -> dict[str, Any]:
    def pick(group: str, key: str) -> float | None:
        g = scorecard.get(group)
        if isinstance(g, dict) and key in g:
            return round(float(g[key]), 3)
        return None

    return {
        "ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "phase": "tier3-session",
        "suite": f"{args.mode}-{args.workload}-{args.transport}",
        "tag": args.tag,
        "mode": args.mode,
        "host": args.host,
        "viewer": args.viewer,
        "transport": args.transport,
        "source": args.source,
        "workload": args.workload,
        "duration_s": args.duration,
        "runs": args.runs,
        "git_sha": git_sha,
        "to_present_call_p50_ms": pick("to_present_call_ms", "p50_ms"),
        "to_present_call_p95_ms": pick("to_present_call_ms", "p95_ms"),
        "to_vsync_p50_ms": pick("to_vsync_ms", "p50_ms"),
        "to_vsync_p95_ms": pick("to_vsync_ms", "p95_ms"),
        "pacing_jitter_p99_ms": pick("pacing_jitter_ms", "p99_ms"),
        "passive_input_to_display_p95_ms": pick("passive_input_to_display_ms", "p95_ms"),
        "cursor_plane_p99_ms": pick("cursor_plane_ms", "p99_ms"),
        "true_drop_rate_pct": round(float(scorecard.get("true_drop_rate_pct", 0.0)), 3),
        "max_freeze_ms": round(float(scorecard.get("max_freeze_ms", 0.0)), 2),
        "zero_copy_pct": round(float(scorecard.get("zero_copy_pct", 0.0)), 2),
        "stuck_keys": int(scorecard.get("stuck_keys", 0)),
        "telemetry_gap": bool(scorecard.get("telemetry_gap", False)),
        "verdict": verdict,
        "run_dir": str(run_dir),
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Multi-node agentic hill-climbing orchestrator for live plugged-in sessions "
            "(local / ssh:<host> / adb:<serial>)."
        )
    )
    p.add_argument(
        "--mode",
        choices=("session-e2e", "desktop-app"),
        default="session-e2e",
        help="Execution driver mode (default: session-e2e)",
    )
    p.add_argument(
        "--host",
        default="local",
        help="Host node spec: local[:label] | ssh:<host> | adb:<serial> (default: local)",
    )
    p.add_argument(
        "--viewer",
        default="local",
        help="Viewer node spec: local[:label] | ssh:<host> | adb:<serial> (default: local)",
    )
    p.add_argument(
        "--transport",
        choices=("lan", "tailscale"),
        default="lan",
        help="Network path to select between nodes (default: lan)",
    )
    p.add_argument(
        "--source",
        choices=("display", "virtual", "synthetic", "reactive"),
        default="synthetic",
        help="Host capture source (default: synthetic)",
    )
    p.add_argument(
        "--workload",
        default="rapid_mouse_sweep",
        help="Workload ID (e.g. static_idle, motion_60, rapid_mouse_sweep, burst_scroll_and_type)",
    )
    p.add_argument(
        "--duration",
        type=int,
        default=15,
        help="Session duration per run in seconds (default: 15)",
    )
    p.add_argument(
        "--runs",
        type=int,
        default=1,
        help="Number of repeated runs to median-aggregate (default: 1)",
    )
    p.add_argument(
        "--tag",
        default="run",
        help="Short tag naming this benchmark batch (default: run)",
    )
    p.add_argument(
        "--compare",
        help="Path to baseline scorecard.json for A/B regression gating",
    )
    p.add_argument(
        "--record",
        action="store_true",
        help=(
            "Persist paired traces, scorecards, and device snapshots under "
            "plugged-in-internal/benchmarks/runs/<ts>-<tag>/ and append median row to results.jsonl"
        ),
    )
    p.add_argument(
        "--port",
        type=int,
        default=24940,
        help="Base QUIC control UDP port (media uses port + 1; default: 24940)",
    )
    p.add_argument(
        "--direction",
        choices=("auto", "host-dials-viewer", "viewer-dials-host"),
        default="auto",
        help="Connection initiation direction (default: auto)",
    )
    p.add_argument(
        "--netem",
        help="Optional netem fault profile forwarded to session-e2e",
    )
    p.add_argument(
        "--host-ip",
        help="Explicit host IP override (skips auto IP discovery for host)",
    )
    p.add_argument(
        "--viewer-ip",
        help="Explicit viewer IP override (skips auto IP discovery for viewer)",
    )
    p.add_argument("--adb", help="Explicit path to adb binary")
    p.add_argument("--bench-bin", help="Explicit local plugged-in-bench path")
    p.add_argument("--desktop-bin", help="Explicit local plugged-in-desktop path")
    p.add_argument(
        "--android-bin",
        default=str(DEFAULT_ANDROID_BIN),
        help="Path to cross-compiled aarch64-linux-android plugged-in-bench binary",
    )
    p.add_argument("--ssh-bin", help="Explicit remote binary path on ssh:<host> nodes")
    p.add_argument(
        "--ssh-repo",
        help="Remote plugged-in (or plugged-in-desktop) repo path on ssh:<host> nodes",
    )
    p.add_argument(
        "--allow-gap",
        action="store_true",
        help="Do not exit 1 on TELEMETRY_GAP (still fails on regression or stuck_keys > 0)",
    )
    p.add_argument(
        "--real-injector",
        action="store_true",
        help="Disable --noop-injector in desktop-app mode (WARNING: drives real OS input)",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Print resolved nodes, addresses, and launch commands without executing",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.duration <= 0:
        print("Error: --duration must be > 0", file=sys.stderr)
        return 2
    if args.runs <= 0:
        print("Error: --runs must be > 0", file=sys.stderr)
        return 2
    if not (1024 <= args.port < 65534):
        print("Error: --port must be in 1024..65533", file=sys.stderr)
        return 2

    try:
        host_node = parse_node_spec(args.host)
        viewer_node = parse_node_spec(args.viewer)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.mode == "desktop-app" and ("adb" in (host_node.kind, viewer_node.kind)):
        print(
            "Error: --mode desktop-app cannot run on adb:<serial>; use --mode session-e2e",
            file=sys.stderr,
        )
        return 2

    if args.direction == "auto":
        direction = (
            "viewer-dials-host"
            if (viewer_node.kind == "adb" and args.transport == "tailscale")
            else "host-dials-viewer"
        )
    else:
        direction = args.direction

    ts_slug = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    safe_tag = re.sub(r"[^A-Za-z0-9._-]+", "-", args.tag).strip("-") or "run"
    if args.record:
        run_root = RUNS_DIR / f"{ts_slug}-{safe_tag}"
        if not args.dry_run:
            run_root.mkdir(parents=True, exist_ok=True)
        cleanup_tmp = False
    elif args.dry_run:
        run_root = Path(tempfile.gettempdir()) / f"plugged-in-hillclimb-{safe_tag}-dryrun"
        cleanup_tmp = False
    else:
        run_root = Path(tempfile.mkdtemp(prefix=f"plugged-in-hillclimb-{safe_tag}-"))
        cleanup_tmp = False  # Keep temp dir path printed so agent can inspect traces!

    adb_bin: str | None = None
    adb_serials: dict[str, str] = {}
    if host_node.kind == "adb" or viewer_node.kind == "adb":
        if args.dry_run:
            adb_bin = args.adb or "adb"
            for n in (host_node, viewer_node):
                if n.kind == "adb":
                    adb_serials[n.raw] = n.target
        else:
            adb_bin = find_adb(args.adb)
            for n in (host_node, viewer_node):
                if n.kind == "adb":
                    adb_serials[n.raw] = resolve_adb_serial(adb_bin, n.target)

    # Resolve binaries.
    if args.dry_run:
        analyzer_bin = Path(args.bench_bin or str(PLUGGED_IN_REPO / "target/release/plugged-in-bench"))
        local_driver_bin = (
            Path(args.desktop_bin or str(DESKTOP_REPO / "target/release/plugged-in-desktop"))
            if args.mode == "desktop-app"
            else analyzer_bin
        )
    else:
        analyzer_bin = find_local_bench_bin(args.bench_bin)
        local_driver_bin = (
            find_local_desktop_bin(args.desktop_bin)
            if args.mode == "desktop-app"
            else analyzer_bin
        )

    def resolve_bin_for_node(node: NodeSpec) -> str:
        if node.kind == "local":
            return str(local_driver_bin)
        if node.kind == "adb":
            return ADB_REMOTE_BIN
        if args.dry_run:
            return args.ssh_bin or (
                f"plugged-in-desktop" if args.mode == "desktop-app" else "plugged-in-bench"
            )
        return resolve_ssh_remote_bin(node.target, args.mode, args.ssh_bin, args.ssh_repo)

    def snapshot_node(node: NodeSpec) -> dict[str, Any]:
        if args.dry_run:
            return {
                "kind": node.kind,
                "target": node.target,
                "network": {
                    "lan_ip": "127.0.0.1" if node.kind == "local" else "192.0.2.10",
                    "tailscale_ip": "100.64.0.10",
                },
            }
        if node.kind == "local":
            return snapshot_local_node(node.target)
        if node.kind == "ssh":
            return snapshot_ssh_node(node.target, args.ssh_repo)
        assert adb_bin is not None
        return snapshot_adb_node(adb_bin, adb_serials[node.raw])

    try:
        host_snap_pre = snapshot_node(host_node)
        viewer_snap_pre = snapshot_node(viewer_node)
        host_bin = resolve_bin_for_node(host_node)
        viewer_bin = resolve_bin_for_node(viewer_node)
    except Exception as exc:
        print(f"Error during preflight: {exc}", file=sys.stderr)
        return 2

    # Warn if SSH git SHA diverges from local git SHA.
    local_sha = git_head_sha(PLUGGED_IN_REPO)
    for label, snap in (("host", host_snap_pre), ("viewer", viewer_snap_pre)):
        remote_sha = snap.get("git_sha")
        if local_sha and remote_sha and local_sha != remote_sha:
            print(
                f"WARNING: {label} git SHA ({remote_sha}) != local plugged-in SHA ({local_sha})",
                file=sys.stderr,
            )

    # Resolve IPs (loopback shortcut when both nodes are local).
    both_local = host_node.kind == "local" and viewer_node.kind == "local"
    if both_local:
        host_ip = args.host_ip or "127.0.0.1"
        viewer_ip = args.viewer_ip or "127.0.0.1"
    else:
        try:
            host_ip = args.host_ip or pick_node_ip(host_node, host_snap_pre, args.transport)
            viewer_ip = args.viewer_ip or pick_node_ip(viewer_node, viewer_snap_pre, args.transport)
        except RuntimeError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    listen_port = args.port
    # In local-to-local desktop-app mode, host also binds its own receiver listen port; use +10.
    host_aux_port = args.port + 10 if both_local else args.port

    if direction == "host-dials-viewer":
        viewer_bind = f"0.0.0.0:{listen_port}" if not both_local else f"{viewer_ip}:{listen_port}"
        host_dial = f"{viewer_ip}:{listen_port}"
        host_bind = f"127.0.0.1:{host_aux_port}" if both_local else f"0.0.0.0:{listen_port}"
        viewer_dial = host_dial
    else:
        host_bind = f"0.0.0.0:{listen_port}" if not both_local else f"{host_ip}:{listen_port}"
        viewer_dial = f"{host_ip}:{listen_port}"
        viewer_bind = f"127.0.0.1:{host_aux_port}" if both_local else f"0.0.0.0:{listen_port}"
        host_dial = viewer_dial

    if not args.dry_run and adb_bin:
        for node in (host_node, viewer_node):
            if node.kind == "adb":
                ensure_adb_binary(adb_bin, adb_serials[node.raw], Path(args.android_bin))

    print(
        f"=== hillclimb-session: mode={args.mode} host={host_node.raw} ({host_ip}) "
        f"viewer={viewer_node.raw} ({viewer_ip}) transport={args.transport} "
        f"direction={direction} source={args.source} workload={args.workload} "
        f"duration={args.duration}s runs={args.runs} ==="
    )
    print(f"Artifacts: {run_root}")

    scorecards: list[dict[str, Any]] = []
    any_run_failed = False

    def remote_trace_path(node: NodeSpec, run_idx: int, role: str, suffix: str) -> str:
        name = f"{role}.{suffix}"
        if node.kind == "local":
            return str(run_root / f"run-{run_idx}" / name)
        if node.kind == "adb":
            return f"{ADB_REMOTE_TRACE_DIR}/{ts_slug}-{safe_tag}-r{run_idx}-{name}"
        return f"/tmp/plugged-in-{ts_slug}-{safe_tag}-r{run_idx}-{name}"

    for run_idx in range(1, args.runs + 1):
        run_dir = run_root / f"run-{run_idx}"
        if not args.dry_run:
            run_dir.mkdir(parents=True, exist_ok=True)

        host_trace_remote = remote_trace_path(host_node, run_idx, "host", "trace.jsonl")
        viewer_trace_remote = remote_trace_path(viewer_node, run_idx, "viewer", "trace.jsonl")
        host_flight_remote = (
            remote_trace_path(host_node, run_idx, "host", "flight.jsonl")
            if args.mode == "desktop-app"
            else None
        )
        viewer_flight_remote = (
            remote_trace_path(viewer_node, run_idx, "viewer", "flight.jsonl")
            if args.mode == "desktop-app"
            else None
        )

        # Listener gets +2s grace so the dialer finishes and flushes before listener tears down.
        listener_is_viewer = direction == "host-dials-viewer"
        host_dur = args.duration if listener_is_viewer else args.duration + 2
        viewer_dur = args.duration + 2 if listener_is_viewer else args.duration

        host_argv = build_role_command(
            mode=args.mode,
            role="host",
            direction=direction,
            bin_path=host_bin,
            bind_addr=host_bind,
            dial_addr=host_dial,
            source=args.source,
            workload=args.workload,
            duration_s=host_dur,
            trace_path=host_trace_remote,
            flight_path=host_flight_remote,
            netem=args.netem,
            noop_injector=not args.real_injector,
        )
        viewer_argv = build_role_command(
            mode=args.mode,
            role="viewer",
            direction=direction,
            bin_path=viewer_bin,
            bind_addr=viewer_bind,
            dial_addr=viewer_dial,
            source=args.source,
            workload=args.workload,
            duration_s=viewer_dur,
            trace_path=viewer_trace_remote,
            flight_path=viewer_flight_remote,
            netem=args.netem,
            noop_injector=not args.real_injector,
        )

        if args.dry_run:
            print(f"\n[run {run_idx}/{args.runs}] DRY RUN:")
            print(f"  HOST   ({host_node.raw}): {' '.join(shlex.quote(x) for x in host_argv)}")
            print(f"  VIEWER ({viewer_node.raw}): {' '.join(shlex.quote(x) for x in viewer_argv)}")
            analyze_preview = [
                str(analyzer_bin),
                "analyze-trace",
                str(run_dir / "host.trace.jsonl"),
                str(run_dir / "viewer.trace.jsonl"),
                "--json-out",
                str(run_dir / "scorecard.json"),
            ]
            if args.compare:
                analyze_preview.extend(["--baseline", args.compare])
            print(f"  ANALYZE: {' '.join(shlex.quote(x) for x in analyze_preview)}")
            continue

        print(f"\n--- Run {run_idx}/{args.runs} ---")
        listener_node = viewer_node if listener_is_viewer else host_node
        listener_argv = viewer_argv if listener_is_viewer else host_argv
        dialer_node = host_node if listener_is_viewer else viewer_node
        dialer_argv = host_argv if listener_is_viewer else viewer_argv

        listener_proc: subprocess.Popen[str] | None = None
        dialer_proc: subprocess.Popen[str] | None = None
        try:
            listener_proc = spawn_on_node(
                listener_node,
                listener_argv,
                adb_bin=adb_bin,
                adb_serial=adb_serials.get(listener_node.raw),
            )
            if listener_node.kind == "adb" and adb_bin:
                wait_for_adb_udp_port(adb_bin, adb_serials[listener_node.raw], listen_port)
            elif listener_node.kind == "ssh":
                wait_for_ssh_udp_port(listener_node.target, listen_port)
            else:
                time.sleep(0.5)

            dialer_proc = spawn_on_node(
                dialer_node,
                dialer_argv,
                adb_bin=adb_bin,
                adb_serial=adb_serials.get(dialer_node.raw),
            )

            wait_timeout = float(args.duration) + 25.0
            try:
                dialer_out, dialer_err = dialer_proc.communicate(timeout=wait_timeout)
            except subprocess.TimeoutExpired:
                dialer_out, dialer_err = terminate_proc(dialer_proc)
            try:
                listener_out, listener_err = listener_proc.communicate(timeout=15.0)
            except subprocess.TimeoutExpired:
                listener_out, listener_err = terminate_proc(listener_proc)

            (run_dir / ("host.log" if listener_is_viewer else "viewer.log")).write_text(
                dialer_out + ("\n--- STDERR ---\n" + dialer_err if dialer_err else ""),
                encoding="utf-8",
            )
            (run_dir / ("viewer.log" if listener_is_viewer else "host.log")).write_text(
                listener_out + ("\n--- STDERR ---\n" + listener_err if listener_err else ""),
                encoding="utf-8",
            )
        finally:
            if dialer_proc is not None and dialer_proc.poll() is None:
                terminate_proc(dialer_proc)
            if listener_proc is not None and listener_proc.poll() is None:
                terminate_proc(listener_proc)
            cleanup_remote_node(
                host_node, adb_bin=adb_bin, adb_serial=adb_serials.get(host_node.raw)
            )
            cleanup_remote_node(
                viewer_node, adb_bin=adb_bin, adb_serial=adb_serials.get(viewer_node.raw)
            )

        host_trace_local = run_dir / "host.trace.jsonl"
        viewer_trace_local = run_dir / "viewer.trace.jsonl"
        got_host = pull_file_from_node(
            host_node,
            host_trace_remote,
            host_trace_local,
            adb_bin=adb_bin,
            adb_serial=adb_serials.get(host_node.raw),
        )
        got_viewer = pull_file_from_node(
            viewer_node,
            viewer_trace_remote,
            viewer_trace_local,
            adb_bin=adb_bin,
            adb_serial=adb_serials.get(viewer_node.raw),
        )
        if host_flight_remote:
            pull_file_from_node(
                host_node,
                host_flight_remote,
                run_dir / "host.flight.jsonl",
                adb_bin=adb_bin,
                adb_serial=adb_serials.get(host_node.raw),
            )
        if viewer_flight_remote:
            pull_file_from_node(
                viewer_node,
                viewer_flight_remote,
                run_dir / "viewer.flight.jsonl",
                adb_bin=adb_bin,
                adb_serial=adb_serials.get(viewer_node.raw),
            )

        if not got_host or not got_viewer:
            print(
                f"ERROR: run {run_idx} missing traces "
                f"(host={got_host} [{host_trace_local}], viewer={got_viewer} [{viewer_trace_local}])",
                file=sys.stderr,
            )
            any_run_failed = True
            continue

        scorecard_path = run_dir / "scorecard.json"
        analyze_cmd = [
            str(analyzer_bin),
            "analyze-trace",
            str(host_trace_local),
            str(viewer_trace_local),
            "--json-out",
            str(scorecard_path),
        ]
        if args.compare and args.runs == 1:
            analyze_cmd.extend(["--baseline", args.compare])
        if args.allow_gap:
            analyze_cmd.append("--allow-gap")

        an_res = run_cmd(analyze_cmd, timeout=60.0, check=False)
        if an_res.stdout:
            print(an_res.stdout.rstrip())
        if an_res.stderr:
            print(an_res.stderr.rstrip(), file=sys.stderr)
        if an_res.returncode != 0:
            any_run_failed = True
        if scorecard_path.exists():
            scorecards.append(json.loads(scorecard_path.read_text(encoding="utf-8")))
        else:
            any_run_failed = True

    if args.dry_run:
        return 0

    if not scorecards:
        print("FAIL: no valid scorecards produced.", file=sys.stderr)
        return 1

    host_snap_post = snapshot_node(host_node)
    viewer_snap_post = snapshot_node(viewer_node)

    median_scorecard = aggregate_median_scorecard(scorecards)
    median_path = run_root / "scorecard.json"
    median_path.write_text(json.dumps(median_scorecard, indent=2) + "\n", encoding="utf-8")

    diff_result: dict[str, Any] | None = None
    gate_failed = False

    if int(median_scorecard.get("stuck_keys", 0)) > 0:
        gate_failed = True
    if bool(median_scorecard.get("telemetry_gap", False)) and not args.allow_gap:
        gate_failed = True

    if args.compare:
        baseline_sc = json.loads(Path(args.compare).read_text(encoding="utf-8"))
        diff_result = compare_scorecards(baseline_sc, median_scorecard)
        print_diff_table(diff_result)
        (run_root / "diff.json").write_text(
            json.dumps(diff_result, indent=2) + "\n", encoding="utf-8"
        )
        if diff_result["has_regression"]:
            gate_failed = True
    elif args.runs == 1 and any_run_failed:
        gate_failed = True

    verdict = "PASS"
    if gate_failed:
        if diff_result and diff_result["has_regression"]:
            verdict = "REGRESSION"
        elif int(median_scorecard.get("stuck_keys", 0)) > 0:
            verdict = "STUCK_KEYS"
        elif bool(median_scorecard.get("telemetry_gap", False)):
            verdict = "TELEMETRY_GAP"
        else:
            verdict = "FAIL"

    manifest = {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "tag": args.tag,
        "mode": args.mode,
        "host": args.host,
        "viewer": args.viewer,
        "host_ip": host_ip,
        "viewer_ip": viewer_ip,
        "transport": args.transport,
        "direction": direction,
        "source": args.source,
        "workload": args.workload,
        "duration_s": args.duration,
        "runs": args.runs,
        "verdict": verdict,
        "host_snapshot_pre": host_snap_pre,
        "host_snapshot_post": host_snap_post,
        "viewer_snapshot_pre": viewer_snap_pre,
        "viewer_snapshot_post": viewer_snap_post,
        "scorecard_path": str(median_path),
    }
    (run_root / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )

    if args.record:
        RESULTS_JSONL.parent.mkdir(parents=True, exist_ok=True)
        row = build_results_jsonl_row(
            args=args,
            scorecard=median_scorecard,
            verdict=verdict,
            run_dir=run_root,
            git_sha=local_sha,
        )
        with RESULTS_JSONL.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, separators=(",", ":")) + "\n")
        print(f"Recorded median summary -> {RESULTS_JSONL}")

    print(f"\n=== Verdict: {verdict} (scorecard: {median_path}) ===")
    if cleanup_tmp:
        shutil.rmtree(run_root, ignore_errors=True)
    return 1 if gate_failed else 0


if __name__ == "__main__":
    sys.exit(main())
