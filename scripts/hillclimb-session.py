#!/usr/bin/env python3
"""
Multi-Node Agentic Hill-Climbing Session Orchestrator (stdlib Python 3 only).

Orchestrates synchronized live screen-sharing & remote-control benchmark sessions across
heterogeneous desktop and mobile nodes (`local`, `ssh:<host>`, `adb:<serial>`), captures
pre/post device telemetry snapshots, pulls paired host + viewer `schema_version: 1` JSONL
traces, runs `plugged-in-bench analyze-trace`, aggregates multi-run medians, diffs against
a baseline scorecard, optionally records artifacts into `fairly-certain-internal/products/plugged-in/benchmarks/`,
and exits 0 on PASS or 1 on REGRESSION / TELEMETRY_GAP / stuck_keys > 0 / hover wrong matches
/ hover P95 censored by misses / failed synthetic image quality.

`session-e2e` runs default to Seat Wire v2 dual-channel (`VO` + `VI`) pinned custody
(ADR-004, `--pinned`): the viewer and host each print one `PINNED_READY {json}` line with
their per-leg node IDs + ephemeral addresses, this script mints the single-use
`session_binding_token`, and hands the viewer a canonical `ViewerSessionGrant` on stdin.
Recorded rows follow `fairly-certain-internal/products/plugged-in/benchmarks/SCHEMA.md` (`schema_version: 1`).
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import ipaddress
import json
import os
import platform
import queue
import re
import secrets
import shlex
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
PLUGGED_IN_REPO = SCRIPT_DIR.parent
# A workspace may link to a checkout elsewhere on disk. Keep sibling paths
# relative to the workspace used to invoke the driver.
MONOREPO_ROOT = Path(__file__).absolute().parents[2]
DESKTOP_REPO = MONOREPO_ROOT / "plugged-in-desktop"
INTERNAL_BENCH_DIR = (
    MONOREPO_ROOT / "fairly-certain-internal" / "products" / "plugged-in" / "benchmarks"
)
RUNS_DIR = INTERNAL_BENCH_DIR / "runs"
RESULTS_JSONL = INTERNAL_BENCH_DIR / "results.jsonl"
RATCHETS_JSON = INTERNAL_BENCH_DIR / "ratchets.json"

DEFAULT_ANDROID_BIN = (
    PLUGGED_IN_REPO
    / "target-android"
    / "aarch64-linux-android"
    / "release"
    / "plugged-in-bench"
)
ADB_REMOTE_BIN = "/data/local/tmp/plugged-in-bench"
ADB_REMOTE_TRACE_DIR = "/data/local/tmp/plugged-in-traces"
IOS_PROBE_BUNDLE_ID = "dev.pluggedin.iosprobe"
ANDROID_PROBE_PKG = "dev.pluggedin.probe"
ANDROID_PROBE_ACTIVITY = "dev.pluggedin.probe/.ProbeActivity"
ANDROID_PROBE_EXT_DIR = "/sdcard/Android/data/dev.pluggedin.probe/files"
DIFF_THRESHOLD_PCT = 5.0

DESKTOP_WORKLOADS = {"rapid_mouse_sweep", "burst_scroll_and_type"}

PINNED_READY_PREFIX = "PINNED_READY "
PINNED_READY_TIMEOUT_S = 15.0
GRANT_TTL_S = 120
RESULTS_SCHEMA_VERSION = 1
THERMAL_RANK = {"unknown": -1, "nominal": 0, "fair": 1, "serious": 2, "critical": 3}
VERDICT_OVERRIDES = ("BASELINE", "KEEP", "REVERT", "NO_SHIP")


@dataclasses.dataclass(frozen=True)
class NodeSpec:
    kind: str  # "local" | "ssh" | "adb" | "adb-apk" | "devicectl"
    target: str  # label, ssh host, adb serial ("auto" allowed), or devicectl UDID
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
    if raw.startswith("adb-apk:"):
        serial = raw.split(":", 1)[1].strip()
        if not serial:
            raise ValueError(
                f"invalid adb-apk node spec {raw!r}: missing serial (or use adb-apk:auto)"
            )
        return NodeSpec(kind="adb-apk", target=serial, raw=raw)
    if raw.startswith("adb:"):
        serial = raw.split(":", 1)[1].strip()
        if not serial:
            raise ValueError(f"invalid adb node spec {raw!r}: missing serial (or use adb:auto)")
        return NodeSpec(kind="adb", target=serial, raw=raw)
    if raw.startswith("devicectl:"):
        udid = raw.split(":", 1)[1].strip()
        if not udid:
            raise ValueError(f"invalid devicectl node spec {raw!r}: missing UDID")
        return NodeSpec(kind="devicectl", target=udid, raw=raw)
    raise ValueError(
        f"unsupported node spec {raw!r} "
        "(expected local[:label], ssh:<host>, adb:<serial>, adb-apk:<serial>, or devicectl:<udid>)"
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


def git_head_sha(repo_dir: Path, *, full: bool = False) -> str | None:
    if not repo_dir.exists():
        return None
    rev_args = ["rev-parse", "HEAD"] if full else ["rev-parse", "--short=12", "HEAD"]
    res = run_cmd(
        ["git", "-C", str(repo_dir), *rev_args],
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
        "os": "android",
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


def snapshot_adb_apk_node(adb: str, serial: str) -> dict[str, Any]:
    # Keep screen awake over USB during unattended benchmarks (never lock/sleep).
    adb_shell(
        adb,
        serial,
        "settings put global stay_on_while_plugged_in 7; svc power stayon true; input keyevent KEYCODE_WAKEUP",
        timeout=8.0,
        check=False,
    )
    snap = snapshot_adb_node(adb, serial)
    snap["kind"] = "adb-apk"
    snap["os"] = "android"
    return snap


def resolve_devicectl_lan_ip(local_hostnames: list[str]) -> str | None:
    fallback_ll: str | None = None
    for hn in local_hostnames:
        cand = hn
        if cand.endswith(".coredevice.local"):
            cand = cand[: -len(".coredevice.local")] + ".local"
        try:
            infos = socket.getaddrinfo(cand, None, socket.AF_INET)
        except OSError:
            continue
        for info in infos:
            ip = str(info[4][0])
            if not ip or ip.startswith("127."):
                continue
            try:
                ip_obj = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if ip_obj.is_link_local:
                if fallback_ll is None:
                    fallback_ll = ip
            else:
                return ip
    return fallback_ll


def snapshot_devicectl_node(udid: str) -> dict[str, Any]:
    tmp_fd, tmp_path = tempfile.mkstemp(prefix="devicectl-info-", suffix=".json")
    os.close(tmp_fd)
    details: dict[str, Any] = {}
    try:
        res = run_cmd(
            [
                "xcrun",
                "devicectl",
                "device",
                "info",
                "details",
                "--device",
                udid,
                "--json-output",
                tmp_path,
            ],
            timeout=20.0,
            check=False,
        )
        if res.returncode == 0 and Path(tmp_path).exists():
            parsed = json.loads(Path(tmp_path).read_text(encoding="utf-8"))
            details = parsed.get("result") or {}
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    dev_props = details.get("deviceProperties") or {}
    hw_props = details.get("hardwareProperties") or {}
    conn_props = details.get("connectionProperties") or {}
    hostnames = list(conn_props.get("localHostnames") or [])
    lan_ip = resolve_devicectl_lan_ip(hostnames)
    device_type = str(hw_props.get("deviceType") or "iPad")
    os_label = "ipados" if "ipad" in device_type.lower() else "ios"
    return {
        "kind": "devicectl",
        "os": os_label,
        "udid": udid,
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "name": dev_props.get("name"),
        "os_version": dev_props.get("osVersionNumber"),
        "product_type": hw_props.get("productType"),
        "marketing_name": hw_props.get("marketingName"),
        "local_hostnames": hostnames,
        "network": {
            "lan_ip": lan_ip,
            "tailscale_ip": None,
        },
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
    stdin_pipe: bool = False,
) -> subprocess.Popen[str]:
    # `ssh -o BatchMode=yes` / `adb shell` forward a piped stdin; the pinned viewer reads one
    # `ViewerSessionGrant` JSON line from it. Otherwise stdin is detached.
    stdin = subprocess.PIPE if stdin_pipe else subprocess.DEVNULL
    if node.kind == "local":
        return subprocess.Popen(
            argv,
            stdin=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
    if node.kind == "ssh":
        remote_cmd = " ".join(shlex.quote(a) for a in argv)
        flock_path = os.environ.get("PLUGGED_IN_SSH_FLOCK", "").strip()
        if flock_path:
            remote_cmd = f"flock {shlex.quote(flock_path)} bash -lc {shlex.quote(remote_cmd)}"
        return subprocess.Popen(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", node.target, remote_cmd],
            stdin=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
    if node.kind == "adb":
        assert adb_bin and adb_serial
        remote_cmd = " ".join(shlex.quote(a) for a in argv)
        return subprocess.Popen(
            adb_cmd(adb_bin, adb_serial, "shell", remote_cmd),
            stdin=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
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
    if node.kind in ("adb", "adb-apk"):
        assert adb_bin and adb_serial
        res = run_cmd(
            adb_cmd(adb_bin, adb_serial, "pull", remote_path, str(local_dest)),
            timeout=30.0,
            check=False,
        )
        return res.returncode == 0 and local_dest.exists()
    if node.kind == "devicectl":
        res = run_cmd(
            [
                "xcrun",
                "devicectl",
                "device",
                "copy",
                "from",
                "--device",
                node.target,
                "--domain-type",
                "appDataContainer",
                "--domain-identifier",
                IOS_PROBE_BUNDLE_ID,
                "--source",
                remote_path,
                "--destination",
                str(local_dest),
            ],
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
# Seat v2 dual-channel pinned custody rendezvous (ADR-004)
# ---------------------------------------------------------------------------


class StreamCollector:
    """Drain a child's stdout/stderr on background threads (no pipe back-pressure) while
    letting the orchestrator block on the `PINNED_READY {json}` line with a timeout."""

    def __init__(self, proc: subprocess.Popen[str]) -> None:
        self.proc = proc
        self.stdout_lines: list[str] = []
        self.stderr_lines: list[str] = []
        self._ready: queue.Queue[dict[str, Any]] = queue.Queue()
        self._threads = [
            threading.Thread(target=self._drain_stdout, daemon=True),
            threading.Thread(target=self._drain_stderr, daemon=True),
        ]
        for t in self._threads:
            t.start()

    def _drain_stdout(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self.stdout_lines.append(line)
            stripped = line.strip()
            if stripped.startswith(PINNED_READY_PREFIX.strip()):
                payload = stripped[len(PINNED_READY_PREFIX.strip()):].strip()
                try:
                    self._ready.put(json.loads(payload))
                except json.JSONDecodeError:
                    pass

    def _drain_stderr(self) -> None:
        assert self.proc.stderr is not None
        for line in self.proc.stderr:
            self.stderr_lines.append(line)

    def wait_ready(self, timeout_s: float) -> dict[str, Any]:
        deadline = time.monotonic() + timeout_s
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError(f"timed out after {timeout_s:.0f}s waiting for PINNED_READY")
            try:
                return self._ready.get(timeout=min(remaining, 0.25))
            except queue.Empty:
                if self.proc.poll() is not None and self._ready.empty():
                    time.sleep(0.05)  # let the drain thread flush the final lines
                    if self._ready.empty():
                        tail = "".join(self.stderr_lines[-20:]).strip()
                        raise RuntimeError(
                            f"process exited (code {self.proc.returncode}) before PINNED_READY"
                            + (f": {tail}" if tail else "")
                        )

    def finish(self, timeout_s: float) -> tuple[str, str, int | None]:
        try:
            self.proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=4.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=4.0)
        for t in self._threads:
            t.join(timeout=2.0)
        return "".join(self.stdout_lines), "".join(self.stderr_lines), self.proc.returncode


def advertised_addr(raw: str, node_ip: str) -> str:
    """Replace a wildcard bind (`0.0.0.0` / `::`) in `ip:port` with the node's reachable IP."""
    host, _, port = raw.rpartition(":")
    host = host.strip("[]")
    if not port.isdigit() or int(port) == 0:
        raise RuntimeError(f"PINNED_READY advertised an invalid address {raw!r}")
    try:
        wildcard = ipaddress.ip_address(host).is_unspecified
    except ValueError:
        wildcard = False
    if wildcard:
        host = node_ip
    if ":" in host:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def validate_ready(ready: dict[str, Any], role: str) -> dict[str, Any]:
    for key in ("control_node_id", "media_node_id", "control_addr", "media_addr"):
        if not isinstance(ready.get(key), str) or not ready[key]:
            raise RuntimeError(f"{role} PINNED_READY missing {key!r}: {ready}")
    for key in ("control_node_id", "media_node_id"):
        if not re.fullmatch(r"[0-9a-f]{64}", ready[key]):
            raise RuntimeError(f"{role} PINNED_READY {key} is not 64 lowercase hex: {ready[key]!r}")
    if ready.get("role") not in (None, role):
        raise RuntimeError(f"expected PINNED_READY from {role}, got {ready.get('role')!r}")
    return ready


def build_viewer_session_grant(
    *,
    session_id: str,
    host_label: str,
    host_ready: dict[str, Any],
    host_ip: str,
    direction: str,
    transport: str,
    binding_token: str,
) -> dict[str, Any]:
    """Canonical `plugged_in_protocol::ViewerSessionGrant` JSON (serde snake_case)."""
    kind = "tailscale" if transport == "tailscale" else "direct_lan"
    if direction == "viewer-dials-host":
        control_candidates = [
            {"addr": advertised_addr(host_ready["control_addr"], host_ip), "kind": kind}
        ]
        media_candidates = [
            {"addr": advertised_addr(host_ready["media_addr"], host_ip), "kind": kind}
        ]
    else:
        control_candidates = []
        media_candidates = []
    return {
        "session_id": session_id,
        "host_label": host_label,
        "host_node_id": host_ready["control_node_id"],
        "host_media_node_id": host_ready["media_node_id"],
        "pin_scheme": "spki_der_sha256_v2",
        "direction": direction.replace("-", "_"),
        "permissions": "interactive",
        "control_candidates": control_candidates,
        "media_candidates": media_candidates,
        "session_binding_token": binding_token,
        "expires_at_unix_s": int(time.time()) + GRANT_TTL_S,
    }


def build_pinned_role_command(
    *,
    role: str,  # "host" | "viewer"
    direction: str,
    transport: str,
    bin_path: str,
    bind_ip: str,
    source: str,
    workload: str,
    duration_s: int,
    trace_path: str,
    readback_mode: str,
    hover_interval_ms: int,
    hover_timeout_ms: float,
    session_id: str | None = None,
    binding_token: str | None = None,
    viewer_ready: dict[str, Any] | None = None,
    viewer_ip: str | None = None,
    bulk_paste_mib: int = 0,
    bulk_yielding: str = "on",
) -> list[str]:
    cmd = [
        bin_path,
        "session-e2e",
        "--role",
        role,
        "--pinned",
        "--direction",
        direction,
        "--transport",
        transport,
        "--bind-ip",
        bind_ip,
        "--duration-s",
        str(duration_s),
        "--trace-out",
        trace_path,
    ]
    if bulk_paste_mib > 0:
        # Both roles need it: host sends the W3-05 workload, viewer receives + verifies it.
        cmd += ["--bulk-paste-mib", str(bulk_paste_mib), "--bulk-yielding", bulk_yielding]
    cmd += ["--workload", workload]
    if role == "viewer":
        cmd += [
            "--readback-mode",
            readback_mode,
            "--hover-interval-ms",
            str(hover_interval_ms),
            "--hover-timeout-ms",
            str(hover_timeout_ms),
        ]
        return cmd
    session_source = "synthetic" if source == "reactive" else source
    cmd += ["--source", session_source]
    cmd += ["--session-id", session_id or "<session-id>"]
    cmd += ["--binding-token", binding_token or "<32-hex-token>"]
    ready = viewer_ready or {}
    cmd += [
        "--peer-control-node-id",
        ready.get("control_node_id", "<viewer-control-node-id>"),
        "--peer-media-node-id",
        ready.get("media_node_id", "<viewer-media-node-id>"),
    ]
    if direction == "host-dials-viewer":
        if viewer_ready and viewer_ip:
            ctrl = advertised_addr(viewer_ready["control_addr"], viewer_ip)
            media = advertised_addr(viewer_ready["media_addr"], viewer_ip)
        else:
            ctrl, media = "<viewer_ip:ctrl_port>", "<viewer_ip:media_port>"
        cmd += ["--peer-control-addr", ctrl, "--peer-media-addr", media]
    return cmd


def run_pinned_session_e2e(
    *,
    args: argparse.Namespace,
    run_idx: int,
    ts_slug: str,
    run_dir: Path,
    direction: str,
    host_node: NodeSpec,
    viewer_node: NodeSpec,
    host_bin: str,
    viewer_bin: str,
    host_ip: str,
    viewer_ip: str,
    host_bind_ip: str,
    viewer_bind_ip: str,
    host_trace_remote: str,
    viewer_trace_remote: str,
    adb_bin: str | None,
    adb_serials: dict[str, str],
) -> bool:
    """One pinned two-node run: viewer READY -> host READY -> grant on viewer stdin -> wait."""
    viewer_argv = build_pinned_role_command(
        role="viewer",
        direction=direction,
        transport=args.transport,
        bin_path=viewer_bin,
        bind_ip=viewer_bind_ip,
        source=args.source,
        workload=args.workload,
        duration_s=args.duration,
        trace_path=viewer_trace_remote,
        readback_mode=args.readback_mode,
        hover_interval_ms=args.hover_interval_ms,
        hover_timeout_ms=args.hover_timeout_ms,
        bulk_paste_mib=args.bulk_paste_mib,
        bulk_yielding=args.bulk_yielding,
    )
    session_id = f"scr-bench-{ts_slug}-r{run_idx}"
    binding_token = secrets.token_hex(16)

    viewer_col: StreamCollector | None = None
    host_col: StreamCollector | None = None
    ok = True
    try:
        viewer_proc = spawn_on_node(
            viewer_node,
            viewer_argv,
            adb_bin=adb_bin,
            adb_serial=adb_serials.get(viewer_node.raw),
            stdin_pipe=True,
        )
        viewer_col = StreamCollector(viewer_proc)
        viewer_ready = validate_ready(viewer_col.wait_ready(PINNED_READY_TIMEOUT_S), "viewer")
        print(
            f"  viewer READY: VO={viewer_ready['control_addr']} VI={viewer_ready['media_addr']}"
        )

        host_argv = build_pinned_role_command(
            role="host",
            direction=direction,
            transport=args.transport,
            bin_path=host_bin,
            bind_ip=host_bind_ip,
            source=args.source,
            workload=args.workload,
            duration_s=args.duration,
            trace_path=host_trace_remote,
            readback_mode=args.readback_mode,
            hover_interval_ms=args.hover_interval_ms,
            hover_timeout_ms=args.hover_timeout_ms,
            bulk_paste_mib=args.bulk_paste_mib,
            bulk_yielding=args.bulk_yielding,
            session_id=session_id,
            binding_token=binding_token,
            viewer_ready=viewer_ready,
            viewer_ip=viewer_ip,
        )
        host_proc = spawn_on_node(
            host_node,
            host_argv,
            adb_bin=adb_bin,
            adb_serial=adb_serials.get(host_node.raw),
        )
        host_col = StreamCollector(host_proc)
        host_ready = validate_ready(host_col.wait_ready(PINNED_READY_TIMEOUT_S), "host")
        print(f"  host READY:   VO={host_ready['control_addr']} VI={host_ready['media_addr']}")

        grant = build_viewer_session_grant(
            session_id=session_id,
            host_label=host_node.raw,
            host_ready=host_ready,
            host_ip=host_ip,
            direction=direction,
            transport=args.transport,
            binding_token=binding_token,
        )
        (run_dir / "grant.redacted.json").write_text(
            json.dumps({**grant, "session_binding_token": "<redacted>"}, indent=2) + "\n",
            encoding="utf-8",
        )
        assert viewer_proc.stdin is not None
        viewer_proc.stdin.write(json.dumps(grant, separators=(",", ":")) + "\n")
        viewer_proc.stdin.flush()
        viewer_proc.stdin.close()
    except Exception as exc:  # noqa: BLE001 - report and tear down both roles
        print(f"ERROR: pinned rendezvous failed in run {run_idx}: {exc}", file=sys.stderr)
        ok = False

    wait_timeout = float(args.duration) + 30.0
    if args.bulk_paste_mib > 0:
        # Host 15 s + viewer 20 s bulk completion grace must never trip the subprocess timeout.
        wait_timeout += 20.0
    results: dict[str, tuple[str, str, int | None]] = {}
    for label, col in (("host", host_col), ("viewer", viewer_col)):
        if col is None:
            continue
        results[label] = col.finish(wait_timeout if ok else 2.0)
    for label, (out, err, code) in results.items():
        (run_dir / f"{label}.log").write_text(
            out + (f"\n--- STDERR ---\n{err}" if err else "") + f"\n--- EXIT {code} ---\n",
            encoding="utf-8",
        )
        if code != 0:
            ok = False
            tail = (err or out).strip().splitlines()[-3:]
            print(f"  {label} exited with code {code}: {' | '.join(tail)}", file=sys.stderr)
    cleanup_remote_node(host_node, adb_bin=adb_bin, adb_serial=adb_serials.get(host_node.raw))
    cleanup_remote_node(viewer_node, adb_bin=adb_bin, adb_serial=adb_serials.get(viewer_node.raw))
    return ok


class MobileRendezvousServer:
    """Short-lived TCP rendezvous server for physical mobile probe apps (`devicectl` & `adb-apk`)."""

    def __init__(self) -> None:
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("0.0.0.0", 0))
        self._srv.listen(2)
        self.port: int = int(self._srv.getsockname()[1])
        self._conn: socket.socket | None = None
        self._rfile: Any = None
        self._wfile: Any = None

    def accept_ready(self, timeout_s: float = 25.0) -> dict[str, Any]:
        self._srv.settimeout(timeout_s)
        conn, _ = self._srv.accept()
        conn.settimeout(timeout_s)
        self._conn = conn
        self._rfile = conn.makefile("r", encoding="utf-8", newline="\n")
        self._wfile = conn.makefile("w", encoding="utf-8", newline="\n")
        line = self._rfile.readline()
        if not line:
            raise RuntimeError("mobile viewer closed rendezvous socket before PINNED_READY")
        stripped = line.strip()
        prefix = PINNED_READY_PREFIX.strip()
        if not stripped.startswith(prefix):
            raise RuntimeError(f"unexpected mobile rendezvous line: {stripped!r}")
        payload = stripped[len(prefix) :].strip()
        return json.loads(payload)

    def send_grant(self, grant: dict[str, Any]) -> None:
        assert self._wfile is not None
        self._wfile.write(json.dumps(grant, separators=(",", ":")) + "\n")
        self._wfile.flush()

    def wait_done(self, timeout_s: float) -> dict[str, Any] | None:
        if self._conn is None or self._rfile is None:
            return None
        self._conn.settimeout(timeout_s)
        try:
            line = self._rfile.readline()
        except TimeoutError:
            return None
        except OSError:
            return None
        if not line:
            return None
        stripped = line.strip()
        if stripped.startswith("DONE "):
            try:
                return json.loads(stripped[5:].strip())
            except json.JSONDecodeError:
                return {"raw": stripped}
        return {"raw": stripped}

    def close(self) -> None:
        for fh in (self._rfile, self._wfile, self._conn, self._srv):
            if fh is not None:
                try:
                    fh.close()
                except OSError:
                    pass
        self._rfile = None
        self._wfile = None
        self._conn = None


def run_pinned_mobile_session_e2e(
    *,
    args: argparse.Namespace,
    run_idx: int,
    ts_slug: str,
    run_dir: Path,
    direction: str,
    host_node: NodeSpec,
    viewer_node: NodeSpec,
    host_bin: str,
    host_ip: str,
    viewer_ip: str,
    host_bind_ip: str,
    host_trace_remote: str,
    viewer_trace_remote: str,
    adb_bin: str | None,
    adb_serials: dict[str, str],
) -> bool:
    """Seat v2 pinned run with a physical mobile app viewer (`devicectl:<udid>` or `adb-apk:<serial>`)."""
    if viewer_node.kind == "adb-apk" and direction != "viewer-dials-host":
        raise RuntimeError(
            f"adb-apk pinned viewer ({viewer_node.raw}) requires --direction viewer-dials-host"
        )
    session_id = f"scr-mobile-{ts_slug}-r{run_idx}"
    binding_token = secrets.token_hex(16)
    rdv = MobileRendezvousServer()
    adb_reversed = False
    host_col: StreamCollector | None = None
    ok = True
    viewer_dur = args.duration + 2

    try:
        if viewer_node.kind == "devicectl":
            trace_name = viewer_trace_remote
            if trace_name.startswith("Documents/"):
                trace_name = trace_name[len("Documents/") :]
            safe = re.sub(r"[^A-Za-z0-9._-]+", "-", args.tag).strip("-") or "run"
            run_prefix = f"{ts_slug}-{safe}-r{run_idx}"
            ready_name = f"{run_prefix}-ready.json"
            grant_name = f"{run_prefix}-grant.json"
            done_name = f"{run_prefix}-done.json"

            launch_cmd = [
                "xcrun",
                "devicectl",
                "device",
                "process",
                "launch",
                "--terminate-existing",
                "--device",
                viewer_node.target,
                IOS_PROBE_BUNDLE_ID,
                "--pinned-bench",
                "--direction",
                direction,
                "--ready-file",
                ready_name,
                "--grant-file",
                grant_name,
                "--done-file",
                done_name,
                "--duration-s",
                str(viewer_dur),
                "--trace-out",
                trace_name,
            ]
            res = run_cmd(launch_cmd, timeout=25.0, check=False)
            (run_dir / "viewer.launch.log").write_text(
                res.stdout + (f"\n--- STDERR ---\n{res.stderr}" if res.stderr else ""),
                encoding="utf-8",
            )
            if res.returncode != 0:
                raise RuntimeError(
                    f"devicectl launch failed (code {res.returncode}): "
                    f"{(res.stderr or res.stdout).strip()}"
                )

            ready_local = run_dir / "viewer.ready.json"
            deadline = time.monotonic() + 25.0
            viewer_ready_raw: dict[str, Any] | None = None
            while time.monotonic() < deadline:
                if pull_file_from_node(
                    viewer_node,
                    f"Documents/{ready_name}",
                    ready_local,
                    adb_bin=None,
                    adb_serial=None,
                ):
                    text = ready_local.read_text(encoding="utf-8").strip()
                    if text:
                        viewer_ready_raw = json.loads(text)
                        break
                time.sleep(0.25)
            if viewer_ready_raw is None:
                raise RuntimeError(
                    f"timed out waiting for iOS Documents/{ready_name} via CoreDevice"
                )
            viewer_ready = validate_ready(viewer_ready_raw, "viewer")
            print(
                f"  mobile viewer READY: VO={viewer_ready['control_addr']} "
                f"VI={viewer_ready['media_addr']}"
            )

            host_argv = build_pinned_role_command(
                role="host",
                direction=direction,
                transport=args.transport,
                bin_path=host_bin,
                bind_ip=host_bind_ip,
                source=args.source,
                workload=args.workload,
                duration_s=args.duration,
                trace_path=host_trace_remote,
                readback_mode="off",
                hover_interval_ms=args.hover_interval_ms,
                hover_timeout_ms=args.hover_timeout_ms,
                bulk_paste_mib=args.bulk_paste_mib,
                bulk_yielding=args.bulk_yielding,
                session_id=session_id,
                binding_token=binding_token,
                viewer_ready=viewer_ready,
                viewer_ip=viewer_ip if direction == "host-dials-viewer" else None,
            )
            host_proc = spawn_on_node(
                host_node,
                host_argv,
                adb_bin=adb_bin,
                adb_serial=adb_serials.get(host_node.raw),
            )
            host_col = StreamCollector(host_proc)
            host_ready = validate_ready(host_col.wait_ready(PINNED_READY_TIMEOUT_S), "host")
            print(f"  host READY:   VO={host_ready['control_addr']} VI={host_ready['media_addr']}")

            grant = build_viewer_session_grant(
                session_id=session_id,
                host_label=host_node.raw,
                host_ready=host_ready,
                host_ip=host_ip,
                direction=direction,
                transport=args.transport,
                binding_token=binding_token,
            )
            (run_dir / "grant.redacted.json").write_text(
                json.dumps({**grant, "session_binding_token": "<redacted>"}, indent=2) + "\n",
                encoding="utf-8",
            )
            grant_tmp = run_dir / ".grant.tmp.json"
            try:
                grant_tmp.write_text(
                    json.dumps(grant, separators=(",", ":")) + "\n", encoding="utf-8"
                )
                push_res = run_cmd(
                    [
                        "xcrun",
                        "devicectl",
                        "device",
                        "copy",
                        "to",
                        "--device",
                        viewer_node.target,
                        "--domain-type",
                        "appDataContainer",
                        "--domain-identifier",
                        IOS_PROBE_BUNDLE_ID,
                        "--source",
                        str(grant_tmp),
                        "--destination",
                        f"Documents/{grant_name}",
                    ],
                    timeout=15.0,
                    check=False,
                )
                if push_res.returncode != 0:
                    raise RuntimeError(
                        f"devicectl copy grant failed: {(push_res.stderr or push_res.stdout).strip()}"
                    )
            finally:
                try:
                    grant_tmp.unlink()
                except OSError:
                    pass

            host_out, host_err, host_code = host_col.finish(float(args.duration) + 25.0)
            (run_dir / "host.log").write_text(
                host_out
                + (f"\n--- STDERR ---\n{host_err}" if host_err else "")
                + f"\n--- EXIT {host_code} ---\n",
                encoding="utf-8",
            )
            if host_code != 0:
                ok = False
                tail = (host_err or host_out).strip().splitlines()[-3:]
                print(f"  host exited with code {host_code}: {' | '.join(tail)}", file=sys.stderr)

            done_local = run_dir / "viewer.final_stats.json"
            done_deadline = time.monotonic() + 25.0
            final_stats: dict[str, Any] | None = None
            while time.monotonic() < done_deadline:
                if pull_file_from_node(
                    viewer_node,
                    f"Documents/{done_name}",
                    done_local,
                    adb_bin=None,
                    adb_serial=None,
                ):
                    text = done_local.read_text(encoding="utf-8").strip()
                    if text:
                        final_stats = json.loads(text)
                        break
                time.sleep(0.35)
            if final_stats is not None:
                print(
                    f"  mobile viewer DONE: frames={final_stats.get('frames_rendered')} "
                    f"zc={final_stats.get('zero_copy')} fps={final_stats.get('fps')} "
                    f"dec_ms={final_stats.get('decode_ms')} rtt_ms={final_stats.get('rtt_ms')}"
                )
            else:
                print(
                    f"WARNING: iOS viewer did not write Documents/{done_name} before timeout",
                    file=sys.stderr,
                )
                ok = False
            return ok
        elif viewer_node.kind == "adb-apk":
            assert adb_bin is not None
            serial = adb_serials[viewer_node.raw]
            adb_shell(
                adb_bin,
                serial,
                "settings put global stay_on_while_plugged_in 7; svc power stayon true; input keyevent KEYCODE_WAKEUP",
                timeout=8.0,
                check=False,
            )
            run_cmd(
                adb_cmd(adb_bin, serial, "reverse", f"tcp:{rdv.port}", f"tcp:{rdv.port}"),
                timeout=10.0,
            )
            adb_reversed = True
            am_cmd = (
                f"am start -S -W -n {ANDROID_PROBE_ACTIVITY} "
                f"--ez pinned_bench true "
                f"--es rendezvous 127.0.0.1:{rdv.port} "
                f"--ei duration_s {viewer_dur} "
                f"--es trace_out {shlex.quote(viewer_trace_remote)}"
            )
            res = adb_shell(adb_bin, serial, am_cmd, timeout=20.0, check=False)
            (run_dir / "viewer.launch.log").write_text(
                res.stdout + (f"\n--- STDERR ---\n{res.stderr}" if res.stderr else ""),
                encoding="utf-8",
            )
            if res.returncode != 0:
                raise RuntimeError(
                    f"adb am start failed (code {res.returncode}): "
                    f"{(res.stderr or res.stdout).strip()}"
                )
        else:
            raise RuntimeError(f"unsupported mobile viewer node: {viewer_node.raw}")

        viewer_ready = validate_ready(rdv.accept_ready(timeout_s=25.0), "viewer")
        print(
            f"  mobile viewer READY: VO={viewer_ready['control_addr']} "
            f"VI={viewer_ready['media_addr']}"
        )

        host_argv = build_pinned_role_command(
            role="host",
            direction=direction,
            transport=args.transport,
            bin_path=host_bin,
            bind_ip=host_bind_ip,
            source=args.source,
            workload=args.workload,
            duration_s=args.duration,
            trace_path=host_trace_remote,
            readback_mode="off",
            hover_interval_ms=args.hover_interval_ms,
            hover_timeout_ms=args.hover_timeout_ms,
            bulk_paste_mib=args.bulk_paste_mib,
            bulk_yielding=args.bulk_yielding,
            session_id=session_id,
            binding_token=binding_token,
            viewer_ready=viewer_ready,
            viewer_ip=None,
        )
        host_proc = spawn_on_node(
            host_node,
            host_argv,
            adb_bin=adb_bin,
            adb_serial=adb_serials.get(host_node.raw),
        )
        host_col = StreamCollector(host_proc)
        host_ready = validate_ready(host_col.wait_ready(PINNED_READY_TIMEOUT_S), "host")
        print(f"  host READY:   VO={host_ready['control_addr']} VI={host_ready['media_addr']}")

        grant = build_viewer_session_grant(
            session_id=session_id,
            host_label=host_node.raw,
            host_ready=host_ready,
            host_ip=host_ip,
            direction=direction,
            transport=args.transport,
            binding_token=binding_token,
        )
        (run_dir / "grant.redacted.json").write_text(
            json.dumps({**grant, "session_binding_token": "<redacted>"}, indent=2) + "\n",
            encoding="utf-8",
        )
        rdv.send_grant(grant)

        # Wait for host to finish streaming (exact `args.duration`), then wait for mobile viewer
        # to flush `viewer.trace.jsonl` and report `DONE`.
        host_out, host_err, host_code = host_col.finish(float(args.duration) + 25.0)
        (run_dir / "host.log").write_text(
            host_out
            + (f"\n--- STDERR ---\n{host_err}" if host_err else "")
            + f"\n--- EXIT {host_code} ---\n",
            encoding="utf-8",
        )
        if host_code != 0:
            ok = False
            tail = (host_err or host_out).strip().splitlines()[-3:]
            print(f"  host exited with code {host_code}: {' | '.join(tail)}", file=sys.stderr)

        final_stats = rdv.wait_done(timeout_s=25.0)
        if final_stats is not None:
            (run_dir / "viewer.final_stats.json").write_text(
                json.dumps(final_stats, indent=2) + "\n",
                encoding="utf-8",
            )
            print(
                f"  mobile viewer DONE: frames={final_stats.get('frames_rendered')} "
                f"zc={final_stats.get('zero_copy')} fps={final_stats.get('fps')} "
                f"dec_ms={final_stats.get('decode_ms')} rtt_ms={final_stats.get('rtt_ms')}"
            )
        else:
            print("WARNING: mobile viewer did not send DONE before timeout", file=sys.stderr)
            ok = False
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: mobile pinned run {run_idx} failed: {exc}", file=sys.stderr)
        ok = False
        if host_col is not None:
            host_col.finish(3.0)
    finally:
        rdv.close()
        if adb_reversed and adb_bin:
            serial = adb_serials.get(viewer_node.raw)
            if serial:
                run_cmd(
                    adb_cmd(adb_bin, serial, "reverse", "--remove", f"tcp:{rdv.port}"),
                    timeout=5.0,
                    check=False,
                )
    return ok


# ---------------------------------------------------------------------------
# Environment fallbacks (`env_state` fields the traces did not carry)
# ---------------------------------------------------------------------------


def classify_pmset_therm(raw: str) -> str:
    level = "nominal"
    for line in raw.splitlines():
        key, sep, val = line.partition("=")
        if not sep:
            key, sep, val = line.partition(":")
        if not sep:
            continue
        try:
            num = int(val.strip())
        except ValueError:
            continue
        key = key.strip().lower()
        cand = None
        if "cpu_speed_limit" in key:
            cand = (
                "nominal" if num >= 100 else "fair" if num >= 80 else "serious" if num >= 50 else "critical"
            )
        elif "warning level" in key or "thermal_level" in key:
            cand = "nominal" if num <= 0 else "fair" if num == 1 else "serious" if num == 2 else "critical"
        if cand and THERMAL_RANK[cand] > THERMAL_RANK[level]:
            level = cand
    return level


def classify_linux_thermal_millic(max_millic: int) -> str:
    if max_millic < 70_000:
        return "nominal"
    if max_millic < 85_000:
        return "fair"
    if max_millic < 95_000:
        return "serious"
    return "critical"


def classify_ifconfig_awdl(raw: str) -> str:
    lines = raw.splitlines()
    first = lines[0] if lines else ""
    flags = first.split("<", 1)[1].split(">", 1)[0] if "<" in first and ">" in first else ""
    up = "UP" in [f.strip() for f in flags.split(",")]
    inactive = any(l.strip().lower() == "status: inactive" for l in lines)
    return "up" if up and not inactive else "down"


THERMAL_PROBE_SH = (
    "if command -v pmset >/dev/null 2>&1; then echo MAC; pmset -g therm; "
    "else echo LINUX; cat /sys/class/thermal/thermal_zone*/temp 2>/dev/null; fi"
)
AWDL_PROBE_SH = "ifconfig awdl0 2>/dev/null || true"


def _run_probe(node: NodeSpec, script: str, adb_bin: str | None, adb_serial: str | None) -> str:
    try:
        if node.kind == "local":
            return run_cmd(["sh", "-c", script], timeout=8.0, check=False).stdout
        if node.kind == "ssh":
            return ssh_run(node.target, script, timeout=10.0, check=False).stdout
        if node.kind in ("adb", "adb-apk") and adb_bin and adb_serial:
            return adb_shell(adb_bin, adb_serial, script, timeout=8.0, check=False).stdout
    except (subprocess.SubprocessError, OSError):
        return ""
    return ""


def probe_node_thermal(node: NodeSpec, adb_bin: str | None, adb_serial: str | None) -> str:
    if node.kind == "devicectl":
        return "nominal"
    raw = _run_probe(node, THERMAL_PROBE_SH, adb_bin, adb_serial)
    if not raw.strip():
        return "unknown"
    head, _, rest = raw.partition("\n")
    if head.strip() == "MAC":
        return classify_pmset_therm(rest)
    temps = [int(t) for t in rest.split() if t.strip().lstrip("-").isdigit()]
    return classify_linux_thermal_millic(max(temps)) if temps else "nominal"


def probe_node_awdl(node: NodeSpec, adb_bin: str | None, adb_serial: str | None) -> str:
    if node.kind in ("devicectl", "adb-apk"):
        return "down"
    raw = _run_probe(node, AWDL_PROBE_SH, adb_bin, adb_serial)
    return classify_ifconfig_awdl(raw) if raw.strip() else "down"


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


def _median_or_none(vals: list[float]) -> float | None:
    present = [float(v) for v in vals if isinstance(v, (int, float)) and not isinstance(v, bool)]
    if not present:
        return None
    return round(statistics.median(present), 4)


def aggregate_hover_oracle(scorecards: list[dict[str, Any]]) -> dict[str, Any] | None:
    items = [sc.get("hover_oracle") for sc in scorecards if isinstance(sc.get("hover_oracle"), dict)]
    if not items:
        return None

    def med(key: str) -> float | None:
        return _median_or_none([h.get(key) for h in items])

    return {
        "stimuli_sent": int(round(statistics.median(int(h.get("stimuli_sent", 0)) for h in items))),
        "stimuli_sent_total": sum(int(h.get("stimuli_sent", 0)) for h in items),
        "matched": int(round(statistics.median(int(h.get("matched", 0)) for h in items))),
        "matched_with_zone": round(statistics.median(int(h.get("matched_with_zone", 0)) for h in items)),
        "misses": max(int(h.get("misses", 0)) for h in items),
        "wrong_matches": max(int(h.get("wrong_matches", 0)) for h in items),
        "stale_rejections": max(int(h.get("stale_rejections", 0)) for h in items),
        "reaction_p50_ms": med("reaction_p50_ms"),
        "reaction_p95_ms": med("reaction_p95_ms"),
        "reaction_p99_ms": med("reaction_p99_ms"),
        "reaction_max_ms": med("reaction_max_ms"),
        "timeout_ms": med("timeout_ms"),
        "p95_censored_by_misses": any(bool(h.get("p95_censored_by_misses")) for h in items),
        "passes_gate": all(bool(h.get("passes_gate")) for h in items),
        "runs": len(items),
    }


def aggregate_static_visual(scorecards: list[dict[str, Any]]) -> dict[str, Any] | None:
    items = [sc.get("static_visual") for sc in scorecards if isinstance(sc.get("static_visual"), dict)]
    if not items:
        return None
    out: dict[str, Any] = {}
    for key in (
        "psnr_db",
        "luma_psnr_db",
        "ssim",
        "max_chroma_delta",
        "mean_chroma_delta",
        "text_region_psnr_db",
        "text_region_ssim",
    ):
        out[key] = _median_or_none([v.get(key) for v in items])
    out["color_bar_max_err"] = max(int(v.get("color_bar_max_err", 0)) for v in items)
    out["barcode_ok"] = all(bool(v.get("barcode_ok")) for v in items)
    out["passes_lan_gate"] = all(bool(v.get("passes_lan_gate")) for v in items)
    out["runs"] = len(items)
    return out


def aggregate_motion_cadence(
    scorecards: list[dict[str, Any]], rep: dict[str, Any]
) -> dict[str, Any] | None:
    items = [sc.get("motion_cadence") for sc in scorecards if isinstance(sc.get("motion_cadence"), dict)]
    if not items:
        return None
    out: dict[str, Any] = {
        key: _median_or_none([m.get(key) for m in items])
        for key in (
            "pacing_jitter_p50_ms",
            "pacing_jitter_p95_ms",
            "pacing_jitter_p99_ms",
            "frame_drop_pct",
            "max_freeze_ms",
        )
    }
    out["movie_continuity"] = (rep.get("motion_cadence") or {}).get("movie_continuity")
    out["passes_lan_gate"] = all(bool(m.get("passes_lan_gate")) for m in items)
    return out


def aggregate_bulk_transfer(scorecards: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Median numeric bulk fields; `bulk_completed` / `bulk_digest_ok` need every run to pass."""
    items = [sc.get("bulk_transfer") for sc in scorecards if isinstance(sc.get("bulk_transfer"), dict)]
    if not items:
        return None
    every_run = len(items) == len(scorecards)
    out: dict[str, Any] = {
        key: int(round(statistics.median(int(b.get(key, 0) or 0) for b in items)))
        for key in (
            "bulk_target_bytes",
            "bulk_bytes_completed",
            "bulk_duration_ms",
            "bulk_yield_events",
            "bulk_total_yield_ms",
        )
    }
    out["bulk_yielding"] = all(bool(b.get("bulk_yielding")) for b in items)
    out["bulk_completed"] = every_run and all(bool(b.get("bulk_completed")) for b in items)
    out["bulk_digest_ok"] = every_run and all(bool(b.get("bulk_digest_ok")) for b in items)
    return out


def aggregate_env_state(scorecards: list[dict[str, Any]]) -> dict[str, Any] | None:
    items = [sc.get("env_state") for sc in scorecards if isinstance(sc.get("env_state"), dict)]
    if not items:
        return None

    def worst_thermal(key: str) -> str:
        vals = [str(e.get(key, "unknown")).lower() for e in items]
        return max(vals, key=lambda v: THERMAL_RANK.get(v, -1))

    awdl_vals = [str(e.get("awdl_state", "unknown")).lower() for e in items]
    return {
        "awdl_state": "up" if "up" in awdl_vals else ("down" if "down" in awdl_vals else "unknown"),
        "host_thermal": worst_thermal("host_thermal"),
        "viewer_thermal": worst_thermal("viewer_thermal"),
        "foreground": all(bool(e.get("foreground")) for e in items),
        "readback_mode": items[0].get("readback_mode", "final_frame_only"),
        "readback_overhead_us": max(int(e.get("readback_overhead_us", 0) or 0) for e in items),
    }


def aggregate_network_path(scorecards: list[dict[str, Any]]) -> dict[str, Any] | None:
    paths = [sc.get("network_path") for sc in scorecards if isinstance(sc.get("network_path"), dict)]
    if not paths:
        return None
    encoded = [json.dumps(p, sort_keys=True) for p in paths]
    most_common = max(set(encoded), key=encoded.count)
    return json.loads(most_common)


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

    out: dict[str, Any] = {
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
        "network_path": aggregate_network_path(scorecards) or rep.get("network_path"),
        "handshake_ms": _median_or_none([sc.get("handshake_ms") for sc in scorecards]),
        "time_to_first_frame_ms": _median_or_none(
            [sc.get("time_to_first_frame_ms") for sc in scorecards]
        ),
        "hover_oracle": aggregate_hover_oracle(scorecards),
        "static_visual": aggregate_static_visual(scorecards),
        "motion_cadence": aggregate_motion_cadence(scorecards, rep),
        "env_state": aggregate_env_state(scorecards),
        "runs_aggregated": len(scorecards),
    }
    bulk = aggregate_bulk_transfer(scorecards)
    if bulk is not None:
        out["bulk_transfer"] = bulk
    return out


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
        if (
            isinstance(b, dict)
            and isinstance(c, dict)
            and b.get(field) is not None
            and c.get(field) is not None
        ):
            metrics.append(_diff_metric(label, float(b[field]), float(c[field]), lower_is_better))

    def add_top(label: str, field: str, lower_is_better: bool = True) -> None:
        b = baseline.get(field)
        c = candidate.get(field)
        if b is not None and c is not None:
            metrics.append(_diff_metric(label, float(b), float(c), lower_is_better))

    add_top("handshake_ms", "handshake_ms", True)
    add_top("time_to_first_frame_ms", "time_to_first_frame_ms", True)
    add_nested("to_present_call_p50_ms", "to_present_call_ms", "p50_ms", True)
    add_nested("to_present_call_p95_ms", "to_present_call_ms", "p95_ms", True)
    add_nested("to_vsync_p50_ms", "to_vsync_ms", "p50_ms", True)
    add_nested("to_vsync_p95_ms", "to_vsync_ms", "p95_ms", True)
    add_nested("pacing_jitter_p99_ms", "pacing_jitter_ms", "p99_ms", True)
    add_nested(
        "passive_input_to_display_p95_ms", "passive_input_to_display_ms", "p95_ms", True
    )
    add_nested("cursor_plane_p99_ms", "cursor_plane_ms", "p99_ms", True)
    add_nested("psnr_db", "static_visual", "psnr_db", False)
    add_nested("ssim", "static_visual", "ssim", False)
    add_nested("viewer_presented_frames", "domain_audit", "viewer_presented_frames", False)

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

    add_nested("hover_reaction_p50_ms", "hover_oracle", "reaction_p50_ms", True)
    add_nested("hover_reaction_p95_ms", "hover_oracle", "reaction_p95_ms", True)
    cand_hover = candidate.get("hover_oracle") or {}
    cand_visual = candidate.get("static_visual") or {}
    cand_domain = candidate.get("domain_audit") or {}
    visual_failed = (
        cand_visual.get("passes_lan_gate") is False
        or cand_visual.get("barcode_ok") is False
        or (
            cand_visual.get("psnr_db") is not None
            and float(cand_visual["psnr_db"]) < 38.0
        )
        or (
            cand_visual.get("ssim") is not None
            and float(cand_visual["ssim"]) < 0.97
        )
    )
    has_regression = (
        any(m["status"] == "REGRESSION" for m in metrics)
        or int(candidate.get("stuck_keys", 0)) > 0
        or int(cand_hover.get("wrong_matches", 0) or 0) > 0
        or bool(cand_hover.get("p95_censored_by_misses", False))
        or int(cand_domain.get("unattributed_drops", 0) or 0) > 0
        or bool(candidate.get("telemetry_gap", False))
        or visual_failed
    )
    return {
        "metrics": metrics,
        "has_regression": has_regression,
        "candidate_telemetry_gap": bool(candidate.get("telemetry_gap", False)),
    }


def evaluate_ratchets(
    scorecard: dict[str, Any],
    *,
    ratchets_path: Path,
    transport: str,
    source: str,
    viewer_os: str = "",
) -> list[str]:
    """Check median scorecard against monotonically tightened ratchets.json ceilings."""
    if not ratchets_path.is_file():
        return []
    doc = json.loads(ratchets_path.read_text(encoding="utf-8"))
    profiles = doc.get("profiles") or {}
    os_low = viewer_os.lower()
    is_ipados_viewer = "ipad" in os_low or "ios" in os_low
    is_android_viewer = "android" in os_low
    is_linux_viewer = "linux" in os_low and not is_android_viewer
    if source == "display" and transport == "lan":
        profile_name = "direct_lan_display"
    elif transport == "tailscale" and source != "display":
        profile_name = "tailscale_direct_synthetic"
    elif transport == "lan" and source != "display":
        if is_ipados_viewer:
            profile_name = "direct_lan_synthetic_ipados_viewer"
        elif is_android_viewer:
            profile_name = "direct_lan_synthetic_android_viewer"
        elif is_linux_viewer:
            profile_name = "direct_lan_synthetic_linux_viewer"
        else:
            profile_name = "direct_lan_synthetic"
    else:
        return []
    limits = profiles.get(profile_name)
    if not isinstance(limits, dict):
        return []

    violations: list[str] = []

    def check_max(actual: float | None, cap_key: str, label: str) -> None:
        cap = limits.get(cap_key)
        if actual is not None and isinstance(cap, (int, float)) and float(actual) > float(cap):
            violations.append(f"{profile_name}.{label}: {actual:.2f} > ratchet {float(cap):.2f}")

    def check_min(actual: float | None, floor_key: str, label: str) -> None:
        floor = limits.get(floor_key)
        if actual is not None and isinstance(floor, (int, float)) and float(actual) < float(floor):
            violations.append(f"{profile_name}.{label}: {actual:.4f} < ratchet {float(floor):.4f}")

    check_max(_pick(scorecard, "to_vsync_ms", "p95_ms"), "max_to_vsync_p95_ms", "to_vsync_p95_ms")
    check_max(
        _pick(scorecard, "hover_oracle", "reaction_p95_ms"),
        "max_hover_p95_ms",
        "hover_p95_ms",
    )
    ttff = scorecard.get("time_to_first_frame_ms")
    if isinstance(ttff, (int, float)):
        check_max(float(ttff), "max_ttff_ms", "ttff_ms")
    check_max(
        _pick(scorecard, "pacing_jitter_ms", "p99_ms"),
        "max_pacing_jitter_p99_ms",
        "pacing_jitter_p99_ms",
    )
    max_freeze = scorecard.get("max_freeze_ms")
    if isinstance(max_freeze, (int, float)):
        check_max(float(max_freeze), "max_freeze_ms", "max_freeze_ms")
    drop_pct = scorecard.get("true_drop_rate_pct")
    if isinstance(drop_pct, (int, float)):
        check_max(float(drop_pct), "max_drop_rate_pct", "drop_rate_pct")

    recv_frames = int((scorecard.get("domain_audit") or {}).get("viewer_received_frames", 0) or 0)
    if recv_frames > 0 and isinstance(scorecard.get("zero_copy_pct"), (int, float)):
        check_min(float(scorecard["zero_copy_pct"]), "min_zero_copy_pct", "zero_copy_pct")
    check_min(_pick(scorecard, "static_visual", "psnr_db"), "min_psnr_db", "psnr_db")
    check_min(_pick(scorecard, "static_visual", "ssim", 6), "min_ssim", "ssim")
    return violations


def gate_failures(scorecard: dict[str, Any], allow_gap: bool) -> list[str]:
    """Hard Neon-Measurement gate reasons (empty list = gate passes)."""
    reasons: list[str] = []
    hover = scorecard.get("hover_oracle") or {}
    if int(hover.get("wrong_matches", 0) or 0) > 0:
        reasons.append("HOVER_WRONG_MATCH")
    if bool(hover.get("p95_censored_by_misses")):
        reasons.append("HOVER_P95_CENSORED")
    visual = scorecard.get("static_visual")
    if isinstance(visual, dict) and not (visual.get("passes_lan_gate") and visual.get("barcode_ok")):
        reasons.append("STATIC_VISUAL_FAILED")
    if int(scorecard.get("stuck_keys", 0) or 0) > 0:
        reasons.append("STUCK_KEYS")
    if bool(scorecard.get("telemetry_gap", False)) and not allow_gap:
        reasons.append("TELEMETRY_GAP")
    bt = scorecard.get("bulk_transfer")
    if isinstance(bt, dict):
        if not bt.get("bulk_completed"):
            reasons.append("BULK_INCOMPLETE")
        if not bt.get("bulk_digest_ok"):
            reasons.append("BULK_DIGEST_MISMATCH")
    return reasons


def print_diff_table(diff: dict[str, Any]) -> None:
    print("\n=== Multi-Run Median A/B Diff ===")
    for m in diff["metrics"]:
        print(
            f"  {m['metric']:<32} {m['baseline']:>8.2f} -> {m['candidate']:>8.2f} "
            f"({m['delta_pct']:>+7.2f}%)  [{m['status']}]"
        )


def _pick(scorecard: dict[str, Any], group: str, key: str, ndigits: int = 3) -> float | None:
    g = scorecard.get(group)
    if isinstance(g, dict) and isinstance(g.get(key), (int, float)) and not isinstance(g.get(key), bool):
        return round(float(g[key]), ndigits)
    return None


def _num(value: Any, ndigits: int = 3) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return round(float(value), ndigits)
    return None


def build_results_metrics(
    median: dict[str, Any], scorecards: list[dict[str, Any]]
) -> dict[str, Any]:
    """`SCHEMA.md` `metrics` object (medians across runs + per-run arrays)."""
    hover = median.get("hover_oracle") or {}
    visual = median.get("static_visual") or {}
    domain = median.get("domain_audit") or {}
    motion = median.get("motion_cadence") or {}

    def per_run(group: str, key: str) -> list[float | None]:
        return [_pick(sc, group, key) for sc in scorecards]

    metrics: dict[str, Any] = {
        "video_to_vsync_p50_ms": _pick(median, "to_vsync_ms", "p50_ms"),
        "video_to_vsync_p95_ms": _pick(median, "to_vsync_ms", "p95_ms"),
        "video_to_present_call_p50_ms": _pick(median, "to_present_call_ms", "p50_ms"),
        "video_to_present_call_p95_ms": _pick(median, "to_present_call_ms", "p95_ms"),
        "cursor_picr_p50_ms": _pick(median, "cursor_plane_ms", "p50_ms"),
        "cursor_picr_p99_ms": _pick(median, "cursor_plane_ms", "p99_ms"),
        "hover_reaction_p50_ms": _num(hover.get("reaction_p50_ms")),
        "hover_reaction_p95_ms": _num(hover.get("reaction_p95_ms")),
        "hover_stimuli_sent": int(hover["stimuli_sent"]) if "stimuli_sent" in hover else None,
        "hover_misses": int(hover["misses"]) if "misses" in hover else None,
        "hover_wrong_matches": int(hover["wrong_matches"]) if "wrong_matches" in hover else None,
        "pacing_jitter_p99_ms": _pick(median, "pacing_jitter_ms", "p99_ms")
        if _pick(median, "pacing_jitter_ms", "p99_ms") is not None
        else _num(motion.get("pacing_jitter_p99_ms")),
        "frame_drop_pct": _num(median.get("true_drop_rate_pct", 0.0)),
        "time_to_first_frame_ms": _num(median.get("time_to_first_frame_ms")),
        "handshake_ms": _num(median.get("handshake_ms")),
        "reconnect_ms": None,  # no reconnect workload in this harness yet
        "psnr_db": _num(visual.get("psnr_db")),
        "ssim": _num(visual.get("ssim"), 6),
        "zero_copy_pct": _num(median.get("zero_copy_pct", 0.0), 2),
        "idle_mbps": _num(median.get("idle_mbps", 0.0)),
        "stuck_keys": int(median.get("stuck_keys", 0) or 0),
        "hot_allocs": None,  # not instrumented by session-e2e traces yet
        "host_unexplained_ms": _num(domain.get("host_unexplained_p95_ms")),
        "viewer_unexplained_ms": _num(domain.get("viewer_unexplained_p95_ms")),
        "unattributed_drops": int(domain.get("unattributed_drops", 0) or 0),
        "telemetry_gap": bool(median.get("telemetry_gap", False)),
        "per_run": {
            "video_to_present_call_p95_ms": per_run("to_present_call_ms", "p95_ms"),
            "video_to_vsync_p95_ms": per_run("to_vsync_ms", "p95_ms"),
            "hover_reaction_p95_ms": per_run("hover_oracle", "reaction_p95_ms"),
            "hover_wrong_matches": [
                (sc.get("hover_oracle") or {}).get("wrong_matches") for sc in scorecards
            ],
            "pacing_jitter_p99_ms": per_run("pacing_jitter_ms", "p99_ms"),
            "frame_drop_pct": [_num(sc.get("true_drop_rate_pct")) for sc in scorecards],
            "time_to_first_frame_ms": [_num(sc.get("time_to_first_frame_ms")) for sc in scorecards],
            "handshake_ms": [_num(sc.get("handshake_ms")) for sc in scorecards],
            "psnr_db": per_run("static_visual", "psnr_db"),
            "stuck_keys": [int(sc.get("stuck_keys", 0) or 0) for sc in scorecards],
        },
    }
    if any(isinstance(sc.get("bulk_transfer"), dict) for sc in scorecards):
        # W3-05 bulk A/B fields; non-bulk rows keep the exact schema above.
        bulk = median.get("bulk_transfer") or aggregate_bulk_transfer(scorecards) or {}
        num_keys = ("bulk_bytes_completed", "bulk_duration_ms", "bulk_yield_events")
        bool_keys = ("bulk_yielding", "bulk_completed", "bulk_digest_ok")
        for key in num_keys:
            metrics[key] = int(bulk[key]) if isinstance(bulk.get(key), (int, float)) else None
        for key in bool_keys:
            metrics[key] = bool(bulk.get(key, False))
        for key in num_keys:
            metrics["per_run"][key] = [
                (sc.get("bulk_transfer") or {}).get(key) for sc in scorecards
            ]
        for key in bool_keys:
            metrics["per_run"][key] = [
                (sc.get("bulk_transfer") or {}).get(key) for sc in scorecards
            ]
    return metrics


def build_env_state(
    median: dict[str, Any],
    *,
    args: argparse.Namespace,
    host_node: NodeSpec,
    viewer_node: NodeSpec,
    adb_bin: str | None,
    adb_serials: dict[str, str],
) -> dict[str, Any]:
    """`SCHEMA.md` `env_state`, probing locally / over SSH for any field traces omitted."""
    traced = median.get("env_state") if isinstance(median.get("env_state"), dict) else {}
    env = dict(traced or {})

    def missing(key: str) -> bool:
        return str(env.get(key, "unknown")).lower() in ("", "unknown", "none")

    if missing("awdl_state"):
        env["awdl_state"] = probe_node_awdl(viewer_node, adb_bin, adb_serials.get(viewer_node.raw))
    if missing("host_thermal"):
        env["host_thermal"] = probe_node_thermal(host_node, adb_bin, adb_serials.get(host_node.raw))
    if missing("viewer_thermal"):
        env["viewer_thermal"] = probe_node_thermal(
            viewer_node, adb_bin, adb_serials.get(viewer_node.raw)
        )
    return {
        "awdl_state": env["awdl_state"],
        "host_thermal": env["host_thermal"],
        "viewer_thermal": env["viewer_thermal"],
        "foreground": bool(env.get("foreground", True)),
        "readback_mode": env.get("readback_mode") or args.readback_mode,
        "readback_overhead_us": int(env.get("readback_overhead_us", 0) or 0),
    }


def build_results_jsonl_row(
    *,
    args: argparse.Namespace,
    median: dict[str, Any],
    scorecards: list[dict[str, Any]],
    verdict: str,
    run_dir: Path,
    direction: str,
    env_state: dict[str, Any],
) -> dict[str, Any]:
    """Strict `SCHEMA.md` `schema_version: 1` row for `benchmarks/results.jsonl`."""
    network_path = median.get("network_path")
    if not isinstance(network_path, dict):
        network_path = {"kind": "tailscale_direct" if args.transport == "tailscale" else "direct_lan"}
    return {
        "schema_version": RESULTS_SCHEMA_VERSION,
        "ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "experiment_id": args.experiment_id or args.tag,
        "variable": args.variable,
        "baseline_ref": args.baseline_ref,
        "class": args.measurement_class,
        "rig": {
            "id": args.rig_id,
            "host_node": args.host,
            "viewer_node": args.viewer,
            "ap_channel": args.ap_channel,
        },
        "dial_direction": direction.replace("-", "_"),
        "commits": {
            "plugged_in": git_head_sha(PLUGGED_IN_REPO, full=True),
            "plugged_in_desktop": git_head_sha(DESKTOP_REPO, full=True),
            "somewhere": git_head_sha(MONOREPO_ROOT / "somewhere", full=True),
        },
        "features": [],
        "network_path": network_path,
        "env_state": env_state,
        "runs": len(scorecards),
        "metrics": build_results_metrics(median, scorecards),
        "verdict": verdict,
        "run_dir": str(run_dir),
    }


def resolve_row_verdict(override: str | None, gate_failed: bool) -> str:
    """Formal row verdict: overrides map onto the SCHEMA enum; a failed gate never ships."""
    if override is None:
        return "FAIL" if gate_failed else "PASS"
    if gate_failed and override in ("BASELINE", "KEEP"):
        return "NO_SHIP"
    return override


def _is_non_empty_file(path: Path) -> bool:
    try:
        return path.is_file() and path.stat().st_size > 0
    except OSError:
        return False


def has_flight_recorder_dump(run_dir: Path) -> bool:
    """Return True if any non-empty flight-recorder dump file exists in `run_dir`."""
    if not run_dir.is_dir():
        return False
    return any(_is_non_empty_file(p) for p in run_dir.glob("*.flight.jsonl"))


def should_export_perfetto(
    *,
    perfetto_flag: bool,
    analyze_returncode: int,
    scorecard: dict[str, Any] | None,
    flight_dump_present: bool,
) -> bool:
    """Export Perfetto trace when `--perfetto` is set, analysis failed, a telemetry gap occurred, or a flight dump exists."""
    if perfetto_flag or analyze_returncode != 0 or flight_dump_present:
        return True
    return bool(scorecard and scorecard.get("telemetry_gap") is True)


def build_perfetto_export_cmd(
    *,
    analyzer_bin: Path,
    host_trace_local: Path,
    viewer_trace_local: Path,
    perfetto_out: Path,
    rune_trace_local: Path | None = None,
) -> list[str]:
    cmd = [
        str(analyzer_bin),
        "analyze-trace",
        str(host_trace_local),
        str(viewer_trace_local),
        "--perfetto-out",
        str(perfetto_out),
    ]
    if rune_trace_local is not None and _is_non_empty_file(rune_trace_local):
        cmd.extend(["--rune-trace", str(rune_trace_local)])
    return cmd


def run_legacy_session(
    *,
    args: argparse.Namespace,
    run_idx: int,
    run_dir: Path,
    direction: str,
    host_node: NodeSpec,
    viewer_node: NodeSpec,
    host_bin: str,
    viewer_bin: str,
    host_bind: str,
    host_dial: str,
    viewer_bind: str,
    viewer_dial: str,
    listen_port: int,
    host_trace_remote: str,
    viewer_trace_remote: str,
    host_flight_remote: str | None,
    viewer_flight_remote: str | None,
    analyzer_bin: Path,
    adb_bin: str | None,
    adb_serials: dict[str, str],
) -> bool:
    """Legacy unpinned listener/dialer run (`--unpinned` or `--mode desktop-app`)."""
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
        if args.perfetto:
            analyze_preview.extend(["--perfetto-out", str(run_dir / "session.perfetto.json")])
        print(f"  ANALYZE: {' '.join(shlex.quote(x) for x in analyze_preview)}")
        return True

    print(f"\n--- Run {run_idx}/{args.runs} ---")
    listener_node = viewer_node if listener_is_viewer else host_node
    listener_argv = viewer_argv if listener_is_viewer else host_argv
    dialer_node = host_node if listener_is_viewer else viewer_node
    dialer_argv = host_argv if listener_is_viewer else viewer_argv

    listener_proc: subprocess.Popen[str] | None = None
    dialer_proc: subprocess.Popen[str] | None = None
    timed_out = False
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
            timed_out = True
            dialer_out, dialer_err = terminate_proc(dialer_proc)
        try:
            listener_out, listener_err = listener_proc.communicate(timeout=15.0)
        except subprocess.TimeoutExpired:
            timed_out = True
            listener_out, listener_err = terminate_proc(listener_proc)

        (run_dir / ("host.log" if listener_is_viewer else "viewer.log")).write_text(
            dialer_out + ("\n--- STDERR ---\n" + dialer_err if dialer_err else ""),
            encoding="utf-8",
        )
        (run_dir / ("viewer.log" if listener_is_viewer else "host.log")).write_text(
            listener_out + ("\n--- STDERR ---\n" + listener_err if listener_err else ""),
            encoding="utf-8",
        )
        return not timed_out and dialer_proc.returncode == 0 and listener_proc.returncode == 0
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"ERROR: legacy session failed in run {run_idx}: {exc}", file=sys.stderr)
        return False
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
        help=(
            "Workload ID (e.g. static_idle, motion_60, rapid_mouse_sweep, burst_scroll_and_type, "
            "hover_to_highlight)"
        ),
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
            "fairly-certain-internal/products/plugged-in/benchmarks/runs/<ts>-<tag>/ and append median row to results.jsonl"
        ),
    )
    p.add_argument(
        "--port",
        type=int,
        default=24940,
        help=(
            "Legacy --unpinned base QUIC control UDP port (media uses port + 1; default: 24940). "
            "Pinned sessions always bind distinct ephemeral VO/VI ports."
        ),
    )
    p.add_argument(
        "--direction",
        choices=("auto", "host-dials-viewer", "viewer-dials-host"),
        default="auto",
        help=(
            "Connection initiation direction (default: auto = viewer-dials-host when pinned, "
            "legacy heuristic when --unpinned)"
        ),
    )
    pin = p.add_mutually_exclusive_group()
    pin.add_argument(
        "--pinned",
        dest="pinned",
        action="store_true",
        default=True,
        help="Seat v2 dual-channel (VO + VI) mutually-pinned custody (default for session-e2e)",
    )
    pin.add_argument(
        "--unpinned",
        dest="pinned",
        action="store_false",
        help="Legacy unpinned ScreenShareHandle session (port / port + 1)",
    )
    p.add_argument(
        "--readback-mode",
        choices=("final_frame_only", "periodic_golden", "off"),
        default="final_frame_only",
        help="Golden-pair visual readback mode (default: final_frame_only)",
    )
    p.add_argument(
        "--hover-interval-ms",
        type=int,
        default=150,
        help="hover_to_highlight stimulus interval in ms (default: 150)",
    )
    p.add_argument(
        "--hover-timeout-ms",
        type=float,
        default=250.0,
        help="Hover oracle censoring timeout in ms (default: 250.0)",
    )
    p.add_argument(
        "--bulk-paste-mib",
        type=int,
        default=0,
        help=(
            "Concurrent bulk clipboard workload size in MiB over Seat v2 VO leg "
            "(0..=32, default: 0 = off)"
        ),
    )
    p.add_argument(
        "--bulk-yielding",
        choices=("on", "off"),
        default="on",
        help="Per-path bulk yielding controller toggle for W3-05 A/B (default: on)",
    )
    p.add_argument(
        "--experiment-id",
        help="SCHEMA.md experiment_id (default: --tag)",
    )
    p.add_argument(
        "--variable",
        default="baseline",
        help="Single independent variable under test (default: baseline)",
    )
    p.add_argument(
        "--baseline-ref",
        default=None,
        help="experiment_id of the matched baseline (default: null)",
    )
    p.add_argument(
        "--class",
        dest="measurement_class",
        choices=("S", "M", "X"),
        default="S",
        help="Measurement class from DELIVERY-DAG.md (default: S)",
    )
    p.add_argument(
        "--rig-id",
        default="mac-m3pro-maybe-rdna3",
        help="Rig identifier (default: mac-m3pro-maybe-rdna3)",
    )
    p.add_argument(
        "--ap-channel",
        default="ch36-80mhz",
        help="Wi-Fi AP channel/width of the rig (default: ch36-80mhz)",
    )
    p.add_argument(
        "--verdict-override",
        choices=VERDICT_OVERRIDES,
        default=None,
        help=(
            "Formal SCHEMA.md verdict to record (BASELINE for Baseline #0); a failed gate "
            "records NO_SHIP instead of BASELINE/KEEP"
        ),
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
        "--ratchets",
        default=str(RATCHETS_JSON),
        help="Path to monotonic ratchets.json (default: fairly-certain-internal/products/plugged-in/benchmarks/ratchets.json)",
    )
    p.add_argument(
        "--no-ratchets",
        action="store_true",
        help="Disable monotonic ratchets.json ceiling check",
    )
    p.add_argument(
        "--perfetto",
        action="store_true",
        help=(
            "Always emit <run_dir>/session.perfetto.json for every run "
            "(also auto-exported on analyze-trace failure, telemetry_gap, or flight dump). "
            "Merges <run_dir>/rune.trace.json when present and non-empty."
        ),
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

    if args.record and not (INTERNAL_BENCH_DIR / "SCHEMA.md").is_file():
        parser.error(f"--record requires the private benchmark checkout at {INTERNAL_BENCH_DIR}")
    if args.duration <= 0:
        print("Error: --duration must be > 0", file=sys.stderr)
        return 2
    if args.runs <= 0:
        print("Error: --runs must be > 0", file=sys.stderr)
        return 2
    if args.hover_interval_ms <= 0:
        print("Error: --hover-interval-ms must be > 0", file=sys.stderr)
        return 2
    if not args.hover_timeout_ms > 0:
        print("Error: --hover-timeout-ms must be > 0", file=sys.stderr)
        return 2
    if not 0 <= args.bulk_paste_mib <= 32:
        print("Error: --bulk-paste-mib must be in 0..=32", file=sys.stderr)
        return 2
    pinned = bool(args.pinned) and args.mode == "session-e2e"
    if args.bulk_paste_mib > 0 and not pinned:
        print(
            "WARNING: --bulk-paste-mib only runs on pinned session-e2e roles; ignored here",
            file=sys.stderr,
        )
    if pinned and args.netem:
        print(
            "WARNING: --netem is not forwarded to pinned session-e2e roles (apply netem on the rig)",
            file=sys.stderr,
        )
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

    if args.direction == "auto" and pinned:
        if viewer_node.kind == "devicectl" and args.transport == "lan":
            # Seat v2 HostDialsViewer (late-armed mutual-mTLS listeners on iPad) avoids
            # unattended iOS Local Network outbound-consent blocks while running the exact
            # same dual-channel VO+VI `spawn_pinned_viewer` data plane.
            direction = "host-dials-viewer"
        else:
            direction = "viewer-dials-host"  # ADR-004 default (works behind CGNAT / stateful NAT)
    elif args.direction == "auto":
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
    if host_node.kind in ("adb", "adb-apk") or viewer_node.kind in ("adb", "adb-apk"):
        if args.dry_run:
            adb_bin = args.adb or "adb"
            for n in (host_node, viewer_node):
                if n.kind in ("adb", "adb-apk"):
                    adb_serials[n.raw] = n.target
        else:
            adb_bin = find_adb(args.adb)
            for n in (host_node, viewer_node):
                if n.kind in ("adb", "adb-apk"):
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
        if node.kind == "adb-apk":
            return ANDROID_PROBE_ACTIVITY
        if node.kind == "devicectl":
            return IOS_PROBE_BUNDLE_ID
        if args.dry_run:
            return args.ssh_bin or (
                "plugged-in-desktop" if args.mode == "desktop-app" else "plugged-in-bench"
            )
        return resolve_ssh_remote_bin(node.target, args.mode, args.ssh_bin, args.ssh_repo)

    def snapshot_node(node: NodeSpec) -> dict[str, Any]:
        if args.dry_run:
            return {
                "kind": node.kind,
                "os": "ipados" if node.kind == "devicectl" else ("android" if node.kind == "adb-apk" else ""),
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
        if node.kind == "devicectl":
            return snapshot_devicectl_node(node.target)
        if node.kind == "adb-apk":
            assert adb_bin is not None
            return snapshot_adb_apk_node(adb_bin, adb_serials[node.raw])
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
    mobile_viewer = viewer_node.kind in ("devicectl", "adb-apk")
    if both_local:
        host_ip = args.host_ip or "127.0.0.1"
        viewer_ip = args.viewer_ip or "127.0.0.1"
    else:
        try:
            host_ip = args.host_ip or pick_node_ip(host_node, host_snap_pre, args.transport)
            if mobile_viewer and direction == "viewer-dials-host":
                # Viewer dials the host; viewer IP is informational only.
                viewer_ip = args.viewer_ip or (
                    (viewer_snap_pre.get("network") or {}).get("lan_ip") or "mobile-dialer"
                )
            else:
                viewer_ip = args.viewer_ip or pick_node_ip(
                    viewer_node, viewer_snap_pre, args.transport
                )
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
        f"direction={direction} custody={'pinned' if pinned else 'unpinned'} "
        f"source={args.source} workload={args.workload} "
        f"duration={args.duration}s runs={args.runs} ==="
    )
    host_bind_ip = "127.0.0.1" if both_local else "0.0.0.0"
    viewer_bind_ip = "127.0.0.1" if both_local else "0.0.0.0"
    print(f"Artifacts: {run_root}")

    scorecards: list[dict[str, Any]] = []
    any_run_failed = False

    def remote_trace_path(node: NodeSpec, run_idx: int, role: str, suffix: str) -> str:
        name = f"{role}.{suffix}"
        if node.kind == "local":
            return str(run_root / f"run-{run_idx}" / name)
        if node.kind == "adb":
            return f"{ADB_REMOTE_TRACE_DIR}/{ts_slug}-{safe_tag}-r{run_idx}-{name}"
        if node.kind == "adb-apk":
            return f"{ANDROID_PROBE_EXT_DIR}/{ts_slug}-{safe_tag}-r{run_idx}-{name}"
        if node.kind == "devicectl":
            return f"Documents/{ts_slug}-{safe_tag}-r{run_idx}-{name}"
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

        if pinned:
            if args.dry_run:
                print(f"\n[run {run_idx}/{args.runs}] DRY RUN (pinned Seat v2 rendezvous):")
                viewer_preview = build_pinned_role_command(
                    role="viewer",
                    direction=direction,
                    transport=args.transport,
                    bin_path=viewer_bin,
                    bind_ip=viewer_bind_ip,
                    source=args.source,
                    workload=args.workload,
                    duration_s=args.duration,
                    trace_path=viewer_trace_remote,
                    readback_mode=args.readback_mode,
                    hover_interval_ms=args.hover_interval_ms,
                    hover_timeout_ms=args.hover_timeout_ms,
                    bulk_paste_mib=args.bulk_paste_mib,
                    bulk_yielding=args.bulk_yielding,
                )
                host_preview = build_pinned_role_command(
                    role="host",
                    direction=direction,
                    transport=args.transport,
                    bin_path=host_bin,
                    bind_ip=host_bind_ip,
                    source=args.source,
                    workload=args.workload,
                    duration_s=args.duration,
                    trace_path=host_trace_remote,
                    readback_mode=args.readback_mode,
                    hover_interval_ms=args.hover_interval_ms,
                    hover_timeout_ms=args.hover_timeout_ms,
                    bulk_paste_mib=args.bulk_paste_mib,
                    bulk_yielding=args.bulk_yielding,
                    session_id=f"scr-bench-{ts_slug}-r{run_idx}",
                )
                print(
                    f"  1. VIEWER ({viewer_node.raw}) [stdin=grant]: "
                    f"{' '.join(shlex.quote(x) for x in viewer_preview)}"
                )
                print("     -> waits for: PINNED_READY {role:viewer, control/media node ids + addrs}")
                print(
                    f"  2. HOST   ({host_node.raw}): "
                    f"{' '.join(shlex.quote(x) for x in host_preview)}"
                )
                print("     -> waits for: PINNED_READY {role:host, control/media node ids + addrs}")
                print(
                    "  3. GRANT -> viewer stdin: ViewerSessionGrant{session_id, host_node_id, "
                    "host_media_node_id, pin_scheme=spki_der_sha256_v2, "
                    f"direction={direction.replace('-', '_')}, permissions=interactive, "
                    f"candidates={'host VO/VI' if direction == 'viewer-dials-host' else '[]'}, "
                    "session_binding_token=<secrets.token_hex(16)>}"
                )
                analyze_preview = [
                    str(analyzer_bin),
                    "analyze-trace",
                    str(run_dir / "host.trace.jsonl"),
                    str(run_dir / "viewer.trace.jsonl"),
                    "--json-out",
                    str(run_dir / "scorecard.json"),
                ]
                if args.perfetto:
                    analyze_preview.extend(
                        ["--perfetto-out", str(run_dir / "session.perfetto.json")]
                    )
                print(
                    "  ANALYZE: " + " ".join(shlex.quote(x) for x in analyze_preview)
                )
                continue
            print(f"\n--- Run {run_idx}/{args.runs} (pinned {direction}) ---")
            if mobile_viewer:
                run_ok = run_pinned_mobile_session_e2e(
                    args=args,
                    run_idx=run_idx,
                    ts_slug=ts_slug,
                    run_dir=run_dir,
                    direction=direction,
                    host_node=host_node,
                    viewer_node=viewer_node,
                    host_bin=host_bin,
                    host_ip=host_ip,
                    viewer_ip=viewer_ip,
                    host_bind_ip=host_bind_ip,
                    host_trace_remote=host_trace_remote,
                    viewer_trace_remote=viewer_trace_remote,
                    adb_bin=adb_bin,
                    adb_serials=adb_serials,
                )
            else:
                run_ok = run_pinned_session_e2e(
                    args=args,
                    run_idx=run_idx,
                    ts_slug=ts_slug,
                    run_dir=run_dir,
                    direction=direction,
                    host_node=host_node,
                    viewer_node=viewer_node,
                    host_bin=host_bin,
                    viewer_bin=viewer_bin,
                    host_ip=host_ip,
                    viewer_ip=viewer_ip,
                    host_bind_ip=host_bind_ip,
                    viewer_bind_ip=viewer_bind_ip,
                    host_trace_remote=host_trace_remote,
                    viewer_trace_remote=viewer_trace_remote,
                    adb_bin=adb_bin,
                    adb_serials=adb_serials,
                )
            if not run_ok:
                any_run_failed = True
        else:
            if not run_legacy_session(
                args=args,
                run_idx=run_idx,
                run_dir=run_dir,
                direction=direction,
                host_node=host_node,
                viewer_node=viewer_node,
                host_bin=host_bin,
                viewer_bin=viewer_bin,
                host_bind=host_bind,
                host_dial=host_dial,
                viewer_bind=viewer_bind,
                viewer_dial=viewer_dial,
                listen_port=listen_port,
                host_trace_remote=host_trace_remote,
                viewer_trace_remote=viewer_trace_remote,
                host_flight_remote=host_flight_remote,
                viewer_flight_remote=viewer_flight_remote,
                analyzer_bin=analyzer_bin,
                adb_bin=adb_bin,
                adb_serials=adb_serials,
            ):
                any_run_failed = True
            if args.dry_run:
                continue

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
        perfetto_out = run_dir / "session.perfetto.json"
        rune_trace_local = run_dir / "rune.trace.json"
        analyze_cmd = [
            str(analyzer_bin),
            "analyze-trace",
            str(host_trace_local),
            str(viewer_trace_local),
            "--json-out",
            str(scorecard_path),
        ]
        if args.perfetto:
            analyze_cmd.extend(["--perfetto-out", str(perfetto_out)])
            if _is_non_empty_file(rune_trace_local):
                analyze_cmd.extend(["--rune-trace", str(rune_trace_local)])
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
        run_scorecard: dict[str, Any] | None = None
        if scorecard_path.exists():
            run_scorecard = json.loads(scorecard_path.read_text(encoding="utf-8"))
            scorecards.append(run_scorecard)
        else:
            any_run_failed = True

        flight_dump_present = has_flight_recorder_dump(run_dir)
        if args.perfetto:
            if _is_non_empty_file(perfetto_out):
                print(f"Perfetto trace: {perfetto_out}")
        elif should_export_perfetto(
            perfetto_flag=False,
            analyze_returncode=an_res.returncode,
            scorecard=run_scorecard,
            flight_dump_present=flight_dump_present,
        ):
            reasons: list[str] = []
            if an_res.returncode != 0:
                reasons.append(f"analyze_rc={an_res.returncode}")
            if run_scorecard and run_scorecard.get("telemetry_gap") is True:
                reasons.append("telemetry_gap")
            if flight_dump_present:
                reasons.append("flight_dump")
            export_cmd = build_perfetto_export_cmd(
                analyzer_bin=analyzer_bin,
                host_trace_local=host_trace_local,
                viewer_trace_local=viewer_trace_local,
                perfetto_out=perfetto_out,
                rune_trace_local=rune_trace_local,
            )
            exp_res = run_cmd(export_cmd, timeout=60.0, check=False)
            if exp_res.stderr:
                print(exp_res.stderr.rstrip(), file=sys.stderr)
            if exp_res.returncode in (0, 1) and _is_non_empty_file(perfetto_out):
                print(
                    f"Auto-exported Perfetto trace ({', '.join(reasons)}): {perfetto_out}"
                )
            else:
                print(
                    f"WARNING: Perfetto auto-export failed (rc={exp_res.returncode}) "
                    f"for {perfetto_out}",
                    file=sys.stderr,
                )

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
    gate_reasons = gate_failures(median_scorecard, args.allow_gap)
    enforce_ratchets = (
        not args.no_ratchets
        and not args.netem
        and args.bulk_paste_mib == 0
        and host_node.kind != "adb"
        and viewer_node.kind != "adb"
    )
    if enforce_ratchets and args.ratchets:
        ratchet_violations = evaluate_ratchets(
            median_scorecard,
            ratchets_path=Path(args.ratchets),
            transport=args.transport,
            source=args.source,
            viewer_os=str(
                viewer_snap_pre.get("os") or viewer_snap_pre.get("uname") or ""
            ),
        )
        if ratchet_violations:
            print("\n=== Ratchet Violations ===", file=sys.stderr)
            for item in ratchet_violations:
                print(f"  - {item}", file=sys.stderr)
            gate_reasons.append("RATCHET_EXCEEDED")
    gate_failed = bool(gate_reasons)

    if args.compare:
        baseline_sc = json.loads(Path(args.compare).read_text(encoding="utf-8"))
        diff_result = compare_scorecards(baseline_sc, median_scorecard)
        print_diff_table(diff_result)
        (run_root / "diff.json").write_text(
            json.dumps(diff_result, indent=2) + "\n", encoding="utf-8"
        )
        if diff_result["has_regression"]:
            gate_failed = True
            gate_reasons.insert(0, "REGRESSION")
    if any_run_failed and (args.runs == 1 or pinned):
        gate_failed = True
        gate_reasons.append("RUN_FAILED")

    verdict = gate_reasons[0] if gate_reasons else "PASS"
    row_verdict = resolve_row_verdict(args.verdict_override, gate_failed)
    if args.verdict_override and row_verdict != args.verdict_override:
        print(
            f"WARNING: gate failed ({', '.join(gate_reasons)}); recording {row_verdict} "
            f"instead of {args.verdict_override}",
            file=sys.stderr,
        )

    env_state = build_env_state(
        median_scorecard,
        args=args,
        host_node=host_node,
        viewer_node=viewer_node,
        adb_bin=adb_bin,
        adb_serials=adb_serials,
    )
    row = build_results_jsonl_row(
        args=args,
        median=median_scorecard,
        scorecards=scorecards,
        verdict=row_verdict,
        run_dir=run_root,
        direction=direction,
        env_state=env_state,
    )
    (run_root / "results-row.json").write_text(json.dumps(row, indent=2) + "\n", encoding="utf-8")

    manifest = {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "tag": args.tag,
        "mode": args.mode,
        "custody": "pinned" if pinned else "unpinned",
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
        "row_verdict": row_verdict,
        "gate_reasons": gate_reasons,
        "host_snapshot_pre": host_snap_pre,
        "host_snapshot_post": host_snap_post,
        "viewer_snapshot_pre": viewer_snap_pre,
        "viewer_snapshot_post": viewer_snap_post,
        "scorecard_path": str(median_path),
    }
    (run_root / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )

    hover = median_scorecard.get("hover_oracle") or {}
    if hover:
        print(
            f"Hover oracle: sent={hover.get('stimuli_sent')} matched={hover.get('matched')} "
            f"misses={hover.get('misses')} wrong_matches={hover.get('wrong_matches')} "
            f"p50={hover.get('reaction_p50_ms')} ms p95={hover.get('reaction_p95_ms')} ms "
            f"censored={hover.get('p95_censored_by_misses')}"
        )
    print(f"SCHEMA v1 row: {run_root / 'results-row.json'} (verdict={row_verdict})")

    if args.record:
        RESULTS_JSONL.parent.mkdir(parents=True, exist_ok=True)
        with RESULTS_JSONL.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, separators=(",", ":")) + "\n")
        print(f"Recorded median summary -> {RESULTS_JSONL}")

    print(f"\n=== Verdict: {verdict} (scorecard: {median_path}) ===")
    if cleanup_tmp:
        shutil.rmtree(run_root, ignore_errors=True)
    return 1 if gate_failed else 0


if __name__ == "__main__":
    sys.exit(main())
