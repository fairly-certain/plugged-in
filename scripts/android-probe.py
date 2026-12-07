#!/usr/bin/env python3
"""
Live Mac <-> Android Stage M0 Probe & Benchmark Harness (stdlib Python 3 only).

Pushes the cross-compiled `plugged-in-bench` binary to `/data/local/tmp/plugged-in-bench`,
captures pre/post device telemetry (`dumpsys thermalservice`, `dumpsys wifi`, socket buffer
ceilings, `wlan0` + Tailscale `tun*` IPs), verifies the USB `adb reverse` TCP side-channel
clock-sync floor, and runs live on-device + Mac <-> Android LAN & Tailscale QUIC benchmarks.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ANDROID_BIN = (
    REPO_ROOT
    / "target-android"
    / "aarch64-linux-android"
    / "release"
    / "plugged-in-bench"
)
REMOTE_BIN = "/data/local/tmp/plugged-in-bench"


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


def find_host_bench(explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit)
        if not p.exists():
            raise RuntimeError(f"host plugged-in-bench not found at {p}")
        return p
    for candidate in (
        REPO_ROOT / "target-android" / "release" / "plugged-in-bench",
        REPO_ROOT / "target" / "release" / "plugged-in-bench",
        REPO_ROOT / "target-android" / "debug" / "plugged-in-bench",
        REPO_ROOT / "target" / "debug" / "plugged-in-bench",
    ):
        if candidate.exists():
            return candidate
    raise RuntimeError(
        "host plugged-in-bench binary not found; pass --host-bin or build it into target-android"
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


def detect_device(adb: str, requested_serial: str | None) -> str:
    res = run_cmd([adb, "devices", "-l"], timeout=10.0)
    devices: list[str] = []
    for line in res.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            devices.append(parts[0])
    if requested_serial:
        if requested_serial not in devices:
            raise RuntimeError(
                f"requested device {requested_serial!r} not online (attached: {devices})"
            )
        return requested_serial
    if not devices:
        raise RuntimeError("no ADB devices attached")
    if len(devices) > 1:
        raise RuntimeError(
            f"multiple ADB devices attached ({devices}); specify --serial"
        )
    return devices[0]


def get_mac_lan_ip() -> str | None:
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


def parse_thermalservice(raw: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "thermal_status": None,
        "thermal_hal_connected": None,
        "hal_temperatures_c": {},
        "cached_temperatures_c": {},
    }
    m = re.search(r"Thermal Status:\s*(\d+)", raw)
    if m:
        out["thermal_status"] = int(m.group(1))
    m_hal = re.search(r"ThermalHAL\s+[\d.]+\s+connected:\s*(\w+)", raw)
    if m_hal:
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


def parse_ip_addr(raw: str) -> dict[str, Any]:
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

    wlan_ip = interfaces.get("wlan0", {}).get("ipv4")
    wlan_mtu = interfaces.get("wlan0", {}).get("mtu")

    ts_iface = None
    ts_ip = None
    ts_mtu = None
    for name, data in interfaces.items():
        ip_str = data.get("ipv4")
        if not ip_str:
            continue
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if name.startswith("tun") and ip_obj in cgnat:
            ts_iface = name
            ts_ip = ip_str
            ts_mtu = data.get("mtu")
            break

    return {
        "wlan0_ip": wlan_ip,
        "wlan0_mtu": wlan_mtu,
        "tailscale_iface": ts_iface,
        "tailscale_ip": ts_ip,
        "tailscale_mtu": ts_mtu,
        "interfaces": interfaces,
    }


def snapshot_device_telemetry(adb: str, serial: str) -> dict[str, Any]:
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
    ).stdout
    parts = [p.strip() for p in props_raw.split("---")]
    while len(parts) < 7:
        parts.append("")

    ip_raw = adb_shell(adb, serial, "ip -4 addr", timeout=10.0).stdout
    thermal_raw = adb_shell(
        adb, serial, "dumpsys thermalservice", timeout=15.0
    ).stdout
    wifi_raw = adb_shell(
        adb, serial, "dumpsys wifi | grep -m 3 'mWifiInfo'", timeout=15.0, check=False
    ).stdout

    return {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "model": parts[0],
        "android_release": parts[1],
        "sdk_int": int(parts[2]) if parts[2].isdigit() else None,
        "board_platform": parts[3],
        "abi": parts[4],
        "rmem_max_bytes": int(parts[5]) if parts[5].isdigit() else None,
        "wmem_max_bytes": int(parts[6]) if parts[6].isdigit() else None,
        "network": parse_ip_addr(ip_raw),
        "thermal": parse_thermalservice(thermal_raw),
        "wifi": parse_wifi_dumpsys(wifi_raw),
    }


def query_tailscale_mac_status(peer_ip: str | None) -> dict[str, Any]:
    ts_cli = find_tailscale_cli()
    if not ts_cli:
        return {"available": False}
    res = run_cmd([ts_cli, "status", "--json"], timeout=10.0, check=False)
    if res.returncode != 0:
        return {"available": False, "error": res.stderr.strip()}
    try:
        data = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        return {"available": False, "error": str(exc)}
    self_node = data.get("Self", {})
    self_ips = self_node.get("TailscaleIPs") or []
    self_v4 = next((ip for ip in self_ips if "." in ip), None)
    peer_info: dict[str, Any] | None = None
    for peer in (data.get("Peer") or {}).values():
        ips = peer.get("TailscaleIPs") or []
        if peer_ip and peer_ip in ips:
            peer_info = {
                "host_name": peer.get("HostName"),
                "online": peer.get("Online"),
                "active": peer.get("Active"),
                "cur_addr": peer.get("CurAddr") or None,
                "relay": peer.get("Relay") or None,
                "protocol": peer.get("Protocol") or None,
            }
            break
    return {
        "available": True,
        "cli": ts_cli,
        "self_host_name": self_node.get("HostName"),
        "self_ipv4": self_v4,
        "peer": peer_info,
    }


def run_tailscale_ping(peer_ip: str, count: int = 5) -> dict[str, Any]:
    ts_cli = find_tailscale_cli()
    if not ts_cli:
        return {"ok": False, "error": "tailscale CLI not found"}
    res = run_cmd(
        [ts_cli, "ping", "-c", str(count), peer_ip],
        timeout=25.0,
        check=False,
    )
    samples: list[dict[str, Any]] = []
    # Example: pong from motorola-edge-30-neo (100.120.5.29) via 192.168.0.162:49304 in 223ms
    # Example: pong from foo (100.x.y.z) via DERP(fra) in 42.1ms
    line_re = re.compile(
        r"pong from\s+\S+\s+\([^)]+\)\s+via\s+(\S+)\s+in\s+([\d.]+)(ms|µs|us|s)"
    )
    for line in res.stdout.splitlines():
        m = line_re.search(line)
        if m:
            via = m.group(1)
            val = float(m.group(2))
            unit = m.group(3)
            if unit in ("µs", "us"):
                val_ms = val / 1000.0
            elif unit == "s":
                val_ms = val * 1000.0
            else:
                val_ms = val
            samples.append(
                {
                    "via": via,
                    "is_derp": via.upper().startswith("DERP"),
                    "rtt_ms": round(val_ms, 3),
                }
            )
    return {
        "ok": res.returncode == 0 and bool(samples),
        "returncode": res.returncode,
        "samples": samples,
        "direct_established": any(not s["is_derp"] for s in samples),
        "raw": (res.stdout + res.stderr).strip(),
    }


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int((len(sorted_vals) * pct) / 100.0)))
    return sorted_vals[idx]


def probe_adb_reverse_rtt(
    adb: str, serial: str, port: int, samples: int = 100
) -> dict[str, Any]:
    """
    Verify `adb reverse tcp:<port> tcp:<port>` USB TCP side-channel and measure
    microsecond round-trip latency using Android's built-in `mksh` coprocess + `toybox nc`.
    """
    run_cmd(
        adb_cmd(adb, serial, "reverse", f"tcp:{port}", f"tcp:{port}"),
        timeout=10.0,
    )
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind(("127.0.0.1", port))
    server_sock.listen(1)
    server_sock.settimeout(10.0)

    rtts_us: list[float] = []
    err_box: list[str] = []

    def server_worker() -> None:
        try:
            conn, _ = server_sock.accept()
            with conn:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                conn.settimeout(5.0)
                rfile = conn.makefile("rb", buffering=0)
                total = samples + 5  # 5 warm-up exchanges
                for i in range(total):
                    payload = f"SYNC {i:06d} 0123456789ABCDEF\n".encode("ascii")
                    t0 = time.perf_counter_ns()
                    conn.sendall(payload)
                    echoed = rfile.readline()
                    t1 = time.perf_counter_ns()
                    if echoed != payload:
                        raise RuntimeError(
                            f"echo mismatch at seq {i}: got {echoed!r}, want {payload!r}"
                        )
                    if i >= 5:
                        rtts_us.append((t1 - t0) / 1000.0)
        except Exception as exc:
            err_box.append(str(exc))

    thread = threading.Thread(target=server_worker, daemon=True)
    thread.start()

    # Use Android mksh built-in coprocess (`|&`) so echo requires zero forks and zero mkfifo.
    remote_echo = (
        f"toybox nc -4 127.0.0.1 {port} |& "
        'while read -p line; do print -p "$line"; done'
    )
    proc = subprocess.Popen(
        adb_cmd(adb, serial, "shell", remote_echo),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        thread.join(timeout=15.0)
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
    finally:
        server_sock.close()
        run_cmd(
            adb_cmd(adb, serial, "reverse", "--remove", f"tcp:{port}"),
            timeout=5.0,
            check=False,
        )

    if err_box or not rtts_us:
        return {
            "ok": False,
            "port": port,
            "samples": len(rtts_us),
            "error": err_box[0] if err_box else "no RTT samples collected",
        }

    rtts_us.sort()
    p50_us = percentile(rtts_us, 50)
    p95_us = percentile(rtts_us, 95)
    p99_us = percentile(rtts_us, 99)
    return {
        "ok": True,
        "port": port,
        "samples": len(rtts_us),
        "min_us": round(rtts_us[0], 1),
        "p50_us": round(p50_us, 1),
        "p95_us": round(p95_us, 1),
        "p99_us": round(p99_us, 1),
        "max_us": round(rtts_us[-1], 1),
        "mean_us": round(statistics.mean(rtts_us), 1),
        "half_rtt_asymmetry_bound_us": round(rtts_us[0] / 2.0, 1),
        "sub_ms_asymmetry_bound": (rtts_us[0] / 2.0) < 1000.0,
        "sub_ms_p50": p50_us < 1000.0,
    }


def wait_for_remote_udp_port(
    adb: str, serial: str, port: int, timeout_s: float = 5.0
) -> bool:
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


def kill_remote_bench_processes(adb: str, serial: str) -> None:
    adb_shell(
        adb,
        serial,
        "pkill -f '/data/local/tmp/plugged-in-bench' 2>/dev/null || true",
        timeout=5.0,
        check=False,
    )


def parse_sim_output(raw: str) -> dict[str, Any]:
    out: dict[str, Any] = {"raw": raw.strip()}
    if m := re.search(
        r"([\d.]+)\s*ns/event,\s*heap_allocs\s*=\s*(\d+)", raw
    ):
        out["ns_per_event"] = float(m.group(1))
        out["hot_allocs"] = int(m.group(2))
    if m := re.search(r"stuck_keys\s*=\s*(\d+)", raw):
        out["stuck_keys"] = int(m.group(1))
    out["passed"] = "ALL TIER-1 INVARIANTS PASSED" in raw
    return out


def parse_client_output(raw: str) -> dict[str, Any]:
    out: dict[str, Any] = {"raw": raw.strip()}
    if m := re.search(
        r"Target:\s*(\S+)\s*\((\w+)\)\s*\|\s*max_datagram=(Some\((\d+)\)|None)B\s*\|\s*handshake=([\d.]+)ms",
        raw,
    ):
        out["target"] = m.group(1)
        out["path_kind"] = m.group(2)
        out["max_datagram_bytes"] = int(m.group(4)) if m.group(4) else None
        out["handshake_ms"] = float(m.group(5))
    if m := re.search(
        r"Samples:\s*(\d+)/(\d+)\s*\(dropped=(\d+)\)\s*\|\s*RTT P50=([\d.]+)ms P95=([\d.]+)ms P99=([\d.]+)ms\s*\|\s*Est\. 1-way P50=([\d.]+)ms P99=([\d.]+)ms",
        raw,
    ):
        out["samples_ok"] = int(m.group(1))
        out["samples_total"] = int(m.group(2))
        out["dropped"] = int(m.group(3))
        out["rtt_p50_ms"] = float(m.group(4))
        out["rtt_p95_ms"] = float(m.group(5))
        out["rtt_p99_ms"] = float(m.group(6))
        out["est_one_way_p50_ms"] = float(m.group(7))
        out["est_one_way_p99_ms"] = float(m.group(8))
    if m := re.search(
        r"Wake rebind\(\) \+ first acked datagram:\s*([\d.]+)ms\s*\(ok=(\w+)\)\s*\|\s*1-RTT reconnect\+pong:\s*([\d.]+)ms\s*\(0rtt=(\w+)\s+ok=(\w+)\)",
        raw,
    ):
        out["rebind_ms"] = float(m.group(1))
        out["rebind_ok"] = m.group(2) == "true"
        out["reconnect_1rtt_ms"] = float(m.group(3))
        out["used_0rtt"] = m.group(4) == "true"
        out["reconnect_ok"] = m.group(5) == "true"
    return out


def parse_load_output(raw: str) -> dict[str, Any]:
    out: dict[str, Any] = {"raw": raw.strip()}
    if m := re.search(
        r"120Hz Load \(([\d.]+) Mbps target -> ([\d.]+) Mbps sent, (\d+) slices/frame, errs=(\d+)\)\s*\|\s*mode=(\w+)\s+qos=(\w+)/(\w+)\s+pacing=(\w+)",
        raw,
    ):
        out["target_mbps"] = float(m.group(1))
        out["sent_mbps"] = float(m.group(2))
        out["slices_per_frame"] = int(m.group(3))
        out["send_errs"] = int(m.group(4))
        out["mode"] = m.group(5)
        out["input_qos"] = m.group(6)
        out["video_qos"] = m.group(7)
        out["pacing"] = m.group(8)
    if m := re.search(
        r"Video RX Telemetry:\s*([\d.]+) Mbps delivered \((\d+)/(\d+) slices, loss=([\d.]+)%\)",
        raw,
    ):
        out["delivered_mbps"] = float(m.group(1))
        out["rx_slices"] = int(m.group(2))
        out["tx_slices"] = int(m.group(3))
        out["video_loss_pct"] = float(m.group(4))
    if m := re.search(
        r"Input RTT \((\d+) samples, dropped=(\d+)\):\s*P50=([\d.]+)ms P95=([\d.]+)ms P99=([\d.]+)ms Max=([\d.]+)ms",
        raw,
    ):
        out["input_samples"] = int(m.group(1))
        out["input_dropped"] = int(m.group(2))
        out["input_rtt_p50_ms"] = float(m.group(3))
        out["input_rtt_p95_ms"] = float(m.group(4))
        out["input_rtt_p99_ms"] = float(m.group(5))
        out["input_rtt_max_ms"] = float(m.group(6))
    return out


def parse_wire_floor_output(raw: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    row_re = re.compile(
        r"^\s+(.+?)\s+\|\s+ok=\s*(\d+)/(\d+)\s+drop=\s*(\d+)\s+\|\s+min=\s*([\d.]+)\s+P50=\s*([\d.]+)\s+P95=\s*([\d.]+)\s+P99=\s*([\d.]+)\s+max=\s*([\d.]+)\s+ms"
    )
    for line in raw.splitlines():
        m = row_re.match(line)
        if m:
            rows.append(
                {
                    "label": m.group(1).strip(),
                    "ok": int(m.group(2)),
                    "total": int(m.group(3)),
                    "dropped": int(m.group(4)),
                    "min_ms": float(m.group(5)),
                    "p50_ms": float(m.group(6)),
                    "p95_ms": float(m.group(7)),
                    "p99_ms": float(m.group(8)),
                    "max_ms": float(m.group(9)),
                }
            )
    return rows


def print_summary(report: dict[str, Any]) -> None:
    pre = report["telemetry_pre"]
    post = report["telemetry_post"]
    net = pre["network"]
    print("\n============================================================")
    print("  plugged-in Stage M0: Mac <-> Android Live Probe Summary")
    print("============================================================")
    print(
        f"Device:   {pre['model']} (serial={report['serial']}, Android {pre['android_release']} "
        f"API {pre['sdk_int']}, SoC={pre['board_platform']}, ABI={pre['abi']})"
    )
    print(
        f"Buffers:  rmem_max={pre['rmem_max_bytes']} B | wmem_max={pre['wmem_max_bytes']} B"
    )
    print(
        f"Network:  wlan0={net['wlan0_ip']} (MTU {net['wlan0_mtu']}) | "
        f"{net['tailscale_iface'] or 'tun?'}={net['tailscale_ip']} (MTU {net['tailscale_mtu']})"
    )
    wifi = pre["wifi"]
    print(
        f"Wi-Fi:    {wifi['wifi_standard']} @ {wifi['frequency_mhz']} MHz | "
        f"RSSI={wifi['rssi_dbm']} dBm | Link={wifi['link_speed_mbps']} Mbps "
        f"(Tx={wifi['tx_link_speed_mbps']}, Rx={wifi['rx_link_speed_mbps']})"
    )
    pre_t = pre["thermal"]["hal_temperatures_c"] or pre["thermal"]["cached_temperatures_c"]
    post_t = post["thermal"]["hal_temperatures_c"] or post["thermal"]["cached_temperatures_c"]
    print(
        f"Thermal:  pre={pre_t} (status={pre['thermal']['thermal_status']}) -> "
        f"post={post_t} (status={post['thermal']['thermal_status']})"
    )

    rev = report.get("adb_reverse_usb_sync")
    if rev:
        if rev.get("ok"):
            print(
                f"\n[USB adb reverse] {rev['samples']} samples: "
                f"min={rev['min_us']}us P50={rev['p50_us']}us P95={rev['p95_us']}us "
                f"P99={rev['p99_us']}us (asymmetry bound +/-{rev['half_rtt_asymmetry_bound_us']}us)"
            )
        else:
            print(f"\n[USB adb reverse] FAILED: {rev.get('error')}")

    if sim := report.get("on_device_sim"):
        print(
            f"[On-device sim]   passed={sim.get('passed')} hot_allocs={sim.get('hot_allocs')} "
            f"ns/event={sim.get('ns_per_event')} stuck_keys={sim.get('stuck_keys')}"
        )
    if lb := report.get("on_device_loopback"):
        print(
            f"[On-device QUIC]  loopback handshake={lb.get('handshake_ms')}ms | "
            f"RTT P50={lb.get('rtt_p50_ms')}ms P95={lb.get('rtt_p95_ms')}ms P99={lb.get('rtt_p99_ms')}ms "
            f"(dropped={lb.get('dropped')})"
        )

    for key, label in (
        ("lan_client", "LAN Mac->Android QUIC"),
        ("tailscale_client", "TS  Mac->Android QUIC"),
        ("reverse_lan_client", "LAN Android->Mac QUIC"),
        ("reverse_tailscale_client", "TS  Android->Mac QUIC"),
    ):
        c = report.get(key)
        if not c or "rtt_p50_ms" not in c:
            continue
        print(
            f"[{label}] handshake={c.get('handshake_ms')}ms max_dgram={c.get('max_datagram_bytes')}B | "
            f"RTT P50={c.get('rtt_p50_ms')}ms P95={c.get('rtt_p95_ms')}ms P99={c.get('rtt_p99_ms')}ms "
            f"(ok={c.get('samples_ok')}/{c.get('samples_total')}, drop={c.get('dropped')}) | "
            f"rebind={c.get('rebind_ms')}ms(ok={c.get('rebind_ok')}) "
            f"1-RTT={c.get('reconnect_1rtt_ms')}ms(ok={c.get('reconnect_ok')})"
        )

    for key, label in (
        ("lan_load", "LAN 120Hz Load+Input "),
        ("tailscale_load", "TS  120Hz Load+Input "),
    ):
        ld = report.get(key)
        if not ld or "input_rtt_p50_ms" not in ld:
            continue
        print(
            f"[{label}] video sent={ld.get('sent_mbps')}Mbps delivered={ld.get('delivered_mbps')}Mbps "
            f"(loss={ld.get('video_loss_pct')}%) | "
            f"input RTT P50={ld.get('input_rtt_p50_ms')}ms P95={ld.get('input_rtt_p95_ms')}ms "
            f"P99={ld.get('input_rtt_p99_ms')}ms Max={ld.get('input_rtt_max_ms')}ms "
            f"(drop={ld.get('input_dropped')})"
        )

    if tsp := report.get("tailscale_ping"):
        vias = [f"{s['via']}({s['rtt_ms']}ms)" for s in tsp.get("samples", [])]
        print(
            f"[Tailscale ping]  direct={tsp.get('direct_established')} | "
            + ", ".join(vias)
        )

    for key, label in (
        ("lan_wire_floor", "LAN Raw UDP Wire Floor"),
        ("tailscale_wire_floor", "TS  Raw UDP Wire Floor"),
    ):
        rows = report.get(key)
        if rows:
            print(f"\n[{label}]")
            for r in rows:
                print(
                    f"  {r['label']:16s} ok={r['ok']:3d}/{r['total']:<3d} drop={r['dropped']:2d} "
                    f"min={r['min_ms']:5.2f} P50={r['p50_ms']:5.2f} P95={r['p95_ms']:5.2f} "
                    f"P99={r['p99_ms']:5.2f} max={r['max_ms']:5.2f} ms"
                )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run Stage M0 live Mac <-> Android benchmark & telemetry probe."
    )
    parser.add_argument("--serial", help="ADB device serial (e.g. ZY22GN7GPB)")
    parser.add_argument("--adb", help="Path to adb binary")
    parser.add_argument(
        "--android-bin",
        default=str(DEFAULT_ANDROID_BIN),
        help="Path to aarch64-linux-android plugged-in-bench binary",
    )
    parser.add_argument("--host-bin", help="Path to host Mac plugged-in-bench binary")
    parser.add_argument("--port", type=int, default=24900, help="QUIC server UDP port")
    parser.add_argument(
        "--udp-port", type=int, default=24999, help="Raw UDP echo port for wire-floor"
    )
    parser.add_argument(
        "--reverse-port",
        type=int,
        default=24955,
        help="TCP port for adb reverse USB clock-sync latency probe",
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=500,
        help="Datagram ping-pong samples for LAN & Tailscale QUIC client benchmarks",
    )
    parser.add_argument(
        "--load-mbps",
        type=float,
        default=25.0,
        help="Target 120Hz simulated video bitrate (Mbps) for load benchmark",
    )
    parser.add_argument(
        "--load-secs",
        type=int,
        default=5,
        help="Duration (seconds) for 120Hz load benchmark",
    )
    parser.add_argument(
        "--load-pacing",
        choices=("abr", "paced", "burst"),
        default="abr",
        help="Pacing mode for 120Hz load benchmark (default: abr)",
    )
    parser.add_argument("--skip-sim", action="store_true", help="Skip on-device sim")
    parser.add_argument(
        "--skip-load", action="store_true", help="Skip 120Hz video+input load bench"
    )
    parser.add_argument(
        "--skip-wire-floor",
        action="store_true",
        help="Skip raw UDP BE/VI/VO wire-floor matrix",
    )
    parser.add_argument(
        "--skip-reverse",
        action="store_true",
        help="Skip reverse Android -> Mac QUIC client sanity check",
    )
    parser.add_argument("--json-out", help="Write full JSON report to this path")
    args = parser.parse_args()

    adb = find_adb(args.adb)
    serial = detect_device(adb, args.serial)
    android_bin = Path(args.android_bin)
    if not android_bin.exists():
        raise RuntimeError(
            f"Android binary not found at {android_bin}; run scripts/build-android.sh first"
        )
    host_bin = find_host_bench(args.host_bin)

    print(f"Using ADB:         {adb} (serial={serial})")
    print(f"Android binary:    {android_bin} ({android_bin.stat().st_size} bytes)")
    print(f"Host binary:       {host_bin}")

    # Clean up any stale bench processes on the phone before starting.
    kill_remote_bench_processes(adb, serial)

    # 1. Push binary & chmod 755
    print(f"Pushing {android_bin.name} -> {REMOTE_BIN}...")
    run_cmd(adb_cmd(adb, serial, "push", str(android_bin), REMOTE_BIN), timeout=30.0)
    adb_shell(adb, serial, f"chmod 755 {REMOTE_BIN}", timeout=10.0)

    # 2. Pre-run device & Mac telemetry snapshot
    print("Capturing pre-run device telemetry...")
    telemetry_pre = snapshot_device_telemetry(adb, serial)
    wlan_ip = telemetry_pre["network"]["wlan0_ip"]
    ts_ip = telemetry_pre["network"]["tailscale_ip"]
    mac_lan_ip = get_mac_lan_ip()
    mac_ts = query_tailscale_mac_status(ts_ip)

    report: dict[str, Any] = {
        "schema_version": 1,
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "serial": serial,
        "android_bin": str(android_bin),
        "host_bin": str(host_bin),
        "mac": {
            "lan_ip": mac_lan_ip,
            "tailscale": mac_ts,
        },
        "telemetry_pre": telemetry_pre,
    }

    # 3. Verify adb reverse USB TCP side-channel
    print(f"Probing adb reverse USB TCP side-channel (port {args.reverse_port})...")
    report["adb_reverse_usb_sync"] = probe_adb_reverse_rtt(
        adb, serial, args.reverse_port, samples=100
    )

    # 4. On-device sanity checks (sim + loopback)
    if not args.skip_sim:
        print("Running on-device `plugged-in-bench sim`...")
        sim_res = adb_shell(adb, serial, f"{REMOTE_BIN} sim", timeout=120.0)
        report["on_device_sim"] = parse_sim_output(sim_res.stdout)

    print("Running on-device `plugged-in-bench loopback 1000`...")
    lb_res = adb_shell(adb, serial, f"{REMOTE_BIN} loopback 1000", timeout=60.0)
    report["on_device_loopback"] = parse_client_output(lb_res.stdout)

    # 5. Live Mac -> Android benchmarks (QUIC serve on Motorola)
    serve_proc: subprocess.Popen[str] | None = None
    udp_proc: subprocess.Popen[str] | None = None
    host_serve_proc: subprocess.Popen[str] | None = None
    try:
        print(f"Starting remote QUIC server on Motorola (0.0.0.0:{args.port}, QoS=vo)...")
        serve_proc = subprocess.Popen(
            adb_cmd(
                adb,
                serial,
                "shell",
                f"{REMOTE_BIN} serve 0.0.0.0:{args.port} vo",
            ),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if not wait_for_remote_udp_port(adb, serial, args.port, timeout_s=8.0):
            raise RuntimeError(
                f"remote plugged-in-bench serve did not bind UDP port {args.port}"
            )

        # 5a. Direct Wi-Fi LAN
        if wlan_ip:
            print(
                f"Running LAN QUIC benchmark: Mac -> {wlan_ip}:{args.port} ({args.samples} samples, vo)..."
            )
            lan_res = run_cmd(
                [
                    str(host_bin),
                    "client",
                    f"{wlan_ip}:{args.port}",
                    "lan",
                    str(args.samples),
                    "vo",
                ],
                timeout=60.0,
            )
            report["lan_client"] = parse_client_output(lan_res.stdout)

            if not args.skip_load:
                print(
                    f"Running LAN 120Hz load+input benchmark ({args.load_mbps} Mbps, {args.load_secs}s, split/vo/{args.load_pacing})..."
                )
                lan_load = run_cmd(
                    [
                        str(host_bin),
                        "load",
                        f"{wlan_ip}:{args.port}",
                        "lan",
                        f"{args.load_mbps:.1f}",
                        str(args.load_secs),
                        "split",
                        "vo",
                        args.load_pacing,
                    ],
                    timeout=args.load_secs + 30.0,
                )
                report["lan_load"] = parse_load_output(lan_load.stdout)

        # 5b. Tailscale
        if ts_ip:
            print(f"Running `tailscale ping` to {ts_ip} (confirm Direct vs DERP)...")
            report["tailscale_ping"] = run_tailscale_ping(ts_ip, count=5)
            report["mac"]["tailscale_post_ping"] = query_tailscale_mac_status(ts_ip)

            print(
                f"Running Tailscale QUIC benchmark: Mac -> {ts_ip}:{args.port} ({args.samples} samples, vo)..."
            )
            ts_res = run_cmd(
                [
                    str(host_bin),
                    "client",
                    f"{ts_ip}:{args.port}",
                    "tailscale",
                    str(args.samples),
                    "vo",
                ],
                timeout=90.0,
            )
            report["tailscale_client"] = parse_client_output(ts_res.stdout)

            if not args.skip_load:
                print(
                    f"Running Tailscale 120Hz load+input benchmark ({args.load_mbps} Mbps, {args.load_secs}s, split/vo/{args.load_pacing})..."
                )
                ts_load = run_cmd(
                    [
                        str(host_bin),
                        "load",
                        f"{ts_ip}:{args.port}",
                        "tailscale",
                        f"{args.load_mbps:.1f}",
                        str(args.load_secs),
                        "split",
                        "vo",
                        args.load_pacing,
                    ],
                    timeout=args.load_secs + 40.0,
                )
                report["tailscale_load"] = parse_load_output(ts_load.stdout)

        # Stop QUIC server before wire-floor / reverse checks
        serve_proc.terminate()
        try:
            serve_proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            serve_proc.kill()
        serve_proc = None
        kill_remote_bench_processes(adb, serial)

        # 5c. Raw UDP wire-floor (BE vs VI vs VO DSCP/WMM check)
        if not args.skip_wire_floor and (wlan_ip or ts_ip):
            print(
                f"Starting remote raw UDP echo on Motorola (0.0.0.0:{args.udp_port})..."
            )
            udp_proc = subprocess.Popen(
                adb_cmd(
                    adb,
                    serial,
                    "shell",
                    f"{REMOTE_BIN} udp-echo 0.0.0.0:{args.udp_port}",
                ),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if wait_for_remote_udp_port(adb, serial, args.udp_port, timeout_s=8.0):
                if wlan_ip:
                    print(
                        f"Running LAN raw UDP wire-floor matrix -> {wlan_ip}:{args.udp_port}..."
                    )
                    wf_lan = run_cmd(
                        [str(host_bin), "wire-floor", f"{wlan_ip}:{args.udp_port}"],
                        timeout=60.0,
                    )
                    report["lan_wire_floor"] = parse_wire_floor_output(wf_lan.stdout)
                if ts_ip:
                    print(
                        f"Running Tailscale raw UDP wire-floor matrix -> {ts_ip}:{args.udp_port}..."
                    )
                    wf_ts = run_cmd(
                        [str(host_bin), "wire-floor", f"{ts_ip}:{args.udp_port}"],
                        timeout=60.0,
                    )
                    report["tailscale_wire_floor"] = parse_wire_floor_output(
                        wf_ts.stdout
                    )
            udp_proc.terminate()
            try:
                udp_proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                udp_proc.kill()
            udp_proc = None
            kill_remote_bench_processes(adb, serial)

        # 5d. Reverse check: Android -> Mac (validates outbound viewer-dials-host & Android QoS client)
        mac_ts_ip = mac_ts.get("self_ipv4")
        if not args.skip_reverse and (mac_lan_ip or mac_ts_ip):
            rev_port = args.port + 1
            print(f"Starting host QUIC server on Mac (0.0.0.0:{rev_port}) for reverse check...")
            host_serve_proc = subprocess.Popen(
                [str(host_bin), "serve", f"0.0.0.0:{rev_port}", "vo"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            time.sleep(0.5)
            rev_samples = min(200, args.samples)
            if mac_lan_ip:
                print(
                    f"Running reverse LAN QUIC check: Android -> {mac_lan_ip}:{rev_port} ({rev_samples} samples)..."
                )
                r_lan = adb_shell(
                    adb,
                    serial,
                    f"{REMOTE_BIN} client {mac_lan_ip}:{rev_port} lan {rev_samples} vo",
                    timeout=60.0,
                    check=False,
                )
                report["reverse_lan_client"] = (
                    parse_client_output(r_lan.stdout)
                    if r_lan.returncode == 0
                    else {"ok": False, "error": (r_lan.stdout + r_lan.stderr).strip()}
                )
            if mac_ts_ip:
                print(
                    f"Running reverse Tailscale QUIC check: Android -> {mac_ts_ip}:{rev_port} ({rev_samples} samples)..."
                )
                r_ts = adb_shell(
                    adb,
                    serial,
                    f"{REMOTE_BIN} client {mac_ts_ip}:{rev_port} tailscale {rev_samples} vo",
                    timeout=60.0,
                    check=False,
                )
                report["reverse_tailscale_client"] = (
                    parse_client_output(r_ts.stdout)
                    if r_ts.returncode == 0
                    else {"ok": False, "error": (r_ts.stdout + r_ts.stderr).strip()}
                )
    finally:
        for p in (serve_proc, udp_proc, host_serve_proc):
            if p is not None and p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    p.kill()
        kill_remote_bench_processes(adb, serial)

    # 6. Post-run device telemetry snapshot
    print("Capturing post-run device telemetry...")
    report["telemetry_post"] = snapshot_device_telemetry(adb, serial)

    print_summary(report)

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"\nWrote JSON report -> {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
