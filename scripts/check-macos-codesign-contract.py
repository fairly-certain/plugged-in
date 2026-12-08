#!/usr/bin/env python3
"""Static, cross-repo, and optional live-host lint for macOS codesigning & seat.sock auth.

Catches every failure mode behind `Plugged-In Agent.app` rejecting `swd` or desktop clients on
`seat.sock`, or macOS TCC resetting permissions across rebuilds:
  1. `ALLOWED_MACOS_SEAT_IDENTIFIERS` in `seat_lease.rs` covers all four first-party products
     (`swd`, `Somewhere.app`, `Plugged-In.app`, `Plugged-In Agent.app`), including the exact
     `--identifier` stamped by `somewhere/tools/mk/go.mk` (`dev.fairlycertain.somewhere.swd`).
  2. `scripts/install-agent-macos.sh` enforces the canonical 3-tier certificate priority
     (`Fairly Certain Dev` -> `Apple Development:` -> `Developer ID Application:`), stable
     `BUNDLE_ID="dev.fairlycertain.plugged-in-agent"`, `--identifier "$BUNDLE_ID"`, and
     `codesign --verify --deep --strict`.
  3. Cross-repo drift check (when sibling checkouts `../somewhere`, `../somewhere-desktop`,
     `../plugged-in-desktop` exist): ensures all 4 repos share the identical certificate
     priority order, `somewhere` auto-detects `SOMEWHERE_CODESIGN_IDENTITY` on Darwin, and
     every client `--identifier` / `BUNDLE_ID` is allowlisted in `ALLOWED_MACOS_SEAT_IDENTIFIERS`.
  4. Optional `--verify-installed` mode on macOS: inspects live `/Applications/Plugged-In Agent.app`,
     `/Applications/Somewhere.app`, `/Applications/Plugged-In.app`, and `~/.local/bin/swd` via
     `codesign -dvvv` + `codesign --verify --strict` to catch ad-hoc / TeamIdentifier mismatches.
"""

from __future__ import annotations

import argparse
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

CANONICAL_CERT_PRIORITY = [
    "Fairly Certain Dev",
    "Apple Development:",
    "Developer ID Application:",
]

REQUIRED_SEAT_IDENTIFIERS = {
    "swd",
    "dev.fairlycertain.swd",
    "dev.fairlycertain.somewhere.swd",
    "dev.fairlycertain.somewhere",
    "somewhere-desktop",
    "dev.fairlycertain.plugged-in",
    "plugged-in-desktop",
    "dev.fairlycertain.plugged-in-agent",
    "plugged-in-agent",
}


def parse_allowed_seat_identifiers(seat_lease_rs: Path) -> list[str]:
    text = seat_lease_rs.read_text(encoding="utf-8")
    m = re.search(
        r"pub\s+const\s+ALLOWED_MACOS_SEAT_IDENTIFIERS\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];",
        text,
        re.DOTALL,
    )
    if not m:
        raise ValueError(f"ALLOWED_MACOS_SEAT_IDENTIFIERS not found in {seat_lease_rs}")
    return re.findall(r'"([^"]*)"', m.group(1))


def parse_cert_priority(script_path: Path) -> list[str]:
    text = script_path.read_text(encoding="utf-8")
    m = re.search(r"for\s+pattern\s+in\s+([^\n;]+)", text)
    if not m:
        raise ValueError(f"certificate priority `for pattern in ...` not found in {script_path}")
    return re.findall(r'"([^"]+)"', m.group(1))


def parse_bundle_id(script_path: Path) -> str:
    text = script_path.read_text(encoding="utf-8")
    m = re.search(r'^BUNDLE_ID="([^"]+)"', text, re.MULTILINE)
    if not m:
        raise ValueError(f'BUNDLE_ID="..." not found in {script_path}')
    return m.group(1)


def check_installer_script(
    script_path: Path, expected_bundle_id: str, allowed_ids: set[str], errors: list[str]
) -> None:
    if not script_path.is_file():
        errors.append(f"missing macOS installer script: {script_path}")
        return
    text = script_path.read_text(encoding="utf-8")
    try:
        bundle_id = parse_bundle_id(script_path)
        if bundle_id != expected_bundle_id:
            errors.append(
                f"{script_path}: BUNDLE_ID={bundle_id!r}, expected {expected_bundle_id!r}"
            )
        if bundle_id not in allowed_ids:
            errors.append(
                f"{script_path}: BUNDLE_ID={bundle_id!r} missing from ALLOWED_MACOS_SEAT_IDENTIFIERS"
            )
    except ValueError as exc:
        errors.append(str(exc))

    try:
        prio = parse_cert_priority(script_path)
        if prio != CANONICAL_CERT_PRIORITY:
            errors.append(
                f"{script_path}: cert priority {prio!r} != canonical {CANONICAL_CERT_PRIORITY!r}"
            )
    except ValueError as exc:
        errors.append(str(exc))

    if '--identifier "$BUNDLE_ID"' not in text:
        errors.append(f'{script_path}: codesign invocation must pass --identifier "$BUNDLE_ID"')
    if "codesign --verify --deep --strict" not in text:
        errors.append(f"{script_path}: missing `codesign --verify --deep --strict` verification")


def check_somewhere_sibling(
    somewhere_dir: Path, allowed_ids: set[str], errors: list[str]
) -> None:
    detect_sh = somewhere_dir / "tools/scripts/detect-codesign-identity.sh"
    go_mk = somewhere_dir / "tools/mk/go.mk"
    if not detect_sh.is_file():
        errors.append(f"missing {detect_sh} for automatic macOS codesign detection")
    else:
        if not os.access(detect_sh, os.X_OK):
            errors.append(f"{detect_sh} must be executable (+x)")
        try:
            prio = parse_cert_priority(detect_sh)
            if prio != CANONICAL_CERT_PRIORITY:
                errors.append(
                    f"{detect_sh}: cert priority {prio!r} != canonical {CANONICAL_CERT_PRIORITY!r}"
                )
        except ValueError as exc:
            errors.append(str(exc))

    if not go_mk.is_file():
        errors.append(f"missing {go_mk}")
        return
    mk_text = go_mk.read_text(encoding="utf-8")
    if "detect-codesign-identity.sh" not in mk_text:
        errors.append(f"{go_mk}: must auto-detect SOMEWHERE_CODESIGN_IDENTITY via detect-codesign-identity.sh")

    # Verify swd signing identifier stamped by go.mk is allowlisted in seat_lease.rs.
    for m in re.finditer(r'--identifier\s+"?([A-Za-z0-9._$${}-]+)"?', mk_text):
        raw_id = m.group(1)
        if "$${member}" in raw_id or "${member}" in raw_id:
            swd_id = raw_id.replace("$${member}", "swd").replace("${member}", "swd")
            if swd_id not in allowed_ids:
                errors.append(
                    f"{go_mk}: stamps swd with identifier {swd_id!r}, which is missing from ALLOWED_MACOS_SEAT_IDENTIFIERS"
                )


def inspect_installed_codesign(target: Path) -> dict[str, str]:
    proc = subprocess.run(
        ["codesign", "-dvvv", str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    combined = proc.stdout + "\n" + proc.stderr
    info: dict[str, str] = {"raw": combined, "rc": str(proc.returncode)}
    for line in combined.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            info.setdefault(k.strip(), v.strip())
    verify = subprocess.run(
        ["codesign", "--verify", "--strict", str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    info["verify_ok"] = "1" if verify.returncode == 0 else "0"
    info["verify_err"] = (verify.stderr or verify.stdout).strip()
    return info


def verify_installed_macos_binaries(allowed_ids: set[str], errors: list[str]) -> None:
    if platform.system() != "Darwin":
        return
    agent_app = Path("/Applications/Plugged-In Agent.app")
    if not agent_app.exists():
        return
    agent = inspect_installed_codesign(agent_app)
    if agent.get("verify_ok") != "1":
        errors.append(f"{agent_app} failed `codesign --verify --strict`: {agent.get('verify_err')}")
        return
    agent_team = agent.get("TeamIdentifier", "not set")
    if agent_team in ("", "not set") or agent.get("Signature") == "adhoc":
        errors.append(
            f"{agent_app} is ad-hoc signed (TeamIdentifier={agent_team!r}); macOS TCC permissions will reset on rebuild"
        )
        return

    candidates = [
        Path("/Applications/Somewhere.app"),
        Path("/Applications/Plugged-In.app"),
        Path.home() / ".local/bin/swd",
    ]
    for path in candidates:
        if not path.exists():
            continue
        resolved = path.resolve() if path.is_symlink() else path
        info = inspect_installed_codesign(resolved)
        ident = info.get("Identifier", "")
        team = info.get("TeamIdentifier", "not set")
        if info.get("verify_ok") != "1":
            errors.append(f"installed {resolved} failed `codesign --verify --strict`: {info.get('verify_err')}")
        if info.get("Signature") == "adhoc" or "adhoc" in info.get("CodeDirectory", ""):
            errors.append(
                f"installed {resolved} is ad-hoc signed while {agent_app} requires TeamIdentifier={agent_team!r}; seat.sock will reject it"
            )
        elif team != agent_team:
            errors.append(
                f"installed {resolved} has TeamIdentifier={team!r}, expected {agent_team!r} to match {agent_app}"
            )
        if ident not in allowed_ids:
            errors.append(
                f"installed {resolved} has Identifier={ident!r}, which is not in ALLOWED_MACOS_SEAT_IDENTIFIERS"
            )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--verify-installed",
        action="store_true",
        help="On macOS, also verify live installed /Applications bundles and ~/.local/bin/swd signatures.",
    )
    parser.add_argument(
        "--warn-only",
        action="store_true",
        help="Print warnings and exit 0 (for post-install advisory hooks when sibling components are mid-update).",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    seat_lease_rs = repo_root / "crates/plugged-in-platform/src/seat_lease.rs"
    errors: list[str] = []

    try:
        ids = parse_allowed_seat_identifiers(seat_lease_rs)
    except ValueError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    allowed_set = set(ids)
    if len(ids) != len(allowed_set):
        errors.append("ALLOWED_MACOS_SEAT_IDENTIFIERS contains duplicate entries")
    for entry in ids:
        if not entry or any(ch.isspace() or ch in "*?\"'" for ch in entry):
            errors.append(f"ALLOWED_MACOS_SEAT_IDENTIFIERS contains unsafe/wildcard entry: {entry!r}")
    missing = sorted(REQUIRED_SEAT_IDENTIFIERS - allowed_set)
    if missing:
        errors.append(f"ALLOWED_MACOS_SEAT_IDENTIFIERS missing required identifiers: {missing}")

    check_installer_script(
        repo_root / "scripts/install-agent-macos.sh",
        "dev.fairlycertain.plugged-in-agent",
        allowed_set,
        errors,
    )

    workspace_parent = repo_root.parent
    sw_desktop = workspace_parent / "somewhere-desktop/scripts/install-macos.sh"
    if sw_desktop.is_file():
        check_installer_script(sw_desktop, "dev.fairlycertain.somewhere", allowed_set, errors)

    pi_desktop = workspace_parent / "plugged-in-desktop/scripts/install-macos.sh"
    if pi_desktop.is_file():
        check_installer_script(pi_desktop, "dev.fairlycertain.plugged-in", allowed_set, errors)

    sw_repo = workspace_parent / "somewhere"
    if (sw_repo / "tools/mk/go.mk").is_file():
        check_somewhere_sibling(sw_repo, allowed_set, errors)

    if args.verify_installed:
        verify_installed_macos_binaries(allowed_set, errors)

    if errors:
        prefix = "WARNING" if args.warn_only else "FAIL"
        for err in errors:
            print(f"{prefix} [macos-codesign-contract]: {err}", file=sys.stderr)
        return 0 if args.warn_only else 1

    mode = "static + cross-repo + live-installed" if args.verify_installed else "static + cross-repo"
    print(f"check-macos-codesign-contract: ok ({mode}, {len(allowed_set)} seat identifiers verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
