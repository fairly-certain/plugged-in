#!/usr/bin/env python3
"""Emit the `plugged-in-agent` release catalogue entry for a GitHub Release.

Reads `plugged-in-agent-<version>-<target>.tar.gz` artifacts (and `<artifact>.sig`
companions) from --dist for `darwin-arm64`, `linux-amd64`, and `linux-arm64`, and writes
`clients-plugged-in-agent.json` shaped like `sw_client_core::updates::UpdateClientCatalogEntry`,
an optional suite-entry manifest (`--suite-entry-out`), and a `SHA256SUMS` file.

Every URL is validated as https:// and every digest as 64 lowercase hex characters.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import stat
import sys
import tempfile
import unicodedata

COMPONENT = "plugged-in-agent"
TARGETS = ("darwin-arm64", "linux-amd64", "linux-arm64")
PRIMARY = "linux-amd64"
CHANNELS = ("canary", "beta", "stable")
ARCHIVE_EXT = ".tar.gz"

VERSION_RE = re.compile(
    r"^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$"
)
REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")
COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
I32_MAX = (1 << 31) - 1


def sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_valid_https_url(url: str) -> bool:
    if not url.startswith("https://"):
        return False
    if any(ch.isspace() or unicodedata.category(ch).startswith("C") or ch == "\\" for ch in url):
        return False
    rest = url[len("https://") :]
    authority = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in authority:
        return False
    if authority.startswith("["):
        literal = authority[1:]
        if "]" not in literal:
            return False
        inside, after = literal.split("]", 1)
        if "%" in inside:
            return False
        try:
            ipaddress.IPv6Address(inside)
        except ValueError:
            return False
        if after == "":
            port: str | None = None
        elif after.startswith(":"):
            port = after[1:]
        else:
            return False
        host = inside
    else:
        if ":" in authority:
            host, port = authority.rsplit(":", 1)
        else:
            host, port = authority, None
        if ":" in host:
            return False
    if port is not None and not (
        1 <= len(port) <= 5
        and all("0" <= ch <= "9" for ch in port)
        and 1 <= int(port) <= 65535
    ):
        return False
    if authority.startswith("["):
        return True
    if not host or len(host) > 253:
        return False
    for label in host.split("."):
        if (
            not 1 <= len(label) <= 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(ch.isascii() and (ch.isalnum() or ch == "-") for ch in label)
        ):
            return False
    return True


def is_valid_repo(repo: str) -> bool:
    if not REPO_RE.fullmatch(repo):
        return False
    owner, name = repo.split("/", 1)
    return owner not in (".", "..") and name not in (".", "..") and ".." not in owner and ".." not in name


def is_valid_tag(tag: str) -> bool:
    return bool(TAG_RE.fullmatch(tag)) and ".." not in tag


def canonical_dest_key(path: pathlib.Path) -> pathlib.Path:
    return path.parent.resolve() / path.name


def check_dest_is_writable_regular(path: pathlib.Path) -> str | None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        return f"refusing symlink destination: {path}"
    if not stat.S_ISREG(st.st_mode):
        return f"refusing non-regular destination: {path}"
    return None


def atomic_write_bytes(path: pathlib.Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def match_target(name: str, prefix: str) -> str | None:
    if not name.startswith(prefix) or not name.endswith(ARCHIVE_EXT):
        return None
    candidate = name[len(prefix) : -len(ARCHIVE_EXT)]
    return candidate if candidate in TARGETS else None


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--dist", required=True, type=pathlib.Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--repo", required=True, help="owner/name for release download URLs")
    parser.add_argument("--tag", required=True)
    parser.add_argument("--channel", choices=CHANNELS, default="canary")
    parser.add_argument("--commit", default="", help="optional 7-40 char lowercase git SHA")
    parser.add_argument("--notes-url", default="")
    parser.add_argument("--min-daemon-api", type=int, default=None)
    parser.add_argument("--seat-wire-protocol", type=int, default=None)
    parser.add_argument("--rollout-percent", type=int, default=100)
    parser.add_argument("--required", action="store_true")
    parser.add_argument(
        "--require-signatures",
        action="store_true",
        help="fail closed if any discovered target lacks a valid companion .sig",
    )
    parser.add_argument(
        "--expected-targets",
        default="",
        help="comma-separated target list that must all be present in --dist",
    )
    parser.add_argument("--out", required=True, type=pathlib.Path)
    parser.add_argument("--suite-entry-out", type=pathlib.Path, default=None)
    args = parser.parse_args()

    if not VERSION_RE.fullmatch(args.version):
        print(f"release-catalog: {args.version!r} is not a release version", file=sys.stderr)
        return 1
    version = args.version[1:] if args.version.startswith("v") else args.version
    if not is_valid_repo(args.repo):
        print(f"release-catalog: --repo {args.repo!r} must be owner/name", file=sys.stderr)
        return 1
    if not is_valid_tag(args.tag):
        print(f"release-catalog: invalid --tag {args.tag!r}", file=sys.stderr)
        return 1
    if args.commit and not COMMIT_RE.fullmatch(args.commit):
        print(f"release-catalog: --commit must be 7-40 lowercase hex chars, got {args.commit!r}", file=sys.stderr)
        return 1
    if not 0 <= args.rollout_percent <= 100:
        print(
            f"release-catalog: --rollout-percent must be 0-100, got {args.rollout_percent}",
            file=sys.stderr,
        )
        return 1
    if args.min_daemon_api is not None and not 0 <= args.min_daemon_api <= I32_MAX:
        print(
            f"release-catalog: --min-daemon-api must be 0-{I32_MAX}, got {args.min_daemon_api}",
            file=sys.stderr,
        )
        return 1
    if args.seat_wire_protocol is not None and not 1 <= args.seat_wire_protocol <= I32_MAX:
        print(
            f"release-catalog: --seat-wire-protocol must be 1-{I32_MAX}, got {args.seat_wire_protocol}",
            file=sys.stderr,
        )
        return 1
    if args.notes_url and not is_valid_https_url(args.notes_url):
        print("release-catalog: --notes-url must be a valid https:// URL", file=sys.stderr)
        return 1

    expected_targets: list[str] = []
    if args.expected_targets:
        seen_expected: set[str] = set()
        for raw in args.expected_targets.split(","):
            t = raw.strip()
            if not t:
                print(
                    f"release-catalog: empty entry in --expected-targets {args.expected_targets!r}",
                    file=sys.stderr,
                )
                return 1
            if t not in TARGETS:
                print(f"release-catalog: unknown target in --expected-targets: {t!r}", file=sys.stderr)
                return 1
            if t in seen_expected:
                print(f"release-catalog: duplicate target in --expected-targets: {t!r}", file=sys.stderr)
                return 1
            seen_expected.add(t)
            expected_targets.append(t)

    if not args.dist.is_dir():
        print(f"release-catalog: --dist directory does not exist: {args.dist}", file=sys.stderr)
        return 1

    sums_path = args.out.parent / "SHA256SUMS"
    output_paths: list[tuple[str, pathlib.Path]] = [("--out", args.out), ("SHA256SUMS", sums_path)]
    if args.suite_entry_out is not None:
        output_paths.append(("--suite-entry-out", args.suite_entry_out))
    seen_dests: dict[pathlib.Path, str] = {}
    for label, dest in output_paths:
        err = check_dest_is_writable_regular(dest)
        if err is not None:
            print(f"release-catalog: {err} ({label})", file=sys.stderr)
            return 1
        key = canonical_dest_key(dest)
        if key in seen_dests:
            print(
                f"release-catalog: output path collision between {seen_dests[key]} and {label}: {dest}",
                file=sys.stderr,
            )
            return 1
        seen_dests[key] = label

    base = f"https://github.com/{args.repo}/releases/download/{args.tag}"
    prefix = f"{COMPONENT}-{version}-"

    targets: dict[str, dict[str, object]] = {}
    sums: list[str] = []
    dist_files: list[tuple[pathlib.Path, os.stat_result]] = []
    for path in sorted(args.dist.iterdir()):
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            print(f"release-catalog: refusing symlink in --dist: {path.name}", file=sys.stderr)
            return 1
        if not stat.S_ISREG(st.st_mode):
            print(f"release-catalog: refusing non-regular file in --dist: {path.name}", file=sys.stderr)
            return 1
        dist_files.append((path, st))

    for path, st in dist_files:
        name = path.name
        target = match_target(name, prefix)
        if target is None:
            continue
        if canonical_dest_key(path) in seen_dests:
            print(f"release-catalog: output path collides with artifact: {path}", file=sys.stderr)
            return 1
        if target in targets:
            print(f"release-catalog: duplicate artifact for target {target}: {name}", file=sys.stderr)
            return 1
        url = f"{base}/{name}"
        if not is_valid_https_url(url):
            print(f"release-catalog: invalid artifact URL: {url!r}", file=sys.stderr)
            return 1
        digest = sha256(path)
        if not SHA_RE.fullmatch(digest):
            print(f"release-catalog: bad digest for {name}", file=sys.stderr)
            return 1
        entry: dict[str, object] = {
            "url": url,
            "sha256": digest,
            "size": st.st_size,
        }
        sums.append(f"{digest}  {name}")
        sig = path.with_name(name + ".sig")
        sig_st: os.stat_result | None
        try:
            sig_st = os.lstat(sig)
        except FileNotFoundError:
            sig_st = None
        if sig_st is not None:
            if stat.S_ISLNK(sig_st.st_mode):
                print(f"release-catalog: refusing symlink signature: {sig.name}", file=sys.stderr)
                return 1
            if not stat.S_ISREG(sig_st.st_mode):
                print(f"release-catalog: refusing non-regular signature: {sig.name}", file=sys.stderr)
                return 1
            if sig_st.st_size == 0:
                print(f"release-catalog: refusing empty signature: {sig.name}", file=sys.stderr)
                return 1
            if canonical_dest_key(sig) in seen_dests:
                print(f"release-catalog: output path collides with signature: {sig}", file=sys.stderr)
                return 1
            sig_url = f"{base}/{sig.name}"
            if not is_valid_https_url(sig_url):
                print(f"release-catalog: invalid signature URL: {sig_url!r}", file=sys.stderr)
                return 1
            sig_digest = sha256(sig)
            if not SHA_RE.fullmatch(sig_digest):
                print(f"release-catalog: bad digest for {sig.name}", file=sys.stderr)
                return 1
            entry["sig_url"] = sig_url
            entry["sig_sha256"] = sig_digest
            sums.append(f"{sig_digest}  {sig.name}")
        elif args.require_signatures:
            print(f"release-catalog: missing required signature for {name}", file=sys.stderr)
            return 1
        else:
            print(
                f"release-catalog: warning: {name} has no .sig; signed updater verification will refuse it",
                file=sys.stderr,
            )
        targets[target] = entry

    if not targets:
        print(f"release-catalog: no {prefix}*{ARCHIVE_EXT} artifacts in {args.dist}", file=sys.stderr)
        return 1

    if expected_targets:
        missing = sorted(set(expected_targets) - set(targets))
        if missing:
            print(f"release-catalog: missing expected targets: {', '.join(missing)}", file=sys.stderr)
            return 1

    manifest_url = f"{base}/{args.out.name}"
    if args.suite_entry_out is not None and not is_valid_https_url(manifest_url):
        print(f"release-catalog: invalid manifest_url: {manifest_url!r}", file=sys.stderr)
        return 1

    primary = targets.get(PRIMARY) or next(iter(targets.values()))
    catalog: dict[str, object] = {
        "version": version,
        "channel": args.channel,
        "archive": str(primary["url"]).rsplit("/", 1)[-1],
        "archive_sha256": primary["sha256"],
        "rollout_percent": args.rollout_percent,
        "targets": targets,
    }
    if args.min_daemon_api is not None:
        catalog["min_daemon_api"] = args.min_daemon_api
    if args.seat_wire_protocol is not None:
        catalog["seat_wire_protocol"] = args.seat_wire_protocol
    if args.notes_url:
        catalog["notes_url"] = args.notes_url
    if args.required:
        catalog["required"] = True

    catalog_bytes = (json.dumps(catalog, indent=2, sort_keys=True) + "\n").encode("utf-8")
    manifest_sha = hashlib.sha256(catalog_bytes).hexdigest()
    if not SHA_RE.fullmatch(manifest_sha):
        print("release-catalog: bad digest for emitted catalog", file=sys.stderr)
        return 1
    sums_bytes = ("\n".join(sums) + "\n").encode("utf-8")

    atomic_write_bytes(args.out, catalog_bytes)
    atomic_write_bytes(sums_path, sums_bytes)

    if args.suite_entry_out is not None:
        suite_entry: dict[str, object] = {
            "version": version,
            "repo": args.repo,
            "tag": args.tag,
            "manifest_url": manifest_url,
            "manifest_sha256": manifest_sha,
            "channel": args.channel,
            "required": bool(args.required),
        }
        if args.min_daemon_api is not None:
            suite_entry["min_daemon_api"] = args.min_daemon_api
        if args.seat_wire_protocol is not None:
            suite_entry["seat_wire_protocol"] = args.seat_wire_protocol
        suite_bytes = (json.dumps(suite_entry, indent=2, sort_keys=True) + "\n").encode("utf-8")
        atomic_write_bytes(args.suite_entry_out, suite_bytes)

    print(f"release-catalog: wrote {args.out} ({len(targets)} targets, channel={args.channel})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
