#!/usr/bin/env bash
# Planted proof that every active path in clippy.toml's disallowed-methods genuinely fires.
# A typo or missing dependency in clippy.toml fails silently, so a temporary crate outside
# the workspace calls each active banned path once and verifies clippy reports it, while an
# #[expect(clippy::disallowed_methods, reason = "...")] site stays clean.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

crate="$scratch/planted"
mkdir -p "$crate/src"

python3 - "$root/Cargo.toml" > "$crate/Cargo.toml" <<'PY'
import sys, tomllib
from pathlib import Path

deps = tomllib.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["workspace"]["dependencies"]
rand_ver = deps["rand"] if isinstance(deps["rand"], str) else deps["rand"]["version"]
tokio_ver = deps["tokio"] if isinstance(deps["tokio"], str) else deps["tokio"]["version"]
print(f'''[package]
name = "planted"
version = "0.0.0"
edition = "2024"
publish = false

[workspace]

[dependencies]
rand = "{rand_ver}"
tokio = {{ version = "{tokio_ver}", features = ["process"] }}
''')
PY
cp "$root/Cargo.lock" "$crate/Cargo.lock"

cat > "$crate/src/lib.rs" <<'RS'
//! Each function calls one active banned path from clippy.toml.
use std::fs::File;

pub fn rng_random() -> u64 { rand::random() }
pub fn rng_thread() { let _ = rand::rng(); }
pub fn files_sync_all(f: &File) { let _ = f.sync_all(); }
pub fn files_sync_data(f: &File) { let _ = f.sync_data(); }
pub fn sched_yield_now() { std::thread::yield_now(); }
pub fn process_tokio_cmd() { let _ = tokio::process::Command::new("true"); }

/// A marked site: the expectation is fulfilled, so nothing is reported here.
pub fn marked() {
    #[expect(clippy::disallowed_methods, reason = "home(planted): proof that expect suppresses the lint")]
    std::thread::yield_now();
}
RS

target_dir="${CARGO_TARGET_DIR:-$root/target/planted}"

# A fresh runner has an empty cargo cache, so `--offline` alone cannot resolve `rand`/`tokio`
# from the copied lockfile. Fetch first (offline when the cache is already warm, online only when
# it is cold), then keep the clippy run itself offline so a missing crate fails loudly instead of
# silently reaching the network. The copied lockfile still pins the versions used. The probe's own
# stderr is dropped because a cold cache is expected to fail it; the fallback fetch reports.
if ! cargo fetch --offline --quiet --manifest-path "$crate/Cargo.toml" 2>/dev/null; then
  cargo fetch --quiet --manifest-path "$crate/Cargo.toml"
fi

CLIPPY_CONF_DIR="$root" cargo clippy --quiet --offline \
  --manifest-path "$crate/Cargo.toml" \
  --target-dir "$target_dir" --message-format=json \
  2>"$scratch/clippy.err" >"$scratch/clippy.json" || true

python3 - "$root/clippy.toml" "$scratch/clippy.json" "$crate/src/lib.rs" "$scratch/clippy.err" <<'PY'
import json, re, sys, tomllib
from pathlib import Path

entries = tomllib.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["disallowed-methods"]
banned = [e["path"] for e in entries if not e.get("allow-invalid", False)]
seen: set[str] = set()
other: list[str] = []
lines: set[int] = set()

for row in Path(sys.argv[2]).read_text(encoding="utf-8").splitlines():
    try:
        m = json.loads(row)
    except ValueError:
        continue
    if m.get("reason") != "compiler-message":
        continue
    d = m["message"]
    code = (d.get("code") or {}).get("code")
    if code == "clippy::disallowed_methods":
        match = re.search(r"`([^`]+)`", d["message"])
        if match:
            seen.add(match.group(1))
        if d.get("spans"):
            lines.add(d["spans"][0]["line_start"])
    elif code == "unfulfilled_lint_expectations" or (
        d["level"] == "error" and not d["message"].startswith("aborting")
    ):
        other.append(d["rendered"])

if other:
    sys.exit("planted crate failed to build or left a mark unfulfilled:\n" + "\n".join(other[:5]))
if not seen:
    err = Path(sys.argv[4]).read_text(encoding="utf-8").strip()
    sys.exit(f"planted crate produced no clippy::disallowed_methods diagnostics\n{err}")

missing = [p for p in banned if p not in seen]
if missing:
    sys.exit("clippy.toml paths that did not fire on their planted call: " + ", ".join(missing))

src = Path(sys.argv[3]).read_text(encoding="utf-8").splitlines()
marked = next(i for i, line in enumerate(src, 1) if "proof that expect suppresses" in line) + 1
if marked in lines:
    sys.exit("the #[expect] mark did not cover its site")

print(f"planted: all {len(banned)} active clippy.toml disallowed-methods paths fire; marked site stays clean")
PY
