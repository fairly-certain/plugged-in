#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/7] Architecture, clean-room & safety invariants"
grep -q '#!\[forbid(unsafe_code)\]' crates/plugged-in-protocol/src/lib.rs
grep -q '#!\[forbid(unsafe_code)\]' crates/plugged-in-core/src/lib.rs
grep -q '#!\[forbid(unsafe_code)\]' crates/plugged-in-session/src/lib.rs
grep -q '#!\[forbid(unsafe_code)\]' crates/plugged-in-transport/src/lib.rs
grep -q '#!\[forbid(unsafe_code)\]' crates/plugged-in-transport-iroh/src/lib.rs
grep -q '#!\[forbid(unsafe_code)\]' crates/plugged-in-uniffi/src/lib.rs
# Offline public-API leak guard (no quinn/noq/iroh/tokio types in transport/protocol/lean-core signatures)
python3 scripts/check-external-types.py
# macOS seat.sock code-signing identifier & certificate priority contract guard
python3 scripts/check-macos-codesign-contract.py
if cargo tree -p plugged-in-core --edges normal | grep -Eq '\b(wgpu|winit|rune)\b'; then
  echo "FAIL: plugged-in-core must not depend on wgpu/winit/rune" >&2
  exit 1
fi
if cargo tree -p plugged-in-core --no-default-features --edges normal | grep -Eq '\b(quinn|tokio|wgpu|winit|rune|aws-lc-rs)\b'; then
  echo "FAIL: plugged-in-core --no-default-features must stay lightweight (no quinn/tokio/wgpu/rune)" >&2
  exit 1
fi
if cargo tree -p plugged-in-session --edges normal | grep -Eq '\b(wgpu|winit|rune)\b'; then
  echo "FAIL: plugged-in-session must stay UI/GPU-agnostic (no wgpu/winit/rune)" >&2
  exit 1
fi
# Tier 3 `LegPair::Iroh` is behind the default-on `iroh-wan` feature; opting out must stay iroh-free.
if cargo tree -p plugged-in-session --no-default-features --edges normal | grep -Eq '\biroh v'; then
  echo "FAIL: plugged-in-session --no-default-features must not depend on iroh (iroh-wan opt-out)" >&2
  exit 1
fi
if cargo tree -p plugged-in-transport -p plugged-in-core -p plugged-in-wgpu -p plugged-in-uniffi --edges normal | grep -Eq '\biroh v'; then
  echo "FAIL: default desktop/core/transport/uniffi crates must never depend on iroh" >&2
  exit 1
fi
# Ensure no non-test code in crates/ uses `seq = 0` for ReleaseAll or skips epoch fencing
if grep -rn 'InputEvent::new(0, 0, InputKind::ReleaseAll' crates/; then
  echo "FAIL: ReleaseAll must never use seq=0" >&2
  exit 1
fi
if cargo tree --edges normal | grep -Eq '\bring v'; then
  echo "FAIL: workspace must use aws-lc-rs (not ring) for TLS/QUIC/PKI" >&2
  exit 1
fi
if cargo tree -p plugged-in-transport --no-default-features --edges normal -i rustls -e features | grep -q 'feature "tls12"'; then
  echo "FAIL: plugged-in-transport core QUIC transport must stay TLS 1.3-only (no rustls tls12 feature)" >&2
  exit 1
fi
echo "    OK: forbid(unsafe_code), external-types guard, lean core split, zero UI/GPU deps in core+session, aws-lc-rs/TLS1.3-only, clean ReleaseAll seq"

echo "==> [2/7] License & advisory hygiene (cargo-deny)"
if command -v cargo-deny >/dev/null 2>&1; then
  cargo deny check licenses advisories
else
  echo "    (skip: cargo-deny not installed on this host)"
fi

echo "==> [3/7] Clippy (all targets, all features, -D warnings)"
cargo clippy --workspace --all-targets --all-features -- -D warnings

echo "==> [4/7] Unit & integration tests (all features)"
bash scripts/test-workspace.sh --all-features

if [[ "${1:-}" == "--fast" ]]; then
  echo "Fast check complete."
  exit 0
fi

echo "==> [5/7] Tier-1 + Realistic Workload Regression Suite"
cargo run --release -p plugged-in-bench -- suite

echo "==> [6/7] OPTv4 Network Diagnosis Gate"
cargo run --release -p plugged-in-bench -- diagnose

echo "==> [7/7] Domain-Randomized 4-Axis Fuzz Netem Gate (20 seeds)"
cargo run --release -p plugged-in-bench -- fuzz-netem --seeds 20 --duration-s 10 --gate

echo "ALL CHECKS PASSED."
