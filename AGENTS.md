# Agent Guidelines for `plugged-in`

## Shared Working Tree & Orientation
- Run `git rev-parse --show-toplevel && git status -sb` before editing. Stage ONLY explicit paths you touched; never run `git add -A`, `git stash`, or revert another agent's dirty files.
- Note: `fairly-certain/plugged-in` is a symlink to `~/plugged-in`, so opening it directly misses the workspace `AGENTS.md`. For suite routing, remote builds (`SOMEWHERE_CONTEXT=default sw compute brief` / `sw provider list`), and workspace health checks, see `~/Development/fairly-certain/AGENTS.md` (and `~/Development/fairly-certain/fairly-certain-internal/products/plugged-in/docs/LESSONS_AND_INVARIANTS.md`).

## Clean-Room IP Hygiene (Non-Negotiable)
- This repository is licensed under **`Apache-2.0`** (see `LICENSE`).
- **NEVER** copy, translate, or reference source code, struct names, wire opcodes, or lookup tables from GPL/LGPL projects (Deskflow, Synergy, Input Leap, Lan Mouse).
- Derive OS integrations solely from official SDK documentation (Apple Quartz/ScreenCaptureKit/VideoToolbox, Wayland `libei`/`xdg-desktop-portal`, USB HID Usage Tables 1.4, IETF QUIC RFC 9000/9221).
- All dependencies must pass `deny.toml` (permissive licenses only; zero GPL/LGPL/AGPL).

## Architecture & Performance Invariants
Before modifying transport, protocol, or media code, read [the measured invariants](https://github.com/fairly-certain/fairly-certain-internal/blob/main/products/plugged-in/docs/LESSONS_AND_INVARIANTS.md). Key non-negotiables:
- `plugged-in-protocol` and `plugged-in-core` public APIs stay `#![forbid(unsafe_code)]`; isolate all `unsafe` in `plugged-in-platform`, `plugged-in-media`, and `plugged-in-ffi`. Mobile network transition handling (`MobileNetworkBridge`) lives in `plugged-in-protocol`.
- Never add `wgpu`, `winit`, or `rune` dependencies to `plugged-in-core` or `plugged-in-session` (keeps embedding into `somewhere-desktop` conflict-free).
- Keep Input and Media on **separate QUIC connections** (`SessionRole::Input` vs `SessionRole::Media`).
- Zero heap allocations on the input hot path (`rtrb` SPSC rings, 32B `InputEvent`, `SeqWindow`, `PressedKeys`).
- **Mechanical boundaries & contracts:** `clippy.toml` bans ambient `rand::random`/`rand::rng`, hot-path `File::sync_all`/`sync_data`, `std::thread::yield_now`, and `tokio::process::Command::new` outside marked `home(...)` sites (verified by `bash lint/planted/check.sh`). See `.offcut/contracts.toml` for canonical owners (`plugged-in-media::wire`, `plugged-in-core::clipboard::test_support`).

## Multi-Speed Media & 120 Hz Hill-Climb Invariants (Cycles 1–11)
- **All 6 network tiers must stay green together:** Every ABR, FEC, reassembler, or TX-pacing change must keep `cargo test -p plugged-in-session --test phase6_multispeed_hillclimb -- --test-threads=2` (`6/6` passing: Gigabit LAN 120 Hz zero-FEC, Fast WAN 55 ms burst-FEC matched `burst <= fec`, Constrained 4G/LTE 20 ms jitter `60 fps`, Near-3G `< 1.2 Mbps` actual emitted wire+FEC budget with `<= 5 s` recovery, plus the remaining matrix cases).
- **Single source of truth for sender/receiver predicates:** Keep `uses_deferred_parity` (`1–2` data slices with any parity, `3–4` data slices with full 1:1 parity) and `DEFAULT_REORDER_GRACE_US` in `plugged-in-media::wire` (never duplicate thresholds or hardcode numeric grace values in `plugged-in-session`).
- **Recovery-IDR protection & eviction deduplication:** `FrameReassembler` must protect in-flight keyframes against eviction by dependent P-frames (including while `needs_keyframe == true`), allow FEC-aware reorder grace up to `fec_slices.max(2)`, and keep monotonic `evicted_through` accounting so late slices never inflate VACK loss.
- **Buffer alignment:** Keep `MAX_DECODE_QUEUE_FRAMES >= REASSEMBLER_MAX_IN_FLIGHT_FRAMES` (`10` at 120 Hz) so a recovered IDR plus buffered dependent P-frames never overflows the decode queue.
- **Platform encoder defaults:** Keep Linux physical PipeWire monitors on `max-framerate=0/1` DMA-BUF (explicit `{fps}/1` for `PipeWireVirtual`) and macOS VideoToolbox `VT_DATA_RATE_LIMIT_DEFAULT_MULTIPLIER <= 1.5`. Never reintroduce hardcoded `60 fps` ceilings on negotiated paths (legacy fallback only when receiver omits `max_fps`).

## Local Rust Builds (Ohm)
- Use `RUSTUP_TOOLCHAIN=ohm make check` for local development `check`, `clippy`, `fmt`, and `test` loops (the `Makefile` exports `CARGO_BUILD_BUILD_DIR=~/.cache/ohm-build-dir`, and `RUSTFLAGS=` on Linux `x86_64` so Ohm uses `wild` cleanly).
- For direct cargo calls on Linux `x86_64`, run `RUSTFLAGS="" cargo +ohm <cmd>`.
- Use stock `cargo` (`1.100.0`) for `--release` benchmarks (`plugged-in-bench`), release installs, and CI.

## Required Verification Before Committing
Run `make check` (`scripts/check.sh --fast`, with Linux `LD_LIBRARY_PATH` when `/usr/lib/x86_64-linux-gnu` exists and `RUST_MIN_STACK=8388608` exported automatically) and `make hooks` once to activate `.githooks` (`core.hooksPath=.githooks`; refuses to overwrite a different path unless `FORCE=1`) for staged-snapshot codesign, external-types, and `rustfmt --edition 2024 --check` on staged `.rs` files only.
On Linux hosts with AMD/Intel VA-API, also use a temporary `GST_REGISTRY` (removed on exit) and `--test-threads=4` for `plugged-in-session --lib` to avoid parallel VCN teardown contention:
```sh
make check
cargo test -p plugged-in-session --test phase6_multispeed_hillclimb -- --test-threads=2
cargo run --release -p plugged-in-bench -- suite
cargo run --release -p plugged-in-bench -- diagnose
```
For live hardware traces, verify with `plugged-in-bench analyze-trace <host.jsonl> <viewer.jsonl> --gate <loopback-120|wan-120|wan-60>`.
Add `--perfetto-out <file.json>` (and optional `--rune-trace <rune.json>`) to diagnose in `ui.perfetto.dev` or query with PerfettoSQL (see the `perfetto-trace` skill).
`scripts/hillclimb-session.py --perfetto` exports `<run_dir>/session.perfetto.json` on every run and auto-exports it on failure, `telemetry_gap`, or flight-recorder dumps. After macOS app bundle installs, run `python3 scripts/check-macos-codesign-contract.py --verify-installed`.
Every hard regression gate (`hot_allocs == 0`, `stuck_keys == 0`, `mouse_drift == (0, 0)`, `roam_rebind_ms < 250ms`, and tightened `diagnose` loss/P99 budgets) must pass with zero warnings.
