# Agent Guidelines for `plugged-in`

## Clean-Room IP Hygiene (Non-Negotiable)
- This repository is licensed under **`Apache-2.0`** (see `LICENSE`).
- **NEVER** copy, translate, or reference source code, struct names, wire opcodes, or lookup tables from GPL/LGPL projects (Deskflow, Synergy, Input Leap, Lan Mouse).
- Derive OS integrations solely from official SDK documentation (Apple Quartz/ScreenCaptureKit/VideoToolbox, Wayland `libei`/`xdg-desktop-portal`, USB HID Usage Tables 1.4, IETF QUIC RFC 9000/9221).
- All dependencies must pass `deny.toml` (permissive licenses only; zero GPL/LGPL/AGPL).

## Architecture & Performance Invariants
Before modifying transport, protocol, or media code, read [the measured invariants](https://github.com/fairly-certain/fairly-certain-internal/blob/main/products/plugged-in/docs/LESSONS_AND_INVARIANTS.md). Key non-negotiables:
- `plugged-in-protocol` and `plugged-in-core` public APIs stay `#![forbid(unsafe_code)]`; isolate all `unsafe` in `plugged-in-platform`, `plugged-in-media`, `plugged-in-ffi`, and `plugged-in-uniffi`.
- Never add `wgpu`, `winit`, or `rune` dependencies to `plugged-in-core` (keeps embedding into `somewhere-desktop` conflict-free).
- Keep Input and Media on **separate QUIC connections** (`SessionRole::Input` vs `SessionRole::Media` with 48 KB send buffer).
- Zero heap allocations on the input hot path (`rtrb` SPSC rings, 32B `InputEvent`, `SeqWindow`, `PressedKeys`).

## Required Verification Before Committing
```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run --release -p plugged-in-bench -- suite
cargo run --release -p plugged-in-bench -- diagnose
```
Every hard regression gate (`hot_allocs == 0`, `stuck_keys == 0`, `mouse_drift == (0, 0)`, `roam_rebind_ms < 250ms`, and tightened `diagnose` loss/P99 budgets) must pass with zero warnings.
