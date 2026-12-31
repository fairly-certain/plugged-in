# Agent Guidelines for `plugged-in`

Suite routing, git staging, remote builds (`sw`), and Ohm policy live in `../AGENTS.md`; read
it first. This repo is a symlink to `~/plugged-in`. Measured invariants:
`fairly-certain-internal/products/plugged-in/docs/LESSONS_AND_INVARIANTS.md`.

## Clean-room IP hygiene (non-negotiable)
- Licensed **Apache-2.0** (`LICENSE`). Zero GPL/LGPL/AGPL, enforced by `deny.toml`.
- **Never** copy, translate, or reference source, struct names, wire opcodes, or tables from
  Deskflow, Synergy, Input Leap, or Lan Mouse.
- Derive OS integrations only from official SDK docs (Apple Quartz/ScreenCaptureKit/
  VideoToolbox, Wayland `libei`/`xdg-desktop-portal`, USB HID Usage Tables 1.4, RFC 9000/9221).

## Architecture invariants
- `plugged-in-protocol` and `plugged-in-core` stay `#![forbid(unsafe_code)]`; all `unsafe` is
  isolated in `plugged-in-platform`, `plugged-in-media`, `plugged-in-ffi`. Mobile network
  transitions (`MobileNetworkBridge`) live in `plugged-in-protocol`.
- Never add `wgpu`, `winit`, or `rune` to `plugged-in-core` or `plugged-in-session` (keeps
  embedding into `somewhere-desktop` conflict-free). Both are checked in `scripts/check.sh`.
- Input and Media ride **separate QUIC connections** (`SessionRole::Input` vs `Media`).
- Zero heap allocations on the input hot path (`rtrb` SPSC rings, 32B `InputEvent`,
  `SeqWindow`, `PressedKeys`).

## Multi-speed media & 120 Hz hill-climb (cycles 1–11)
- All 6 network tiers stay green together: every ABR/FEC/reassembler/TX-pacing change must keep
  `cargo test -p plugged-in-session --test phase6_multispeed_hillclimb -- --test-threads=2`
  at 6/6 (Gigabit LAN 120 Hz zero-FEC, Fast WAN 55 ms burst-FEC with `burst <= fec`,
  Constrained 4G 20 ms jitter 60 fps, Near-3G `< 1.2 Mbps` emitted wire+FEC budget with
  `<= 5 s` recovery, plus the remaining cases).
- `FrameReassembler` must protect in-flight keyframes from eviction by dependent P-frames
  (including while `needs_keyframe`), allow FEC-aware reorder grace up to `fec_slices.max(2)`,
  and keep monotonic `evicted_through` accounting so late slices never inflate VACK loss.
- Keep `MAX_DECODE_QUEUE_FRAMES >= REASSEMBLER_MAX_IN_FLIGHT_FRAMES` (10 at 120 Hz), asserted at
  compile time in `pinned/viewer.rs`.
- Platform encoder defaults: Linux physical PipeWire monitors on `max-framerate=0/1` DMA-BUF
  (explicit `{fps}/1` for `PipeWireVirtual`); macOS `VT_DATA_RATE_LIMIT_DEFAULT_MULTIPLIER`
  in `(1.0, 1.5]`. Never reintroduce a hardcoded 60 fps ceiling on a negotiated path.

## Canonical owners
| Concern | Owner |
|---|---|
| FEC/reorder predicates (`uses_deferred_parity`, `DEFAULT_REORDER_GRACE_US`) | `plugged-in-media::wire` |
| Reassembler construction (`new_viewer_reassembler`) | `plugged-in-session::viewer` |
| CoreFoundation ownership (`CfOwned`, `CgDisplayMode`, `CfMachPort`) | `plugged-in-platform::macos::ffi` |
| Clipboard test doubles | `plugged-in-core::clipboard::test_support` |
| Boundary bans (rand/fsync/yield/subprocess) | `clippy.toml` + `lint/planted/check.sh` |

Never duplicate a threshold or hardcode a numeric grace value in `plugged-in-session`.

## Checks
```sh
RUSTUP_TOOLCHAIN=ohm make check     # scripts/check.sh --fast; also make fmt/clippy/test
make lint-planted                   # clippy.toml paths still fire
make ast-grep                       # lint/ast-grep rules + unused suppressions
make deny                           # licenses, advisories, bans, sources
make hooks                          # once: core.hooksPath=.githooks
cargo test -p plugged-in-session --test phase6_multispeed_hillclimb -- --test-threads=2
cargo run --release -p plugged-in-bench -- suite      # and `diagnose`
```
- `scripts/hillclimb-session.py --perfetto` exports `<run_dir>/session.perfetto.json` on every
  run and on failure/`telemetry_gap`/flight-recorder dumps; query in `ui.perfetto.dev`.
- `plugged-in-bench analyze-trace <host.jsonl> <viewer.jsonl> --gate <loopback-120|wan-120|wan-60>`
  for live hardware traces; add `--perfetto-out <file.json>`.
- Linux hosts with AMD/Intel VA-API: use a temporary `GST_REGISTRY` (removed on exit) and
  `--test-threads=4` for `plugged-in-session --lib` to avoid parallel VCN teardown contention.
- After macOS app bundle installs: `python3 scripts/check-macos-codesign-contract.py --verify-installed`.

## Non-mechanical traps
- Every hard regression gate (`hot_allocs == 0`, `stuck_keys == 0`, `mouse_drift == (0, 0)`,
  `roam_rebind_ms < 250 ms`, tightened `diagnose` loss/P99 budgets) must pass with zero warnings.
- `plugged-in-agent.socket` binds to `graphical-session.target` and the service must never set
  `ConditionEnvironment=`; the pair otherwise hits systemd's trigger limit and unlinks
  `seat.sock` on GNOME logout/re-login (guarded in `scripts/check.sh`).
- `ReleaseAll` never uses `seq = 0`; epoch fencing is mandatory.
- Production viewers build `FrameReassembler` only via `new_viewer_reassembler()`.
