# Agent Hints: `plugged-in`

- **Local Rust builds (Ohm):** Use `RUSTFLAGS="" cargo +ohm` on Linux `x86_64` (uses bundled `wild` linker and shared `~/.cache/ohm-build-dir`). Keep stock `cargo` (`1.100.0`) for `--release` benchmarks, installs, and CI.
- **Checks:** `make check` runs `scripts/check.sh --fast` (invariants, external-types guard, codesign contract, clippy, workspace tests, and `phase6_multispeed_hillclimb`). Linux `LD_LIBRARY_PATH` and `RUST_MIN_STACK=8388608` are set automatically by `Makefile`.
- **Codesign & API contracts:** `make codesign` runs `python3 scripts/check-macos-codesign-contract.py` (use `--verify-installed` after macOS installs). `python3 scripts/check-external-types.py` guards public API leaks.
- **120 Hz & multi-speed invariant:** Keep `cargo test -p plugged-in-session --test phase6_multispeed_hillclimb -- --test-threads=2` (`4/4`) green; never hardcode `60 fps` ceilings on negotiated paths.
- **Safety boundaries:** Keep `#![forbid(unsafe_code)]` in `plugged-in-protocol`, `plugged-in-core`, `plugged-in-session`, and `plugged-in-transport`; keep `wgpu`/`winit`/`rune` out of core and session.
- **Clean-room IP:** Apache-2.0 only; never copy or reference GPL/LGPL remote-desktop projects.
- **VA-API contention:** On Linux hosts with AMD/Intel VA-API, use a temp `GST_REGISTRY` and `--test-threads=4` for `plugged-in-session --lib`.
- **Pre-commit hooks:** Run `make hooks` once to activate `.githooks` (`core.hooksPath=.githooks`).
