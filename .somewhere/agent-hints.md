# Agent Hints: `plugged-in`

- **Ohm builds:** Use `RUSTUP_TOOLCHAIN=ohm make check` (`Makefile` exports `CARGO_BUILD_BUILD_DIR=~/.cache/ohm-build-dir` and `RUSTFLAGS=` on Linux `x86_64` for `wild`) or `RUSTFLAGS="" cargo +ohm <cmd>`. Keep stock `cargo` (`1.100.0`) for `--release` benches, installs, and CI.
- **Shared tree:** Run `git status -sb` first; stage explicit paths only. Never use `git add -A` or `git stash`.
- **Checks:** `make check` runs `scripts/check.sh --fast` (invariants, external-types, codesign, clippy, tests, `phase6_multispeed_hillclimb` with a per-run temp log). `Makefile` sets Linux `LD_LIBRARY_PATH` (if `/usr/lib/x86_64-linux-gnu` exists) and `RUST_MIN_STACK=8388608`.
- **Contracts:** `make codesign` (`--verify-installed` after macOS installs); `scripts/check-external-types.py` guards public API leaks.
- **120 Hz invariant:** Keep `phase6_multispeed_hillclimb -- --test-threads=2` (`4/4`) green; never hardcode `60 fps` ceilings.
- **Safety & IP:** Keep `#![forbid(unsafe_code)]` in protocol/core/session/transport/transport-iroh/uniffi; keep `wgpu`/`winit`/`rune` out of core+session. Apache-2.0 clean-room only.
- **VA-API:** On Linux AMD/Intel hosts, use a temp `GST_REGISTRY` and `--test-threads=4` for `plugged-in-session --lib`.
- **Hooks:** `make hooks` sets `.githooks` (staged snapshot + staged `.rs` rustfmt only; `FORCE=1` to override another `core.hooksPath`).
