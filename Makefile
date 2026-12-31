# Plugged-In core workspace.

SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c

.PHONY: check check-full fmt clippy test bench-build codesign hooks lint-planted ast-grep deny

UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)
CARGO ?= cargo
# Release/dist builds always unset Ohm's RUSTFLAGS/CARGO_BUILD_BUILD_DIR overrides so Cargo
# uses stock toolchain and linker settings, even when invoked recursively or from an Ohm shell.
DIST_CARGO_ENV := env -u RUSTUP_TOOLCHAIN -u RUSTFLAGS -u CARGO_BUILD_BUILD_DIR
# Auto-wire Ohm's shared build directory and bundled wild linker on Linux x86_64 ONLY for
# pure local development goals. Stock Rust, empty goals, codesign/hooks, and mixed
# invocations containing any non-dev goal are left untouched.
OHM_DEV_GOALS := check check-full fmt clippy test bench-build
ifeq ($(RUSTUP_TOOLCHAIN),ohm)
ifneq ($(strip $(MAKECMDGOALS)),)
ifeq ($(filter-out $(OHM_DEV_GOALS),$(MAKECMDGOALS)),)
export CARGO_BUILD_BUILD_DIR ?= $(HOME)/.cache/ohm-build-dir
ifeq ($(UNAME_S)-$(UNAME_M),Linux-x86_64)
export RUSTFLAGS :=
endif
endif
endif
endif
ifeq ($(UNAME_S),Linux)
ifneq ($(wildcard /usr/lib/x86_64-linux-gnu),)
export LD_LIBRARY_PATH := $(if $(LD_LIBRARY_PATH),$(if $(filter /usr/lib/x86_64-linux-gnu,$(subst :, ,$(LD_LIBRARY_PATH))),$(LD_LIBRARY_PATH),$(LD_LIBRARY_PATH):/usr/lib/x86_64-linux-gnu),/usr/lib/x86_64-linux-gnu)
endif
export RUST_MIN_STACK ?= 8388608
endif

check:
	CARGO="$(CARGO)" bash scripts/check.sh --fast

check-full:
	CARGO="$(CARGO)" bash scripts/check.sh

fmt:
	$(CARGO) fmt --all -- --check

clippy:
	$(CARGO) clippy --workspace --all-targets --all-features -- -D warnings

test:
	CARGO="$(CARGO)" bash scripts/test-workspace.sh --all-features

bench-build:
	$(DIST_CARGO_ENV) $(CARGO) build --profile fast -p plugged-in-bench --bin plugged-in-bench

codesign:
	python3 scripts/check-macos-codesign-contract.py

# Proof that every clippy.toml disallowed-methods path fires on a planted crate.
lint-planted:
	bash lint/planted/check.sh

# Structural guards: rule self-tests, then a scan with unused suppressions as errors.
ast-grep:
	bash scripts/ast-grep.sh

# License, advisory, ban and source hygiene; stale exceptions and undetected advisories fail.
deny:
	cargo deny check --deny advisory-not-detected --deny unnecessary-skip

hooks:
	@current="$$(git config --get core.hooksPath || true)"; \
	if [ -n "$$current" ] && [ "$$current" != ".githooks" ] && [ "$${FORCE:-0}" != "1" ]; then \
		echo "error: core.hooksPath is already set to '$$current' (re-run with FORCE=1 to override)" >&2; \
		exit 1; \
	fi; \
	git config core.hooksPath .githooks
