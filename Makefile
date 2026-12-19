# Plugged-In core workspace.

.PHONY: check fmt clippy test codesign hooks

UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)
CARGO ?= cargo
ifeq ($(RUSTUP_TOOLCHAIN),ohm)
export CARGO_BUILD_BUILD_DIR ?= $(HOME)/.cache/ohm-build-dir
ifeq ($(UNAME_S)-$(UNAME_M),Linux-x86_64)
export RUSTFLAGS :=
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

fmt:
	$(CARGO) fmt --all -- --check

clippy:
	$(CARGO) clippy --workspace --all-targets --all-features -- -D warnings

test:
	CARGO="$(CARGO)" bash scripts/test-workspace.sh --all-features

codesign:
	python3 scripts/check-macos-codesign-contract.py

hooks:
	@current="$$(git config --get core.hooksPath || true)"; \
	if [ -n "$$current" ] && [ "$$current" != ".githooks" ] && [ "$${FORCE:-0}" != "1" ]; then \
		echo "error: core.hooksPath is already set to '$$current' (re-run with FORCE=1 to override)" >&2; \
		exit 1; \
	fi; \
	git config core.hooksPath .githooks
