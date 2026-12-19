# Plugged-In core workspace.

.PHONY: check fmt clippy test codesign hooks

CARGO ?= cargo
ifeq ($(shell uname -s),Linux)
export LD_LIBRARY_PATH := $(if $(LD_LIBRARY_PATH),$(if $(filter /usr/lib/x86_64-linux-gnu,$(subst :, ,$(LD_LIBRARY_PATH))),$(LD_LIBRARY_PATH),$(LD_LIBRARY_PATH):/usr/lib/x86_64-linux-gnu),/usr/lib/x86_64-linux-gnu)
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
	git config core.hooksPath .githooks
