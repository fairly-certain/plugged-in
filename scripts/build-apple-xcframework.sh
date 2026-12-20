#!/usr/bin/env bash
set -euo pipefail

# Build `libplugged_in_ffi.a` (`--release`) for Apple iOS targets and package it with
# `plugged_in_ffi.h` + `module.modulemap` into `packages/apple-surface/PluggedInFFI.xcframework`.
#
# Always builds `aarch64-apple-ios`. If `aarch64-apple-ios-sim` is installed in rustup
# (or `--with-sim` is passed), also builds and bundles the iOS Simulator slice.
#
# Environment overrides:
#   CARGO_TARGET_DIR             Rust target dir (default: <repo>/target-ios).
#   IPHONEOS_DEPLOYMENT_TARGET   Minimum iOS deployment target (default: 16.0).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PACKAGE_DIR="${REPO_ROOT}/packages/apple-surface"
HEADERS_DIR="${PACKAGE_DIR}/include"
OUT_XCFRAMEWORK="${PACKAGE_DIR}/PluggedInFFI.xcframework"

CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target-ios}"
export CARGO_TARGET_DIR
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-16.0}"

FORCE_SIM=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-sim)
      FORCE_SIM=1
      shift
      ;;
    -h|--help)
      sed -n '4,14p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [[ ! -f "${HEADERS_DIR}/plugged_in_ffi.h" || ! -f "${HEADERS_DIR}/module.modulemap" ]]; then
  echo "ERROR: Missing C header or module.modulemap in ${HEADERS_DIR}" >&2
  exit 1
fi

echo "==> [1/3] Checking Rust Apple targets..."
if ! rustup target list --installed | grep -qx "aarch64-apple-ios"; then
  rustup target add aarch64-apple-ios
fi

BUILD_SIM=0
if [[ "${FORCE_SIM}" -eq 1 ]]; then
  if ! rustup target list --installed | grep -qx "aarch64-apple-ios-sim"; then
    rustup target add aarch64-apple-ios-sim
  fi
  BUILD_SIM=1
elif rustup target list --installed | grep -qx "aarch64-apple-ios-sim"; then
  BUILD_SIM=1
fi

echo "==> [2/3] Building libplugged_in_ffi.a (aarch64-apple-ios, release)..."
env -u RUSTUP_TOOLCHAIN -u RUSTFLAGS -u CARGO_BUILD_BUILD_DIR \
  cargo build \
  --manifest-path "${REPO_ROOT}/Cargo.toml" \
  --release \
  --target aarch64-apple-ios \
  -p plugged-in-ffi

IOS_LIB="${CARGO_TARGET_DIR}/aarch64-apple-ios/release/libplugged_in_ffi.a"
if [[ ! -f "${IOS_LIB}" ]]; then
  echo "ERROR: Expected static library not found at ${IOS_LIB}" >&2
  exit 1
fi
lipo -info "${IOS_LIB}"

XCFRAMEWORK_ARGS=(
  -library "${IOS_LIB}"
  -headers "${HEADERS_DIR}"
)

if [[ "${BUILD_SIM}" -eq 1 ]]; then
  echo "==> [2b/3] Building libplugged_in_ffi.a (aarch64-apple-ios-sim, release)..."
  env -u RUSTUP_TOOLCHAIN -u RUSTFLAGS -u CARGO_BUILD_BUILD_DIR \
    cargo build \
    --manifest-path "${REPO_ROOT}/Cargo.toml" \
    --release \
    --target aarch64-apple-ios-sim \
    -p plugged-in-ffi

  SIM_LIB="${CARGO_TARGET_DIR}/aarch64-apple-ios-sim/release/libplugged_in_ffi.a"
  if [[ ! -f "${SIM_LIB}" ]]; then
    echo "ERROR: Expected simulator static library not found at ${SIM_LIB}" >&2
    exit 1
  fi
  lipo -info "${SIM_LIB}"
  XCFRAMEWORK_ARGS+=(
    -library "${SIM_LIB}"
    -headers "${HEADERS_DIR}"
  )
else
  echo "    (aarch64-apple-ios-sim not installed; packaging ios-arm64 slice — pass --with-sim to include simulator)"
fi

echo "==> [3/3] Packaging ${OUT_XCFRAMEWORK}..."
rm -rf "${OUT_XCFRAMEWORK}"
xcodebuild -create-xcframework \
  "${XCFRAMEWORK_ARGS[@]}" \
  -output "${OUT_XCFRAMEWORK}"

echo "    Built ${OUT_XCFRAMEWORK} ($(du -sh "${OUT_XCFRAMEWORK}" | awk '{print $1}'))"
