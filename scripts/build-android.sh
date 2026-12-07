#!/usr/bin/env bash
set -euo pipefail

# Cross-compile `plugged-in-bench` (headless, no wgpu/png) for `aarch64-linux-android`
# with 16 KB ELF page-size alignment (Android 15+ compliant) into an isolated target dir.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

TARGET="aarch64-linux-android"
API_LEVEL="${ANDROID_API_LEVEL:-34}"
PROFILE="${CARGO_PROFILE:-release}"
PACKAGE="${CARGO_PACKAGE:-plugged-in-bench}"

# Resolve Android SDK
ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Library/Android/sdk}}"
if [[ ! -d "$ANDROID_SDK_ROOT" ]]; then
  echo "error: Android SDK not found at $ANDROID_SDK_ROOT (set ANDROID_SDK_ROOT)" >&2
  exit 1
fi

# Resolve Android NDK (prefer 27.1 LTS or 29.0 for 16 KB page-size alignment)
if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  for candidate in "27.1.12297006" "29.0.14206865" "27.0.12077973"; do
    if [[ -d "$ANDROID_SDK_ROOT/ndk/$candidate" ]]; then
      ANDROID_NDK_HOME="$ANDROID_SDK_ROOT/ndk/$candidate"
      break
    fi
  done
  if [[ -z "${ANDROID_NDK_HOME:-}" && -d "$ANDROID_SDK_ROOT/ndk" ]]; then
    latest="$(ls -1 "$ANDROID_SDK_ROOT/ndk" | sort -V | tail -n 1 || true)"
    if [[ -n "$latest" ]]; then
      ANDROID_NDK_HOME="$ANDROID_SDK_ROOT/ndk/$latest"
    fi
  fi
fi

if [[ -z "${ANDROID_NDK_HOME:-}" || ! -d "$ANDROID_NDK_HOME" ]]; then
  echo "error: Android NDK not found under $ANDROID_SDK_ROOT/ndk (set ANDROID_NDK_HOME)" >&2
  exit 1
fi

case "$(uname -s)" in
  Darwin) HOST_TAG="darwin-x86_64" ;;
  Linux)  HOST_TAG="linux-x86_64" ;;
  *)      echo "error: unsupported host OS $(uname -s)" >&2; exit 1 ;;
esac

TOOLCHAIN_BIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$HOST_TAG/bin"
CLANG="$TOOLCHAIN_BIN/${TARGET}${API_LEVEL}-clang"
CLANGXX="$TOOLCHAIN_BIN/${TARGET}${API_LEVEL}-clang++"
LLVM_AR="$TOOLCHAIN_BIN/llvm-ar"
LLVM_RANLIB="$TOOLCHAIN_BIN/llvm-ranlib"
LLVM_READELF="$TOOLCHAIN_BIN/llvm-readelf"

if [[ ! -x "$CLANG" ]]; then
  echo "error: NDK clang wrapper not found: $CLANG" >&2
  exit 1
fi

# Ensure cmake/ninja are available if any C/C++ dep (e.g. aws-lc-sys) needs them
if ! command -v cmake >/dev/null 2>&1 && [[ -d "$ANDROID_SDK_ROOT/cmake" ]]; then
  # Prefer 3.22.1 (broadly compatible with CMakeLists policies) before newer major versions
  if [[ -x "$ANDROID_SDK_ROOT/cmake/3.22.1/bin/cmake" ]]; then
    export PATH="$ANDROID_SDK_ROOT/cmake/3.22.1/bin:$PATH"
  else
    cmake_dir="$(ls -1 "$ANDROID_SDK_ROOT/cmake" | sort -V | tail -n 1 || true)"
    if [[ -n "$cmake_dir" && -x "$ANDROID_SDK_ROOT/cmake/$cmake_dir/bin/cmake" ]]; then
      export PATH="$ANDROID_SDK_ROOT/cmake/$cmake_dir/bin:$PATH"
    fi
  fi
fi

# Ensure Rust target is installed
if ! rustup target list --installed | grep -qx "$TARGET"; then
  echo "Installing Rust target $TARGET..."
  rustup target add "$TARGET"
fi

# Isolated Cargo target dir so Android builds never contend with host builds
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target-android}"

# Cross-compilation toolchain env vars (target-scoped so host build scripts stay untouched)
export ANDROID_NDK_HOME
export CC_aarch64_linux_android="$CLANG"
export CXX_aarch64_linux_android="$CLANGXX"
export AR_aarch64_linux_android="$LLVM_AR"
export RANLIB_aarch64_linux_android="$LLVM_RANLIB"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CLANG"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_AR="$LLVM_AR"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="${CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384"

# Make NDK cmake toolchain available if aws-lc-sys invokes cmake
export CMAKE_TOOLCHAIN_FILE_aarch64_linux_android="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake"
export ANDROID_ABI="arm64-v8a"
export ANDROID_PLATFORM="android-${API_LEVEL}"

echo "=== Building $PACKAGE for $TARGET (API $API_LEVEL, profile=$PROFILE) ==="
echo "  NDK:        $ANDROID_NDK_HOME"
echo "  Linker:     $CLANG"
echo "  Target dir: $CARGO_TARGET_DIR"

PROFILE_ARGS=()
OUT_SUBDIR="$PROFILE"
if [[ "$PROFILE" == "release" ]]; then
  PROFILE_ARGS=(--release)
elif [[ "$PROFILE" == "dev" || "$PROFILE" == "debug" ]]; then
  PROFILE_ARGS=()
  OUT_SUBDIR="debug"
else
  PROFILE_ARGS=(--profile "$PROFILE")
fi

(
  cd "$REPO_ROOT"
  cargo build \
    -p "$PACKAGE" \
    --no-default-features \
    --target "$TARGET" \
    ${PROFILE_ARGS[@]+"${PROFILE_ARGS[@]}"} \
    "$@"
)

OUT_BIN="$CARGO_TARGET_DIR/$TARGET/$OUT_SUBDIR/$PACKAGE"
if [[ ! -f "$OUT_BIN" ]]; then
  echo "error: expected binary not found at $OUT_BIN" >&2
  exit 1
fi

echo ""
echo "=== Built Android Binary ==="
ls -lh "$OUT_BIN"
file "$OUT_BIN"
if [[ -x "$LLVM_READELF" ]]; then
  echo "  ELF LOAD segment alignments:"
  "$LLVM_READELF" -lW "$OUT_BIN" | awk '/LOAD/ { printf "    %s\n", $0 }'
fi
