#!/usr/bin/env bash
set -euo pipefail

# Build `libplugged_in_ffi.so` (aarch64-linux-android, 16 KB ELF page-aligned) and package the
# reusable `dev.pluggedin.surface` Android library into a standard Maven/Gradle-compatible AAR:
#   `target-android/aar/plugged-in-android-surface.aar`
# containing:
#   - AndroidManifest.xml
#   - classes.jar
#   - R.txt
#   - jni/arm64-v8a/libplugged_in_ffi.so

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SURFACE_DIR="$REPO_ROOT/packages/android-surface"

TARGET="aarch64-linux-android"
API_LEVEL="${ANDROID_API_LEVEL:-30}"
PROFILE="${CARGO_PROFILE:-release}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)
      PROFILE="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--profile release|debug|fast]"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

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
  echo "error: Android NDK not found under $ANDROID_SDK_ROOT/ndk" >&2
  exit 1
fi

# Resolve Android SDK platform jar (android-34)
ANDROID_JAR="$ANDROID_SDK_ROOT/platforms/android-34/android.jar"
if [[ ! -f "$ANDROID_JAR" ]]; then
  echo "error: android-34 platform jar not found at $ANDROID_JAR" >&2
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

# Ensure cmake is on PATH if aws-lc-sys needs it
if ! command -v cmake >/dev/null 2>&1 && [[ -d "$ANDROID_SDK_ROOT/cmake" ]]; then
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

# Strictly isolated Cargo target directory
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target-android}"

export ANDROID_NDK_HOME
export CC_aarch64_linux_android="$CLANG"
export CXX_aarch64_linux_android="$CLANGXX"
export AR_aarch64_linux_android="$LLVM_AR"
export RANLIB_aarch64_linux_android="$LLVM_RANLIB"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CLANG"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_AR="$LLVM_AR"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="${CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384"
export CMAKE_TOOLCHAIN_FILE_aarch64_linux_android="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake"
export ANDROID_ABI="arm64-v8a"
export ANDROID_PLATFORM="android-${API_LEVEL}"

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

echo "=== [1/3] Building libplugged_in_ffi.so ($TARGET, API $API_LEVEL, profile=$PROFILE) ==="
echo "  NDK:        $ANDROID_NDK_HOME"
echo "  Target dir: $CARGO_TARGET_DIR"

(
  cd "$REPO_ROOT"
  cargo build \
    -p plugged-in-ffi \
    --target "$TARGET" \
    ${PROFILE_ARGS[@]+"${PROFILE_ARGS[@]}"}
)

SO_PATH="$CARGO_TARGET_DIR/$TARGET/$OUT_SUBDIR/libplugged_in_ffi.so"
if [[ ! -f "$SO_PATH" ]]; then
  echo "error: expected shared library not found at $SO_PATH" >&2
  exit 1
fi

echo "=== Verifying 16 KB (0x4000) ELF LOAD segment alignment ==="
"$LLVM_READELF" -lW "$SO_PATH" | awk '/LOAD/ { printf "  %s\n", $0 }'
if "$LLVM_READELF" -lW "$SO_PATH" | awk '/LOAD/ { if ($NF != "0x4000" && $NF != "0x10000") bad=1 } END { exit bad }'; then
  echo "  OK: all LOAD segments are >= 16 KB page-aligned."
else
  echo "error: ELF LOAD segment alignment check failed for $SO_PATH" >&2
  exit 1
fi

echo "=== [2/3] Compiling dev.pluggedin.surface Java sources -> classes.jar ==="
WORK_DIR="$CARGO_TARGET_DIR/aar-build"
AAR_OUT_DIR="$CARGO_TARGET_DIR/aar"
OUT_AAR="$AAR_OUT_DIR/plugged-in-android-surface.aar"
rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/classes" "$WORK_DIR/stage/jni/arm64-v8a" "$AAR_OUT_DIR"

JAVA_SRCS=()
while IFS= read -r src; do
  JAVA_SRCS+=("$src")
done < <(find "$SURFACE_DIR/src/main/java" -name '*.java' | sort)

if [[ "${#JAVA_SRCS[@]}" -eq 0 ]]; then
  echo "error: no Java sources found under $SURFACE_DIR/src/main/java" >&2
  exit 1
fi

javac \
  -source 11 \
  -target 11 \
  -Xlint:-options \
  -classpath "$ANDROID_JAR" \
  -d "$WORK_DIR/classes" \
  "${JAVA_SRCS[@]}"

jar cf "$WORK_DIR/stage/classes.jar" -C "$WORK_DIR/classes" .

echo "=== [3/3] Packaging $OUT_AAR ==="
cp "$SURFACE_DIR/src/main/AndroidManifest.xml" "$WORK_DIR/stage/AndroidManifest.xml"
: > "$WORK_DIR/stage/R.txt"
cp "$SO_PATH" "$WORK_DIR/stage/jni/arm64-v8a/libplugged_in_ffi.so"

rm -f "$OUT_AAR"
(
  cd "$WORK_DIR/stage"
  zip -q -r "$OUT_AAR" AndroidManifest.xml classes.jar R.txt jni/arm64-v8a/libplugged_in_ffi.so
)

echo ""
echo "=== Built plugged-in-android-surface AAR ==="
ls -lh "$OUT_AAR"
unzip -l "$OUT_AAR"
