#!/usr/bin/env bash
set -euo pipefail

# Build `libplugged_in_ffi.so` (aarch64-linux-android, 16 KB ELF page-aligned) and package the
# thin Android probe APK (`dev.pluggedin.probe`, extractNativeLibs="false", zipalign -P 16)
# completely offline using the installed Android SDK build-tools (`aapt2`, `javac`, `d8`,
# `zipalign`, `apksigner`). Optionally installs onto a connected ADB device with `--install`.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PROBE_DIR="$REPO_ROOT/android-probe"

TARGET="aarch64-linux-android"
API_LEVEL="${ANDROID_API_LEVEL:-30}"
PROFILE="${CARGO_PROFILE:-release}"
INSTALL=0
ADB_SERIAL="${ANDROID_SERIAL:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install)
      INSTALL=1
      shift
      ;;
    --profile)
      PROFILE="$2"
      shift 2
      ;;
    --serial)
      ADB_SERIAL="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--install] [--profile release|debug|fast] [--serial <adb-serial>]"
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

# Resolve build-tools (>= 35.0.0 supports `zipalign -P 16` for 16 KB page alignment)
BUILD_TOOLS_DIR=""
for candidate in "35.0.0" "36.0.0" "36.1.0" "37.0.0" "34.0.0"; do
  if [[ -x "$ANDROID_SDK_ROOT/build-tools/$candidate/aapt2" && -x "$ANDROID_SDK_ROOT/build-tools/$candidate/zipalign" ]]; then
    BUILD_TOOLS_DIR="$ANDROID_SDK_ROOT/build-tools/$candidate"
    break
  fi
done
if [[ -z "$BUILD_TOOLS_DIR" ]]; then
  echo "error: Android SDK build-tools not found under $ANDROID_SDK_ROOT/build-tools" >&2
  exit 1
fi

AAPT2="$BUILD_TOOLS_DIR/aapt2"
D8="$BUILD_TOOLS_DIR/d8"
ZIPALIGN="$BUILD_TOOLS_DIR/zipalign"
APKSIGNER="$BUILD_TOOLS_DIR/apksigner"
ADB="$ANDROID_SDK_ROOT/platform-tools/adb"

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

echo "=== [1/4] Building libplugged_in_ffi.so ($TARGET, API $API_LEVEL, profile=$PROFILE) ==="
echo "  NDK:         $ANDROID_NDK_HOME"
echo "  Build-Tools: $BUILD_TOOLS_DIR"
echo "  Target dir:  $CARGO_TARGET_DIR"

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

echo "=== [2/4] Compiling Android Probe Java sources + DEX ==="
WORK_DIR="$CARGO_TARGET_DIR/apk-build"
APK_OUT_DIR="$CARGO_TARGET_DIR/apk"
OUT_APK="$APK_OUT_DIR/plugged-in-probe-debug.apk"
rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/classes" "$WORK_DIR/dex" "$WORK_DIR/stage/lib/arm64-v8a" "$APK_OUT_DIR"

JAVA_SRCS=()
while IFS= read -r src; do
  JAVA_SRCS+=("$src")
done < <(find "$PROBE_DIR/src" -name '*.java' | sort)

javac \
  -source 11 \
  -target 11 \
  -Xlint:-options \
  -classpath "$ANDROID_JAR" \
  -d "$WORK_DIR/classes" \
  "${JAVA_SRCS[@]}"

CLASS_FILES=()
while IFS= read -r cls; do
  CLASS_FILES+=("$cls")
done < <(find "$WORK_DIR/classes" -name '*.class' | sort)

"$D8" \
  --min-api 30 \
  --lib "$ANDROID_JAR" \
  --output "$WORK_DIR/dex" \
  "${CLASS_FILES[@]}"

echo "=== [3/4] Packaging & 16 KB-aligning APK (extractNativeLibs=false) ==="
"$AAPT2" link \
  -I "$ANDROID_JAR" \
  --manifest "$PROBE_DIR/AndroidManifest.xml" \
  --min-sdk-version 30 \
  --target-sdk-version 34 \
  -o "$WORK_DIR/unsigned-unaligned.apk"

cp "$WORK_DIR/dex/classes.dex" "$WORK_DIR/stage/classes.dex"
cp "$SO_PATH" "$WORK_DIR/stage/lib/arm64-v8a/libplugged_in_ffi.so"

# Add classes.dex (deflated) and libplugged_in_ffi.so (STORED uncompressed, required for extractNativeLibs=false)
(
  cd "$WORK_DIR/stage"
  zip -q -u "$WORK_DIR/unsigned-unaligned.apk" classes.dex
  zip -q -0 -u "$WORK_DIR/unsigned-unaligned.apk" lib/arm64-v8a/libplugged_in_ffi.so
)

"$ZIPALIGN" -P 16 -f 4 "$WORK_DIR/unsigned-unaligned.apk" "$WORK_DIR/unsigned-aligned.apk"
"$ZIPALIGN" -c -P 16 4 "$WORK_DIR/unsigned-aligned.apk"

echo "=== [4/4] Signing APK with local debug keystore ==="
KEYSTORE="$CARGO_TARGET_DIR/debug.keystore"
if [[ ! -f "$KEYSTORE" ]]; then
  keytool -genkeypair \
    -keystore "$KEYSTORE" \
    -storepass android \
    -keypass android \
    -alias androiddebugkey \
    -keyalg RSA \
    -keysize 2048 \
    -validity 10000 \
    -dname "CN=PluggedIn Probe Debug,O=PluggedIn,C=US" \
    >/dev/null 2>&1
fi

"$APKSIGNER" sign \
  --ks "$KEYSTORE" \
  --ks-key-alias androiddebugkey \
  --ks-pass pass:android \
  --key-pass pass:android \
  --out "$OUT_APK" \
  "$WORK_DIR/unsigned-aligned.apk"

"$APKSIGNER" verify "$OUT_APK"

echo ""
echo "=== Built Signed Android Probe APK ==="
ls -lh "$OUT_APK"
ls -lh "$SO_PATH"

if [[ "$INSTALL" -eq 1 ]]; then
  echo ""
  echo "=== Installing APK via ADB ==="
  ADB_ARGS=()
  if [[ -n "$ADB_SERIAL" ]]; then
    ADB_ARGS=(-s "$ADB_SERIAL")
  fi
  "$ADB" "${ADB_ARGS[@]}" install -r -t "$OUT_APK"
fi
