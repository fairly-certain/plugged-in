#!/usr/bin/env bash
set -euo pipefail

# Build `plugged-in-android-surface.aar` (via `scripts/build-android-aar.sh`) and package the
# thin Android probe consumer APK (`dev.pluggedin.probe`, extractNativeLibs="false", zipalign -P 16)
# completely offline using the installed Android SDK build-tools (`aapt2`, `javac`, `d8`,
# `zipalign`, `apksigner`). Optionally installs onto a connected ADB device with `--install`.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PROBE_DIR="$REPO_ROOT/android-probe"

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

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target-android}"

# versionName is the workspace release; versionCode must be a strictly numeric, monotonic build
# integer (CI sets BUILD_NUMBER, local builds fall back to the commit count).
VERSION_NAME="0.2.0"
BUILD_NUMBER="${BUILD_NUMBER:-$(git -C "$REPO_ROOT" rev-list --count HEAD 2>/dev/null || echo 2)}"
if ! [[ "$BUILD_NUMBER" =~ ^[0-9]+$ ]] || [[ "$BUILD_NUMBER" -lt 1 ]]; then
  echo "error: BUILD_NUMBER '$BUILD_NUMBER' must be a positive integer for versionCode" >&2
  exit 1
fi

echo "=== [1/4] Building plugged-in-android-surface.aar (profile=$PROFILE) ==="
bash "$SCRIPT_DIR/build-android-aar.sh" --profile "$PROFILE"

AAR_PATH="$CARGO_TARGET_DIR/aar/plugged-in-android-surface.aar"
if [[ ! -f "$AAR_PATH" ]]; then
  echo "error: expected AAR not found at $AAR_PATH" >&2
  exit 1
fi

echo "=== [2/4] Compiling thin android-probe consumer against plugged-in-android-surface.aar ==="
WORK_DIR="$CARGO_TARGET_DIR/apk-build"
APK_OUT_DIR="$CARGO_TARGET_DIR/apk"
OUT_APK="$APK_OUT_DIR/plugged-in-probe-debug.apk"
rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/aar-unpacked" "$WORK_DIR/classes" "$WORK_DIR/dex" "$WORK_DIR/stage/lib/arm64-v8a" "$APK_OUT_DIR"

unzip -q "$AAR_PATH" -d "$WORK_DIR/aar-unpacked"
AAR_CLASSES_JAR="$WORK_DIR/aar-unpacked/classes.jar"
AAR_SO_PATH="$WORK_DIR/aar-unpacked/jni/arm64-v8a/libplugged_in_ffi.so"

if [[ ! -f "$AAR_CLASSES_JAR" || ! -f "$AAR_SO_PATH" ]]; then
  echo "error: unpacked AAR missing classes.jar or jni/arm64-v8a/libplugged_in_ffi.so" >&2
  exit 1
fi

JAVA_SRCS=()
while IFS= read -r src; do
  JAVA_SRCS+=("$src")
done < <(find "$PROBE_DIR/src" -name '*.java' | sort)

javac \
  -source 11 \
  -target 11 \
  -Xlint:-options \
  -classpath "$ANDROID_JAR:$AAR_CLASSES_JAR" \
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
  "${CLASS_FILES[@]}" \
  "$AAR_CLASSES_JAR"

echo "=== [3/4] Packaging & 16 KB-aligning APK (extractNativeLibs=false) ==="
"$AAPT2" link \
  -I "$ANDROID_JAR" \
  --manifest "$PROBE_DIR/AndroidManifest.xml" \
  --min-sdk-version 30 \
  --target-sdk-version 34 \
  --version-code "$BUILD_NUMBER" \
  --version-name "$VERSION_NAME" \
  --replace-version \
  -o "$WORK_DIR/unsigned-unaligned.apk"

cp "$WORK_DIR/dex/classes.dex" "$WORK_DIR/stage/classes.dex"
cp "$AAR_SO_PATH" "$WORK_DIR/stage/lib/arm64-v8a/libplugged_in_ffi.so"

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

BADGING="$("$BUILD_TOOLS_DIR/aapt2" dump badging "$OUT_APK" | head -1)"
echo "$BADGING"
if ! grep -q "versionCode='$BUILD_NUMBER' versionName='$VERSION_NAME'" <<<"$BADGING"; then
  echo "error: APK versioning check failed (want versionCode=$BUILD_NUMBER versionName=$VERSION_NAME)" >&2
  exit 1
fi

echo ""
echo "=== Built Signed Android Probe APK ==="
ls -lh "$OUT_APK"
ls -lh "$AAR_PATH"

if [[ "$INSTALL" -eq 1 ]]; then
  echo ""
  echo "=== Installing APK via ADB ==="
  ADB_ARGS=()
  if [[ -n "$ADB_SERIAL" ]]; then
    ADB_ARGS=(-s "$ADB_SERIAL")
  fi
  "$ADB" "${ADB_ARGS[@]}" install -r -t "$OUT_APK"
fi
