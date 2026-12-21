#!/usr/bin/env bash
# Build, test, and sign PluggedInAudio.driver (macOS CoreAudio AudioServerPlugIn HAL
# virtual microphone). Never installs into /Library/Audio/Plug-Ins/HAL unless --install
# is explicitly passed.
#
# Usage:
#   scripts/build-macos-audio-hal.sh [--out <path>] [--install]

set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "build-macos-audio-hal.sh only runs on macOS." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
DRIVER_SRC_DIR="$REPO_DIR/drivers/macos-audio-hal"

OUT_BUNDLE="${OUT_BUNDLE:-$REPO_DIR/target/macos-audio-hal/PluggedInAudio.driver}"
DO_INSTALL=0
BUNDLE_ID="dev.fairlycertain.plugged-in-audio-driver"
CODESIGN_IDENTITY="${CODESIGN_IDENTITY:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      if [[ $# -lt 2 ]]; then
        echo "Error: --out requires a path argument." >&2
        exit 2
      fi
      OUT_BUNDLE="$2"
      shift 2
      ;;
    --install) DO_INSTALL=1; shift ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

verify_existing_bundle_id() {
  local target="$1"
  local label="$2"
  if [[ ! -e "$target" && ! -L "$target" ]]; then
    return 0
  fi
  if [[ -L "$target" || ! -d "$target" ]]; then
    echo "Error: refusing to overwrite ${label} (not a bundle directory): $target" >&2
    exit 2
  fi
  local contents_dir="$target/Contents"
  local plist="$contents_dir/Info.plist"
  local existing_id=""
  if [[ -d "$contents_dir" && ! -L "$contents_dir" && -f "$plist" && ! -L "$plist" ]]; then
    if command -v python3 >/dev/null 2>&1; then
      existing_id="$(python3 -c 'import plistlib, sys
with open(sys.argv[1], "rb") as f:
    val = plistlib.load(f).get("CFBundleIdentifier", "")
if isinstance(val, str):
    sys.stdout.write(val)
' "$plist" 2>/dev/null || true)"
    elif [[ -x /usr/libexec/PlistBuddy ]]; then
      existing_id="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$plist" 2>/dev/null || true)"
    fi
  fi
  if [[ "$existing_id" != "$BUNDLE_ID" ]]; then
    echo "Error: refusing to overwrite existing ${label} whose CFBundleIdentifier ('$existing_id') != '$BUNDLE_ID': $target" >&2
    exit 2
  fi
}

validate_out_bundle() {
  local raw="$1"
  if [[ -z "$raw" ]]; then
    echo "Error: --out path must not be empty." >&2
    exit 2
  fi
  if [[ "$raw" == "/" || "$raw" == "$HOME" || "$raw" == "$HOME/" ]]; then
    echo "Error: refusing unsafe --out path: $raw" >&2
    exit 2
  fi
  local normalized="${raw%/}"
  if [[ -z "$normalized" ]]; then
    echo "Error: refusing unsafe --out path: $raw" >&2
    exit 2
  fi
  if [[ "$normalized" == ".." || "$normalized" == ../* || "$normalized" == */.. || "$normalized" == */../* ]]; then
    echo "Error: --out path must not contain '..' components: $raw" >&2
    exit 2
  fi
  if [[ -L "$normalized" ]]; then
    echo "Error: --out must not be a symlink: $raw" >&2
    exit 2
  fi
  local base
  base="$(basename "$normalized")"
  if [[ "$base" != "PluggedInAudio.driver" ]]; then
    echo "Error: --out basename must be PluggedInAudio.driver (got '$base'): $raw" >&2
    exit 2
  fi
  local parent probe tail=""
  parent="$(dirname "$normalized")"
  probe="$parent"
  while [[ ! -d "$probe" && "$probe" != "/" && "$probe" != "." ]]; do
    tail="/$(basename "$probe")${tail}"
    probe="$(dirname "$probe")"
  done
  local resolved_parent resolved_target
  if [[ -d "$probe" ]]; then
    resolved_parent="$(cd "$probe" && pwd -P)${tail}"
  else
    resolved_parent="$parent"
  fi
  resolved_target="${resolved_parent%/}/${base}"
  local hal_dir="/Library/Audio/Plug-Ins/HAL"
  local resolved_hal="$hal_dir"
  if [[ -d "$hal_dir" ]]; then
    resolved_hal="$(cd "$hal_dir" && pwd -P)"
  fi
  if [[ "$resolved_target" == "$hal_dir" || "$resolved_target" == "$hal_dir/"* || "$resolved_target" == "$resolved_hal" || "$resolved_target" == "$resolved_hal/"* ]]; then
    echo "Error: --out must not point inside $hal_dir (use --install explicitly): $raw" >&2
    exit 2
  fi
  verify_existing_bundle_id "$normalized" "--out"
  OUT_BUNDLE="$normalized"
}

validate_out_bundle "$OUT_BUNDLE"

detect_codesign_identity() {
  local identities pattern found
  identities="$(security find-identity -v -p codesigning 2>/dev/null || true)"
  for pattern in "Fairly Certain Dev" "Apple Development:" "Developer ID Application:"; do
    found="$(printf '%s\n' "$identities" | sed -n "s/.*\"\\([^\"]*${pattern}[^\"]*\\)\".*/\\1/p" | head -n 1)"
    if [[ -n "$found" ]]; then
      printf '%s\n' "$found"
      return 0
    fi
  done
  printf '%s\n' "-"
}

if [[ -z "$CODESIGN_IDENTITY" ]]; then
  CODESIGN_IDENTITY="$(detect_codesign_identity)"
fi

echo "Running C11 ring unit tests..."
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/plugged-in-hal.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

clang -std=c11 -O2 -Wall -Wextra -Werror -pthread \
  "$DRIVER_SRC_DIR/test_ring.c" -o "$TMP_DIR/test_ring"
"$TMP_DIR/test_ring"

ARCH="$(uname -m)"
echo "Building PluggedInAudio.driver (${ARCH})..."
STAGE_BUNDLE="$TMP_DIR/PluggedInAudio.driver"
mkdir -p "$STAGE_BUNDLE/Contents/MacOS"

clang -arch "$ARCH" -std=c11 -O2 -Wall -Wextra -Werror -bundle \
  -framework CoreFoundation -framework CoreAudio \
  "$DRIVER_SRC_DIR/PluggedInAudio.c" \
  -o "$STAGE_BUNDLE/Contents/MacOS/PluggedInAudio"

cp "$DRIVER_SRC_DIR/Info.plist" "$STAGE_BUNDLE/Contents/Info.plist"

if [[ "$CODESIGN_IDENTITY" == "-" ]]; then
  echo "WARNING: No Apple Development / Developer ID signing certificate found; falling back to ad-hoc signing." >&2
  codesign --force --options runtime --identifier "$BUNDLE_ID" --sign "-" "$STAGE_BUNDLE" >/dev/null
else
  codesign --force --options runtime --identifier "$BUNDLE_ID" --sign "$CODESIGN_IDENTITY" "$STAGE_BUNDLE" >/dev/null
fi
codesign --verify --deep --strict "$STAGE_BUNDLE"

mkdir -p "$(dirname "$OUT_BUNDLE")"
rm -rf "$OUT_BUNDLE"
cp -R "$STAGE_BUNDLE" "$OUT_BUNDLE"
codesign --verify --deep --strict "$OUT_BUNDLE"
echo "Built and signed $OUT_BUNDLE (identity: '$CODESIGN_IDENTITY')"

if [[ "$DO_INSTALL" -eq 1 ]]; then
  DEST="/Library/Audio/Plug-Ins/HAL/PluggedInAudio.driver"
  verify_existing_bundle_id "$DEST" "--install destination"
  echo "Installing $OUT_BUNDLE -> $DEST (requires sudo)..."
  sudo rm -rf "$DEST"
  sudo cp -R "$OUT_BUNDLE" "$DEST"
  sudo codesign --verify --deep --strict "$DEST"
  sudo launchctl kickstart -kp system/com.apple.audio.coreaudiod
  echo "Installed $DEST and restarted coreaudiod."
fi
