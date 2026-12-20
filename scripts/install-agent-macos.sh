#!/usr/bin/env bash
# Build, sign, bundle /Applications/Plugged-In Agent.app (LSUIElement), and load its
# per-user Aqua LaunchAgent so macOS has ONE persistent graphical seat owner with a
# stable TCC identity (works even when Somewhere.app and Plugged-In.app are closed).
#
# Usage:
#   scripts/install-agent-macos.sh [--profile release|dev] [--dir /Applications]

set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "install-agent-macos.sh only runs on macOS." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

PROFILE="${PROFILE:-release}"
INSTALL_DIR="${INSTALL_DIR:-/Applications}"
APP_NAME="Plugged-In Agent.app"
BUNDLE_ID="dev.fairlycertain.plugged-in-agent"
CODESIGN_IDENTITY="${CODESIGN_IDENTITY:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="${2:-}"; shift 2 ;;
    --dir) INSTALL_DIR="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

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

case "$PROFILE" in
  release)
    CARGO_FLAGS=(--release)
    CARGO_ENV=(env -u RUSTUP_TOOLCHAIN -u RUSTFLAGS -u CARGO_BUILD_BUILD_DIR)
    TARGET_SUBDIR="release"
    ;;
  dev|debug)
    CARGO_FLAGS=()
    CARGO_ENV=()
    TARGET_SUBDIR="debug"
    ;;
  *) echo "Unsupported profile: $PROFILE" >&2; exit 2 ;;
esac

echo "Building plugged-in-agent ($PROFILE)..."
${CARGO_ENV[@]+"${CARGO_ENV[@]}"} cargo build --manifest-path "$REPO_DIR/Cargo.toml" -p plugged-in-agent ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"}

BIN_PATH="$REPO_DIR/target/$TARGET_SUBDIR/plugged-in-agent"
if [[ ! -x "$BIN_PATH" ]]; then
  echo "Expected binary at $BIN_PATH" >&2
  exit 1
fi

GIT_SHA="$(git -C "$REPO_DIR" rev-parse --short HEAD 2>/dev/null || echo "dev")"
BUNDLE_VERSION="0.1.0+${GIT_SHA}"

mkdir -p "$INSTALL_DIR"
STAGE_DIR="$(mktemp -d "${INSTALL_DIR}/.plugged-in-agent-stage.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT

STAGE_APP="$STAGE_DIR/$APP_NAME"
mkdir -p "$STAGE_APP/Contents/MacOS" "$STAGE_APP/Contents/Resources"
cp "$BIN_PATH" "$STAGE_APP/Contents/MacOS/plugged-in-agent"
chmod 755 "$STAGE_APP/Contents/MacOS/plugged-in-agent"

cat >"$STAGE_APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleDisplayName</key>
	<string>Plugged-In Agent</string>
	<key>CFBundleExecutable</key>
	<string>plugged-in-agent</string>
	<key>CFBundleIdentifier</key>
	<string>${BUNDLE_ID}</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>Plugged-In Agent</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>0.1.0</string>
	<key>CFBundleVersion</key>
	<string>${BUNDLE_VERSION}</string>
	<key>LSMinimumSystemVersion</key>
	<string>14.0</string>
	<key>LSUIElement</key>
	<true/>
</dict>
</plist>
EOF

if [[ "$CODESIGN_IDENTITY" == "-" ]]; then
  echo "WARNING: No Apple Development / Developer ID signing certificate found; falling back to ad-hoc signing (macOS TCC grants will reset on rebuild)." >&2
  codesign --force --deep --identifier "$BUNDLE_ID" --sign "-" "$STAGE_APP" >/dev/null
else
  codesign --force --deep --options runtime --identifier "$BUNDLE_ID" --sign "$CODESIGN_IDENTITY" "$STAGE_APP" >/dev/null
fi
codesign --verify --deep --strict "$STAGE_APP"

UID_NUM="$(id -u)"
PLIST_DIR="$HOME/Library/LaunchAgents"
PLIST_PATH="$PLIST_DIR/${BUNDLE_ID}.plist"
LOG_DIR="$HOME/Library/Logs/plugged-in"
mkdir -p "$PLIST_DIR" "$LOG_DIR"

launchctl bootout "gui/${UID_NUM}/${BUNDLE_ID}" >/dev/null 2>&1 || true
pkill -x "plugged-in-agent" 2>/dev/null || true
sleep 0.25

DEST_APP="$INSTALL_DIR/$APP_NAME"
rm -rf "$DEST_APP"
mv "$STAGE_APP" "$DEST_APP"

cat >"$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>${BUNDLE_ID}</string>
	<key>ProgramArguments</key>
	<array>
		<string>${DEST_APP}/Contents/MacOS/plugged-in-agent</string>
	</array>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>StandardOutPath</key>
	<string>${LOG_DIR}/agent.log</string>
	<key>StandardErrorPath</key>
	<string>${LOG_DIR}/agent.log</string>
</dict>
</plist>
EOF

launchctl bootstrap "gui/${UID_NUM}" "$PLIST_PATH"
launchctl kickstart -k "gui/${UID_NUM}/${BUNDLE_ID}" >/dev/null 2>&1 || true

echo "Installed $DEST_APP ($BUNDLE_VERSION, signed with '$CODESIGN_IDENTITY')"
echo "Loaded LaunchAgent gui/${UID_NUM}/${BUNDLE_ID} (logs: ${LOG_DIR}/agent.log)"
if [[ -f "$SCRIPT_DIR/check-macos-codesign-contract.py" ]] && command -v python3 >/dev/null 2>&1; then
  python3 "$SCRIPT_DIR/check-macos-codesign-contract.py" --verify-installed --warn-only || true
fi
