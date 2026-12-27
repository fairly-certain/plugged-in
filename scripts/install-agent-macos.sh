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

write_component_receipt() {
  local component="$1" version="$2" commit="$3" channel="$4" dev_override="$5" installed_path="$6" service_unit="${7:-}"
  local home_dir="${HOME%/}"
  [[ -n "$home_dir" ]] || {
    echo "error: HOME is not set" >&2
    return 1
  }
  [[ "$dev_override" == "true" || "$dev_override" == "false" ]] || {
    echo "error: invalid dev_override value '$dev_override'" >&2
    return 1
  }
  if command -v python3 >/dev/null 2>&1; then
    python3 -I - "$home_dir" "$component" "$version" "$commit" "$channel" "$dev_override" "$installed_path" "$service_unit" <<'PY'
import datetime, hashlib, json, os, pathlib, stat, sys, tempfile

home_dir = pathlib.Path(sys.argv[1])
component, version, commit, channel, dev_override_raw, installed_path, service_unit = sys.argv[2:9]
if not component or "/" in component or "\\" in component or component in (".", ".."):
    raise SystemExit(f"error: invalid component name {component!r}")
installed_path = os.path.abspath(installed_path)
receipt_dir = home_dir
for part in (".local", "state", "somewhere", "components"):
    receipt_dir = receipt_dir / part
    try:
        st = os.lstat(receipt_dir)
    except FileNotFoundError:
        try:
            os.mkdir(receipt_dir, 0o755)
        except FileExistsError:
            pass
        st = os.lstat(receipt_dir)
    if stat.S_ISLNK(st.st_mode):
        raise SystemExit(f"error: refusing symlink receipt directory {receipt_dir}")
    if not stat.S_ISDIR(st.st_mode):
        raise SystemExit(f"error: refusing non-directory receipt path {receipt_dir}")
os.chmod(receipt_dir, 0o755)
h = hashlib.sha256()
with open(installed_path, "rb") as f:
    for chunk in iter(lambda: f.read(1024 * 1024), b""):
        h.update(chunk)
payload = {
    "schema_version": 1,
    "component": component,
    "version": version,
    "commit": commit,
    "channel": channel,
    "dev_override": dev_override_raw == "true",
    "installed_path": installed_path,
    "binary_sha256": f"sha256:{h.hexdigest()}",
    "service_unit": service_unit or None,
    "installed_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
dest = receipt_dir / f"{component}.json"
try:
    dest_st = os.lstat(dest)
except FileNotFoundError:
    dest_st = None
if dest_st is not None:
    if stat.S_ISLNK(dest_st.st_mode):
        raise SystemExit(f"error: refusing symlink receipt file {dest}")
    if not stat.S_ISREG(dest_st.st_mode):
        raise SystemExit(f"error: refusing non-regular receipt path {dest}")
fd, tmp_name = tempfile.mkstemp(prefix=f".{component}.json.tmp-", dir=str(receipt_dir))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as tmp:
        tmp.write(json.dumps(payload, indent=2) + "\n")
        tmp.flush()
        os.fsync(tmp.fileno())
    os.chmod(tmp_name, 0o644)
    os.replace(tmp_name, dest)
except BaseException:
    try:
        os.unlink(tmp_name)
    except OSError:
        pass
    raise
PY
  elif command -v jq >/dev/null 2>&1; then
    local receipt_dir="$home_dir" seg
    for seg in .local state somewhere components; do
      receipt_dir="${receipt_dir}/${seg}"
      [[ ! -L "$receipt_dir" ]] || { echo "error: refusing symlink receipt directory $receipt_dir" >&2; return 1; }
      if [[ -e "$receipt_dir" && ! -d "$receipt_dir" ]]; then
        echo "error: refusing non-directory receipt path $receipt_dir" >&2
        return 1
      fi
      if [[ ! -d "$receipt_dir" ]]; then
        mkdir -m 0755 -- "$receipt_dir" || return 1
        [[ ! -L "$receipt_dir" && -d "$receipt_dir" ]] || { echo "error: refusing symlink or non-directory receipt path $receipt_dir" >&2; return 1; }
      fi
    done
    chmod 0755 "$receipt_dir"
    local sha ts dest tmp
    sha="$(shasum -a 256 -- "$installed_path" | awk '{print $1}')"
    [[ "$sha" =~ ^[0-9a-f]{64}$ ]] || { echo "error: failed to hash $installed_path" >&2; return 1; }
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    dest="$receipt_dir/${component}.json"
    [[ ! -L "$dest" ]] || { echo "error: refusing symlink receipt file $dest" >&2; return 1; }
    if [[ -e "$dest" && ! -f "$dest" ]]; then
      echo "error: refusing non-regular receipt path $dest" >&2
      return 1
    fi
    tmp="$(mktemp "${receipt_dir}/.${component}.json.tmp-XXXXXX")"
    if ! jq -n \
      --arg component "$component" \
      --arg version "$version" \
      --arg commit "$commit" \
      --arg channel "$channel" \
      --argjson dev_override "$dev_override" \
      --arg installed_path "$installed_path" \
      --arg binary_sha256 "sha256:${sha}" \
      --arg service_unit "$service_unit" \
      --arg installed_at "$ts" \
      '{
        schema_version: 1,
        component: $component,
        version: $version,
        commit: $commit,
        channel: $channel,
        dev_override: $dev_override,
        installed_path: $installed_path,
        binary_sha256: $binary_sha256,
        service_unit: (if $service_unit == "" then null else $service_unit end),
        installed_at: $installed_at
      }' >"$tmp"; then
      rm -f -- "$tmp"
      return 1
    fi
    chmod 0644 "$tmp"
    mv -f -- "$tmp" "$dest"
  else
    echo "error: python3 or jq is required to write component receipt" >&2
    return 1
  fi
}

PKG_VERSION="$(awk -F'"' '/^version = /{print $2; exit}' "$REPO_DIR/Cargo.toml")"
write_component_receipt \
  "plugged-in-agent" \
  "$PKG_VERSION" \
  "$GIT_SHA" \
  "local" \
  "true" \
  "${INSTALL_DIR}/${APP_NAME}/Contents/MacOS/plugged-in-agent" \
  "$BUNDLE_ID"

echo "Installed $DEST_APP ($BUNDLE_VERSION, signed with '$CODESIGN_IDENTITY')"
echo "Loaded LaunchAgent gui/${UID_NUM}/${BUNDLE_ID} (logs: ${LOG_DIR}/agent.log)"
if [[ -f "$SCRIPT_DIR/check-macos-codesign-contract.py" ]] && command -v python3 >/dev/null 2>&1; then
  python3 "$SCRIPT_DIR/check-macos-codesign-contract.py" --verify-installed --warn-only || true
fi
