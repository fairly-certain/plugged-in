#!/usr/bin/env bash
# Build and install ~/.local/bin/plugged-in-agent with systemd --user socket activation
# ($XDG_RUNTIME_DIR/plugged-in/seat.sock, mode 0600) on Linux.

set -euo pipefail

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "install-agent-linux.sh only runs on Linux." >&2
  exit 1
fi

setup=ask
install_deps=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arm-display)
      setup=now
      shift
      ;;
    --no-deps)
      install_deps=0
      shift
      ;;
    -h | --help)
      echo "Usage: $0 [--arm-display] [--no-deps]"
      exit 0
      ;;
    *)
      echo "Usage: $0 [--arm-display] [--no-deps]" >&2
      exit 2
      ;;
  esac
done

ensure_pipewire_sdk() {
  if command -v pkg-config >/dev/null 2>&1 &&
    pkg-config --atleast-version=0.3.40 libpipewire-0.3 2>/dev/null; then
    return 0
  fi

  local pm="" hint=""
  if command -v apt-get >/dev/null 2>&1; then
    pm="apt"
    hint="sudo apt-get update && sudo apt-get install -y libpipewire-0.3-dev pkg-config"
  elif command -v dnf >/dev/null 2>&1; then
    pm="dnf"
    hint="sudo dnf install -y pipewire-devel pkgconf-pkg-config"
  elif command -v pacman >/dev/null 2>&1; then
    pm="pacman"
    hint="sudo pacman -S --needed --noconfirm pipewire pkgconf"
  elif command -v zypper >/dev/null 2>&1; then
    pm="zypper"
    hint="sudo zypper install -y pipewire-devel pkg-config"
  else
    echo "Warning: PipeWire development headers (libpipewire-0.3 >= 0.3.40) and pkg-config were not found." >&2
    echo "Install your distro's PipeWire development package for native remote cursor shapes; continuing with embedded cursors." >&2
    return 0
  fi

  local can_elevate=0
  if [[ "$(id -u)" -eq 0 ]]; then
    can_elevate=1
  elif command -v sudo >/dev/null 2>&1 && (sudo -n true 2>/dev/null || [[ -t 0 ]]); then
    can_elevate=1
  fi

  if [[ "$can_elevate" -ne 1 ]]; then
    echo "Warning: PipeWire development headers (libpipewire-0.3 >= 0.3.40) are not installed." >&2
    echo "Run: $hint" >&2
    echo "Continuing with embedded cursor fallback." >&2
    return 0
  fi

  run_root() {
    if [[ "$(id -u)" -eq 0 ]]; then
      "$@"
    else
      sudo "$@"
    fi
  }

  echo "Installing PipeWire development headers (libpipewire-0.3 >= 0.3.40) for native remote cursor shapes..."
  local ok=0
  case "$pm" in
    apt)
      run_root apt-get update && run_root apt-get install -y libpipewire-0.3-dev pkg-config && ok=1 || true
      ;;
    dnf)
      run_root dnf install -y pipewire-devel pkgconf-pkg-config && ok=1 || true
      ;;
    pacman)
      run_root pacman -S --needed --noconfirm pipewire pkgconf && ok=1 || true
      ;;
    zypper)
      run_root zypper install -y pipewire-devel pkg-config && ok=1 || true
      ;;
  esac

  if [[ "$ok" -ne 1 ]] || ! (command -v pkg-config >/dev/null 2>&1 &&
    pkg-config --atleast-version=0.3.40 libpipewire-0.3 2>/dev/null); then
    echo "Warning: could not install PipeWire development headers automatically ($hint)." >&2
    echo "Continuing with embedded cursor fallback." >&2
  fi
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_DIR/target}"

if [[ "$install_deps" == 1 ]]; then
  ensure_pipewire_sdk
fi

echo "Building plugged-in-agent (release)..."
env -u RUSTUP_TOOLCHAIN -u RUSTFLAGS -u CARGO_BUILD_BUILD_DIR \
  cargo build --manifest-path "$REPO_DIR/Cargo.toml" -p plugged-in-agent --release

BIN_DIR="$HOME/.local/bin"
UNIT_DIR="$HOME/.config/systemd/user"
mkdir -p "$BIN_DIR" "$UNIT_DIR"

systemctl --user stop plugged-in-agent.service plugged-in-agent.socket >/dev/null 2>&1 || true
systemctl --user disable plugged-in-agent.service plugged-in-agent.socket >/dev/null 2>&1 || true
systemctl --user reset-failed plugged-in-agent.service plugged-in-agent.socket >/dev/null 2>&1 || true
cp "$TARGET_DIR/release/plugged-in-agent" "$BIN_DIR/plugged-in-agent"
chmod 755 "$BIN_DIR/plugged-in-agent"

# Bind the socket itself to `graphical-session.target` and never put `ConditionEnvironment=` on
# the socket-activated `.service`: otherwise a lingering socket with an unmet service condition
# spins on client connects (e.g. `swd` polling while logged out), hits systemd's
# `trigger-limit-hit`, unlinks `seat.sock`, and stays permanently dead after re-login.
cat >"$UNIT_DIR/plugged-in-agent.socket" <<'EOF'
[Unit]
Description=Plugged-In Single-Owner Graphical Seat Socket
PartOf=graphical-session.target

[Socket]
ListenStream=%t/plugged-in/seat.sock
DirectoryMode=0700
SocketMode=0600
RemoveOnStop=true

[Install]
WantedBy=graphical-session.target
EOF

cat >"$UNIT_DIR/plugged-in-agent.service" <<EOF
[Unit]
Description=Plugged-In Single-Owner Graphical Seat Agent
Requires=plugged-in-agent.socket
PartOf=graphical-session.target
After=plugged-in-agent.socket graphical-session.target

[Service]
Type=simple
Environment=AMD_DEBUG=lowlatencyenc
ExecStart=${BIN_DIR}/plugged-in-agent
Restart=on-failure
RestartSec=1
RestartPreventExitStatus=75
EOF

systemctl --user daemon-reload
systemctl --user enable plugged-in-agent.socket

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
    sha="$(sha256sum -- "$installed_path" | awk '{print $1}')"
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
GIT_SHA="$(git -C "$REPO_DIR" rev-parse --short HEAD 2>/dev/null || echo "dev")"
write_component_receipt \
  "plugged-in-agent" \
  "$PKG_VERSION" \
  "$GIT_SHA" \
  "local" \
  "true" \
  "${BIN_DIR}/plugged-in-agent" \
  "plugged-in-agent.service"

if systemctl --user is-active --quiet graphical-session.target || [[ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ]]; then
  systemctl --user start plugged-in-agent.socket
  echo "Installed ${BIN_DIR}/plugged-in-agent and started plugged-in-agent.socket"
else
  echo "Installed ${BIN_DIR}/plugged-in-agent; plugged-in-agent.socket will start on graphical login"
fi
systemctl --user status plugged-in-agent.socket --no-pager || true

# Only ask during a first, interactive Wayland install. Never open a sharing
# prompt on an unattended upgrade unless explicitly requested.
if [[ "$setup" == ask && -t 0 && -n "${WAYLAND_DISPLAY:-}" &&
      ! -s "${XDG_STATE_HOME:-$HOME/.local/state}/plugged-in/screencast_token.txt" ]]; then
  read -r -p "Set up remote display sharing now? [y/N] " choice || choice=n
  if [[ "$choice" == [Yy] || "$choice" == [Yy][Ee][Ss] ]]; then setup=now; fi
fi
if [[ "$setup" == now ]]; then
  echo "Choose your display if prompted. Plugged-In will reconnect to verify the saved permission."
  "$BIN_DIR/plugged-in-agent" --arm-display
  echo "Display sharing verified. You can reconnect from a paired device."
else
  echo "To set up or verify display sharing, run $BIN_DIR/plugged-in-agent --arm-display"
fi
