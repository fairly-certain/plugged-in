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
