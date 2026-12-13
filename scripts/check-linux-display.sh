#!/usr/bin/env bash
# Verify an existing grant as the desktop user. Never grant access based on SSH alone.
set -euo pipefail
if [[ $# != 1 || -z "$1" || "$1" == -* ]]; then
  echo "Usage: $0 ssh-host" >&2
  exit 2
fi
ssh -T -o ConnectTimeout=10 -- "$1" bash -s <<'REMOTE'
set -euo pipefail
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}"
if [[ ! -S "$XDG_RUNTIME_DIR/bus" ]]; then
  echo "No signed-in desktop session found. Sign in to the Linux desktop first." >&2
  exit 1
fi
# SSH shells do not normally inherit the compositor environment.
WAYLAND_DISPLAY=$(systemctl --user show-environment | sed -n 's/^WAYLAND_DISPLAY=//p')
if [[ -z "$WAYLAND_DISPLAY" || ! -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ]]; then
  echo "No active Wayland session found for this account." >&2
  exit 1
fi
export WAYLAND_DISPLAY
if [[ ! -s "${XDG_STATE_HOME:-$HOME/.local/state}/plugged-in/screencast_token.txt" ]]; then
  echo 'No saved display permission. Run ~/.local/bin/plugged-in-agent --arm-display in the Linux desktop session.' >&2
  exit 2
fi
if ! report=$(PLUGGED_IN_UNATTENDED=1 "$HOME/.local/bin/plugged-in-agent" --arm-display); then
  printf '%s\n' "$report" >&2
  exit 1
fi
echo "Display sharing verified on $(hostname)."
REMOTE
