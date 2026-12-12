#!/usr/bin/env bash
# Build and install ~/.local/bin/plugged-in-agent with systemd --user socket activation
# ($XDG_RUNTIME_DIR/plugged-in/seat.sock, mode 0600) on Linux.

set -euo pipefail

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "install-agent-linux.sh only runs on Linux." >&2
  exit 1
fi

case "${1:-}" in
  --arm-display) setup=now ;;
  "") setup=ask ;;
  *) echo "Usage: $0 [--arm-display]" >&2; exit 2 ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "Building plugged-in-agent (release)..."
cargo build --manifest-path "$REPO_DIR/Cargo.toml" -p plugged-in-agent --release

BIN_DIR="$HOME/.local/bin"
UNIT_DIR="$HOME/.config/systemd/user"
mkdir -p "$BIN_DIR" "$UNIT_DIR"

systemctl --user stop plugged-in-agent.service plugged-in-agent.socket >/dev/null 2>&1 || true
cp "$REPO_DIR/target/release/plugged-in-agent" "$BIN_DIR/plugged-in-agent"
chmod 755 "$BIN_DIR/plugged-in-agent"

cat >"$UNIT_DIR/plugged-in-agent.socket" <<'EOF'
[Unit]
Description=Plugged-In Single-Owner Graphical Seat Socket

[Socket]
ListenStream=%t/plugged-in/seat.sock
DirectoryMode=0700
SocketMode=0600
RemoveOnStop=true

[Install]
WantedBy=sockets.target
EOF

cat >"$UNIT_DIR/plugged-in-agent.service" <<EOF
[Unit]
Description=Plugged-In Single-Owner Graphical Seat Agent
Requires=plugged-in-agent.socket
PartOf=graphical-session.target
After=plugged-in-agent.socket graphical-session.target
ConditionEnvironment=WAYLAND_DISPLAY

[Service]
Type=simple
ExecStart=${BIN_DIR}/plugged-in-agent
Restart=on-failure
RestartSec=1
RestartPreventExitStatus=75

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload
systemctl --user enable --now plugged-in-agent.socket
echo "Installed ${BIN_DIR}/plugged-in-agent and enabled plugged-in-agent.socket"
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
