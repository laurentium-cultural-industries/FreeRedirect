#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
HOST_PY="$SCRIPT_DIR/freeredirect_host.py"
chmod +x "$HOST_PY" "$SCRIPT_DIR/freeredirect_cli.py"

if [[ "$(uname -s)" == "Darwin" ]]; then
  DEST_DIR="$HOME/Library/Application Support/Mozilla/NativeMessagingHosts"
else
  DEST_DIR="$HOME/.mozilla/native-messaging-hosts"
fi
mkdir -p "$DEST_DIR"
sed "s|/REPLACE_WITH_FULL_PATH/freeredirect_host.py|$HOST_PY|g" "$SCRIPT_DIR/freeredirect_host.json" > "$DEST_DIR/freeredirect_host.json"
echo "Installed native host manifest to $DEST_DIR/freeredirect_host.json"
echo "You can symlink $SCRIPT_DIR/freeredirect_cli.py into ~/.local/bin/freeredirect"
