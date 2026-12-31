#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
HOST_PY="$SCRIPT_DIR/freeredirect_host.py"
chmod +x "$HOST_PY" "$SCRIPT_DIR/freeredirect_cli.py"

if [[ "$(uname -s)" == "Darwin" ]]; then
  DEST_DIRS=("$HOME/Library/Application Support/Mozilla/NativeMessagingHosts")
else
  DEST_DIRS=("$HOME/.mozilla/native-messaging-hosts" "$HOME/.thunderbird/native-messaging-hosts")
fi
for DEST_DIR in "${DEST_DIRS[@]}"; do
  mkdir -p "$DEST_DIR"
  sed "s|/REPLACE_WITH_FULL_PATH/freeredirect_host.py|$HOST_PY|g" "$SCRIPT_DIR/freeredirect_host.json" > "$DEST_DIR/freeredirect_host.json"
  echo "Installed native host manifest to $DEST_DIR/freeredirect_host.json"
done
echo "You can symlink $SCRIPT_DIR/freeredirect_cli.py into ~/.local/bin/freeredirect"
