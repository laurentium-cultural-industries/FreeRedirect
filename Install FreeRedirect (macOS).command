#!/usr/bin/env bash
# Double-click this file on macOS Finder to install FreeRedirect 5.0 "Sovereign"
# into Thunderbird in one click (no terminal typing needed).
# Tip: If macOS says "unidentified developer", right-click -> Open -> Open.
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"

bash "$DIR/scripts/install_mac.sh" "$@" || STATUS=$?
STATUS="${STATUS:-0}"

if [[ -t 0 ]]; then
  echo ""
  read -r -p "Press Enter to close this window..." _
fi
exit "$STATUS"
