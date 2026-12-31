#!/usr/bin/env bash
# Optional, on-demand reference doc cache fetcher (writes to gitignored .cache/docs/).
# Never runs automatically on VM boot or inside CI (offline-first).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/.cache/docs"
mkdir -p "$OUT"

fetch() {
  local name="$1"
  local url="$2"
  echo "Fetching $name..."
  if curl -fsSL --max-time 20 "$url" -o "$OUT/$name"; then
    echo "  -> $OUT/$name ($(du -h "$OUT/$name" | awk '{print $1}'))"
  else
    echo "  -> SKIPPED (unreachable): $url" >&2
  fi
}

fetch "rfc6376-dkim.txt" "https://www.rfc-editor.org/rfc/rfc6376.txt"
fetch "rfc8463-dkim-ed25519.txt" "https://www.rfc-editor.org/rfc/rfc8463.txt"
fetch "rfc8617-arc.txt" "https://www.rfc-editor.org/rfc/rfc8617.txt"
fetch "rfc9580-openpgp.txt" "https://www.rfc-editor.org/rfc/rfc9580.txt"
fetch "rfc8620-jmap-core.txt" "https://www.rfc-editor.org/rfc/rfc8620.txt"
fetch "rfc8621-jmap-mail.txt" "https://www.rfc-editor.org/rfc/rfc8621.txt"

echo "Done. Optional raw RFC cache stored in $OUT (gitignored)."
