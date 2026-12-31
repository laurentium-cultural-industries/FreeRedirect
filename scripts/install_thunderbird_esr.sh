#!/usr/bin/env bash
# Idempotently install official Mozilla Thunderbird ESR (Linux x86_64) into ~/.local/opt/thunderbird
# Avoids Ubuntu 24.04's transitional snap package so headless CI/DevBox containers work reliably.
set -euo pipefail

OPT_DIR="$HOME/.local/opt"
TB_DIR="$OPT_DIR/thunderbird"
BIN_DIR="$HOME/.local/bin"
TB_LINK="$BIN_DIR/thunderbird"

mkdir -p "$OPT_DIR" "$BIN_DIR"

if [[ ! -x "$TB_DIR/thunderbird" ]]; then
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  TAR_PATH="$TMP_DIR/thunderbird-esr.tar.xz"
  URL="https://download.mozilla.org/?product=thunderbird-esr-latest-ssl&os=linux64&lang=en-US"
  echo "Downloading official Mozilla Thunderbird ESR from $URL ..."
  curl -fsSL --retry 3 "$URL" -o "$TAR_PATH"
  echo "Extracting to $OPT_DIR ..."
  tar -xf "$TAR_PATH" -C "$OPT_DIR"
fi

ln -sfn "$TB_DIR/thunderbird" "$TB_LINK"

# Ensure ~/.local/bin is on PATH for non-interactive shells
if [[ -f "$HOME/.bashrc" ]]; then
  sed -i '/case \$- in/,/esac/d' "$HOME/.bashrc" 2>/dev/null || true
  grep -qxF 'export PATH="$HOME/.local/bin:$PATH"' "$HOME/.bashrc" || echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$HOME/.bashrc"
fi
export PATH="$BIN_DIR:$PATH"

# Check shared libraries and install missing runtime libs non-interactively if needed
if command -v ldd >/dev/null 2>&1; then
  MISSING="$(LD_LIBRARY_PATH="$TB_DIR" ldd "$TB_DIR/thunderbird-bin" "$TB_DIR/libxul.so" 2>/dev/null | awk '/not found/{print $1}' | sort -u || true)"
  if [[ -n "$MISSING" ]]; then
    echo "Detected missing shared libraries: $MISSING"
    if command -v sudo >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
      sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
      sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
        libgtk-3-0t64 libdbus-glib-1-2 libasound2t64 libxt6t64 libx11-xcb1 libpci3 xvfb xz-utils \
        || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
        libgtk-3-0 libdbus-glib-1-2 libasound2 libxt6 libx11-xcb1 libpci3 xvfb xz-utils
    fi
  fi
fi

# Also ensure xvfb-run is present for headless runs
if ! command -v xvfb-run >/dev/null 2>&1; then
  if command -v sudo >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
    sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq xvfb
  fi
fi

"$TB_LINK" --version
