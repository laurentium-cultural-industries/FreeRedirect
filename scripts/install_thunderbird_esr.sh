#!/usr/bin/env bash
# Idempotently install official Mozilla Thunderbird ESR (153.x) and optionally
# Thunderbird Release (162.x) Linux x86_64 tarballs into ~/.local/opt/.
# Avoids Ubuntu 24.04's transitional snap package for reliable headless DevBox/CI runs.
set -euo pipefail

WITH_RELEASE=0
for arg in "$@"; do
  if [[ "$arg" == "--with-release" ]]; then WITH_RELEASE=1; fi
done

OPT_DIR="$HOME/.local/opt"
BIN_DIR="$HOME/.local/bin"
mkdir -p "$OPT_DIR" "$BIN_DIR"

install_track() {
  local product="$1"
  local dir_name="$2"
  local link_name="$3"
  local tb_dir="$OPT_DIR/$dir_name"
  local tb_link="$BIN_DIR/$link_name"

  if [[ ! -x "$tb_dir/thunderbird" ]]; then
    local tmp_dir
    tmp_dir="$(mktemp -d)"
    local tar_path="$tmp_dir/${dir_name}.tar.xz"
    local url="https://download.mozilla.org/?product=${product}&os=linux64&lang=en-US"
    echo "Downloading $product from $url ..."
    curl -fsSL --retry 3 "$url" -o "$tar_path"
    echo "Extracting to $tb_dir ..."
    mkdir -p "$tb_dir"
    tar -xf "$tar_path" -C "$tb_dir" --strip-components=1
    rm -rf "$tmp_dir"
  fi

  ln -sfn "$tb_dir/thunderbird" "$tb_link"

  if command -v ldd >/dev/null 2>&1; then
    local missing
    missing="$(LD_LIBRARY_PATH="$tb_dir" ldd "$tb_dir/thunderbird-bin" "$tb_dir/libxul.so" 2>/dev/null | awk '/not found/{print $1}' | sort -u || true)"
    if [[ -n "$missing" ]]; then
      echo "Detected missing shared libraries for $link_name: $missing"
      if command -v sudo >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
        sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
        sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
          libgtk-3-0t64 libdbus-glib-1-2 libasound2t64 libxt6t64 libx11-xcb1 libpci3 xvfb xz-utils \
          || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
          libgtk-3-0 libdbus-glib-1-2 libasound2 libxt6 libx11-xcb1 libpci3 xvfb xz-utils
      fi
    fi
  fi

  "$tb_link" --version
}

install_track "thunderbird-esr-latest-ssl" "thunderbird" "thunderbird"
if [[ "$WITH_RELEASE" == "1" ]]; then
  install_track "thunderbird-latest-ssl" "thunderbird-release" "thunderbird-release"
fi

# Ensure ~/.local/bin is on PATH for non-interactive shells
if [[ -f "$HOME/.bashrc" ]]; then
  sed -i '/case \$- in/,/esac/d' "$HOME/.bashrc" 2>/dev/null || true
  grep -qxF 'export PATH="$HOME/.local/bin:$PATH"' "$HOME/.bashrc" || echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$HOME/.bashrc"
fi

if ! command -v xvfb-run >/dev/null 2>&1; then
  if command -v sudo >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
    sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq xvfb
  fi
fi
