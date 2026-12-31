#!/usr/bin/env bash
# FreeRedirect 5.0 "Sovereign" — One-Click macOS Installer
# Installs FreeRedirect-5.0.0.xpi into your Thunderbird profile(s), clears macOS
# Gatekeeper quarantine attributes, and optionally registers the local CLI / MCP
# Native Messaging host.
#
# Usage:
#   bash scripts/install_mac.sh               # Interactive (default profile or prompt)
#   bash scripts/install_mac.sh --all         # Install into every Thunderbird profile found
#   bash scripts/install_mac.sh --with-cli    # Also install native messaging host manifest
#   bash scripts/install_mac.sh --yes         # Non-interactive defaults (all profiles + CLI host)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EXT_ID="freeredirect@laurentium.co"
VERSION="5.0.0"
XPI_PATH="$ROOT/dist/FreeRedirect-${VERSION}.xpi"
TB_SUPPORT="$HOME/Library/Application Support/Thunderbird"
PROFILES_INI="$TB_SUPPORT/profiles.ini"

ALL_PROFILES=false
WITH_CLI=false
ASSUME_YES=false

for arg in "$@"; do
  case "$arg" in
    --all|--all-profiles) ALL_PROFILES=true ;;
    --with-cli) WITH_CLI=true ;;
    --yes|-y) ASSUME_YES=true; ALL_PROFILES=true; WITH_CLI=true ;;
    -h|--help)
      sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) echo "Unknown flag: $arg" >&2; exit 2 ;;
  esac
done

echo ""
echo "================================================================"
echo "  FreeRedirect ${VERSION} \"Sovereign\" — macOS One-Click Installer"
echo "================================================================"
echo ""

# 1. Build XPI if missing
if [[ ! -f "$XPI_PATH" ]]; then
  echo "[1/4] Building ${XPI_PATH} from source..."
  command -v zip >/dev/null 2>&1 || { echo "ERROR: 'zip' command not found." >&2; exit 1; }
  mkdir -p "$ROOT/dist"
  (
    cd "$ROOT"
    zip -r -q "$XPI_PATH" \
      manifest.json schema.json COPYING l10n.js profiles.js \
      smr_addresses.html smr_addresses.css smr_addresses.js \
      smr_background.js smr_implementation.js \
      smr_options.html smr_options.css smr_options.js \
      lib ui skin vendor _locales \
      -x '*.pyc' '*/__pycache__/*'
  )
  echo "      Built $(du -h "$XPI_PATH" | awk '{print $1}') XPI package."
else
  echo "[1/4] Using existing XPI: $XPI_PATH ($(du -h "$XPI_PATH" | awk '{print $1}'))"
fi

# Strip macOS quarantine attribute if present
if command -v xattr >/dev/null 2>&1; then
  xattr -d com.apple.quarantine "$XPI_PATH" 2>/dev/null || true
fi

# 2. Check Thunderbird installation
echo "[2/4] Checking Thunderbird..."
if [[ -d "/Applications/Thunderbird.app" ]]; then
  echo "      Found /Applications/Thunderbird.app"
elif [[ -d "$HOME/Applications/Thunderbird.app" ]]; then
  echo "      Found $HOME/Applications/Thunderbird.app"
else
  echo "      WARNING: Thunderbird.app not found in /Applications."
  echo "      Download Thunderbird ESR (recommended for full sockets/Direct-MX/MFP features):"
  echo "        https://www.thunderbird.net/en-US/thunderbird/all/#product-desktop-esr"
  echo "      (Or Thunderbird Release works too via pure WebExtension HTTP/Graph/IPP/DoH.)"
fi

# 3. Locate macOS Thunderbird profiles
echo "[3/4] Locating Thunderbird profile(s)..."
PROFILE_DIRS=()
if [[ -f "$PROFILES_INI" ]]; then
  IS_REL=""
  CUR_PATH=""
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    case "$line" in
      \[*)
        if [[ -n "$CUR_PATH" ]]; then
          if [[ "$IS_REL" == "1" ]]; then
            CAND="$TB_SUPPORT/$CUR_PATH"
          else
            CAND="$CUR_PATH"
          fi
          [[ -d "$CAND" ]] && PROFILE_DIRS+=("$CAND")
        fi
        IS_REL=""; CUR_PATH=""
        ;;
      IsRelative=*) IS_REL="${line#IsRelative=}" ;;
      Path=*) CUR_PATH="${line#Path=}" ;;
    esac
  done < "$PROFILES_INI"
  if [[ -n "$CUR_PATH" ]]; then
    if [[ "$IS_REL" == "1" ]]; then
      CAND="$TB_SUPPORT/$CUR_PATH"
    else
      CAND="$CUR_PATH"
    fi
    [[ -d "$CAND" ]] && PROFILE_DIRS+=("$CAND")
  fi
fi

# Fallback scan if profiles.ini didn't yield anything
if [[ ${#PROFILE_DIRS[@]} -eq 0 && -d "$TB_SUPPORT/Profiles" ]]; then
  while IFS= read -r d; do
    [[ -d "$d" ]] && PROFILE_DIRS+=("$d")
  done < <(find "$TB_SUPPORT/Profiles" -mindepth 1 -maxdepth 1 -type d | sort)
fi

if [[ ${#PROFILE_DIRS[@]} -eq 0 ]]; then
  echo ""
  echo "      No Thunderbird profile folder found yet at:"
  echo "        $TB_SUPPORT/Profiles"
  echo "      Open Thunderbird once to create a profile, quit it, then double-click this installer again."
  echo "      (Manual install: Tools -> Add-ons and Themes -> gear icon -> Install Add-on From File -> $XPI_PATH)"
  exit 0
fi

INSTALLED_COUNT=0
for pdir in "${PROFILE_DIRS[@]}"; do
  EXT_DIR="$pdir/extensions"
  mkdir -p "$EXT_DIR"
  DEST="$EXT_DIR/${EXT_ID}.xpi"
  cp -f "$XPI_PATH" "$DEST"
  if command -v xattr >/dev/null 2>&1; then
    xattr -d com.apple.quarantine "$DEST" 2>/dev/null || true
  fi
  echo "      Installed -> $DEST"
  INSTALLED_COUNT=$((INSTALLED_COUNT + 1))
  if ! $ALL_PROFILES && [[ ${#PROFILE_DIRS[@]} -gt 1 && $INSTALLED_COUNT -eq 1 ]]; then
    if ! $ASSUME_YES && [[ -t 0 ]]; then
      read -r -p "      Multiple profiles found. Install into ALL remaining profiles too? [Y/n] " reply
      if [[ "$reply" =~ ^[Nn]$ ]]; then
        break
      fi
      ALL_PROFILES=true
    else
      ALL_PROFILES=true
    fi
  fi
done

# 4. Optional Native Messaging Host (CLI / MCP daemon bridge)
echo "[4/4] Native CLI / MCP daemon host..."
DO_CLI=$WITH_CLI
if ! $DO_CLI && ! $ASSUME_YES && [[ -t 0 ]]; then
  read -r -p "      Install optional CLI / 29-tool MCP native host manifest for macOS? [Y/n] " reply
  if [[ ! "$reply" =~ ^[Nn]$ ]]; then
    DO_CLI=true
  fi
fi

if $DO_CLI; then
  HOST_PY="$ROOT/cli/freeredirect_host.py"
  if [[ -f "$HOST_PY" ]]; then
    chmod +x "$HOST_PY" "$ROOT/cli/freeredirect_cli.py" "$ROOT/cli/freeredirect_mcp.py" "$ROOT/cli/freeredirect_agent_bridge.mjs" 2>/dev/null || true
    NMH_DIR="$HOME/Library/Application Support/Mozilla/NativeMessagingHosts"
    mkdir -p "$NMH_DIR"
    cat > "$NMH_DIR/freeredirect_host.json" <<EOF
{
  "name": "freeredirect_host",
  "description": "FreeRedirect 5.0 Local Loopback CLI / MCP Daemon Host",
  "path": "$HOST_PY",
  "type": "stdio",
  "allowed_extensions": ["$EXT_ID"]
}
EOF
    echo "      Installed -> $NMH_DIR/freeredirect_host.json"
  else
    echo "      Skipped (cli/freeredirect_host.py not found)."
  fi
else
  echo "      Skipped (run with --with-cli anytime to enable)."
fi

echo ""
echo "================================================================"
echo "  DONE! Installed FreeRedirect ${VERSION} into ${INSTALLED_COUNT} profile(s)."
echo "================================================================"
echo ""
echo "Next steps:"
echo "  1. Restart Thunderbird (Cmd+Q, then reopen)."
echo "  2. When prompted, click 'Enable' on FreeRedirect 5.0 (if Thunderbird asks)."
echo "  3. Right-click any email -> 'FreeRedirect' (or open Tools -> Add-ons -> FreeRedirect)."
echo "  4. Beginner Explainer (with side-glossary): $ROOT/docs/explainer.html"
echo ""
echo "Optional MCP config for Claude Desktop / Cursor / Antigravity:"
echo "  {"
echo "    \"mcpServers\": {"
echo "      \"freeredirect\": {"
echo "        \"command\": \"python3\","
echo "        \"args\": [\"$ROOT/cli/freeredirect_mcp.py\"]"
echo "      }"
echo "    }"
echo "  }"
echo ""
