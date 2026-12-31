#!/usr/bin/env bash
# Installs a local git pre-push hook running scripts/verify_all.sh (zero-cost local CI).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HOOK="$ROOT/.git/hooks/pre-push"
chmod +x "$ROOT/scripts/verify_all.sh"
cat > "$HOOK" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "[FreeRedirect pre-push] Running local CI verification..."
exec bash "$(git rev-parse --show-toplevel)/scripts/verify_all.sh"
EOF
chmod +x "$HOOK"
echo "Installed local pre-push CI hook at $HOOK"
