#!/usr/bin/env bash
# FreeRedirect 5.0 Local Zero-Cost CI Verification & XPI Audit Script.
# Runs the complete verification suite locally (no GitHub Actions required).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "=== [1/6] Node.js syntax check (all JS/MJS excl. vendor/.venv/.cache/guides/dist/node_modules) ==="
CHECK_COUNT=0
while IFS= read -r f; do
  node --check "$f"
  CHECK_COUNT=$((CHECK_COUNT + 1))
done < <(find . -maxdepth 3 \( -name '*.js' -o -name '*.mjs' \) -not -path './vendor/*' -not -path './.venv/*' -not -path './.cache/*' -not -path './guides/*' -not -path './dist/*' -not -path './node_modules/*' -not -path './.git/*' | sort)
# Also parse lib/*.js and ui/*.js explicitly as ESM so syntax bugs like stray parens cannot hide!
while IFS= read -r f; do
  node --input-type=module -e "import { readFileSync } from 'node:fs'; import { compileFunction } from 'node:vm'; const s = readFileSync(process.argv[1], 'utf8'); const stripped = s.replace(/^\s*import\b[^;]*;/gm, '').replace(/^\s*export\s+(?:default\s+)?/gm, ''); compileFunction(stripped, [], { filename: process.argv[1] });" "$f" 2>/dev/null || node --check "$f"
done < <(find lib ui -maxdepth 2 -name '*.js' | sort)
echo "PASSED: node --check ($CHECK_COUNT files)"

echo "=== [2/6] Python syntax check (CLI, MCP server, tests, live harness) ==="
python3 -m py_compile cli/freeredirect_host.py cli/freeredirect_cli.py cli/freeredirect_mcp.py tests/cross_verify_python.py scripts/test_live_thunderbird.py
rm -rf cli/__pycache__ tests/__pycache__ scripts/__pycache__
echo "PASSED: py_compile (5 Python files)"

echo "=== [3/6] Codebase map zero-drift check ==="
node scripts/check_map.mjs

echo "=== [4/6] Node.js test suite (unit, integration, agent/MCP, workflows, contracts, Freedom Gates) ==="
node --test tests/*.test.mjs

echo "=== [5/6] Python dkimpy cross-verification ==="
PY_BIN=""
if [[ -x ".venv/bin/python" ]]; then
  PY_BIN=".venv/bin/python"
elif python3 -c "import dkim, authres, nacl" 2>/dev/null; then
  PY_BIN="python3"
fi
if [[ -n "$PY_BIN" ]]; then
  "$PY_BIN" tests/cross_verify_python.py
else
  echo "SKIPPED: dkimpy not installed in PATH or .venv (install with: pip install dkimpy pynacl authres dnspython)"
fi

echo "=== [6/6] Clean XPI build & exclusion audit ==="
mkdir -p dist
rm -f dist/FreeRedirect-5.0.0.xpi dist/FreeRedirect-5.0.0-full.zip
zip -r -q dist/FreeRedirect-5.0.0.xpi \
  manifest.json schema.json COPYING l10n.js profiles.js \
  smr_addresses.html smr_addresses.css smr_addresses.js \
  smr_background.js smr_implementation.js \
  smr_options.html smr_options.css smr_options.js \
  lib ui skin vendor _locales \
  -x '*.pyc' '*/__pycache__/*'
zip -r -q dist/FreeRedirect-5.0.0-full.zip . \
  -x '.venv/*' '.cache/*' 'dist/*' '.git/*' 'node_modules/*' '*/node_modules/*' 'guides/*/out/*.mp4' '*/__pycache__/*' '*.pyc'

unzip -t dist/FreeRedirect-5.0.0.xpi >/dev/null
unzip -t dist/FreeRedirect-5.0.0-full.zip >/dev/null
unzip -l dist/FreeRedirect-5.0.0.xpi | awk '{print $4}' | grep -q '^manifest.json$'
if unzip -l dist/FreeRedirect-5.0.0.xpi | awk '{print $4}' | grep -Eq '^(tests|docs|cli|scripts|skills|guides|workflows|Install|\.agents|\.cache|\.venv|\.github|\.git|README\.md|AGENTS\.md|llms\.txt|CHANGELOG\.md|FreeRedirect-Master-Plan)'; then
  echo "ERROR: Forbidden dev/doc/test/skill/guide/workflow path leaked into XPI!" >&2
  exit 1
fi
echo "PASSED: XPI ($(du -h dist/FreeRedirect-5.0.0.xpi | awk '{print $1}')) & Full ZIP ($(du -h dist/FreeRedirect-5.0.0-full.zip | awk '{print $1}')) verified clean."
