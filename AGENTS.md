# AGENTS.md — Operating & Engineering Guide for AI Agents

This repository contains **FreeRedirect 5.0.0 "Sovereign"** (`freeredirect@laurentium.co`), an unrestricted, GPL-2.0, zero-telemetry email authoring, MIME surgery, cryptography, DNS Studio, printer/fax, and Microsoft 365 workbench for Thunderbird (153 ESR & 162+ Release).

---

## 1. Using FreeRedirect as an Agent (MCP & Headless CLI)

FreeRedirect ships a **zero-dependency stdio MCP server** that works **both with and without Thunderbird running**:

```json
{
  "mcpServers": {
    "freeredirect": {
      "command": "python3",
      "args": ["/ABSOLUTE/PATH/TO/FreeRedirect/cli/freeredirect_mcp.py"]
    }
  }
}
```

### Exposed MCP Capabilities
- **17 Headless Pure-ESM Tools** (via persistent NDJSON `cli/freeredirect_agent_bridge.mjs serve` → `lib/agent.js`, zero network I/O unless explicitly configured):
  `craft_email`, `edit_headers`, `scrub_email`, `lint_email`, `inspect_forensics`, `keygen_dkim`, `sign_dkim`, `dns_studio`, `format_print_fax`, `dry_run_merge`, `plan_stealth_redirect`, `surgical_mime`, `crypto_auth`, `pgp_smime`, `unpack_tnef`, `run_workflow`, `legacy_codec`.
- **12 Live Thunderbird Daemon Tools** (via `0600` Unix socket + 256-bit bearer token):
  `tb_status`, `tb_capabilities`, `tb_queue_list`, `tb_queue_drain`, `tb_queue_cancel`, `tb_send_job` (**`dry_run: true` by default**), `tb_export_config`, `tb_import_config` (**`dry_run: true` by default**), `tb_audit_list`, `tb_audit_verify`, `tb_probe_relay`, `tb_mfp_bridge`.
- **10 MCP Resources:** `freeredirect://docs/codebase-map`, `dns-studio`, `printer-fax-microsoft`, `security-and-freedom`, `references/thunderbird-dual-track`, `references/microsoft-mail-apis`, `references/mozilla-gecko-modern-web`, `references/email-standards-rfcs`, `schema/experiment-api`, `manifest`.
- **5 MCP Prompts:** `craft-authenticated-email`, `audit-domain-dns`, `scrub-and-redirect`, `setup-mfp-bridge`, `run-durable-email-workflow`.

### Direct CLI Usage (No MCP Needed)
```bash
python3 cli/freeredirect_cli.py tools --format gemini
python3 cli/freeredirect_cli.py call lint_email --args '{"rawEmail":"From: a@example.org\r\nSubject: Hi\r\n\r\nBody\r\n"}'
python3 cli/freeredirect_cli.py workflow '{"preset":"forensic-scrub-and-lint","initialRawEmail":"From: a@example.org\r\nSubject: Hi\r\n\r\nBody\r\n"}'
python3 cli/freeredirect_cli.py agent --endpoint http://127.0.0.1:11434/v1/chat/completions --model qwen2.5:14b --goal "..." --input in.eml --output out.eml
```

---

## 2. Hard Engineering Invariants (Do Not Violate)

1. **Zero Hardcoded Third-Party Endpoints (Freedom Gate 1):** Never add `cloudflare-dns.com`, `dns.google`, telemetry URLs, hardcoded RBLs, or hardcoded LLM endpoints (including `generativelanguage.googleapis.com`) into `manifest.json`, `lib/`, `ui/`, or root scripts. All remote endpoints (DoH, DNSBL, HTTP backends, LLM endpoints) MUST be user-supplied.
2. **Zero Runtime npm Dependencies:** Only explicitly audited `vendor/openpgp.min.mjs` (`openpgp@6.4.0`, `LGPL-3.0+`) is bundled. Keep `lib/` 100% pure ES modules with zero XPCOM or DOM imports.
3. **Classic JS in `smr_implementation.js`:** Loaded by Thunderbird via `Services.scriptloader.loadSubScript`. Never add top-level `import` or `export` statements; import shared pure modules via `ChromeUtils.importESModule("resource://freeredirect/lib/...")`.
4. **Byte Sovereignty (`preview === wire`):** Any message transform MUST flow through `buildFinalMessageBytes()` in `smr_addresses.js` (and `lib/agent.js` for headless tools) so preview bytes match wire bytes exactly.
5. **Secret-Safe Exports (Freedom Gate 2):** Any new secret/credential field stored in `storage.local` MUST be redacted by default in `profiles.js` (`redactExportData`).
6. **Human-in-the-Loop Sending:** Agent tools stage `.eml` drafts in memory or default to `dry_run: true`. Never auto-transmit mail without explicit operator confirmation (`dry_run: false` or user clicking Send).
7. **Browser / Gecko Support Policy (Thunderbird 128 ESR → 162+ Release):** Prefer native HTML/CSS/Web APIs with lightweight dependency-free fallbacks (≤20 lines) for features newer than Gecko 128 ESR (e.g., `<dialog closedby="any">`, `light-dark()`). Keep `manifest_version: 2` — do not blindly apply Chrome MV3 service-worker rules.

---

## 3. Local Zero-Cost Verification (Replaces GitHub Actions While Billing Is Paused)

Run the full verification pipeline locally before every commit/push:

```bash
bash scripts/verify_all.sh
python3 scripts/test_live_thunderbird.py
```

Or install it as an automatic `pre-push` git hook:

```bash
bash scripts/install_git_hooks.sh
```

`scripts/verify_all.sh` runs:
1. `node --check` on every `.js` and `.mjs` file (excluding `vendor/`).
2. `python3 -m py_compile` on all `cli/*.py`, `tests/*.py`, and `scripts/test_live_thunderbird.py`.
3. Zero-drift codebase map validation (`node scripts/check_map.mjs`).
4. Full `node --test tests/*.test.mjs` suite (unit, integration, durable workflows, MCP/Agent, contracts, and Freedom Gates 1–5).
5. Python `dkimpy` cross-verification (`tests/cross_verify_python.py`) when `.venv/bin/python` or `dkimpy` is installed.
6. Clean `dist/FreeRedirect-5.0.0.xpi` build & hygiene audit (ensuring `manifest.json` at root and zero `tests/`, `docs/`, `cli/`, `scripts/`, `skills/`, `.agents/`, `.cache/`, `.venv/`, `.github/`, or `.git/` leaks).

---

## 4. Key Map
- Full codebase map: [`docs/CODEBASE_MAP.md`](docs/CODEBASE_MAP.md)
- Curated reference digests: [`docs/references/`](docs/references/)
- DNS Studio spec: [`docs/DNS_STUDIO.md`](docs/DNS_STUDIO.md)
- Printers, Fax & Microsoft 365: [`docs/PRINTER_FAX_MICROSOFT.md`](docs/PRINTER_FAX_MICROSOFT.md)
- Security & Freedom Charter: [`docs/SECURITY_AND_FREEDOM.md`](docs/SECURITY_AND_FREEDOM.md)
- Zero-Jargon Explainer + Side Glossary: [`docs/EXPLAINER_FOR_HUMANS.md`](docs/EXPLAINER_FOR_HUMANS.md) / [`docs/explainer.html`](docs/explainer.html)
- 10 Premade Workflows (incl. A1 `stealth-no-dmarc-redirect`): [`workflows/README.md`](workflows/README.md)
- Cute HyperFrames A1 Video Guide: [`guides/hyperframes-a1-guide/watch.html`](guides/hyperframes-a1-guide/watch.html)
- macOS One-Click Installer: `Install FreeRedirect (macOS).command` / [`scripts/install_mac.sh`](scripts/install_mac.sh)
