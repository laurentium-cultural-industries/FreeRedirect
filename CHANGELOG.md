# Changelog

All notable changes to **FreeRedirect** (`freeredirect@laurentium.co`) are documented here.

## [5.0.0] — 2026-12-31 — "Sovereign"

### Agentic Layer, Zero-Dep MCP Server & Local Zero-Cost CI
- **Pure-ESM Agent Engine (`lib/agent.js`):** 11 composable tools (`craft_email`, `edit_headers`, `scrub_email`, `lint_email`, `inspect_forensics`, `keygen_dkim`, `sign_dkim`, `dns_studio`, `format_print_fax`, `dry_run_merge`, `plan_stealth_redirect`), JSON Schema exporter (`mcp`, `openai`, `anthropic`), and a multi-step BYO-LLM ReAct loop (`runAgentLoop`) supporting local Ollama / OpenAI-compatible and Anthropic endpoints with zero hardcoded URLs and human-in-the-loop draft staging.
- **Zero-Dependency Stdio MCP Server (`cli/freeredirect_mcp.py`) & Node Bridge (`cli/freeredirect_agent_bridge.mjs`):** Standard JSON-RPC 2.0 MCP server exposing **18 tools** (11 headless + 7 live Thunderbird daemon tools with `dry_run: true` safety defaults), **6 resources**, and **4 prompts**; unified `cli/freeredirect_cli.py` subcommands (`mcp`, `tools`, `call`, `agent`).
- **In-Workbench Agentic Copilot & REPL SDK:** Added Tab 4 *Agentic Copilot* card (`smr_addresses.html` + `ui/tab_automation.js`), Command Palette shortcut, `window.freeredirect.agent` SDK, and default `agentConfig` API-key redaction in `profiles.js`.
- **Agent Discoverability & Local Zero-Cost CI:** Added `AGENTS.md`, `llms.txt`, `skills/freeredirect/SKILL.md`, `scripts/verify_all.sh`, and `scripts/install_git_hooks.sh`; switched `.github/workflows/ci.yml` to manual `workflow_dispatch` so pushes stay clean while GitHub Actions billing is paused.

### Audit, Bug Fixes & Hardening Pass
- **Unified `presets` & `templates`:** Fixed the split where presets saved in the workbench (`presets`) were invisible to Options Filter Preset bindings, `smr_background.js` filter sync, CLI exports, and `profiles.js` JSON exports (`templates`). Both structures now stay synchronized on save, delete, and profile merge.
- **Fixed Autocomplete & Top-Level Options Prefs:** `smr_addresses.js` now reads top-level `autocompleteMinChars`, `autocompleteDropAt`, and `autocompleteMaxRows` written by `smr_options.js` (with fallback to legacy `stored.prefs`).
- **Fixed `listSmtpServers()` Hostname Display:** Fixed `renderSmtpSelector()` to read `s.hostname || s.host` (eliminating `undefined:587` labels).
- **Wired `remember`, `aliases`, and `closeonsuccess`:** Per-identity remembered settings (`saved[identityId]`), `Resent-From` alias datalist persistence, and `closeonsuccess` toggle persistence are now fully wired in `smr_addresses.js`.
- **Fixed `TO`/`CC`/`BCC` Preservation & Sent-Folder Copy:** `executeSend()` now preserves per-recipient `TO`/`CC`/`BCC` roles instead of flattening to `TO`, passes `fccFolderId` alongside `fccFolderUri`, and `smr_background.js` imports Sent copies (`saveSentCopyIfRequested`) after direct TCPSocket SMTP, Direct-MX, and HTTP/JMAP/Graph/ACS sends.
- **Fixed `enqueueJobObject` ID Preservation:** Caller-generated job IDs are now preserved so `sendJobNow({ id })` never misses the target job.
- **Fixed MFP Bridge 8-Bit Byte Preservation & 2-Step `AUTH PLAIN`:** `onSmtpCapture` keeps raw binary bytes intact when `scrub` is off and avoids lossy UTF-8 re-encoding when `scrub` is on. `startLocalSmtpServer()` now supports RFC 4954 two-step `AUTH PLAIN` for legacy printer/MFP firmware.
- **Fixed `testDkimKey()` `k` Tag & Vault Plaintext Scrub:** `lib/dkim.js` now returns `k` (`"ed25519"` / `"rsa"`) directly from `testDkimKey()`. Locking the Vault in `ui/tab_automation.js` now immediately scrubs plaintext passwords and private keys from `storage.local`.
- **Fixed Surgical MIME Content-Type Edits & Blueprint Imports:** `applySurgicalText()` now writes updated `Content-Type` headers, blueprint imports restore DKIM fields and refresh Pre-Flight, and header override inputs trigger live Pre-Flight updates on `input`.
- **Expanded `profiles.js` Portability:** Export, merge, and forget now cover `presets`, `recipientGroups`, `dnsPublisher`, `prefs`, and `cronJobs`, while redacting `dnsPublisher` tokens by default.
- **Fixed Headless/Early-Startup `m3p` Safety:** Added `getMainWin()` and `globalThis.PathUtils`/`IOUtils`/`TCPSocket` guards in `smr_implementation.js`.
- **Raised CLI Daemon Socket Limit:** Increased `cli/freeredirect_host.py` socket payload cap from 64 KB to 32 MB for large batch `.json` jobs.
- **Cleanup & Hot-Path Optimization:** Hoisted module-level `TextEncoder`/`TextDecoder` instances in `lib/mime_tools.js`, `lib/dns_wire.js`, and `lib/dns_studio.js`; removed duplicate `"vero_id"` in `TRACKING_PARAMS`; removed dead `cbCount`/`cbLength` in `smr_options.js`.
- **Tests, Docs & CI:** Added `tests/contracts_and_regression.test.mjs` (37/37 Node tests + 36/36 `dkimpy` Python checks), `.gitignore`, `.github/workflows/ci.yml`, `docs/CODEBASE_MAP.md`, `docs/DNS_STUDIO.md`, `docs/PRINTER_FAX_MICROSOFT.md`, `docs/SECURITY_AND_FREEDOM.md`, and upgraded `README.md`.

### Major 5.0.0 Features (Sovereign Milestone)
- **Custom DNS / DMARCbis (RFC 9989) / SPF / DKIM Studio:** `lib/dns_wire.js` (RFC 1035/8484 wire DNS, TCP/53 & DoT/853, propagation diff, FCrDNS v4/v6, user DNSBL), `lib/dns_studio.js` (SPF adjuster/linter/evaluator/flattener, DMARCbis adjuster/simulator/RUA XML+`.xml.gz`, DKIM SPKI bit auditor/scanner/3-step rotation/revocation, MTA-STS/TLS-RPT/BIMI/DANE TLSA builders, BIND/JSON/Terraform/Markdown export), `lib/dns_publish.js` (Cloudflare/PowerDNS/deSEC/Webhook with dry-run diff).
- **Printers, Fax & Microsoft Ecosystem:** IPP/IPPS (RFC 8010/8011), JetDirect 9100 + PJL, LPR 515 (RFC 1179), Email-to-Print (6 presets), Email-to-Fax (RFC 3192/3965, 9 presets + cover sheet), Phaxio/Telnyx Fax APIs, dual-mode LAN MFP SMTP bridge, Microsoft Graph raw MIME (`202`), M365 HVE, Azure ACS HMAC-SHA256, Exchange headers, and `winmail.dat` (TNEF) unpacker.
- **OpenPGP v6 & S/MIME CMS:** Vendored `openpgp@6.4.0` (`LGPL-3.0+`) with UID-mismatch override + pure-WebCrypto detached CMS `SignedData` with SAN-mismatch override (`openssl cms -verify` verified).
- **DKIM2 (`draft-ietf-dkim-dkim2-spec-12`):** `Message-Instance`, `DKIM2-Signature`, reverse-diff recipe `r=`, chain verification.
- **Scripting, Automation & CLI:** Web Worker sandboxed hooks + opt-in Full-Trust, `window.freeredirect` REPL, `Ctrl+K` Command Palette, `.frjob.json` blueprints, 5-field cron scheduler, Watch Folder (`nsIFile`), optional `nativeMessaging` loopback CLI daemon (`cli/`), and SHA-256 hash-chained audit log.
- **Direct-to-MX & Loopback Bench:** Native `DNS.mx()` delivery over `TCPSocket` port 25 and built-in `127.0.0.1` capture receiver.

## [4.0.0] — "Sealed & Integrated"
- Local PBKDF2-SHA256 (600k) + AES-256-GCM secret vault (`lib/vault.js`).
- Honest two-mode ARC sealer (`lib/arc.js`) and oversigning-safe inbound DKIM/ARC verifier (`lib/dkim_verify.js`).
- Bcc-SMTP `Authentication-Results` deliverability reporter (`lib/report.js`).
- Lossless ICC-safe JPEG, PNG (`iCCP`-safe), WebP (RIFF/VP8X), and Office DOCX/XLSX/PPTX (`STORED`) metadata scrubber (`lib/exif_strip.js`).
- In-memory `composeAction` / `onBeforeSend` compose handoff (no IMAP Drafts leak).
- Bulk folder archive repair + Trash-first safe replace-in-place.

## [3.7.0] — "Transport & Craft"
- Pure-JS RFC 5321/3461/8689 SMTP wire engine (`lib/smtp_wire.js`) over privileged `TCPSocket` + SOCKS5/Tor proxy adapter (`TRANSPARENT_PROXY_RESOLVES_HOST`), eliminating `identity.smtpServerKey` mutation and main-thread `startTLS()` crashes.
- HTTPS transports (`lib/http_transport.js`): JMAP (RFC 8620/8621), Amazon SES v2 (SigV4 + volatile header guard), Mailgun MIME, Postal Raw, Generic Webhook.
- Domain auto-routing, multi-relay failover, and `IdentityTargetPool` (`lib/routing.js`).
- Compose-from-scratch, `.eml`/`.mbox` drag-and-drop, thread stitching, full surgical MIME CRUD + inline `cid:` + >128 KB binary folding tokens.
- RFC 4180 CSV/JSON JIT mail-merge + row pager (`lib/merge.js`) + dry-run `.zip` export (`lib/zip_writer.js`).
- Tracking-link unwrapper & canary/watermark/homoglyph scanner/scrubber (`lib/canary_scrub.js`).
- 4-tab accessible workbench + Compact Mode + pinned Pre-Flight Strip.

## [3.6.0] — "Trustworthy"
- Shared `lib/strip_rules.js` imported via `resource://freeredirect/lib/strip_rules.js` by both `lib/mime_tools.js` and `smr_implementation.js`.
- IndexedDB binary store (`freeredirect_sovereign_db`), `headerMessageId`-keyed drafts, queue Promise mutex, and crash recovery (`sending → interrupted`).
- Native OS `DNS.sys.mjs` (`TXT`/`MX`/`SRV`), removing mandatory third-party DoH host permissions from `manifest.json`; RFC 9989 DMARCbis Tree Walk.
- DKIM Ed25519 runtime detection + ASN.1 OID `1.3.101.112` guard against Gecko Bug 2100611.
- Pre-send RFC 5322/6376/9989 linter (`lib/lint.js`) + Expert Mode.
- Secret-safe JSON export and forward-compatible merge import (`profiles.js`).

## [3.5.1] — Baseline
- Hardened RFC 6376/8463 DKIM engine, full trace-header removal, surgical MIME editor, standalone relays, persistent background queue, and folder import/replace.
