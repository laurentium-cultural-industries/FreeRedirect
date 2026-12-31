# FreeRedirect 5.0.0 "Sovereign"

[![License: GPL-2.0](https://img.shields.io/badge/license-GPL--2.0-blue.svg)](COPYING)
[![Thunderbird 153 ESR & 162+ Release](https://img.shields.io/badge/Thunderbird-153%20ESR%20%7C%20162%2B%20Release-0a84ff.svg)](#dual-track-compatibility)
[![MCP Server: 28 Tools](https://img.shields.io/badge/MCP%20Server-28%20Tools%20%7C%20Zero%20Deps-7c3aed.svg)](#agentic--mcp-integration)
[![Zero Runtime NPM Deps](https://img.shields.io/badge/runtime%20npm%20deps-0-brightgreen.svg)](#architecture)
[![Local CI](https://img.shields.io/badge/local%20CI-scripts%2Fverify__all.sh-brightgreen.svg)](#testing--local-zero-cost-ci)

**FreeRedirect** is an unrestricted, zero-telemetry, GPL-2.0 mail workbench and **agentic email engineering toolkit** for **Thunderbird** giving humans and AI agents byte-exact control over authoring, MIME surgery, forensic scrubbing, DNS/DMARC/SPF/DKIM engineering, cryptography, durable workflows, printers/fax, Microsoft 365 transports, and headless automation.

> **Core Ethos:** **Byte Sovereignty** (`preview === wire`) · **Warnings, Not Walls** (`Expert Mode` overrides) · **Zero Third-Party Leakage** (native OS DNS, zero telemetry, zero hardcoded DoH/RBL/LLM endpoints) · **Dual-Track Resilience** (32 pure ES modules in `lib/` with zero XPCOM/DOM imports) · **Human-in-the-Loop Agents** (staged drafts, durable pause/resume checkpoints & `dry_run: true` defaults).

---

## Architecture

```mermaid
flowchart LR
  AGENT["AI Agents & MCP Clients<br/>Claude · Cursor · Antigravity · Gemini · Ollama<br/>cli/freeredirect_mcp.py (29 tools)"]
  UI["4-Tab Workbench + Copilot + Options<br/>smr_addresses.* · ui/* (7) · smr_options.*"]
  LIB["Pure ESM Core — lib/ (32 modules)<br/>Incl. lib/agent.js & lib/workflow.js · Zero XPCOM/DOM"]
  BG["Background Service<br/>Mutex Queue · IDB Store · Cron · CLI Bridge"]
  ESR["TB 153 ESR Track<br/>Experiment API (22 fns)<br/>TCPSocket · SOCKS5/Tor · DNS.sys.mjs<br/>MFP SMTP Bridge · Watch Folder"]
  REL["TB 162+ Release Track<br/>Pure WebExtension HTTPS<br/>JMAP · MS Graph · ACS · SES · Mailgun<br/>IPP/IPPS · eSCL · Fax APIs · Custom DoH"]

  AGENT --> LIB
  AGENT --> BG
  UI --> LIB
  UI --> BG
  BG --> LIB
  BG --> ESR
  LIB --> REL
```

For the complete module-by-module inventory, monolith section maps, test coverage matrix, sequence diagrams, Experiment API table, `runtime.sendMessage` action table, and IndexedDB schema, see **[`docs/CODEBASE_MAP.md`](docs/CODEBASE_MAP.md)**.

---

## Documentation & Agent Discoverability

| Guide | Contents |
| :--- | :--- |
| **[`AGENTS.md`](AGENTS.md)** | AI coding/operator agent handbook: Gecko 128–162 policy, tool recipes, invariants, local CI & dual-track live TB harness |
| **[`llms.txt`](llms.txt)** | Concise LLM/agent discovery index with module map, references, and MCP/CLI entry points |
| **[`.agents/skills/`](.agents/skills/)** | Auto-discovered repo skills (`freeredirect` & `freeredirect-dev`; mirrored in [`skills/freeredirect/SKILL.md`](skills/freeredirect/SKILL.md)) |
| **[`docs/CODEBASE_MAP.md`](docs/CODEBASE_MAP.md)** | Full architectural map, Mermaid diagrams, all 32 `lib/` modules, monolith section maps, test matrix, 22 Experiment API functions, storage & IPC schemas |
| **[`docs/references/`](docs/references/)** | Curated technical digests: Thunderbird Dual-Track, Microsoft Mail APIs, Gecko Modern Web, and Dec 2026 RFC matrix |
| **[`docs/DNS_STUDIO.md`](docs/DNS_STUDIO.md)** | Custom TCP/53 & DoT/853 & DoH, propagation diff, FCrDNS/DNSBL, SPF flattener/evaluator, DMARCbis (RFC 9989) simulator & RUA `.xml.gz`, DKIM audit/rotation, DANE TLSA, live publisher |
| **[`docs/PRINTER_FAX_MICROSOFT.md`](docs/PRINTER_FAX_MICROSOFT.md)** | Full IPP/IPPS lifecycle, JetDirect 9100 PJL/PCL5/PS/ZPL II, LPR 515, eSCL/AirScan scanners, Email-to-Print/Fax/T.37/HylaFAX/SRFax/InterFAX, legacy codecs, LAN MFP SMTP Bridge, Microsoft Graph, M365 HVE, Azure ACS, `winmail.dat` TNEF unpacker |
| **[`docs/SECURITY_AND_FREEDOM.md`](docs/SECURITY_AND_FREEDOM.md)** | Freedom Matrix (F1–F10), Expert Mode, Vault (PBKDF2-SHA256 600k + AES-256-GCM), Worker hook sandbox, SHA-256 hash-chained audit log, CI gates |
| **[`docs/EXPLAINER_FOR_HUMANS.md`](docs/EXPLAINER_FOR_HUMANS.md)** / **[`docs/explainer.html`](docs/explainer.html)** | Zero-jargon beginner explainer with interactive sticky **Side-Glossary Add-On** cards & A1 Angela → Lexi → Madeline → Lexxxi walkthrough |
| **[`guides/hyperframes-a1-guide/watch.html`](guides/hyperframes-a1-guide/watch.html)** | Cute animated **HyperFrames** A1 user guide video with real live screenshots of FreeRedirect 5.0 being clicked |
| **[`workflows/README.md`](workflows/README.md)** | **10 built-in workflow presets** + 6 ready-to-run JSON workflows (headlined by A1 `stealth-no-dmarc-redirect`) |
| **`Install FreeRedirect (macOS).command`** | Double-click **one-click macOS installer** (`scripts/install_mac.sh` — clears quarantine, installs into TB profiles, optional CLI/MCP host) |
| **[`CHANGELOG.md`](CHANGELOG.md)** | Release history from `3.5.1` through `5.0.0 "Sovereign"` |
| **[`cli/README.md`](cli/README.md)** | Zero-dep MCP server (`freeredirect_mcp.py`, persistent NDJSON worker), Node bridge, native messaging daemon (`freeredirect_host.py`), and unified CLI (`freeredirect_cli.py`) |

---

## Agentic & MCP Integration

FreeRedirect ships a **zero-dependency agentic & durable workflow layer** with **zero hardcoded remote LLM endpoints** and **human-in-the-loop safety**:

1. **Stdio MCP Server (`cli/freeredirect_mcp.py`):** Exposes **29 tools** (17 pure-ESM offline email/MIME/crypto/TNEF/DNS/fax/print/scan/legacy/merge/workflow tools + 12 live Thunderbird daemon tools with `dry_run: true` defaults on `tb_send_job`/`tb_import_config`), **10 documentation/reference resources**, and **5 workflow prompts** over JSON-RPC 2.0 stdio:
   ```json
   {
     "mcpServers": {
       "freeredirect": {
         "command": "python3",
         "args": ["/path/to/freeredirect/cli/freeredirect_mcp.py"]
       }
     }
   }
   ```
2. **In-Workbench BYO-LLM Copilot (Tab 4 → *Agentic Copilot* & `Ctrl+K`):** Point FreeRedirect at local **Ollama** (`http://127.0.0.1:11434/v1/chat/completions`), any OpenAI-compatible server, or Anthropic; runs multi-step tool calls offline and stages modified RFC 5322 drafts for explicit operator review before sending. API keys are redacted automatically in default profile exports (`profiles.js`).
3. **Headless CLI & Workbench REPL SDK:**
   ```bash
   python3 cli/freeredirect_cli.py tools --format mcp
   python3 cli/freeredirect_cli.py call plan_stealth_redirect '{"from":"a@example.org","to":"b@target.test"}'
   python3 cli/freeredirect_cli.py mcp
   ```
   Inside the Thunderbird workbench DevTools console: `await window.freeredirect.agent.listTools()`, `callTool(name, args)`, and `run({ goal, ... })`.

---

## Feature Matrix

### 1. Crypto, Auth & Standards (Dec 2026)
- **DKIM (RFC 6376 / 8463):** RSA-2048/4096 (PKCS#1 & PKCS#8), Ed25519 (runtime detect + raw ASN.1 OID `1.3.101.112` guard against Gecko Bug 2100611), all 4 canonicalizations, `h=` oversigning, dual-signing, BIND-split TXT export, local self-verification. Cross-verified against `dkimpy 1.1.8`.
- **DKIM2 (`draft-ietf-dkim-dkim2-spec-12`):** `Message-Instance` + `DKIM2-Signature` with reverse-diff recipe `r=` and multi-hop chain verifier.
- **ARC (RFC 8617):** Two-mode precondition-checked sealer (`AAR → AMS → AS`) + oversigning-safe inbound verifier.
- **OpenPGP v6 (RFC 9580):** Vendored `openpgp@6.4.0` — ECC keygen, inline clearsign, PGP/MIME sign & encrypt, Autocrypt header, UID-mismatch warn-only override.
- **S/MIME CMS (RFC 5652 / 8551):** Pure-WebCrypto detached `SignedData` + X.509 SAN parser + warn-only override. Cross-verified with `openssl cms -verify`.
- **Local Passphrase Vault:** PBKDF2-SHA256 (600,000 iterations) + AES-256-GCM; locking immediately scrubs plaintext secrets from `storage.local`.

### 2. Custom DNS / DMARCbis / SPF / DKIM Studio
- **Native OS DNS (`DNS.sys.mjs`)** primary on ESR; **zero** hardcoded third-party DoH or RBL endpoints.
- Pure-JS **RFC 1035 / RFC 8484** wire DNS, custom **TCP/53 & DoT/853**, multi-resolver **propagation diff**, **FCrDNS** (IPv4 & IPv6 nibble PTR), and **user-configured DNSBL**.
- **SPF:** Mechanism adjuster, linter (>255B, >450B, `+all`, `ptr`, CIDR checks), RFC 7208 IPv4/IPv6 evaluator (10-lookup & void-lookup tracking), recursive flattener.
- **DMARCbis (RFC 9989, May 2026):** 8-query Tree Walk (`p`, `sp`, `np`, `psd`, `t`, `auth=`), tag builder, external `_report._dmarc` verifier, what-if simulator, and **RUA XML / `.xml.gz` gzip** analyzer.
- **DKIM & Companions:** SPKI bit-length auditor (1024 weak vs 2048+ strong vs Ed25519), 24-selector scanner, 3-step rotation planner, revocation (`p=`), MTA-STS, TLS-RPT, BIMI, **DANE TLSA (`3 1 1` / `3 1 2`)**, BIND/JSON/Terraform/Markdown zone export, and live DNS publisher (Cloudflare, PowerDNS, deSEC, Webhook with dry-run diff).

### 3. Transports, Printers, Fax & Microsoft Ecosystem
- **Direct Privileged `TCPSocket` SMTP/ESMTP/LMTP:** Zero `identity.smtpServerKey` mutation. Custom `EHLO`, `MAIL FROM <>`, `AUTH` pinning (`PLAIN`/`LOGIN`/`CRAM-MD5`/`XOAUTH2`/`NONE`), `BDAT` CHUNKING, `DSN`, `REQUIRETLS`, `SMTPUTF8`, `8BITMIME`, toggleable `Bcc:` wire strip, **per-relay SOCKS5/Tor proxy**, **Test / Probe Relay**, **Direct-to-MX**, domain auto-routing, and multi-relay failover.
- **HTTPS & JMAP:** JMAP (RFC 8620/8621), Amazon SES v2 (SigV4 + volatile header guard), Mailgun MIME (`o:tracking=no`/`o:dkim=no`), Postal Raw, Generic Webhook.
- **Microsoft Ecosystem:** Graph `sendMail` raw MIME (`202`), M365 High Volume Email (`smtp.hve.mx.microsoft:587`), Exchange Online Direct Send & XOAUTH2, Azure Communication Services (HMAC-SHA256), Exchange headers, and **`winmail.dat` (TNEF) unpacker**.
- **Printers & Fax:** IPP/IPPS (RFC 8010/8011), JetDirect 9100 + PJL, LPR 515 (RFC 1179), Email-to-Print (6 presets), Email-to-Fax (RFC 3192/3965, 9 presets + cover sheet), Phaxio/Telnyx Fax APIs, and dual-mode **LAN MFP SMTP Bridge** (`127.0.0.1` default, opt-in `0.0.0.0`, 2-step `AUTH PLAIN`/`LOGIN`).

### 4. Authoring, MIME Surgery, Scrubbing & Automation
- **4-Tab Accessible Workbench** + Compact Mode + pinned Pre-Flight Strip + native `<dialog>` `Ctrl+K` Command Palette + `hidden="until-found"` find-in-page tab sync + `light dark` color scheme.
- Compose from scratch, `.eml`/`.mbox` drag-and-drop, thread stitching, RFC 8058 List headers, Markdown (4 themes), AMP HTML, iCalendar invites, inline `cid:` images, full **Surgical MIME CRUD** + hex dump + >128 KB binary folding tokens.
- **Forensic Scrubbers:** Canonical `lib/strip_rules.js` toggles, tracking pixels, 30+ UTM params, SafeLinks/Proofpoint/Mimecast/Yahoo/Google/FB unwrapper, zero-width/soft-hyphen/Unicode-Tag/Bidi/homoglyph/CSS-beacon scrubber, ICC-safe JPEG, PNG, WebP, and Office DOCX/XLSX/PPTX (`STORED`) metadata scrubbers.
- **Batch & Automation:** RFC 4180 CSV/JSON JIT mail-merge + row pager + dry-run `.zip` export, race-safe `IdentityTargetPool` + jitter + `421` halving, 5-field Cron scheduler, crash-resilient IndexedDB queue (`sending → interrupted`), SHA-256 hash-chained audit log, Web Worker sandboxed hooks + opt-in Full-Trust + `window.freeredirect` REPL + `.frjob.json` blueprints, Watch Folder, and optional native-host loopback CLI daemon.

---

## Dual-Track Compatibility

| Capability | Thunderbird 153 ESR | Thunderbird 162+ Release |
| :--- | :---: | :---: |
| Pure MIME, Scrub, EXIF/Office, Lint, Merge, ZIP, Vault, OpenPGP, S/MIME, DKIM/DKIM2/ARC | Full | Full |
| HTTPS Transports (JMAP, MS Graph, ACS, SES v2, Mailgun, Postal, Webhook, Fax APIs, IPP/IPPS) | Full | Full |
| Native OS DNS (`DNS.sys.mjs`) / Custom TCP/53 & DoT/853 | Full | Custom DoH URL |
| Direct `TCPSocket` SMTP, SOCKS5/Tor, Direct-to-MX, Relay Probe | Full | HTTP/JMAP track |
| JetDirect 9100, LPR 515, LAN MFP SMTP Bridge, Watch Folder, Filter Action | Full | — |

Minimum manifest version: `128.0` (with runtime Ed25519 detection for TB 128 compatibility).

---

## Quickstart

### 1. Install in Thunderbird
1. Download `FreeRedirect-5.0.0.xpi` from the [latest GitHub Release](../../releases/latest) (or build locally below).
2. In Thunderbird: **Add-ons and Themes** (`Ctrl+Shift+A`) → gear icon → **Install Add-on From File…** → select `FreeRedirect-5.0.0.xpi`.
3. Press **`Ctrl+B`** (or click the FreeRedirect toolbar button) to open the 4-tab workbench—even with zero messages selected.
4. For cloud APIs (JMAP, Graph, SES, Mailgun, Fax APIs, LAN IPP) grant optional HTTP/HTTPS permissions when prompted inside **Transport, Print & Fax**.

### 2. Optional Native CLI Daemon Setup
```bash
bash cli/install_native_host.sh
# In Thunderbird: Automation & Audit → Connect CLI Daemon
python3 cli/freeredirect_cli.py status
python3 cli/freeredirect_cli.py queue
```

### 3. Build XPI Locally
```bash
zip -r dist/FreeRedirect-5.0.0.xpi \
  manifest.json schema.json COPYING l10n.js profiles.js \
  smr_addresses.html smr_addresses.css smr_addresses.js \
  smr_background.js smr_implementation.js \
  smr_options.html smr_options.css smr_options.js \
  lib ui skin vendor _locales \
  -x '*.pyc' '*/__pycache__/*'
```

---

## Testing & Local Zero-Cost CI

Run the complete verification pipeline locally (syntax checks, Node tests + agent/MCP + Freedom Gates, `dkimpy` Python cross-verification, and XPI hygiene audit — zero GitHub Actions billing required):

```bash
bash scripts/verify_all.sh

# Optional: install as a local git pre-push hook
bash scripts/install_git_hooks.sh
```

Or run individual stages directly:

```bash
# Node.js unit, integration, agent/MCP, contract & Freedom Guarantee gates (0 npm deps)
node --test tests/*.test.mjs

# Python dkimpy 1.1.8 cross-verification (36 checks: RSA-2048/4096, PKCS#1, Ed25519, 4 canons, dual-sign, ARC)
python3 -m pip install dkimpy pynacl authres dnspython
python3 tests/cross_verify_python.py
```

---

## License & Attribution

| Component | License | Source |
| :--- | :--- | :--- |
| FreeRedirect | **GPL-2.0** | [`COPYING`](COPYING) — based on Günter Gersdorf's *Simple Mail Redirection* |
| `vendor/openpgp.min.mjs` | **LGPL-3.0+** | `openpgp@6.4.0` — [`vendor/OPENPGP-LICENSE.txt`](vendor/OPENPGP-LICENSE.txt) |
| All other modules in `lib/`, `ui/`, `cli/` | **GPL-2.0** | Zero runtime npm dependencies |
