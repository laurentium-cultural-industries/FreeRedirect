---
name: freeredirect
description: Use FreeRedirect 5.0's 17 pure-ESM tools, durable workflow engine, headless CLI, or 29-tool stdio MCP server to craft RFC 5322 emails, perform surgical MIME/header edits, scrub trace/canary/EXIF metadata, unpack TNEF winmail.dat, convert legacy codecs (UUencode/RFC 934/mboxrd), verify/sign DKIM/DKIM2/ARC/OpenPGP/S-MIME, engineer SPF/DMARCbis (RFC 9989)/DKIM/DANE DNS records, format for print/scan/fax, or drive Thunderbird's persistent send queue.
---

# FreeRedirect 5.0 Agent Skill

## When to Use
- Crafting, linting, scrubbing, inspecting forensics on, or DKIM/DKIM2/ARC/OpenPGP/S-MIME signing and verifying raw RFC 5322 `.eml` messages.
- Executing clean stealth redirects (stripping `Resent-*`, `Received`, `Return-Path`, `Delivered-To`, `X-Original-To`, `DKIM-Signature`, regenerating `Message-ID`, replacing `To`/`Date`/body).
- Surgical MIME CRUD (`surgical_mime`), `winmail.dat` TNEF unpacking (`unpack_tnef`), legacy codecs (`legacy_codec`: UUencode/UUdecode, RFC 934/1153 digests, mboxrd, 7-bit ASCII), and durable checkpointed pause/resume workflows (`run_workflow`).
- Auditing or generating SPF, DMARCbis (RFC 9989), DKIM (RSA-2048/4096 & Ed25519), MTA-STS, TLS-RPT, BIMI, and DANE TLSA records, or parsing DMARC RUA `.xml`/`.xml.gz` reports.
- Formatting mail for full IPP/IPPS, JetDirect 9100 (PJL/PCL5/PS/ZPL II), LPR 515, eSCL/AirScan scanners, Email-to-Print, Email-to-Fax (RFC 3192/3965), T.37, Fax DSNs, or HylaFAX.
- Checking or managing Thunderbird's live FreeRedirect background queue, capabilities, audit log, relay probe, or MFP bridge via the `0600` loopback daemon.

## Invocation Paths

### 1. Preferred: MCP Server (`cli/freeredirect_mcp.py`)
Register `python3 /path/to/FreeRedirect/cli/freeredirect_mcp.py` as a stdio MCP server to call any of the **29 tools**:
- **17 Headless pure-ESM tools:** `craft_email`, `edit_headers`, `scrub_email`, `lint_email`, `inspect_forensics`, `keygen_dkim`, `sign_dkim`, `dns_studio`, `format_print_fax`, `dry_run_merge`, `plan_stealth_redirect`, `surgical_mime`, `crypto_auth`, `pgp_smime`, `unpack_tnef`, `run_workflow`, `legacy_codec`.
- **12 Live Thunderbird daemon tools:** `tb_status`, `tb_capabilities`, `tb_queue_list`, `tb_queue_drain`, `tb_queue_cancel`, `tb_send_job` (`dry_run: true` default), `tb_export_config`, `tb_import_config` (`dry_run: true` default), `tb_audit_list`, `tb_audit_verify`, `tb_probe_relay`, `tb_mfp_bridge`.
- **10 MCP Resources** (guides + `docs/references/*.md` + `schema.json` + `manifest.json`) and **5 MCP Prompts**.

### 2. Direct Headless CLI (Zero Dependencies)
```bash
# List available tool JSON Schemas (mcp | openai | anthropic | gemini)
node cli/freeredirect_agent_bridge.mjs tools --format gemini

# Run a durable workflow preset
python3 cli/freeredirect_cli.py workflow '{"preset":"forensic-scrub-and-lint","initialRawEmail":"From: a@example.org\r\nSubject: Hi\r\n\r\nBody\r\n"}'

# Call any tool directly
node cli/freeredirect_agent_bridge.mjs call surgical_mime --args '{"op":"list","rawEmail":"From: a@example.org\r\nSubject: Hi\r\n\r\nBody\r\n"}'
```

## Safety Rules
1. Always inspect outgoing `.eml` bytes with `lint_email` before proposing live delivery.
2. Keep `dry_run: true` on `tb_send_job` and `tb_import_config` until the user explicitly confirms sending or importing.
3. Never echo or commit DKIM private keys, SMTP passwords, or API tokens.
