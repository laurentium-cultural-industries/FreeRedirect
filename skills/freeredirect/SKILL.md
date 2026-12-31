---
name: freeredirect
description: Use FreeRedirect 5.0's pure-ESM tools, headless CLI, or stdio MCP server to craft RFC 5322 emails, perform surgical MIME/header edits, scrub trace/canary/EXIF metadata, lint/DKIM-sign messages, engineer SPF/DMARCbis (RFC 9989)/DKIM/DANE DNS records, format for print/fax, or drive Thunderbird's persistent send queue.
---

# FreeRedirect 5.0 Agent Skill

## When to Use
- Crafting, linting, scrubbing, inspecting forensics on, or DKIM-signing raw RFC 5322 `.eml` messages.
- Executing clean stealth redirects (stripping `Resent-*`, `Received`, `Return-Path`, `Delivered-To`, `X-Original-To`, `DKIM-Signature`, regenerating `Message-ID`, replacing `To`/`Date`/body).
- Auditing or generating SPF, DMARCbis (RFC 9989), DKIM (RSA-2048/4096 & Ed25519), MTA-STS, TLS-RPT, BIMI, and DANE TLSA records, or parsing DMARC RUA `.xml`/`.xml.gz` reports.
- Formatting mail for IPP/IPPS, JetDirect 9100, LPR 515, Email-to-Print, or Email-to-Fax (RFC 3192/3965).
- Checking or managing Thunderbird's live FreeRedirect background queue via the `0600` loopback daemon.

## Invocation Paths

### 1. Preferred: MCP Server (`cli/freeredirect_mcp.py`)
Register `python3 /path/to/FreeRedirect/cli/freeredirect_mcp.py` as a stdio MCP server to call any of the **18 tools** (`craft_email`, `edit_headers`, `scrub_email`, `lint_email`, `inspect_forensics`, `keygen_dkim`, `sign_dkim`, `dns_studio`, `format_print_fax`, `dry_run_merge`, `plan_stealth_redirect`, plus `tb_*` live daemon tools).

### 2. Direct Headless CLI (Zero Dependencies)
```bash
# List available tool JSON Schemas
node cli/freeredirect_agent_bridge.mjs tools --format mcp

# Call any tool with JSON on stdin or --args
node cli/freeredirect_agent_bridge.mjs call plan_stealth_redirect --args '{
  "rawEmail": "From: a@example.org\r\nTo: old@mid.test\r\nSubject: Hi\r\n\r\nOld body\r\n",
  "to": "dest@target.test",
  "date": "Fri, 01 Jan 2027 12:00:00 +0000",
  "messageIdDomain": "example.org"
}'

# Engineer DMARCbis (RFC 9989) & SPF records
node cli/freeredirect_agent_bridge.mjs call dns_studio --args '{
  "op": "dmarc_build",
  "params": { "p": "reject", "np": "reject", "adkim": "s", "aspf": "s", "rua": "mailto:dmarc@example.org" }
}'
```

## Safety Rules
1. Always inspect outgoing `.eml` bytes with `lint_email` before proposing live delivery.
2. Keep `dry_run: true` on `tb_send_job` and `tb_import_config` until the user explicitly confirms sending or importing.
3. Never echo or commit DKIM private keys, SMTP passwords, or API tokens.
