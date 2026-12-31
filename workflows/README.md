# FreeRedirect 5.0 Premade Workflows

Ready-to-run JSON workflows for the durable workflow engine (`lib/workflow.js`) and headless CLI / MCP server.

| File | Preset | What It Does |
| :--- | :--- | :--- |
| **`a1-angela-to-lexxxilow-stealth-redirect.json`** | `stealth-no-dmarc-redirect` | **Flagship A1 Demo:** `angela.white@example.org` → `lexi.laurent@fake.domain` (Dec 30 12:30 PM) → edited by `madeline.marlowe@fake.domain` (new body, Date updated to Dec 31 2026, all `Resent-*`/`Received:`/`Delivered-To:`/`fake.domain` traces stripped, `Message-ID` regenerated on `example.org`) → sent to `lexxxilow@onlyfriends.xxx` with DMARC off on `example.org`. |
| **`a2-dmarc-aligned-dkim-redirect.json`** | `dmarc-aligned-custom-dkim-redirect` | Same clean redirect, ready to attach your own Ed25519/RSA DKIM key so it even passes strict `p=reject` DMARC! |
| **`a3-forensic-scrub-and-canary-nuke.json`** | `forensic-scrub-and-lint` | Strips `Received:` hops, `X-Mailer`, UTM parameters, tracking links, hidden Unicode canaries, and EXIF metadata. |
| **`a4-dns-domain-hardening-audit.json`** | `dns-full-domain-audit` | Lints SPF, builds DMARCbis (RFC 9989) `p=reject`/`np=reject`, plans DKIM rotation (incl. Ed25519), and generates MTA-STS/TLS-RPT records. |
| **`a5-print-and-t37-fax-dispatch.json`** | `print-or-fax-package` | Scrubs trackers and wraps the email for ITU-T T.37 fax / Email-to-Print / JetDirect / LPR dispatch. |
| **`a6-batch-mail-merge-preflight.json`** | `batch-mail-merge-preflight` | Runs an uncapped `dry_run_merge` (`limit: 0`) over CSV/JSON rows and lints the template before sending. |

## All 10 Built-In Presets (`lib/workflow.js`)
1. `stealth-no-dmarc-redirect` *(A1 Flagship)*
2. `stealth-redirect-and-sign`
3. `dmarc-aligned-custom-dkim-redirect`
4. `forensic-scrub-and-lint`
5. `dns-full-domain-audit`
6. `print-or-fax-package`
7. `pgp-signed-encrypted-dispatch`
8. `tnef-unpack-and-clean-forward`
9. `legacy-digest-and-ascii-archive`
10. `batch-mail-merge-preflight`

## Run Any Premade Workflow (1 Line)
```bash
python3 cli/freeredirect_cli.py workflow workflows/a1-angela-to-lexxxilow-stealth-redirect.json
```
Or list all 10 presets via MCP / CLI:
```bash
python3 cli/freeredirect_cli.py call run_workflow --args '{"action":"list_presets"}'
```
