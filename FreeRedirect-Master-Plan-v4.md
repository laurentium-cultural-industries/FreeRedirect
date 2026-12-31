# FreeRedirect 5.0.0 "Sovereign" — Master Plan v4.0 (Dec 2026, Final)

Supersedes `FreeRedirect-Master-Plan-v3.md`. Incorporates the **adversarial nanny-statism audit**, **Dec 2026 IETF/RFC updates**, and full **printer, fax, MFP scan-to-email bridge, and Microsoft ecosystem compatibility**.

---

## 1. Adversarial Nanny-Statism Audit & Removals

Every remaining client-side restriction from v3.0 and legacy 3.5.x was audited and eliminated or converted to a **warning with Expert Mode override**:

| Legacy / v3.0 Restriction | v4.0 / 5.0.0 State |
| :--- | :--- |
| Mandatory `cloudflare-dns.com` / `dns.google` DoH host permissions | **Removed.** Native OS `DNS.sys.mjs` (`TXT`/`MX`/`SRV`) is primary; custom DoH URL is opt-in only. |
| Hard block on bare CR/LF, malformed `Date:`, duplicate headers, or non-standard recipient regex | **Warnings-not-walls.** Strict lint runs by default; `expertMode: true` downgrades **all** errors to dismissible warnings (server decides). |
| Hard refusal on DKIM signing without `From:` | Default error + `expertAllowNoFrom: true` override for verifier/drafting tests. |
| Hard refusal on ARC sealing without matching `Authentication-Results:` | Default precondition check + `customArResults` / `expertAllowSyntheticAr` override. |
| Hard refusal on PGP UID / S-MIME SAN mismatch vs `From:` | **Warn-only** (`uidCheck.mismatch` / `sanCheck.mismatch`); never blocks signing or encryption. |
| Forced `Resent-To: undisclosed-recipients:;` | 3-way explicit choice: `inject` / `omit` / `custom`. |
| Always-stripped `Bcc:` and `Resent-Bcc:` | Toggleable `keepBccWire` and `emitResentBcc` (Expert). |
| Forced legacy header stripping groups | Individual toggles in `lib/strip_rules.js`: TB-internal, Mbox, Transport/DKIM, Trace (`Received`/`ARC`/`A-R`/`DKIM2`), Client (`User-Agent`/`X-Mailer`). |
| Forced `identity.smtpServerKey` / global pref mutation | **Eliminated** via direct privileged `TCPSocket` SMTP client (reserves `nsIMsgSend` strictly for OAuth2 fallback). |
| Forced `prefs.size = 12` overwrite bug | **Fixed.** Autocomplete min chars, drop `@`, and max rows are user-configurable. |
| Hardlocked `FCC` folder & CTE/charset | Arbitrary `fccFolderUri` override, per-part `CTE`, `charset`, `mimeStructure`, and `boundaryPrefix`. |
| Single-relay / no proxy / no raw TCP | Custom `EHLO`, `DSN`, `REQUIRETLS`, `BDAT` CHUNKING, `AUTH` pinning, per-relay SOCKS5/Tor, Direct-to-MX, multi-relay failover. |
| Export rejecting unknown future schema fields | Secret-redacted default export (opt-ins for creds & keys), `merge` + `replace` import preserving unknown fields. |

---

## 2. Dec 2026 Standards & Ecosystem Upgrades

- **RFC 9989 / 9990 / 9991 (DMARCbis, May 2026):** Correct **8-query** live DNS Tree Walk (replacing v3.0's outdated "5 labels"), honors `p`, `sp`, `np`, `psd`, `t` (`t=y`), `auth=`, flags historic removed `pct`/`rf`/`ri`.
- **IETF DKIM2 (`draft-ietf-dkim-dkim2-spec-12`, Dec 2026):** `lib/dkim2.js` implementing `Message-Instance` + `DKIM2-Signature`, reverse-diff JSON recipe `r=`, and chain verifier.
- **RFC 9580 (OpenPGP v6):** Vendored `openpgp@6.4.0` (`LGPL-3.0+`) in `lib/pgp.js`.
- **RFC 8617 (ARC):** `lib/arc.js` sealer + oversigning-safe `lib/dkim_verify.js` chain verifier, cross-checked with `dkimpy 1.1.8`.
- **RFC 8620 / 8621 (JMAP):** `sendViaJmap` (`upload` -> `Email/import` -> `EmailSubmission/set`).
- **RFC 8689 (`REQUIRETLS`) & RFC 3461 (`DSN`):** First-class in `lib/smtp_wire.js`.
- **RFC 8058:** One-click `List-Unsubscribe` + `List-Unsubscribe-Post` builder.

---

## 3. Printer, Fax, MFP Bridge & Microsoft Ecosystem Matrix

| Capability | Module | Protocol / Endpoint |
| :--- | :--- | :--- |
| IPP / IPPS Printing | `lib/printer_fax.js` | Binary RFC 8010/8011 (`Get-Printer-Attributes`, `Print-Job`, `copies`, `sides`, `media`) |
| JetDirect Raw TCP | `lib/printer_fax.js` + `smr_implementation.js` | Port `9100`, optional PJL wrapper + form-feed |
| LPR / LPD Printing | `lib/printer_fax.js` + `smr_implementation.js` | Port `515` (RFC 1179 frames) |
| Email-to-Print | `lib/printer_fax.js` | 6 vendor presets + ASCII/base64 `multipart/mixed` flattener |
| Email-to-Fax | `lib/printer_fax.js` | RFC 3192/3965, 9 gateway presets, E.164 normalization, cover sheet builder |
| Fax HTTPS APIs | `lib/http_transport.js` | Phaxio / Sinch, Telnyx Fax, Generic |
| LAN MFP SMTP Bridge | `smr_implementation.js` | `nsIServerSocket` (loopback default, opt-in `0.0.0.0` bind for scanner/MFP relay) |
| Microsoft Graph | `lib/http_transport.js` | `POST /v1.0/users/{user}/sendMail` raw MIME (`Content-Type: text/plain` -> `202`) + OAuth2 |
| M365 HVE | `lib/printer_fax.js` | `smtp.hve.mx.microsoft:587` STARTTLS (updated Dec 2026 endpoint) |
| Azure Comm Services | `lib/http_transport.js` | Email REST with HMAC-SHA256 signing |
| Microsoft Headers | `lib/printer_fax.js` | `Importance`, `X-Priority`, `Sensitivity`, `Disposition-Notification-To`, `Thread-Topic` |
| `winmail.dat` (TNEF) | `lib/printer_fax.js` | Pure-JS binary unpacker (`0x223E9F78`) extracting attachments & subject |

---

## 4. Architecture & Shipped Module Map

- `manifest.json` (`5.0.0`, `unlimitedStorage`, NO DoH host perms, optional `https://*/*`, `http://*/*`, `nativeMessaging`)
- `schema.json` (22 Experiment API functions incl. `queryDnsTcp`, 4 events)
- `smr_implementation.js` (thin classic-JS XPCOM bridge loading `lib/*` via `resource://freeredirect/lib/`)
- `smr_background.js` (mutex-locked IndexedDB queue, crash recovery `sending -> interrupted`, `IdentityTargetPool`, Cron, Watch Folder, MFP bridge, compose handoff, native daemon)
- `smr_addresses.html/.css/.js` + `ui/{preflight,palette,tab_compose,tab_transport,tab_crypto,tab_dns_studio,tab_automation}.js` (4-tab Modern Web Guidance workbench + Custom DNS Studio)
- `smr_options.html/.js` + `profiles.js`
- `lib/` (32 pure ES modules): `strip_rules`, `errors`, `dkim`, `dkim2`, `arc`, `dkim_verify`, `pgp`, `smime`, `vault`, `dns_check`, `dns_wire`, `dns_studio`, `dns_publish`, `mime_tools`, `markdown`, `calendar`, `exif_strip`, `canary_scrub`, `forensics`, `lint`, `printer_fax`, `smtp_wire`, `http_transport`, `routing`, `merge`, `zip_writer`, `cron`, `hooks`, `workflow`, `agent`, `storage_idb`, `report`
- `vendor/openpgp.min.mjs` (`openpgp@6.4.0`, `LGPL-3.0+`)
- `cli/` (`freeredirect_host.py`, `freeredirect_cli.py`, `freeredirect_mcp.py`, `freeredirect_agent_bridge.mjs`, `freeredirect_host.json`, `install_native_host.sh`)
- `tests/` (10 Node.js suites + Python `dkimpy 1.1.8` cross-verifier) + `scripts/test_live_thunderbird.py`
