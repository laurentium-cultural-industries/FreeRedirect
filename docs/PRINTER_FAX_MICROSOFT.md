# Printers, Fax & Microsoft Ecosystem Guide

FreeRedirect 5.0 treats physical output devices, fax gateways, and Microsoft 365 / Exchange pipelines as first-class transports alongside SMTP and JMAP. Core logic lives in [`lib/printer_fax.js`](../lib/printer_fax.js), [`lib/http_transport.js`](../lib/http_transport.js), and the dual-mode SMTP bridge in [`smr_implementation.js`](../smr_implementation.js).

---

## 1. Direct & Gateway Printing

| Protocol / Method | Port / Scheme | Track | Implementation |
| :--- | :--- | :--- | :--- |
| **IPP / IPPS (RFC 8010 / 8011)** | `ipp://`, `ipps://` (631) | ESR + TB 162+ Release | Pure-JS binary encoder/decoder (`encodeIppRequest`, `decodeIppResponse`). Supports `Get-Printer-Attributes` and `Print-Job` with `copies`, `sides` (`one-sided`, `two-sided-long-edge`, `two-sided-short-edge`), and `media`. Requires optional `http://*/*` or `https://*/*` permission for LAN/HTTPS printers. |
| **Raw JetDirect + PJL** | TCP `9100` | TB 153 ESR | `buildJetDirectPayload()` wraps output with optional `@PJL JOB` / `@PJL ENTER LANGUAGE` header, form-feed (`0x0C`), and `@PJL EOJ`, transmitted via `messenger.smr.sendRawTcp()`. |
| **LPR / LPD (RFC 1179)** | TCP `515` | TB 153 ESR | `buildLprJobFrames()` builds control file (`cfa...`), data file (`dfa...`), and LPD command frames (`0x02` queue receive, `0x02` ctrl, `0x03` data). |
| **Email-to-Print** | SMTP / HTTP | ESR + Release | 6 vendor presets (`PRINTER_GATEWAY_PRESETS`) + `formatMessageForPrintGateway()` producing clean ASCII/base64 `multipart/mixed` payloads stripped of hostile HTML scripts. |

---

## 2. Fax Integration (Email-to-Fax + Cloud Fax APIs)

### Email-to-Fax (RFC 3192 / 3965)
- **9 built-in gateway presets (`FAX_GATEWAY_PRESETS`)** covering standard RFC 3192 `FAX=+15551234567@domain` syntax and major commercial/self-hosted gateways (including HylaFAX / Asterisk / FreeSWITCH patterns).
- **E.164 normalization (`normalizeFaxE164`)** strips spaces, dashes, and parentheses while preserving `+` and country codes.
- **Cover sheet generator (`buildFaxCoverSheet`)** prepends a crisp plain-text cover page when `To` name is provided.
- **`formatMessageForFaxGateway()`** formats the outgoing message into fax-gateway-friendly `multipart/mixed` with RFC 3965 headers and automatically inserts the computed fax address as recipient #1.

### Direct Fax HTTPS APIs (`lib/http_transport.js`)
- **Phaxio / Sinch Fax API** and **Telnyx Programmable Fax API** via `sendViaFaxApi()`.
- Works on both **TB 153 ESR** and **TB 162+ Release** (uses `optional_permissions: ["https://*/*"]`).

---

## 3. Dual-Mode Local / LAN MFP SMTP Bridge

FreeRedirect embeds an `nsIServerSocket` ESMTP receiver inside `smr_implementation.js` (`startLoopbackSmtp` / `stopLoopbackSmtp`):

- **Default (Safe Loopback Mode):** Binds strictly to `127.0.0.1` for zero-risk wire capture, regression testing, and local app integration.
- **Opt-In LAN MFP Mode (`bindLan: true`):** Binds to `0.0.0.0` so office MFPs, scanners, copiers, and legacy network printers can **Scan-to-Email** directly into Thunderbird / FreeRedirect.
- **Authentication & ACLs:**
  - Supports **both** inline `AUTH PLAIN <b64>` and **two-step `AUTH PLAIN` (RFC 4954 §4)** + **`AUTH LOGIN`** (common on older HP, Ricoh, Kyocera, Brother, and Xerox firmware).
  - Supports optional `allowedIps` source-IP allowlist.
- **Auto-Relay Pipeline (`smr_background.js` `onSmtpCapture`):**
  1. Logs every capture into the SHA-256 hash-chained audit log (`event: "mfp-capture"`).
  2. Preserves exact 8-bit wire bytes (`bytesToLatin1` / `strToWireBytes`) with optional `bridgeConfig.scrub` header/metadata scrubbing.
  3. Optionally DKIM-signs the scanned message before re-injecting it through any configured relay, JMAP, Microsoft Graph, SES, or Mailgun backend.

---

## 4. Microsoft 365 & Exchange Ecosystem

### Outgoing Transports
| Mode | Protocol | Details |
| :--- | :--- | :--- |
| **Microsoft Graph `sendMail`** | HTTPS (Port 443) | Sends raw RFC 5322 MIME as base64 with `Content-Type: text/plain` (per Graph spec) and expects `202 Accepted`. Includes `fetchMicrosoftOAuthToken()` client-credentials helper. Works on TB 162+ Release! |
| **M365 High Volume Email (HVE)** | SMTP STARTTLS (`smtp.hve.mx.microsoft:587`) | Built-in preset in `MICROSOFT_RELAY_PRESETS` for bulk internal/transactional sending. |
| **Exchange Online Direct Send & XOAUTH2** | SMTP (`*.mail.protection.outlook.com:25` / `smtp.office365.com:587`) | Direct `TCPSocket` SMTP with `AUTH XOAUTH2` or `NONE` (Direct Send), plus `nsIMsgSend` OAuth2 fallback for Thunderbird-managed identities (`authMethod = 10`). |
| **Azure Communication Services (ACS) Email** | HTTPS (Port 443) | Pure-WebCrypto HMAC-SHA256 request signing (`sendViaAzureCommServices`). |

### Exchange / Outlook Headers & `winmail.dat` (TNEF)
- **`buildMicrosoftHeaders()`** emits:
  - `Importance` (`high` / `normal` / `low`) paired with `X-Priority` (`1` / `3` / `5`)
  - `Sensitivity` (`Personal`, `Private`, `Company-Confidential`)
  - `Disposition-Notification-To` (read receipt request)
  - `Thread-Topic`
- **`parseTnefWinmailDat()`** decodes Microsoft TNEF (`0x223E9F78` signature) binaries directly in the browser, extracting embedded subject and attachment bytes straight into the active draft without external tools.

### Error Decoding
[`lib/errors.js`](../lib/errors.js) recognizes Microsoft-specific SMTP rejections including `550 5.7.515` (Access denied — sending domain does not meet Microsoft's required authentication/DMARC standards) and translates them into actionable diagnostics.
