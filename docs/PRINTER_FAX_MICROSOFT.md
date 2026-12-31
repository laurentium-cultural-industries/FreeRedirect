# Printers, Fax & Microsoft Ecosystem Guide

FreeRedirect 5.0 treats physical output devices, fax gateways, and Microsoft 365 / Exchange pipelines as first-class transports alongside SMTP and JMAP. Core logic lives in [`lib/printer_fax.js`](../lib/printer_fax.js), [`lib/http_transport.js`](../lib/http_transport.js), and the dual-mode SMTP bridge in [`smr_implementation.js`](../smr_implementation.js).

---

## 1. Direct, Raw & Gateway Printing

| Protocol / Method | Port / Scheme | Track | Implementation |
| :--- | :--- | :--- | :--- |
| **IPP / IPPS (RFC 8010 / 8011)** | `ipp://`, `ipps://` (631) | ESR + TB 162+ Release | Pure-JS binary encoder/decoder (`encodeIppRequest`, `decodeIppResponse`). Full job lifecycle: `ippGetPrinterAttributes`, `ippValidateJob`, `ippCreateJob`, `ippSendDocument`, `ippPrintJob`, `ippGetJobs` (`groups.jobs[]`), `ippGetJobAttributes`, `ippCancelJob`, plus opcodes for `HOLD_JOB`, `RELEASE_JOB`, `RESTART_JOB`, `PAUSE_PRINTER`, `RESUME_PRINTER`, and `PURGE_JOBS`. Supports `copies`, `sides`, `media`, `orientation`, `printQuality`, `colorMode`, `finishings`, `mediaSource`, `outputBin`, and `jobPriority`. |
| **Raw JetDirect + PJL / PCL5 / PS / ZPL** | TCP `9100` | TB 153 ESR | `buildJetDirectPayload()` supports `copies`, `duplex`, `binding`, `paper`, `tray`, `resolution`, `economode`, `staple`, `language`, `displayMessage`, and `jobPin` secure pull-print. Also includes `buildPjlQuery()` / `parsePjlResponse()`, `buildPlainTextToPcl()`, `buildPlainTextToPostScript()`, and `buildZplLabelPayload()` (Zebra thermal labels). |
| **LPR / LPD (RFC 1179)** | TCP `515` | TB 153 ESR | `buildLprJobFrames()` (`filterMode`, `copies`, `bannerClass`, `bannerName`, `indent`, `width`, `mailWhenDone`), plus `buildLprQueueQuery()` and `buildLprRemoveJob()`. |
| **Email-to-Print** | SMTP / HTTP | ESR + Release | **11 vendor presets** (`PRINTER_GATEWAY_PRESETS`, incl. HP, Canon, Epson, Brother, Xerox, Ricoh, Konica Minolta, Kyocera, Lexmark, Sharp) + `formatMessageForPrintGateway()`. |

---

## 2. Network Scanning (eSCL / AirScan)
- Pure-JS Mopria eSCL / Apple AirScan REST+XML client in `lib/printer_fax.js`:
  - `parseEsclScannerCapabilities(xml)` — extracts resolutions, color modes, document formats, input sources (Platen/ADF), and scan bounds.
  - `buildEsclScanSettingsXml(opts)` — emits valid `scan:ScanSettings` XML.
  - `esclGetCapabilities(baseUrl, fetchImpl)` & `esclScanDocument(baseUrl, opts, fetchImpl)` — works on both TB 153 ESR and TB 162+ Release (with optional host permission).

---

## 3. Fax Integration (Email-to-Fax, T.37, HylaFAX & Cloud Fax APIs)

### Email-to-Fax (RFC 3192 / 3965), T.37 & HylaFAX
- **14 built-in gateway presets (`FAX_GATEWAY_PRESETS`)** covering standard RFC 3192 `FAX=+15551234567@domain`, InterFAX, mFax/Documo, etherFAX, Asterisk/FreeSWITCH Spandsp, Cisco/Grandstream T.38 ATA, and HylaFAX patterns.
- **E.164 normalization (`normalizeFaxE164`)**, **cover sheet generator (`buildFaxCoverSheet`)**, and **`formatMessageForFaxGateway()`**.
- **ITU-T T.37 (`formatMessageForT37Fax`)**, **Fax status DSN parser (`parseFaxStatusDsn`)**, and **HylaFAX command generator (`buildHylafaxJobCommands`)**.

### Direct Fax HTTPS APIs (`lib/http_transport.js`)
- **Phaxio / Sinch**, **Telnyx**, **SRFax**, and **InterFAX** via `sendViaFaxApi()` (plus generic fax webhook).
- Works on both **TB 153 ESR** and **TB 162+ Release** (uses `optional_permissions: ["https://*/*"]`).

---

## 4. Legacy Mail Codecs & Digests (`lib/printer_fax.js`)
Exposed directly and via the **`legacy_codec`** MCP/agent tool:
- **UUencode / UUdecode:** `uuencode(bytes, filename, mode)` & `uudecode(text)`
- **RFC 934 / 1153 Digests:** `packRfc934Digest(messages, meta)` & `burstRfc934Digest(text)`
- **mboxrd Reader:** `parseMboxrd(text)` (reverses `>From ` escaping)
- **7-bit ASCII Transliterator:** `transliterateToAscii7Bit(text)`

---

## 5. Dual-Mode Local / LAN MFP SMTP Bridge

FreeRedirect embeds an `nsIServerSocket` ESMTP receiver inside `smr_implementation.js` (`startLoopbackSmtp` / `stopLoopbackSmtp`):

- **Default (Safe Loopback Mode):** Binds strictly to `127.0.0.1` for zero-risk wire capture, regression testing, and local app integration.
- **Opt-In LAN MFP Mode (`bindLan: true`):** Binds to `0.0.0.0` so office MFPs, scanners, copiers, and legacy network printers can **Scan-to-Email** directly into Thunderbird / FreeRedirect.
- **Authentication, ESMTP & ACLs:**
  - Supports **both** inline `AUTH PLAIN <b64>` and **two-step `AUTH PLAIN` (RFC 4954 §4)** + inline/two-step **`AUTH LOGIN`** (`AUTH=LOGIN` advertised for legacy HP, Ricoh, Kyocera, Brother, and Xerox firmware).
  - Strips ESMTP envelope params (`SIZE=...`, etc.) via `stripEsmtpEnvelope()` on `MAIL FROM` / `RCPT TO`, supports `BDAT <len> [LAST]` CHUNKING, `VRFY`, `HELP`, configurable `maxCaptures` (default `500`, `0` = unlimited), and optional `allowedIps` source-IP allowlist.
- **Auto-Relay Pipeline (`smr_background.js` `onSmtpCapture`):**
  1. Logs every capture into the SHA-256 hash-chained audit log (`event: "mfp-capture"`).
  2. Preserves exact 8-bit wire bytes (`bytesToLatin1` / `strToWireBytes`) with optional `bridgeConfig.scrub` header/metadata scrubbing.
  3. Optionally DKIM-signs the scanned message before re-injecting it through any configured relay, JMAP, Microsoft Graph, SES, or Mailgun backend.

---

## 6. Microsoft 365 & Exchange Ecosystem

### Outgoing Transports
| Mode | Protocol | Details |
| :--- | :--- | :--- |
| **Microsoft Graph `sendMail`** | HTTPS (Port 443) | Sends raw RFC 5322 MIME as base64 with `Content-Type: text/plain` (per Graph spec) and expects `202 Accepted`. Includes `fetchMicrosoftOAuthToken()` client-credentials helper. Works on TB 162+ Release! |
| **M365 High Volume Email (HVE)** | SMTP STARTTLS (`smtp.hve.mx.microsoft:587`) | Built-in preset in `MICROSOFT_RELAY_PRESETS` (GA Mar 31, 2026; Basic Auth supported until **Sep 2028**). |
| **Exchange Online Direct Send & XOAUTH2** | SMTP (`*.mail.protection.outlook.com:25` / `smtp.office365.com:587`) | Direct `TCPSocket` SMTP with `AUTH XOAUTH2` or `NONE` (Direct Send), plus `nsIMsgSend` OAuth2 fallback (`authMethod = 10`). Per Microsoft's Dec 16, 2026 schedule, Basic Auth defaults off starting **late Jan 2027** (final removal H2 2027; 50-mailbox exemption ends Mar 31, 2027). |
| **Azure Communication Services (ACS) Email** | HTTPS (Port 443) | Pure-WebCrypto HMAC-SHA256 request signing (`sendViaAzureCommServices`) with MIME extraction for `plainText`, `html`, and `attachments[]`. |

### Exchange / Outlook Headers & `winmail.dat` (TNEF)
- **`buildMicrosoftHeaders()`** emits `Importance` / `X-Priority`, `Sensitivity`, `Disposition-Notification-To`, and `Thread-Topic`.
- **`parseTnefWinmailDat()`** decodes Microsoft TNEF (`0x223E9F78` signature) binaries directly in the browser, extracting embedded subject and attachment bytes straight into the active draft without external tools.

### Error Decoding
[`lib/errors.js`](../lib/errors.js) recognizes Microsoft-specific SMTP rejections including `550 5.7.515` (Access denied — sending domain does not meet Microsoft's required authentication/DMARC standards) and translates them into actionable diagnostics.
