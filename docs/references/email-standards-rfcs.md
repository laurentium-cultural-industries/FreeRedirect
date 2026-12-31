# Email, Auth, DNS, Crypto & Print/Fax RFCs Digest (Dec 2026)

Compact standards matrix implemented by FreeRedirect's pure-ESM `lib/` modules (zero runtime npm deps).

## Standards Matrix

| Standard | Title / Scope | FreeRedirect Module(s) | Key Wire Details |
| :--- | :--- | :--- | :--- |
| **RFC 5322** | Internet Message Format | `lib/mime_tools.js`, `lib/lint.js` | CRLF endings, 998-octet line warning, `From`/`Date`/`Message-ID`, RFC 2047 encoded words, RFC 2231 filenames |
| **RFC 5321 / 3461 / 8689** | SMTP, DSN, REQUIRETLS | `lib/smtp_wire.js` | `EHLO`/`HELO`, `STARTTLS`, `AUTH` (`PLAIN`/`LOGIN`/`CRAM-MD5`/`XOAUTH2`/`OAUTHBEARER`/`ANONYMOUS`), 2-pass dot-stuffing, `BDAT` CHUNKING, `preMailCommands`, `MAIL FROM <>`, `Bcc:` wire strip |
| **RFC 4954 §4** | SMTP Service Extension for Auth | `smr_implementation.js` | Inline & two-step `AUTH PLAIN` (`334 `), inline & two-step `AUTH LOGIN`, `AUTH=LOGIN`, `BDAT`, `VRFY`/`HELP`, ESMTP param stripping |
| **RFC 6376 / 8463** | DKIM Signatures (RSA & Ed25519) | `lib/dkim.js`, `lib/dkim_verify.js` | All 4 canonicalizations, `h=` oversigning, dual-signing, PKCS#1→PKCS#8, BIND-split `<=250` char TXT records |
| **`draft-ietf-dkim-dkim2-spec-12`** | DKIM2 (Dec 20, 2026) | `lib/dkim2.js` | `Message-Instance` + `DKIM2-Signature` + reverse-diff recipe `r=` + multi-hop chain verifier (companion drafts: `draft-ietf-dkim-dkim2-dns-04`, `draft-chuang-dkim2-sender-policy-05`) |
| **RFC 8617** | Authenticated Received Chain (ARC) | `lib/arc.js`, `lib/dkim_verify.js` | Precondition-checked `AAR → AMS → AS` sealing + bottom-up `i=1..N` verifier |
| **RFC 7208** | Sender Policy Framework (SPF) | `lib/dns_check.js`, `lib/dns_studio.js` | IPv4/IPv6 CIDR evaluator, 10-DNS-lookup `permerror` limit, void-lookup tracking, recursive flattener |
| **RFC 9989 / 9990 / 9991** | DMARCbis (May 2026) | `lib/dns_check.js`, `lib/dns_studio.js` | **8-query** DNS Tree Walk, `p`/`sp`/`np`/`psd`/`t`/`auth=` tags, historic `pct`/`rf`/`ri` warnings, external `_report._dmarc` check, RUA `.xml`/`.xml.gz` |
| **RFC 1035 / 8484** | DNS Wire & DoH | `lib/dns_wire.js` | Binary wire query/response, compression pointers, EDNS0 (4096B + DO), TCP/53 & DoT/853 2-byte length prefix, DoH `application/dns-message` |
| **RFC 6698 / 7671** | DANE TLSA | `lib/dns_studio.js`, `lib/dns_check.js` | `3 1 1` (SHA-256) and `3 1 2` (SHA-512) SPKI hash records for `_25._tcp.<mx-host>` |
| **RFC 8461 / 8460** | MTA-STS & TLS-RPT | `lib/dns_studio.js` | `_mta-sts.<domain>` TXT + `mta-sts.txt` policy, `_smtp._tls.<domain>` `v=TLSRPTv1` |
| **RFC 9580** | OpenPGP v6 | `lib/pgp.js` + `vendor/openpgp.min.mjs` | Vendored `openpgp@6.4.0` (`LGPL-3.0+`), ECC keygen, inline clearsign, PGP/MIME sign/encrypt, Autocrypt, UID-mismatch warn-only (ref: `draft-dkg-openpgp-compat-2026-01`, Dec 23, 2026) |
| **RFC 5652 / 8551** | S/MIME CMS | `lib/smime.js` | Pure-WebCrypto detached `SignedData`, X.509 SAN parser, SAN-mismatch warn-only, `openssl cms -verify` clean |
| **RFC 8620 / 8621** | JMAP | `lib/http_transport.js` | `blob upload` → `Email/import` → `EmailSubmission/set` |
| **RFC 8058** | One-Click Unsubscribe | `lib/mime_tools.js` | `List-Unsubscribe` + `List-Unsubscribe-Post: List-Unsubscribe=One-Click` |
| **RFC 8010 / 8011** | IPP / IPPS Printing | `lib/printer_fax.js` | Full lifecycle: `Get-Printer-Attributes`, `Validate-Job`, `Create-Job`, `Send-Document`, `Print-Job`, `Get-Jobs`, `Get-Job-Attributes`, `Cancel-Job`, `HOLD`/`RELEASE`/`RESTART`/`PAUSE`/`RESUME`/`PURGE` |
| **PJL / PCL5 / PostScript / ZPL II** | Raw JetDirect 9100 & Label Printers | `lib/printer_fax.js` | `@PJL` query/parse/PIN pull-print, plain-text → PCL5 & PostScript converters, Zebra ZPL II label builder |
| **RFC 1179** | LPR / LPD Printing (515) | `lib/printer_fax.js` | Control/data/receive frames (`filterMode`, `copies`, banners, indent, width, mail), `buildLprQueueQuery`, `buildLprRemoveJob` |
| **Mopria eSCL / AirScan** | Network Scanner REST/XML | `lib/printer_fax.js` | `parseEsclScannerCapabilities`, `buildEsclScanSettingsXml`, `esclGetCapabilities`, `esclScanDocument` |
| **RFC 3192 / 3965 / ITU-T T.37** | Email-to-Fax, Fax DSN & HylaFAX | `lib/printer_fax.js` | `FAX=+<e164>@<gateway>`, 14 gateway presets, T.37 formatter, Fax DSN parser, HylaFAX command script builder |
| **UUencode / RFC 934 / mboxrd** | Legacy Mail Codecs & Digests | `lib/printer_fax.js` | `uuencode`/`uudecode`, `packRfc934Digest`/`burstRfc934Digest`, `parseMboxrd`, `transliterateToAscii7Bit` |
| **RFC 4180** | CSV Mail Merge | `lib/merge.js` | Quoted fields, escaped quotes, CRLF/LF safety |
| **RFC 5545** | iCalendar Invites | `lib/calendar.js` | `VCALENDAR` / `VEVENT` UTC timestamps |

## Upstream Specifications
- IETF Datatracker: https://datatracker.ietf.org/
- RFC Editor: https://www.rfc-editor.org/
