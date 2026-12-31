# Microsoft Graph, Exchange Online, HVE, ACS & TNEF Digest

Concise reference for Microsoft 365 / Exchange mail interoperability implemented in `lib/http_transport.js`, `lib/printer_fax.js`, and `lib/errors.js`.

## Primary Upstream Sources
- Microsoft Graph `user: sendMail` (MIME format): https://learn.microsoft.com/en-us/graph/api/user-sendmail
- Microsoft 365 High Volume Email (HVE): https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/high-volume-mails-m365
- Exchange Online SMTP AUTH / Direct Send: https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/how-to-set-up-a-multifunction-device-or-application-to-send-email-using-microsoft-365-or-office-365
- Azure Communication Services Email REST API: https://learn.microsoft.com/en-us/rest/api/communication/email/send
- MS-OXTNEF (TNEF / `winmail.dat` spec): https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxtnef/

---

## 1. Microsoft Graph `sendMail` (Raw MIME)
- **Endpoint pattern:** `POST /v1.0/users/{user-id-or-upn}/sendMail` (or `/v1.0/me/sendMail`).
- **Raw MIME payload contract:** Set HTTP header `Content-Type: text/plain` and send the **base64-encoded** RFC 5322 MIME message directly as the body.
- **Success status:** `202 Accepted` (empty response body).
- **Auth:** OAuth2 `Bearer` token with `Mail.Send` permission (delegated or application). `fetchMicrosoftOAuthToken()` in `lib/http_transport.js` supports the client-credentials token flow when the operator supplies tenant ID, client ID, and client secret.
- **Note on large messages:** Graph inline MIME payloads are bounded (~4 MB raw/encoded limits); keep larger attachments on SMTP/JMAP or split workflows accordingly.

## 2. Microsoft 365 High Volume Email (HVE) & Exchange Online
- **HVE endpoint:** `smtp.hve.mx.microsoft:587` (`STARTTLS`, authenticated internal/bulk endpoint; GA since **March 31, 2026**, accepts Basic Auth until **September 2028**).
- **Exchange Online SMTP AUTH:** `smtp.office365.com:587` (`STARTTLS`, `AUTH XOAUTH2` — per Microsoft's **Dec 16, 2026** update, gradual default-off Basic Auth rollout begins **late January 2027**, 50-mailbox self-service exemption ends **March 31, 2027**, and final Basic Auth removal is targeted for **H2 2027**).
- **Direct Send:** `<tenant-mx>.mail.protection.outlook.com:25` (`AUTH NONE`, tenant-owned recipients only, requires matching SPF IP).
- **Common Microsoft SMTP Rejection:** `550 5.7.515` — Access denied; sending domain does not satisfy Microsoft's required SPF/DKIM/DMARC authentication rules. Decoded cleanly in `lib/errors.js`.

## 3. Azure Communication Services (ACS) Email REST
- **Auth:** HMAC-SHA256 request signing using pure WebCrypto (`subtle.importKey("raw", ...)` + `subtle.sign("HMAC", ...)`):
  - Required headers: `x-ms-date` (UTC HTTP date), `x-ms-content-sha256` (base64 SHA-256 of body), `Authorization: HMAC-SHA256 SignedHeaders=x-ms-date;host;x-ms-content-sha256&Signature=<b64>`.
- **String to sign:** `POST\n<pathAndQuery>\n<x-ms-date>;<host>;<x-ms-content-sha256>`.
- **MIME extraction:** `sendViaAzureCommServices()` parses the RFC 5322 tree and populates `content.plainText`, `content.html`, and `attachments[]` (base64).

## 4. Exchange Headers & `winmail.dat` (TNEF / MS-OXTNEF)
- **Headers (`buildMicrosoftHeaders`):** `Importance` (`high`/`normal`/`low`) paired with `X-Priority` (`1`/`3`/`5`), `Sensitivity` (`Personal`/`Private`/`Company-Confidential`), `Disposition-Notification-To`, `Thread-Topic`.
- **TNEF Binary Header:** Little-endian magic signature `0x223E9F78` (4 bytes) + legacy key (2 bytes), followed by TLV records (`level`, `attrId`, `length`, `data`, 2-byte checksum):
  - Level `0x01` (message): `0x8004` = subject, `0x8008` = message class.
  - Level `0x02` (attachment): `0x9002` = `attAttachRendData` (starts attachment), `0x8010` = `attAttachTitle` (filename), `0x800F` = `attAttachData` (raw bytes).
- **Zero-dependency unpacking:** Exposed in `lib/printer_fax.js` (`parseTnefWinmailDat`) and the `unpack_tnef` agent/MCP tool.
