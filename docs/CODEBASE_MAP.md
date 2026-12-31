# FreeRedirect 5.0.0 "Sovereign" — Deep Codebase Map

This document is the authoritative architectural and module map of **FreeRedirect 5.0.0** (`freeredirect@laurentium.co`), verified directly against the source tree.

---

## 1. High-Level Architecture

FreeRedirect uses a **Dual-Track Architecture**: every core engine (MIME AST, DKIM/DKIM2/ARC, OpenPGP v6, S/MIME CMS, DNS wire/studio/publisher, EXIF/Office & canary scrubbing, SMTP wire state machine, HTTP/JMAP/Graph/ACS/Fax transports, IPP/JetDirect/LPR printing, mail-merge, ZIP writer, cron, hook sandbox, vault, and IndexedDB storage) lives in **30 pure ES modules under `lib/`** with **zero XPCOM or DOM imports**.

```mermaid
flowchart TB
  subgraph UI["Workbench & Options UI (WebExtension Pages)"]
    ADDR["smr_addresses.html/.css/.js<br/>(4-Tab Orchestrator + Pre-Flight Strip)"]
    OPT["smr_options.html/.css/.js + profiles.js<br/>(Options, Filter Bindings, Export/Import)"]
    UIM["ui/* (7 Controllers)<br/>compose · transport · crypto · dns_studio<br/>automation · preflight · palette"]
    ADDR --> UIM
  end

  subgraph CORE["Pure ESM Core — lib/ (30 Modules, Zero XPCOM/DOM)"]
    AUTH["Crypto & Auth<br/>dkim · dkim2 · arc · dkim_verify<br/>pgp · smime · vault"]
    DNS["DNS X-Ray & Studio<br/>dns_check · dns_wire<br/>dns_studio · dns_publish"]
    MIME["MIME, Scrub & Forensics<br/>strip_rules · mime_tools · markdown · calendar<br/>exif_strip · canary_scrub · forensics · lint"]
    TRANS["Transports, Print/Fax & Batch<br/>smtp_wire · http_transport · printer_fax<br/>routing · merge · zip_writer · cron<br/>hooks · storage_idb · report · errors"]
  end

  subgraph BG["Persistent Background (smr_background.js)"]
    Q["Mutex Queue Runner + Crash Recovery<br/>Parallel IdentityTargetPool + Jitter + Failover"]
    IDB["IndexedDB: freeredirect_sovereign_db<br/>payloads · drafts · transcripts · audit"]
    CRON["Alarms (Queue Wake + 1-min Cron Tick)"]
    NAT["Optional NativeMessaging Bridge<br/>cli/freeredirect_host.py ↔ freeredirect_cli.py"]
    Q --> IDB
    CRON --> Q
    NAT --> Q
  end

  subgraph TRACK["Dual-Track Transport & OS Layer"]
    EXP["TB 153 ESR Experiment API<br/>schema.json + smr_implementation.js (Classic JS)<br/>TCPSocket · SOCKS5/Tor · DNS.sys.mjs<br/>nsIServerSocket (MFP Bridge) · Watch Folder · Filters"]
    REL["TB 162+ Release Pure WebExtension Track<br/>JMAP · MS Graph · ACS · SES v2 · Mailgun<br/>Postal · Webhook · IPP/IPPS · Fax APIs · DoH"]
  end

  UI --> CORE
  UI -- "runtime.sendMessage (15 actions)" --> BG
  BG --> CORE
  BG -- "messenger.smr.* (22 functions)" --> EXP
  CORE -- "fetch() (optional_permissions)" --> REL
  EXP -. "ChromeUtils.importESModule<br/>resource://freeredirect/lib/*" .-> CORE
```

---

## 2. Byte Sovereignty Pipeline (`preview === wire`)

Every byte shown in **Compare / Wire Diff** and every byte transmitted over SMTP, Direct-MX, JMAP, Microsoft Graph, SES v2, Mailgun, Postal, IPP, JetDirect, or LPR comes from the single pure pipeline `buildFinalMessageBytes()` in `smr_addresses.js`.

```mermaid
sequenceDiagram
  autonumber
  participant U as Operator / Workbench
  participant B as buildFinalMessageBytes()
  participant L as lib/ (Pure ESM)
  participant Q as smr_background.js Queue
  participant T as Transport (TCPSocket / HTTP / Direct-MX)
  participant D as IndexedDB (freeredirect_sovereign_db)

  U->>B: Source (Original / Body / Surgical / Raw / Compose-New)
  B->>L: 1. Unfold >128KB binary tokens (if Raw mode)
  B->>L: 2. scrubMessage() via shared lib/strip_rules.js
  B->>L: 3. Apply headers (From, To, Cc, Subject, Date, Reply-To, Thread, List-*, MS, Raw, Resent-*)
  B->>L: 4. scrubCanaries() (links, ZW, soft-hyphens, tags, bidi, comments, hidden spans, CSS)
  B->>L: 5. scrubMessageAttachments() (JPEG ICC-safe, PNG, WebP, Office STORED)
  B->>L: 6. applyMessageTransforms() (Find/Replace + {{token}} / merge row)
  B->>L: 7. Pipeline hooks (Web Worker sandbox default, or opt-in Full-Trust)
  B->>L: 8. OpenPGP v6 sign/encrypt & S/MIME CMS detached sign (UID/SAN warn-only override)
  B->>L: 9. DKIM (single/dual RSA+Ed25519), DKIM2 (draft-12), ARC (RFC 8617)
  B->>L: 10. lintMessage() (Expert Mode downgrades errors to warnings)
  B-->>U: Identical wireBytes + rawText + lint + warnings
  U->>Q: enqueueJob (binary >8KB offloaded to IDB payloads)
  Q->>T: dispatchSingleItem() via IdentityTargetPool + sendWithFailover()
  T-->>Q: status + serverMsg + wire transcript
  Q->>D: Store transcript + append SHA-256 hash-chained audit receipt
```

---

## 3. Complete `lib/` Module Reference (31 Pure ES Modules)

| Module | Lines | Internal Deps | Exported Symbols | Role / Standards |
| :--- | ---: | :--- | :--- | :--- |
| `lib/agent.js` | 437 | `mime_tools.js`, `markdown.js`, `calendar.js`, `canary_scrub.js`, `exif_strip.js`, `dkim.js`, `lint.js`, `forensics.js`, `report.js`, `dns_studio.js`, `printer_fax.js`, `merge.js` | `AGENT_TOOLS`, `exportToolSchemas`, `executeAgentTool`, `runAgentLoop` | 11 pure-ESM agent tools (MCP/OpenAI/Anthropic JSON Schemas) & human-in-the-loop BYO-LLM ReAct loop |
| `lib/arc.js` | 197 | `dkim.js` | `detectArcState`, `sealMessageBytes` | RFC 8617 two-mode ARC sealer (`AAR → AMS → AS`) with precondition guard |
| `lib/calendar.js` | 115 | — | `formatIcsUtc`, `buildIcsInvite`, `parseIcsSummary` | RFC 5545 `VCALENDAR`/`VEVENT` invite builder |
| `lib/canary_scrub.js` | 232 | `mime_tools.js` | `unwrapTrackingUrl`, `scanCanariesAndSpoofing`, `scrubCanaries` | SafeLinks/Proofpoint/Mimecast/Yahoo/Google/FB unwrapper, zero-width/tag/bidi/homoglyph/CSS beacon scanner & scrubber |
| `lib/cron.js` | 115 | — | `parseCron`, `nextCronDate`, `describeCron` | 5-field cron parser, next-run calculator, human description |
| `lib/dkim.js` | 618 | — | `DKIM_DEFAULT_HEADERS`, `bytesToB64`, `b64ToBytes`, `b64UrlToBytes`, `concatBytes`, `latin1ToBytes`, `bytesToLatin1`, `foldBase64`, `pkcs1ToPkcs8`, `inspectPkcs8Oid`, `detectEd25519Support`, `parsePemPrivateKey`, `importDkimKey`, `formatBindSplitTxt`, `publicKeyFromPrivate`, `exportPublicKeyInfo`, `generateDkimKeyPair`, `canonicalizeHeaderRelaxed`, `canonicalizeHeader`, `canonicalizeBody`, `parseLogicalHeaders`, `testDkimKey`, `signMessageBytes`, `signMessageBytesDetailed` | RFC 6376 / RFC 8463 RSA-2048/4096 & Ed25519 signing, PKCS#1→PKCS#8, OID `1.3.101.112` guard, dual-signing, keygen, self-verify |
| `lib/dkim2.js` | 362 | `dkim.js` | `canonicalizeDkim2Body`, `canonicalizeDkim2Headers`, `computeDkim2Hashes`, `generateReverseRecipe`, `applyReverseRecipe`, `signDkim2MessageBytes`, `verifyDkim2Chain` | `draft-ietf-dkim-dkim2-spec-12` `Message-Instance` + `DKIM2-Signature` + reverse-diff recipe `r=` |
| `lib/dkim_verify.js` | 354 | `dkim.js` | `parseDkimPublicKeyTxt`, `verifyDkimSignatures`, `verifyArcChain`, `verifyAllAuth` | Oversigning-safe bottom-up DKIM & ARC `i=1..N` verifier |
| `lib/dns_check.js` | 449 | `dkim_verify.js` | `createDohResolver`, `dmarcTreeWalk`, `checkSpfTree`, `checkDkimKeyMatch`, `checkBimi`, `checkMtaStsAndTlsRpt`, `checkDaneTlsa`, `checkDnsAlignment`, `runFullDnsXray` | RFC 9989 DMARCbis 8-query Tree Walk, SPF-10 lookup counter, DKIM `p=` match, BIMI, MTA-STS, TLS-RPT, DANE |
| `lib/dns_publish.js` | 125 | — | `diffDnsRecords`, `publishDnsRecord` | Dry-run diff + live TXT publisher for Cloudflare, PowerDNS, deSEC, Webhook |
| `lib/dns_studio.js` | 954 | `dkim.js`, `dkim_verify.js`, `dns_check.js` | `ipv4InCidr`, `ipv6InCidr`, `parseSpfRecord`, `buildSpfRecord`, `adjustSpfRecord`, `lintSpfRecord`, `evaluateSpf`, `flattenSpf`, `parseDmarcTags`, `buildDmarcRecord`, `lintDmarcRecord`, `checkDmarcExternalReporting`, `simulateDmarc`, `parseDmarcRuaXml`, `DEFAULT_DKIM_SELECTORS`, `buildDkimTxtRecord`, `auditDkimTxtRecord`, `scanDkimSelectors`, `planDkimRotation`, `buildMtaStsBundle`, `buildTlsRptRecord`, `buildBimiRecord`, `buildDaneTlsaFromCertPem`, `exportDnsRecords` | Full SPF/DMARCbis/DKIM adjuster, linter, evaluator, flattener, RUA XML/`.xml.gz` analyzer, rotation planner, DANE TLSA builder, zone exporters |
| `lib/dns_wire.js` | 629 | — | `DNS_TYPE`, `RCODE_NAMES`, `encodeDnsQuery`, `decodeDnsResponse`, `createWireDohResolver`, `createTcpDnsResolver`, `checkDnsPropagation`, `ipToReversePtr`, `checkFcrDns`, `checkDnsbl` | Pure-JS RFC 1035 / RFC 8484 wire DNS, TCP/53 & DoT/853, propagation diff, FCrDNS (v4/v6), user DNSBL |
| `lib/errors.js` | 212 | — | `decodeSmtpResponse`, `decodeHttpStatus`, `decodeSendStatus`, `isTransientSmtpError` | Decodes `nsresult`, Necko, NSS/TLS, SMTP 4xx/5xx (incl. `550 5.7.515`), JMAP & HTTP statuses |
| `lib/exif_strip.js` | 414 | `mime_tools.js` | `crc32`, `stripJpegMetadata`, `stripPngMetadata`, `stripWebpMetadata`, `stripOfficeMetadata`, `stripAttachmentMetadata`, `scrubMessageAttachments` | ICC-safe JPEG (APP2 + SOS `FF 00`/RSTn + orientation), PNG (`iCCP`-safe), WebP (RIFF/VP8X), Office DOCX/XLSX/PPTX (`STORED`) |
| `lib/forensics.js` | 126 | — | `parseReceivedHops`, `parseAuthenticationResults`, `analyzeMessageForensics` | `Received:` hop waterfall, transit deltas, clock skew, `Authentication-Results` parser |
| `lib/hooks.js` | 160 | — | `HOOK_EVENTS`, `BUILTIN_EXAMPLE_SCRIPTS`, `runSandboxedHook`, `runFullTrustHook`, `serializeBlueprint`, `validateBlueprint` | Web Worker sandboxed pipeline hooks, opt-in Full-Trust runner, `.frjob.json` blueprints |
| `lib/http_transport.js` | 495 | `dkim.js`, `errors.js`, `mime_tools.js` | `signAwsSigV4`, `sendViaJmap`, `stripSesVolatileDkimHeaders`, `sendViaSesV2`, `sendViaMailgun`, `sendViaPostal`, `fetchMicrosoftOAuthToken`, `sendViaMicrosoftGraph`, `sendViaAzureCommServices`, `sendViaFaxApi`, `sendViaWebhook`, `sendViaHttpBackend` | JMAP, SES v2 (SigV4), Mailgun, Postal, MS Graph, Azure ACS, Phaxio/Telnyx Fax APIs, Webhook |
| `lib/lint.js` | 236 | — | `validateRfc5322Date`, `lintMessage` | RFC 5322/6376/9989 pre-send linter with Expert Mode downgrade |
| `lib/markdown.js` | 190 | — | `compileMarkdownEmail` | Offline Markdown-to-HTML email compiler (4 themes: clean, editorial, terminal, minimal) |
| `lib/merge.js` | 109 | `mime_tools.js` | `parseCsv`, `parseMergeInput`, `splitAndDedupeRecipients`, `buildMergeRowContext` | RFC 4180 CSV + JSON array importer, quoted-comma splitter/deduper, CR/LF/NUL-safe row context |
| `lib/mime_tools.js` | 966 | `strip_rules.js` | `normalizeCRLF`, `splitHeaderBody`, `parseHeadersList`, `formatRfc5322Date`, `parseMailboxList`, `encodeRfc2047`, `decodeRfc2047`, `decodeBase64ToBytes`, `encodeBytesToBase64Lines`, `decodeQuotedPrintableToBytes`, `encodeBytesToQuotedPrintable`, `decodePartText`, `encodePartText`, `parseMimeTree`, `flattenMimeTree`, `replaceMimePartText`, `replaceMimePartBinary`, `updateMimePartHeaders`, `addMimePart`, `deleteMimePart`, `buildMultipartMessage`, `foldBinaryPartsForEditor`, `unfoldBinaryPartsFromEditor`, `buildThreadHeaders`, `buildListHeaders`, `parseMbox`, `exportMbox`, `formatHexDump`, `mapTextLeaves`, `generateMessageId`, `scrubMessage`, `parseFindReplaceRules`, `applyTextTransforms`, `applyMessageTransforms`, `parseRecipientParts` | Complete MIME AST, surgical CRUD, `message/rfc822` non-recursion, >128KB folding, threading, List-*, mbox, hex dump, scrubber |
| `lib/pgp.js` | 242 | `vendor/openpgp.min.mjs` | `generatePgpKey`, `inspectPgpKey`, `checkPgpUidMismatch`, `signInlinePgp`, `signPgpMime`, `encryptPgpMime`, `verifyPgpMessage`, `decryptPgpMessage`, `buildAutocryptHeader` | OpenPGP v6 (RFC 9580) via vendored `openpgp@6.4.0`, UID mismatch warn-only override |
| `lib/printer_fax.js` | 571 | `mime_tools.js` | `IPP_OP`, `IPP_TAG`, `ippUriToHttpUrl`, `encodeIppRequest`, `decodeIppResponse`, `ippGetPrinterAttributes`, `ippPrintJob`, `buildJetDirectPayload`, `buildLprJobFrames`, `PRINTER_GATEWAY_PRESETS`, `formatMessageForPrintGateway`, `FAX_GATEWAY_PRESETS`, `normalizeFaxE164`, `formatFaxAddress`, `buildFaxCoverSheet`, `formatMessageForFaxGateway`, `MICROSOFT_RELAY_PRESETS`, `buildMicrosoftHeaders`, `parseTnefWinmailDat` | IPP/IPPS (RFC 8010/8011), JetDirect 9100 PJL, LPR 515 (RFC 1179), Email-to-Print/Fax, M365 presets & headers, TNEF `winmail.dat` unpacker |
| `lib/report.js` | 47 | `forensics.js` | `extractDeliverabilityVerdicts`, `summarizeBatchDeliverability` | Bcc-SMTP `Authentication-Results` verdict extractor |
| `lib/routing.js` | 155 | `errors.js` | `matchRoutingRule`, `splitBatchAcrossRelays`, `computeJitterDelay`, `IdentityTargetPool`, `sendWithFailover` | Wildcard From-domain routing, parallel `(identity, target)` pool with 421 halving, jitter, failover |
| `lib/smime.js` | 317 | `dkim.js` | `parseX509CertPem`, `checkSmimeSanMismatch`, `signSmimeDetached`, `parseSmimePart` | RFC 5652/8551 CMS detached `SignedData` + X.509 SAN parser + warn-only override |
| `lib/smtp_wire.js` | 474 | — | `hmacMd5Hex`, `dotStuffMessage`, `stripBccFromWireBytes`, `SmtpWireSession`, `sendOverAdapter`, `probeOverAdapter` | Pure-JS RFC 5321 ESMTP/LMTP engine (`EHLO`, `STARTTLS`, `AUTH`, `BDAT`, `DSN`, `REQUIRETLS`, `SMTPUTF8`, probe) |
| `lib/storage_idb.js` | 170 | — | `computeDraftKey`, `createStorageStore` | IndexedDB store (`freeredirect_sovereign_db`) + hash-chained SHA-256 audit log + Node memory fallback |
| `lib/strip_rules.js` | 59 | — | `STRIP_TB_INTERNAL_RE`, `STRIP_MBOX_RE`, `STRIP_BCC_RE`, `STRIP_RESENT_BCC_RE`, `STRIP_TRANSPORT_RE`, `STRIP_TRACE_RE`, `STRIP_CLIENT_RE`, `DEFAULT_SCRUB_OPTS`, `shouldStripHeaderLine`, `headerLineName` | Canonical header strip regexes shared by `lib/mime_tools.js` & `smr_implementation.js` |
| `lib/vault.js` | 82 | `dkim.js` | `encryptVault`, `decryptVault`, `verifyVaultPassphrase` | PBKDF2-SHA256 (600,000 iter) + AES-256-GCM local secret vault |
| `lib/zip_writer.js` | 87 | `exif_strip.js` | `createZip` | Pure-JS `STORE` ZIP writer with CRC-32 for dry-run `.eml` batch exports |

---

## 4. UI Controllers (`ui/`) & Root Scripts

| File | Lines | Responsibility |
| :--- | ---: | :--- |
| `ui/palette.js` | 64 | Native `<dialog closedby="any">` `Ctrl+K` Command Palette with pointer fallback |
| `ui/preflight.js` | 76 | Pinned Pre-Flight Strip, ARIA tablist with `hidden="until-found"` + `beforematch`, Compact Mode |
| `ui/tab_compose.js` | 345 | Header overrides, thread stitching, `winmail.dat` TNEF unpacker, `.eml`/`.mbox` drop, body/inline `cid:`, full Surgical MIME CRUD & hex inspector |
| `ui/tab_transport.js` | 277 | Direct SMTP/SOCKS5/Direct-MX/HTTP/Graph/ACS/Fax selectors, relay CRUD & probe, IPP/JetDirect/LPR, Email-to-Print/Fax, MFP SMTP bridge, CSV/JSON merge + row pager + dry-run ZIP, cron, presets, queue |
| `ui/tab_crypto.js` | 204 | DKIM RSA/Ed25519 keygen/profiles/self-test, OpenPGP v6 keygen, native DNS X-Ray, inbound DKIM/ARC verifier, Received hop waterfall, canary scan |
| `ui/tab_dns_studio.js` | 386 | Custom TCP/DoT/DoH resolver selector, propagation diff, FCrDNS/DNSBL, SPF adjuster/flattener/simulator, DMARCbis builder/simulator/RUA XML analyzer, DKIM auditor/scanner/rotation/revocation, MTA-STS/TLS-RPT/BIMI/DANE TLSA, zone exporter, live DNS publisher |
| `ui/tab_automation.js` | 162 | Worker/Full-Trust hook editor & fixture runner, `window.freeredirect` REPL, `.frjob.json` blueprints, Watch Folder, native CLI daemon, Vault lock/unlock (scrubs plaintext copies), hash-chained audit log, Bcc-SMTP verdict lookup |
| `smr_addresses.js` | 1,716 | Main 4-tab orchestrator, `buildFinalMessageBytes()`, unified presets/templates, per-identity `remember`, `aliases` datalist, `closeonsuccess`, recipient validation & autocomplete, `executeSend()`, folder repair/replace, `globalThis.freeredirect` REPL SDK |
| `smr_background.js` | 742 | Persistent background service: mutex-locked queue, crash recovery (`sending → interrupted`), `saveSentCopyIfRequested()`, JIT merge renderer, alarms + cron tick, MFP bridge listener, Watch Folder listener, `composeAction` / `onBeforeSend` handoff, native CLI bridge |
| `smr_implementation.js` | 1,631 | Classic-JS privileged Experiment API bridge (`resource://freeredirect/lib/`), `TCPSocket` + `nsIProtocolProxyService` SOCKS5/Tor adapters, dual-mode `nsIServerSocket` SMTP bridge (2-step `AUTH PLAIN` + `AUTH LOGIN`), `DNS.sys.mjs`, `nsIFile` Watch Folder, `nsIMsgSend` OAuth2 fallback, Thunderbird Filter Action |
| `smr_options.js` | 174 | Options UI controller: autocomplete prefs, compose intercept toggle, filter preset bindings (unified `presets` + `templates`), queue manager, address book toggles |
| `profiles.js` | 188 | Secret-safe JSON export (redacts relay/proxy/HTTP/DNS-publisher/DKIM/PGP/S-MIME secrets by default), forward-compatible merge/replace import syncing `presets` ↔ `templates`, history CSV export |
| `l10n.js` | 58 | `__MSG_*__` DOM localizer across 34 `_locales/` directories |

---

## 5. Experiment API Surface (`schema.json` → `messenger.smr.*`)

**22 Functions:**

| Function | Category | ESR (`smr_implementation.js`) | TB 162+ Release Fallback |
| :--- | :--- | :--- | :--- |
| `init(options)` | Lifecycle | Registers stylesheet & `fr_laurentium` observer | Skipped (pure WebExt mode) |
| `getCapabilities()` | Discovery | Reports `nativeDns`, `tcpSocket`, `socks5Proxy`, `serverSocket`, `watchFolder`, `directMx` | `{ experiment: false }` |
| `resolveTxt(hostname)` | DNS | `DNS.sys.mjs` `DNS.txt()` | Custom DoH URL (`lib/dns_wire.js`) |
| `resolveMx(hostname)` | DNS | `DNS.sys.mjs` `DNS.mx()` | Custom DoH URL |
| `resolveSrv(hostname)` | DNS | `DNS.sys.mjs` `DNS.srv()` | Custom DoH URL |
| `queryDnsTcp(params)` | DNS | `TCPSocket` RFC 1035 TCP/53 or DoT/853 | Custom DoH URL (RFC 8484) |
| `listSmtpServers()` | Config | Enumerates `MailServices.outgoingServer.servers` | Manual HTTP/JMAP backends |
| `setFilterPreset(config)` | Filters | Binds preset to custom TB Filter Action | Unavailable on Release |
| `sendPrepared(job)` | Transport | Direct `TCPSocket`/SOCKS5 SMTP (zero identity mutation); `nsIMsgSend` solely for OAuth2 | HTTP/JMAP/Graph/ACS backends |
| `sendDirectSmtp(params)` | Transport | `TCPSocket`/SOCKS5 + `lib/smtp_wire.js` | HTTP/JMAP backends |
| `sendDirectMx(params)` | Transport | `DNS.mx()` + per-domain `TCPSocket` port 25 | HTTP/JMAP backends |
| `testRelay(params)` | Diagnostics | `smtp_wire.probeOverAdapter()` transcript | Unavailable on Release |
| `sendRawTcp(params)` | Print | Raw TCP writer for JetDirect 9100 / LPR 515 | IPP/IPPS over HTTP/HTTPS |
| `startLoopbackSmtp(options)` | MFP Bridge | `nsIServerSocket` (`127.0.0.1` default, opt-in `0.0.0.0`) | Unavailable on Release |
| `stopLoopbackSmtp()` | MFP Bridge | Closes `nsIServerSocket` | — |
| `getLoopbackCaptures()` | MFP Bridge | Returns up to 100 captured messages | — |
| `clearLoopbackCaptures()` | MFP Bridge | Clears in-memory capture ring buffer | — |
| `configureWatchFolder(config)` | Automation | `nsITimer` + `nsIFile` `.eml` + `.json` sidecar poller | Unavailable on Release |
| `pickWatchFolder()` | Automation | Native `nsIFilePicker` folder chooser | Manual path input |
| `preview(data)` | Legacy | Legacy header preview helper | Unified pure `buildFinalMessageBytes()` |
| `redirect(...)` | Legacy | Legacy stream pipeline (>15 MB fallback) | Unified pure pipeline |
| `abort(windowId, msgId)` | Legacy | Aborts active legacy `nsIMsgSend` | Queue `cancelJob` |

**4 Events:** `onMailSent`, `onFilterUseCount`, `onSmtpCapture`, `onWatchJob`.

---

## 6. `runtime.sendMessage` Actions (`smr_background.js`)

`requestData` · `enqueueJob` · `getQueue` · `cancelJob` · `sendJobNow` · `retryFailedItems` · `clearFinishedJobs` · `getTranscript` · `listAuditReceipts` · `verifyAuditChain` · `saveDraft` · `getDraft` · `syncFilterPreset` · `connectNativeDaemon` · `getCapabilities`

---

## 7. Storage Schema

### `browser.storage.local`
| Key | Type | Notes |
| :--- | :--- | :--- |
| `queue` | `Job[]` | Lightweight job metadata (`status`: `queued` / `sending` / `interrupted` / `partial` / `done` / `failed` / `cancelled`). Payloads >8 KB live in IndexedDB `payloads`. |
| `presets` & `templates` | `Record<string, Preset>` / `[string, Preset][]` | Synchronized bidirectionally on save, delete, and profile merge. |
| `saved` | `Record<identityId, IdentitySettings>` | Per-identity settings toggled by **Remember per identity**. |
| `aliases` | `string[]` | `Resent-From` alias datalist history. |
| `recipientGroups` | `Record<string, Entry[]>` | Saved TO/CC/BCC recipient groups. |
| `relays` / `httpBackends` / `dkimProfiles` | `Object[]` | Redacted by default on export; plaintext secrets scrubbed on **Vault Lock**. |
| `routingRules` / `scripts` / `cronJobs` | `Object[]` | Auto-routing rules, pipeline hooks, 5-field cron schedules. |
| `filterConfig` / `dnsPublisher` / `secretVault` | `Object \| null` | TB Filter Action binding, DNS Publisher config, PBKDF2+AES-GCM vault envelope. |
| `autocompleteMinChars` / `autocompleteDropAt` / `autocompleteMaxRows` / `closeonsuccess` / `interceptCompose` | scalars | Top-level Options preferences read directly by workbench & background. |
| `receipt:<ISO>:<uuid>` | `string` | Human-readable send history lines for Options CSV export. |

### IndexedDB: `freeredirect_sovereign_db` (v1)
| Object Store | Key Format | Value |
| :--- | :--- | :--- |
| `payloads` | `pl:<jobId>:<index>` | Raw message `Uint8Array` (deleted on successful send) |
| `drafts` | `mid:<headerMessageId>` or `fp:<sha256[0:32]>` | Saved editor draft object (survives TB restarts) |
| `transcripts` | `tr:<ISO>:<uuid>` | Full SMTP/HTTP wire transcript array |
| `audit` | monotonic `seq` | `{ seq, ts, prevHash, hash, ...receipt }` SHA-256 hash-chained log |

---

## 8. Agentic MCP Server, Headless CLI & Local CI (`cli/`, `scripts/`, `skills/`)

- `cli/freeredirect_mcp.py`: Zero-dependency stdio MCP server (JSON-RPC 2.0) exposing **18 tools** (11 headless `lib/agent.js` tools + 7 live Thunderbird daemon tools with `dry_run: true` defaults on `tb_send_job` and `tb_import_config`), **6 resources**, and **4 prompts**.
- `cli/freeredirect_agent_bridge.mjs`: Zero-dependency Node.js bridge (`tools`, `call`, `run`) driving `lib/agent.js` with or without Thunderbird running.
- `cli/freeredirect_host.py`: Spawned by Thunderbird via WebExtension `nativeMessaging` (`freeredirect_host`). Uses standard 4-byte little-endian length-prefixed JSON frames on `stdin`/`stdout`. Exposes `~/.local/share/freeredirect/daemon.sock` (`0600`) authenticated with a `0600` random 64-hex bearer token in `daemon.token`. Accepts socket JSON commands up to **32 MB**.
- `cli/freeredirect_cli.py`: Unified CLI supporting `mcp`, `tools`, `call`, `agent`, plus live daemon RPC (`status`, `queue`, `drain`, `cancel`, `send`, `export`, `import`).
- `cli/install_native_host.sh`: Installs `freeredirect_host.json` to `~/.mozilla/native-messaging-hosts` (Linux) or `~/Library/Application Support/Mozilla/NativeMessagingHosts` (macOS).
- `AGENTS.md`, `llms.txt`, `skills/freeredirect/SKILL.md`: Repo-level agent discovery & reusable skill bundle.
- `scripts/verify_all.sh` & `scripts/install_git_hooks.sh`: Local zero-cost CI runner & `pre-push` hook installer (`.github/workflows/ci.yml` uses `workflow_dispatch` while Actions billing is paused).
