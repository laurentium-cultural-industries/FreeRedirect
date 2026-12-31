# Custom DNS, DMARCbis (RFC 9989), SPF & DKIM Studio Guide

FreeRedirect's DNS Studio lives in three zero-dependency pure ES modules:
- [`lib/dns_wire.js`](../lib/dns_wire.js) — Pure-JS RFC 1035 / RFC 8484 wire protocol, custom TCP/53 & DoT/853 & DoH resolvers, propagation diff, FCrDNS, and user-configured DNSBL.
- [`lib/dns_check.js`](../lib/dns_check.js) — Native OS DNS X-Ray (RFC 9989 DMARCbis 8-query Tree Walk, SPF-10 lookup counter, DKIM byte-for-byte `p=` match, BIMI, MTA-STS, TLS-RPT, DANE/TLSA).
- [`lib/dns_studio.js`](../lib/dns_studio.js) — Adjusters, linters, evaluators, flatteners, what-if simulators, RUA XML/`.xml.gz` analyzer, DKIM auditor/scanner/rotation planner, companion record builders, and zone exporters.
- [`lib/dns_publish.js`](../lib/dns_publish.js) — Dry-run diff & live TXT record publisher (Cloudflare, PowerDNS, deSEC, Generic Webhook).

> **Zero Third-Party Leakage:** FreeRedirect ships **zero** hardcoded third-party DoH resolvers (`cloudflare-dns.com`, `dns.google`) and **zero** hardcoded DNSBL zones. On Thunderbird 153 ESR, the primary resolver is your OS resolver via `resource:///modules/DNS.sys.mjs`. Custom TCP/53, DoT/853, and DoH endpoints are always user-supplied.

---

## 1. Custom Resolvers & Diagnostics (`lib/dns_wire.js`)

| Feature | How It Works |
| :--- | :--- |
| **Native OS DNS (default on ESR)** | Calls `DNS.txt()`, `DNS.mx()`, `DNS.srv()` via `DNS.sys.mjs`. No extra host permissions needed. |
| **Custom TCP/53 or DoT/853** | Encodes RFC 1035 query packets with EDNS0 (4096-byte UDP hint + DO bit), prepends 2-byte big-endian TCP length prefix, sends via `messenger.smr.queryDnsTcp()` (`TCPSocket`, TLS optional for port 853). |
| **Custom DoH (RFC 8484 + JSON)** | Posts `application/dns-message` binary wire queries (`createWireDohResolver`); falls back to JSON DoH (`?name=...&type=...`) when a server rejects binary wire format. Works on TB 162+ Release without Experiment APIs. |
| **Multi-Resolver Propagation Diff** | Queries the same `(name, type)` across any list of user-supplied DoH URLs or `host:port` TCP/DoT nameservers, compares sorted answer sets, and reports `inSync: true/false` with per-resolver RTT and answers. |
| **FCrDNS (IPv4 & IPv6)** | Converts IPv4 (`in-addr.arpa`) or full expanded IPv6 nibble (`ip6.arpa`) PTR, resolves PTR → forward `A`/`AAAA`, and checks round-trip IP match. |
| **User-Configured DNSBL** | Queries only the blacklist zones you type (e.g. comma/newline separated). Reverses IPv4 octets or IPv6 nibbles and reports `listed: true/false` + return codes. |

---

## 2. SPF Adjuster, Linter, Flattener & Simulator (`lib/dns_studio.js`)

- **Adjust (`adjustSpfRecord`):** Adds or removes mechanisms (`include:`, `ip4:`, `ip6:`, `a`, `mx`, `exists:`, `redirect=`), deduplicates entries, preserves ordering, and sets the trailing `all` qualifier (`-all`, `~all`, `?all`, `+all`).
- **Lint (`lintSpfRecord`):** Flags:
  - Missing `v=spf1` prefix or multiple `all` mechanisms.
  - Dangerous `+all` or deprecated `ptr`.
  - Records exceeding **255 bytes** (single TXT string limit) or **450 bytes** (UDP truncation risk).
  - Invalid IPv4/IPv6 CIDR syntax.
- **Evaluate (`evaluateSpf`):** Full RFC 7208 IPv4/IPv6 BigInt CIDR evaluator walking `include:` / `redirect=` recursively. Enforces the **10 DNS lookup limit** (`permerror`) and counts **void lookups** (warning at >2). Works against live DNS or an unsaved draft record.
- **Flatten (`flattenSpf`):** Recursively resolves all `include:`, `a`, and `mx` mechanisms into minimal deduplicated `ip4:` / `ip6:` CIDR entries so complex multi-provider records drop to **0 DNS lookups**. Also emits a warning that flattened IPs require periodic re-sync when upstream providers change ranges.

---

## 3. DMARCbis (RFC 9989, May 2026) Studio

- **8-Query Tree Walk (`dmarcTreeWalk`):** Implements the RFC 9989 DNS Tree Walk (up to 5 parent labels + PSD boundary honoring `psd=` and `np=`).
- **Tag Adjuster (`buildDmarcRecord`):** Builds clean `v=DMARC1` records supporting:
  - `p=`, `sp=`, `np=` (non-existent subdomain policy), `psd=`, `t=y/n` (testing mode)
  - `adkim=r/s`, `aspf=r/s`
  - `fo=`, `rua=`, `ruf=`, `auth=`
  - Optional stripping of historic/removed tags (`pct=`, `rf=`, `ri=`).
- **External Reporting Verifier (`checkDmarcExternalReporting`):** Checks `<sender-domain>._report._dmarc.<report-domain>` TXT authorization records for cross-domain `rua=`/`ruf=` destinations.
- **What-If Simulator (`simulateDmarc`):** Tests any `(From, MAIL FROM, sending IP, DKIM results)` tuple against either live DNS or draft SPF/DMARC records, reporting strict/relaxed SPF alignment (no HELO fallback), DKIM alignment, and resulting disposition (`none` / `quarantine` / `reject`).
- **RUA Aggregate Report Analyzer (`parseDmarcRuaXml`):** Parses both plain `.xml` and gzip-compressed `.xml.gz` DMARC aggregate reports (using Web `DecompressionStream("gzip")`), outputting totals, SPF/DKIM/aligned pass rates, disposition breakdown, and per-source-IP aggregation.

---

## 4. DKIM Auditor, Scanner, Rotation & Companion Records

- **Local & Published DKIM Auditor (`auditDkimTxtRecord`):** Parses SPKI DER bytes directly to compute true RSA modulus bit length (flags `1024`-bit as `weak`, `2048+` as `strong`, validates `ed25519`), checks revoked empty `p=`, validates flags (`t=y`, `t=s`), and compares byte-for-byte against your local key.
- **24-Selector Scanner (`scanDkimSelectors`):** Probes `DEFAULT_DKIM_SELECTORS` (or your custom list) against `<selector>._domainkey.<domain>` and reports discovered keys with bit strength and flags.
- **3-Step Zero-Downtime Rotation Planner (`planDkimRotation`):** Generates a new RSA-2048 keypair (+ optional Ed25519 companion) and outputs:
  1. Publish new selector TXT record(s) (BIND-split `<=250` chars/chunk).
  2. Switch signing profile to new selector and monitor propagation.
  3. Revoke old selector (`v=DKIM1; p=`).
- **Companion Builders:**
  - **MTA-STS (`buildMtaStsBundle`):** Generates `_mta-sts.<domain>` TXT record + hosted `mta-sts.txt` policy file (`mode`, `mx`, `max_age`).
  - **TLS-RPT (`buildTlsRptRecord`):** Generates `_smtp._tls.<domain>` TXT record (`v=TLSRPTv1`).
  - **BIMI (`buildBimiRecord`):** Generates `default._bimi.<domain>` TXT record (`l=`, optional `a=` VMC URL).
  - **DANE TLSA (`buildDaneTlsaFromCertPem`):** Parses X.509 PEM certificate DER and computes `3 1 1` (SHA-256) or `3 1 2` (SHA-512) SPKI hash records for `_25._tcp.<mx-host>`. Cross-verified against `openssl`.

---

## 5. Zone Exporters & Live DNS Publisher

- **Export (`exportDnsRecords`):** Outputs any generated record set as:
  - **BIND** zonefile format (with `<=250`-char split TXT strings)
  - **JSON** structured array
  - **Terraform** (`dns_txt_record_set` / generic HCL blocks)
  - **Markdown** documentation table
- **Live Publisher (`lib/dns_publish.js`):** Always run **Dry Run** first to inspect `diffDnsRecords()` (`create` / `update` / `unchanged`). Supports:
  - **Cloudflare API v4** (`apiToken`, zone lookup/upsert)
  - **PowerDNS Authoritative API** (`X-API-Key`, custom `apiUrl`)
  - **deSEC API** (`Authorization: Token ...`)
  - **Generic Webhook** (custom URL + token payload)

> API tokens in `dnsPublisher` are **automatically redacted** on default JSON profile export (`profiles.js`).
