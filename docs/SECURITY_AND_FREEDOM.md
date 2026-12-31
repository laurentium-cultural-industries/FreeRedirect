# Security, Privacy & Freedom Charter

FreeRedirect is built to give the operator total, byte-exact control over email authoring, transformation, signing, storage, and transport—without arbitrary client-side blocks, silent header mutations, or third-party data leakage.

---

## 1. The Freedom Matrix (F1–F10)

| # | Freedom | Implementation |
| :--- | :--- | :--- |
| **F1** | **Byte Sovereignty** | Unified pure pipeline `buildFinalMessageBytes()` ensures `preview === wire`. Reversible `[[FR-PART:...]]` tokens keep >128 KB binary attachments instant to edit. |
| **F2** | **Identity Sovereignty** | Arbitrary `From`, `MAIL FROM` (incl. `<>`), `Reply-To`, `Sender`, `Date`, `Message-ID`, `Resent-*`, `EHLO`, and FCC folder (`fccFolderId` / `fccFolderUri`). |
| **F3** | **Route Sovereignty** | TB SMTP servers, direct `TCPSocket` SMTP/LMTP, per-relay SOCKS5/Tor (`TRANSPARENT_PROXY_RESOLVES_HOST`), Direct-to-MX, JMAP, SES v2, Mailgun, Postal, MS Graph, Azure ACS, Webhook, IPP/JetDirect/LPR, Fax APIs, multi-relay failover. |
| **F4** | **Resolution Sovereignty** | Native OS `DNS.sys.mjs` (`TXT`/`MX`/`SRV`), custom TCP/53 & DoT/853, optional user-supplied DoH URL, zero mandatory third-party DNS host permissions. |
| **F5** | **Data & Key Sovereignty** | Local-only keys/secrets, redacted by default on JSON export, IndexedDB binary store (`freeredirect_sovereign_db`), optional PBKDF2+AES-GCM vault, one-file merge-capable import/export. |
| **F6** | **MIME & Forensic Sovereignty** | Full surgical MIME CRUD, inline `cid:` builder, ICC-safe JPEG/PNG/WebP/Office scrubber, tracking-link unwrapper, zero-width/canary/CSS-beacon scrubber, bulk folder archive repair. |
| **F7** | **Crypto Sovereignty** | Local RSA-2048/4096 & Ed25519 DKIM keygen + dual-signing (with ASN.1 OID `1.3.101.112` guard against Gecko Bug 2100611), DKIM2 (draft-12), ARC (RFC 8617), OpenPGP v6 (`openpgp@6.4.0`), S/MIME CMS (`openssl cms -verify` clean), UID/SAN mismatch warn-only overrides. |
| **F8** | **Automation Sovereignty** | Web Worker sandboxed pipeline hooks (default), opt-in Full-Trust mode, `window.freeredirect` REPL, `Ctrl+K` Command Palette, `.frjob.json` blueprints, Cron scheduler, Watch Folder, native-host loopback CLI daemon. |
| **F9** | **Audit Sovereignty** | Tamper-evident SHA-256 hash-chained local audit log + full SMTP/HTTP wire transcripts in IndexedDB + Bcc-SMTP real deliverability checker. |
| **F10** | **Defaults Are Choices** | Every policy (strip groups, `undisclosed-recipients`, CTE, charset, `Resent-Bcc`, recipient validation, autocomplete, compose intercept) is an explicit toggle. |

---

## 2. Warnings, Not Walls (Expert Mode)

FreeRedirect warns clearly—with `role="alert"` diagnostics and Pre-Flight Strip pills—rather than refusing to act on inadvisable settings:
- Backdated or non-standard `Date:` / `Resent-Date:`
- Missing `To:` or non-standard recipient strings ("unverified — server decides")
- Unaligned `From:` vs `MAIL FROM` / DKIM domains
- Standalone Ed25519 DKIM without an RSA-2048 companion
- Lines >998 octets (RFC 5322 §2.1.1)
- OpenPGP UID or S/MIME SAN mismatch against outgoing `From:`
- Enabling **Expert Mode** downgrades lint errors (including structural checks) to dismissible warnings and permits explicit operator overrides (e.g., synthetic ARC `Authentication-Results`, DKIM without `From:`).

---

## 3. Threat Model & Local-First Protections

### Passphrase Vault (`lib/vault.js`)
- **KDF:** `PBKDF2` with `SHA-256`, **600,000 iterations**, fresh 16-byte random salt per lock.
- **Cipher:** `AES-256-GCM` with fresh 12-byte random IV.
- **Scrubbing on Lock:** Locking the vault stores the encrypted `secretVault` envelope in `storage.local` **and immediately writes redacted copies** of `relays` (stripping `password`, `oauthToken`, `proxy.password`) and `dkimProfiles` (stripping `privateKey`) back to `storage.local` so plaintext secrets do not remain at rest while the current session keeps unlocked copies in memory.

### Web Worker Hook Sandbox (`lib/hooks.js`)
- Default execution runs inside a stripped Web Worker (structured-clone I/O only, shadowed/absent `messenger`, DOM, and network globals, hard timeout termination).
- **Full-Trust mode** (with `messenger.*` access) requires an explicit per-script checkbox opt-in.
- Hooks are strictly local strings stored in your profile—never fetched from remote URLs.

### Tamper-Evident Audit Log (`lib/storage_idb.js`)
- Every send and MFP capture appends a receipt into IndexedDB store `audit`:
  ```
  hash_i = SHA-256(prevHash_{i-1} || canonicalReceiptJSON_i)
  ```
- **Verify Hash Chain** (`verifyAuditChain`) recomputes every link from genesis (`"0".repeat(64)`) and reports the exact `seq` where any modification or deletion occurred.

### Secret-Safe Export Hygiene (`profiles.js`)
- Default JSON export **redacts**:
  - `relays[].password`, `relays[].oauthToken`, `relays[].proxy.password`
  - `httpBackends[]` (`apiKey`, `apiSecret`, `secretKey`, `secretAccessKey`, `clientSecret`, `accessToken`, `accessKey`, `password`)
  - `dkimProfiles[].privateKey`
  - `dnsPublisher` (`apiToken`, `apiKey`, `secretKey`, `password`)
  - `pgpKeys`, `smimeKeys`
- Opt-in checkboxes (**Include relay/API credentials** and **Export signing key bundle**) let operators intentionally export portable backups or shared-domain team bundles.

### Native CLI Daemon IPC (`cli/freeredirect_host.py`)
- Unix domain socket `~/.local/share/freeredirect/daemon.sock` created with mode `0600` inside a `0700` directory.
- Every request must present the constant-time-verified (`secrets.compare_digest`) 256-bit bearer token from `daemon.token` (`0600`).

---

## 4. Automated Freedom-Guarantee CI Gates

Verified on every commit by `tests/freedom_guarantees.test.mjs` and `tests/contracts_and_regression.test.mjs`:
1. **Zero Hardcoded Third-Party Endpoints:** Scans `manifest.json`, `lib/`, `ui/`, and root scripts asserting zero hardcoded DoH (`cloudflare-dns.com`, `dns.google`) or telemetry URLs.
2. **Default Export Redaction:** Asserts default `redactExportData()` strips every credential and private key field.
3. **Warnings-Not-Walls:** Asserts Expert Mode downgrades lint errors to warnings.
4. **Worker Sandbox Isolation & Timeout:** Asserts sandboxed hooks cannot access `messenger`/`storage` and terminate on infinite loops.
5. **Cross-Module Contract Integrity:** Asserts all DOM IDs, ESM `lib/` imports, `schema.json` functions/events (22/4), and classic-JS invariants in `smr_implementation.js`.
6. **Zero Runtime npm Dependencies:** Only explicitly audited `vendor/openpgp.min.mjs` (`openpgp@6.4.0`, `LGPL-3.0+`) is bundled.
