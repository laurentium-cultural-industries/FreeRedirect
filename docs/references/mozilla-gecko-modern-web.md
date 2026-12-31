# Mozilla Gecko 128–162 Modern Web Platform Digest

Browser/platform compatibility policy and feature reference for FreeRedirect's workbench UI (`smr_addresses.*`, `smr_options.*`, `ui/*`).

## Explicit Support Policy
> **Gecko 128 ESR → 162+ Release:** Prefer native HTML/CSS/Web APIs with built-in accessibility. Whenever a feature is newer than Gecko 128 ESR (e.g. `<dialog closedby="any">`, `light-dark()`, or newer CSS), include a lightweight dependency-free fallback (≤20 lines) so Thunderbird 128/140/153 ESR and 162+ Release both work cleanly.

## Primary Upstream Sources
- MDN Web Docs: https://developer.mozilla.org/en-US/docs/Web
- Modern Web Guidance: https://developer.chrome.com/docs/modern-web-guidance
- Web Crypto API (MDN): https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API

---

## 1. UI & CSS Features Used in FreeRedirect

| Feature | Usage in FreeRedirect | Fallback Strategy |
| :--- | :--- | :--- |
| `<meta name="color-scheme" content="light dark">` + `light-dark()` | `smr_addresses.html`, `smr_addresses.css` | `@media (prefers-color-scheme: dark)` token overrides |
| Native `<dialog>` (NO redundant `role="dialog"` / `aria-modal`) | `#waitbox`, `#cmdPalette` (`ui/palette.js`) | `showModal()` native focus trap + backdrop click handler fallback when `closedby="any"` unsupported |
| `hidden="until-found"` + `beforematch` | Tabpanels (`#panel-transport`, `#panel-crypto`, `#panel-automation`) in `ui/preflight.js` | Standard `hidden` toggling still works; do **not** style `[role=tabpanel]` directly with padding/border so hidden panels leave zero empty strip |
| `forced-colors` safe tab underline | `smr_addresses.css` | Explicit border/outline styles surviving high-contrast mode |
| `<output role="alert">` | `#problem`, status outputs | Live region announcements without blocking modal popups |

## 2. Core Web Platform APIs Used in `lib/`
- **Web Crypto (`crypto.subtle`):**
  - `RSASSA-PKCS1-v1_5` SHA-256 (DKIM RSA-2048/4096, S/MIME CMS)
  - `Ed25519` (runtime-detected via `detectEd25519Support()`, TB 129+ / Node 22+)
  - `PBKDF2` (600,000 iter SHA-256) + `AES-GCM` 256-bit (`lib/vault.js`)
  - `HMAC` SHA-256 (AWS SigV4, Azure ACS)
  - `SHA-256` / `SHA-512` (DANE TLSA, hash-chained audit log)
- **Compression Streams (`DecompressionStream("gzip")`):** Used in `parseDmarcRuaXml()` for `.xml.gz` DMARC aggregate reports (zero npm deps).
- **IndexedDB:** `freeredirect_sovereign_db` (`payloads`, `drafts`, `transcripts`, `audit`), with automatic in-memory fallback when running headless in Node.js.
- **Web Workers (`Blob` URL):** Default sandboxed pipeline hook execution (`lib/hooks.js`) with hard timeout termination. Note: extension CSP blocks arbitrary inline scripts and remote code; hooks run strictly from user-owned local strings.

## 3. Do Not Blindly Copy From Chrome Guides
- Keep `manifest_version: 2` and Thunderbird's `messenger.*` namespace.
- Do **not** add Chrome `side_panel` / `service_worker` / `declarativeNetRequest` fields to `manifest.json`.
- Always check `Freedom Gate 5` (`tests/freedom_guarantees.test.mjs` & `tests/contracts_and_regression.test.mjs`) whenever adding or renaming DOM IDs in `smr_addresses.html` or `smr_options.html`.
