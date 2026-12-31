---
name: freeredirect-dev
description: Engineering invariants, Gecko 128-162 support policy, dual-track Thunderbird ESR/Release architecture, zero-drift codebase mapping, and live Thunderbird ESR testing workflow for contributing to FreeRedirect.
---

# FreeRedirect Developer Skill

## Hard Invariants
1. **Freedom Gate 1 (Zero Hardcoded Third-Party Endpoints):** Never hardcode `cloudflare-dns.com`, `dns.google`, telemetry URLs, RBLs, or LLM endpoints (including `generativelanguage.googleapis.com`) in `manifest.json`, `lib/`, `ui/`, or root JS. All remote endpoints MUST be user-supplied.
2. **Zero Runtime npm Dependencies:** Keep `lib/` 100% pure ES modules with zero XPCOM or DOM imports. Only vendored `vendor/openpgp.min.mjs` (`openpgp@6.4.0`, `LGPL-3.0+`) is bundled.
3. **Classic JS in `smr_implementation.js`:** No top-level `import` or `export`; load `lib/*` via `ChromeUtils.importESModule("resource://freeredirect/lib/...")`.
4. **Byte Sovereignty (`preview === wire`):** All transforms flow through `buildFinalMessageBytes()` in `smr_addresses.js` (and `lib/agent.js` headlessly).
5. **Freedom Gate 2 (Secret-Safe Exports):** Redact all secret/token/key fields by default in `profiles.js` (`redactExportData`).
6. **Freedom Gate 3 (Warnings, Not Walls):** Strict lint by default; `expertMode: true` downgrades lint errors to warnings. Never add artificial hard blocks when an operator override exists.
7. **Gecko Support Policy (TB 128 ESR → 162+ Release):** Prefer native HTML/CSS/Web APIs with lightweight fallbacks (≤20 lines) for features newer than Gecko 128. Do not blindly apply Chrome MV3 service-worker rules to Thunderbird MV2.

## Reference Digests
- [`docs/CODEBASE_MAP.md`](../../../docs/CODEBASE_MAP.md)
- [`docs/references/thunderbird-dual-track.md`](../../../docs/references/thunderbird-dual-track.md)
- [`docs/references/microsoft-mail-apis.md`](../../../docs/references/microsoft-mail-apis.md)
- [`docs/references/mozilla-gecko-modern-web.md`](../../../docs/references/mozilla-gecko-modern-web.md)
- [`docs/references/email-standards-rfcs.md`](../../../docs/references/email-standards-rfcs.md)

## Verification Commands
```bash
# Full local CI (syntax, py_compile, check_map.mjs, Node tests, dkimpy 36/36, clean XPI audit)
bash scripts/verify_all.sh

# Live Thunderbird 153 ESR + NativeMessaging daemon + 28-tool MCP + loopback SMTP E2E test
python3 scripts/test_live_thunderbird.py
```
