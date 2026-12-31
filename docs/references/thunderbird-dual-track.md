# Thunderbird 128–162 Dual-Track API Digest

Authoritative, repository-scoped reference for FreeRedirect's Dual-Track architecture across **Thunderbird 128/140/153 ESR** (Experiment APIs) and **Thunderbird 162+ Release** (pure WebExtension APIs).

## Primary Upstream Sources
- Thunderbird WebExtension API Docs: https://webextension-api.thunderbird.net/
- Thunderbird Developer Docs (Experiments & Modules): https://developer.thunderbird.net/
- Thunderbird Release Notes / Compatibility: https://www.thunderbird.net/en-US/thunderbird/releases/
- Verified latest builds as of **Dec 31, 2026**: **`153.9.0esr`** (ESR track) and **`162.0`** (Release track).

---

## 1. Track Matrix

| Surface | TB 128 / 140 / 153 ESR (`smr_implementation.js`) | TB 162+ Release (Pure WebExtension) |
| :--- | :--- | :--- |
| Manifest | MV2 (`manifest_version: 2`, `strict_min_version: "128.0"`) | Same MV2 WebExtension APIs (`experiment_apis` ignored/disabled) |
| DNS Lookup | `ChromeUtils.importESModule("resource:///modules/DNS.sys.mjs")` (`DNS.txt()`, `DNS.mx()`, `DNS.srv()`) | User-supplied DoH endpoint via `lib/dns_wire.js` (`fetch`) |
| Raw TCP / TLS / DoT | `globalThis.TCPSocket \|\| getMainWin()?.TCPSocket` (`upgradeToSecure()`) | HTTP/HTTPS transports only (`fetch` with `optional_permissions`) |
| SOCKS5 / Tor Proxy | `nsIProtocolProxyService` + `nsISocketTransportService` with `TRANSPARENT_PROXY_RESOLVES_HOST` | Not exposed to pure WebExtensions |
| Embedded SMTP Server | `nsIServerSocket` (`127.0.0.1` default, opt-in `0.0.0.0` LAN MFP bridge) | Not exposed |
| Watch Folder | `nsITimer` + `nsIFile` + `nsIFilePicker` | Not exposed |
| Outgoing Mail | Direct `TCPSocket` SMTP/LMTP/Direct-MX; `nsIMsgSend` solely for OAuth2 (`authMethod = 10`) | JMAP, MS Graph, Azure ACS, SES v2, Mailgun, Postal, Webhook, IPP/IPPS, Fax APIs |
| Local CLI Bridge | `nativeMessaging` optional permission (`~/.thunderbird/native-messaging-hosts` & `~/.mozilla/native-messaging-hosts`) | Same (`nativeMessaging`) |

---

## 2. Hard Gecko / Thunderbird Quirks & Pitfalls

1. **Classic JS in `smr_implementation.js`:** Loaded via `Services.scriptloader.loadSubScript`. Never use top-level `import` or `export`. Register `resource://freeredirect/` in `onStartup`, then lazy-load pure ES modules via `ChromeUtils.importESModule("resource://freeredirect/lib/...")`.
2. **Early Startup / Headless Window Safety:** `Services.wm.getMostRecentWindow("mail:3pane")` may be `null` during early startup or headless runs; always go through `getMainWin()` and guard `globalThis.TCPSocket`, `PathUtils`, and `IOUtils`.
3. **Ed25519 WebCrypto (Gecko Bug 2100611):** Older TB 128 builds lack full WebCrypto Ed25519 support, and some X25519 PKCS#8 keys (`OID 1.3.101.110`) can be misclassified. `lib/dkim.js` performs runtime `detectEd25519Support()` and explicit ASN.1 OID `1.3.101.112` checks.
4. **Native Messaging Manifest Paths on Linux:** Depending on build/distro packaging, Thunderbird checks `~/.thunderbird/native-messaging-hosts/` and `~/.mozilla/native-messaging-hosts/`. `cli/install_native_host.sh` installs to both.
5. **Why MV2 (Not Chrome MV3)?** Thunderbird preserves WebExtension MV2 with persistent background modules (`"type": "module", "persistent": true`) and supports `experiment_apis` on ESR; do **not** blindly apply Chrome MV3 service-worker constraints from generic browser-extension guides.
6. **Optional Host Permissions:** Keep `https://*/*`, `http://*/*`, and `nativeMessaging` strictly inside `optional_permissions` so FreeRedirect requests network/host access only when the operator invokes HTTP/JMAP/Graph/IPP/DoH/daemon features.

---

## 3. Headless ESR Launch Flags (Linux CI / DevBox)
Official Mozilla ESR tarballs (`thunderbird-esr-latest-ssl`) run cleanly under `xvfb-run -a` with a temporary profile and `user.js`:
- `extensions.autoDisableScopes = 0`
- `extensions.enabledScopes = 15`
- `xpinstall.signatures.required = false`
- `extensions.experiments.enabled = true`
- `browser.dom.window.dump.enabled = true`
- `devtools.console.stdout.content = true`
- `devtools.console.stdout.chrome = true`
