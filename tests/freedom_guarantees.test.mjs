import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { redactExportData, mergeProfileData } from "../profiles.js";
import { lintMessage, validateRfc5322Date } from "../lib/lint.js";
import { runSandboxedHook, serializeBlueprint, validateBlueprint } from "../lib/hooks.js";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");

test("Freedom Gate 1: Zero hardcoded third-party DoH or telemetry URLs in shipped code", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "manifest.json"), "utf8"));
  const perms = JSON.stringify(manifest.permissions || []);
  assert.ok(!perms.includes("cloudflare-dns.com"), "DoH host permission must be removed");
  assert.ok(!perms.includes("dns.google"), "DoH host permission must be removed");
  assert.equal(manifest.version, "5.0.0");

  const forbidden = ["cloudflare-dns.com", "dns.google", "google-analytics.com", "telemetry.mozilla.org", "sentry.io"];
  const scanDirs = ["lib", "ui"];
  const scanFiles = [...scanDirs.flatMap(d => fs.readdirSync(path.join(ROOT, d)).map(f => path.join(ROOT, d, f))),
    path.join(ROOT, "smr_addresses.js"), path.join(ROOT, "smr_background.js"), path.join(ROOT, "smr_implementation.js"), path.join(ROOT, "profiles.js")];
  for (const fp of scanFiles) {
    if (!/\.(js|mjs)$/.test(fp)) continue;
    const txt = fs.readFileSync(fp, "utf8");
    for (const bad of forbidden) {
      assert.ok(!txt.includes(bad), `Forbidden hardcoded endpoint "${bad}" found in ${path.relative(ROOT, fp)}`);
    }
  }
});

test("Freedom Gate 2: Default profile export redacts all secrets; merge preserves unknown fields", () => {
  const raw = {
    relays: [{ id: "1", name: "SMTP", host: "smtp.x", password: "SECRET_SMTP_PASSWORD" }],
    httpBackends: [{ id: "h1", apiKey: "SECRET_API_KEY", secretKey: "SECRET_KEY" }],
    dkimProfiles: [{ id: "d1", domain: "x.org", selector: "s1", privateKey: "PRIVATE_PEM_MATERIAL" }],
    futureField: { keepMe: true },
  };
  const redacted = redactExportData(raw);
  const str = JSON.stringify(redacted);
  assert.ok(!str.includes("SECRET_SMTP_PASSWORD"));
  assert.ok(!str.includes("SECRET_API_KEY"));
  assert.ok(!str.includes("SECRET_KEY"));
  assert.ok(!str.includes("PRIVATE_PEM_MATERIAL"));
  assert.deepEqual(redacted.futureField, { keepMe: true });

  const withBoth = redactExportData(raw, { includeCredentials: true, includeSigningKeys: true });
  assert.ok(JSON.stringify(withBoth).includes("PRIVATE_PEM_MATERIAL"));

  const merged = mergeProfileData(
    { relays: [{ id: "1", name: "Old" }], presets: { A: 1 }, customKeep: 42 },
    { relays: [{ id: "2", name: "New" }], presets: { B: 2 }, futureKey: "ok" },
    "merge"
  );
  assert.equal(merged.relays.length, 2);
  assert.equal(merged.presets.A, 1);
  assert.equal(merged.presets.B, 2);
  assert.equal(merged.customKeep, 42);
  assert.equal(merged.futureKey, "ok");
});

test("Freedom Gate 3: Expert Mode downgrades lint errors to warnings (warnings-not-walls)", () => {
  assert.equal(validateRfc5322Date("Thu, 31 Dec 2026 12:00:00 +0000").valid, true);
  assert.equal(validateRfc5322Date("31 Feb 2026 12:00:00 +0000").valid, false);

  const badMsg = "From: a@x\r\nDate: 31 Feb 2026 12:00:00 +0000\r\nSubject: Hi\nInjected: bad\r\n\r\nBody\r\n";
  const strict = lintMessage(badMsg, { expertMode: false });
  assert.equal(strict.canSend, false);
  assert.ok(strict.errors.length > 0);

  const expert = lintMessage(badMsg, { expertMode: true });
  assert.equal(expert.canSend, true);
  assert.equal(expert.errors.length, 0);
  assert.ok(expert.warnings.length > 0);
});

test("Freedom Gate 4: Sandboxed Worker hook strips globals & enforces timeout; blueprint round-trip", async () => {
  const vm = await import("node:vm");
  const blobFactory = async (src, msg, ctx, timeoutMs) => {
    let resolved = null;
    let rejected = null;
    const sandbox = {
      self: null,
      onmessage: null,
      postMessage: (d) => { if (d.ok) resolved = d.result; else rejected = new Error(d.error); },
      messenger: { secret: true },
      fetch: () => { throw new Error("fetch leaked"); },
      XMLHttpRequest: function () { throw new Error("xhr leaked"); },
      indexedDB: {},
      localStorage: {},
      importScripts: () => {},
      Promise, Error, Object, Array, String, Number, Boolean, RegExp, JSON, Math, Date, Map, Set,
    };
    sandbox.self = sandbox;
    sandbox.__ev = { data: { msg, ctx } };
    vm.runInNewContext(src, sandbox, { timeout: timeoutMs });
    await vm.runInNewContext("self.onmessage(self.__ev)", sandbox, { timeout: timeoutMs });
    if (rejected) throw rejected;
    return resolved;
  };
  const r = await runSandboxedHook(
    "if (typeof messenger !== 'undefined' || typeof fetch !== 'undefined' || typeof XMLHttpRequest !== 'undefined') throw new Error('leak'); return { ...msg, rawText: msg.rawText + 'HOOK' };",
    { rawText: "A" }, {}, { blobFactory, timeoutMs: 200 }
  );
  assert.equal(r.rawText, "AHOOK");

  // Infinite loop must time out cleanly
  await assert.rejects(() => runSandboxedHook("while(true){}", { rawText: "A" }, {}, { blobFactory, timeoutMs: 100 }));

  const bp = validateBlueprint(serializeBlueprint({ transportMode: "jmap", ehloHost: "my.host" }));
  assert.equal(bp.transportMode, "jmap");
});

test("Freedom Gate 5: HTML/JS ID wiring integrity (smr_addresses.html & smr_options.html) + manifest/schema + Python CLI", () => {
  const htmlIds = (file) => new Set([...fs.readFileSync(path.join(ROOT, file), "utf8").matchAll(/\bid="([^"]+)"/g)].map(m => m[1]));
  const addrIds = htmlIds("smr_addresses.html");
  // Add dynamically generated override IDs created by ui/tab_compose.js
  for (const k of ["from", "to", "cc", "subject", "date"]) { addrIds.add(k + "Mode"); addrIds.add(k + "Value"); }

  const jsSources = ["smr_addresses.js", "ui/preflight.js", "ui/palette.js", "ui/tab_compose.js", "ui/tab_transport.js", "ui/tab_crypto.js", "ui/tab_automation.js", "ui/tab_dns_studio.js"]
    .map(f => fs.readFileSync(path.join(ROOT, f), "utf8")).join("\n");
  const missingAddrIds = [...new Set([...jsSources.matchAll(/\bel\("([^"]+)"\)/g)].map(m => m[1]))].filter(id => !addrIds.has(id));
  assert.deepEqual(missingAddrIds, [], `Missing IDs in smr_addresses.html: ${missingAddrIds.join(", ")}`);

  const optIds = htmlIds("smr_options.html");
  const optJs = fs.readFileSync(path.join(ROOT, "smr_options.js"), "utf8");
  const missingOptIds = [...new Set([...optJs.matchAll(/getElementById\("([^"]+)"\)|\bel\("([^"]+)"\)/g)].map(m => m[1] || m[2]))].filter(id => !optIds.has(id));
  assert.deepEqual(missingOptIds, [], `Missing IDs in smr_options.html: ${missingOptIds.join(", ")}`);

  // Validate schema.json parses cleanly
  const schema = JSON.parse(fs.readFileSync(path.join(ROOT, "schema.json"), "utf8"));
  assert.ok(Array.isArray(schema) && schema[0].namespace === "smr");

  // Validate Python CLI syntax
  execFileSync("python3", ["-m", "py_compile", path.join(ROOT, "cli/freeredirect_host.py"), path.join(ROOT, "cli/freeredirect_cli.py")], { stdio: "pipe" });
});
