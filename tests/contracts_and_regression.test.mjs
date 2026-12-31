import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

import { generateDkimKeyPair, testDkimKey } from "../lib/dkim.js";
import { buildDkimTxtRecord, auditDkimTxtRecord } from "../lib/dns_studio.js";
import { redactExportData, mergeProfileData } from "../profiles.js";

const ROOT = path.resolve(import.meta.dirname, "..");

test("testDkimKey returns accurate k tag for both Ed25519 and RSA-2048 and feeds DNS Studio auditor", async () => {
  const ed = await generateDkimKeyPair({ algorithm: "ed25519" });
  const edInfo = await testDkimKey(ed.privateKeyPem, "ed25519-sha256");
  assert.equal(edInfo.k, "ed25519");
  assert.equal(edInfo.verified, true);
  const edTxt = buildDkimTxtRecord({ k: edInfo.k, publicKeyB64: edInfo.publicKeyB64 });
  assert.match(edTxt.record, /k=ed25519/);
  const edAudit = auditDkimTxtRecord(edTxt.record, { localPublicKeyB64: edInfo.publicKeyB64 });
  assert.equal(edAudit.valid, true);
  assert.equal(edAudit.k, "ed25519");
  assert.equal(edAudit.localMatch, true);

  const rsa = await generateDkimKeyPair({ algorithm: "rsa-2048" });
  const rsaInfo = await testDkimKey(rsa.privateKeyPem, "rsa-sha256");
  assert.equal(rsaInfo.k, "rsa");
  assert.equal(rsaInfo.bits, 2048);
  assert.equal(rsaInfo.verified, true);
  const rsaTxt = buildDkimTxtRecord({ k: rsaInfo.k, publicKeyB64: rsaInfo.publicKeyB64 });
  assert.match(rsaTxt.record, /k=rsa/);
  const rsaAudit = auditDkimTxtRecord(rsaTxt.record, { localPublicKeyB64: rsaInfo.publicKeyB64 });
  assert.equal(rsaAudit.valid, true);
  assert.equal(rsaAudit.k, "rsa");
  assert.equal(rsaAudit.keyBits, 2048);
  assert.equal(rsaAudit.localMatch, true);
});

test("profiles.js redacts all secrets by default, preserves when opted in, and syncs presets/templates on merge", () => {
  const raw = {
    relays: [{ id: "r1", name: "Relay 1", host: "smtp.example.org", password: "pw", oauthToken: "tok", proxy: { type: "socks", host: "127.0.0.1", port: 9050, password: "ppw" } }],
    httpBackends: [{ id: "b1", name: "SES", apiKey: "ak", secretKey: "sk", secretAccessKey: "sak", clientSecret: "cs", accessToken: "at", password: "hpw" }],
    dkimProfiles: [{ id: "d1", name: "Main", domain: "example.org", selector: "s1", privateKey: "PRIVATE" }],
    dnsPublisher: { provider: "cloudflare", zone: "example.org", apiToken: "cftok", apiKey: "cfkey", secretKey: "cfsec", password: "cfpw" },
    pgpKeys: [{ armored: "PGP" }],
    smimeKeys: [{ pem: "SMIME" }],
    presets: { Clean: { scrubReceived: true } },
    recipientGroups: { Ops: [{ type: "TO", value: "ops@example.org" }] },
    prefs: { autocompleteMinChars: 2 },
    cronJobs: [{ id: "c1", expr: "0 9 * * *", enabled: false }],
  };

  const redacted = redactExportData(raw);
  assert.equal("password" in redacted.relays[0], false);
  assert.equal("oauthToken" in redacted.relays[0], false);
  assert.equal("password" in redacted.relays[0].proxy, false);
  for (const k of ["apiKey", "secretKey", "secretAccessKey", "clientSecret", "accessToken", "password"]) {
    assert.equal(k in redacted.httpBackends[0], false, `Expected ${k} redacted`);
  }
  assert.equal("privateKey" in redacted.dkimProfiles[0], false);
  for (const k of ["apiToken", "apiKey", "secretKey", "password"]) {
    assert.equal(k in redacted.dnsPublisher, false, `Expected dnsPublisher.${k} redacted`);
  }
  assert.equal("pgpKeys" in redacted, false);
  assert.equal("smimeKeys" in redacted, false);
  assert.deepEqual(redacted.presets, raw.presets);
  assert.deepEqual(redacted.recipientGroups, raw.recipientGroups);

  const full = redactExportData(raw, { includeCredentials: true, includeSigningKeys: true });
  assert.equal(full.relays[0].password, "pw");
  assert.equal(full.dkimProfiles[0].privateKey, "PRIVATE");
  assert.equal(full.dnsPublisher.apiToken, "cftok");
  assert.equal(full.pgpKeys.length, 1);

  const existing = {
    saved: { id1: { alias: "a@example.org" } },
    aliases: ["a@example.org"],
    templates: [["Legacy", { block: false }]],
    presets: { Legacy: { block: false } },
    recipientGroups: { Team: [{ type: "TO", value: "t@example.org" }] },
    prefs: { autocompleteMinChars: 1 },
    relays: [{ id: "r1", name: "R1", host: "h1", password: "keep" }],
  };
  const incoming = {
    saved: { id2: { alias: "b@example.org" } },
    aliases: ["a@example.org", "b@example.org"],
    presets: { Modern: { scrubCanaries: true } },
    recipientGroups: { Ops: [{ type: "TO", value: "o@example.org" }] },
    prefs: { autocompleteMaxRows: 20 },
    relays: [{ id: "r1", name: "R1", host: "h1-updated" }],
    futureField99: { hello: "world" },
  };
  const merged = mergeProfileData(existing, incoming, "merge");
  assert.deepEqual(Object.keys(merged.saved).sort(), ["id1", "id2"]);
  assert.deepEqual(merged.aliases, ["a@example.org", "b@example.org"]);
  assert.ok(merged.presets.Legacy && merged.presets.Modern);
  assert.equal(new Map(merged.templates).has("Modern"), true);
  assert.equal(new Map(merged.templates).has("Legacy"), true);
  assert.deepEqual(Object.keys(merged.recipientGroups).sort(), ["Ops", "Team"]);
  assert.equal(merged.prefs.autocompleteMinChars, 1);
  assert.equal(merged.prefs.autocompleteMaxRows, 20);
  assert.equal(merged.relays[0].password, "keep");
  assert.equal(merged.relays[0].host, "h1-updated");
  assert.deepEqual(merged.futureField99, { hello: "world" });
});

test("schema.json <-> smr_implementation.js Experiment API contract & classic-JS invariants", () => {
  const schema = JSON.parse(fs.readFileSync(path.join(ROOT, "schema.json"), "utf8"));
  const impl = fs.readFileSync(path.join(ROOT, "smr_implementation.js"), "utf8");
  const ns = schema[0];
  assert.equal(ns.namespace, "smr");
  assert.equal(ns.functions.length, 22);
  assert.equal(ns.events.length, 4);

  for (const fn of ns.functions) {
    assert.match(impl, new RegExp(`\\b${fn.name}\\s*:`), `Missing function ${fn.name} in smr_implementation.js`);
  }
  for (const ev of ns.events) {
    assert.match(impl, new RegExp(`\\b${ev.name}\\s*:`), `Missing event ${ev.name} in smr_implementation.js`);
  }
  // Must stay classic JS (no top-level ESM import/export)
  assert.equal(/^\s*(?:import|export)\s/m.test(impl), false, "smr_implementation.js must not contain top-level ESM import/export");
  assert.match(impl, /function getMainWin\(/);
  assert.match(impl, /awaitingAuthPlain/);
  assert.match(impl, /stripEsmtpEnvelope/);
  assert.match(impl, /maxCaptures/);
  assert.match(impl, /AUTH=LOGIN/);
  assert.match(impl, /BDAT/);
  assert.match(impl, /fccFolderId/);
});

test("DOM IDs, lib/ imports, TRACKING_PARAMS dedupe, and workbench contracts hold", () => {
  const html = fs.readFileSync(path.join(ROOT, "smr_addresses.html"), "utf8");
  const htmlIds = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]));
  for (const k of ["from", "to", "cc", "subject", "date"]) {
    htmlIds.add(k + "Mode");
    htmlIds.add(k + "Value");
  }
  const uiFiles = ["smr_addresses.js", ...fs.readdirSync(path.join(ROOT, "ui")).map(f => "ui/" + f)];
  for (const f of uiFiles) {
    const txt = fs.readFileSync(path.join(ROOT, f), "utf8");
    for (const m of txt.matchAll(/\b(?:el|getElementById)\("([^"]+)"\)/g)) {
      assert.ok(htmlIds.has(m[1]), `${f} references missing HTML id "${m[1]}"`);
    }
  }

  const optHtml = fs.readFileSync(path.join(ROOT, "smr_options.html"), "utf8");
  const optIds = new Set([...optHtml.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]));
  for (const f of ["smr_options.js", "profiles.js"]) {
    const txt = fs.readFileSync(path.join(ROOT, f), "utf8");
    for (const m of txt.matchAll(/\$\("([^"]+)"\)/g)) {
      assert.ok(optIds.has(m[1]), `${f} references missing options HTML id "${m[1]}"`);
    }
  }

  // TRACKING_PARAMS must have zero duplicates
  const mimeSrc = fs.readFileSync(path.join(ROOT, "lib/mime_tools.js"), "utf8");
  const tpMatch = mimeSrc.match(/const TRACKING_PARAMS = new Set\(\[([\s\S]*?)\]\);/);
  assert.ok(tpMatch);
  const tpItems = [...tpMatch[1].matchAll(/"([^"]+)"/g)].map(m => m[1]);
  assert.equal(tpItems.length, new Set(tpItems).size, "Duplicate entries found in TRACKING_PARAMS");

  // smr_addresses.js contracts
  const addrSrc = fs.readFileSync(path.join(ROOT, "smr_addresses.js"), "utf8");
  assert.match(addrSrc, /s\.hostname \|\| s\.host/);
  assert.match(addrSrc, /to: e\.type \|\| "TO"/);
  assert.match(addrSrc, /templates: Object\.entries\(state\.presets\)/);
  assert.match(addrSrc, /autocompleteMinChars: stored\.autocompleteMinChars/);
  assert.match(addrSrc, /applyRememberedForIdentity/);
  assert.match(addrSrc, /persistRememberedForIdentity/);
  assert.match(addrSrc, /el\("closeonsuccess"\)\.onchange/);

  // Verify every lib/ import resolves to an exported symbol
  const libExports = new Map();
  for (const f of fs.readdirSync(path.join(ROOT, "lib"))) {
    const txt = fs.readFileSync(path.join(ROOT, "lib", f), "utf8");
    const ex = new Set();
    for (const m of txt.matchAll(/export\s+(?:async\s+)?(?:function|const|let|var|class)\s+([A-Za-z0-9_$]+)/g)) ex.add(m[1]);
    for (const m of txt.matchAll(/export\s*\{([^}]+)\}/g)) {
      for (const part of m[1].split(",")) {
        const clean = part.trim().split(/\s+as\s+/).pop().trim();
        if (clean) ex.add(clean);
      }
    }
    libExports.set("lib/" + f, ex);
  }
  const checkFiles = [...uiFiles, "smr_background.js", "smr_options.js", "profiles.js", ...fs.readdirSync(path.join(ROOT, "lib")).map(f => "lib/" + f)];
  for (const f of checkFiles) {
    const txt = fs.readFileSync(path.join(ROOT, f), "utf8");
    for (const m of txt.matchAll(/import\s*\{([^}]+)\}\s*from\s*"([^"]+)"/g)) {
      const spec = m[2];
      if (!spec.includes("lib/")) continue;
      const resolved = path.posix.normalize(path.posix.join(path.posix.dirname(f), spec));
      const ex = libExports.get(resolved);
      assert.ok(ex, `${f} imports unknown module ${resolved}`);
      for (const sym of m[1].split(",").map(s => s.trim().split(/\s+as\s+/)[0].trim()).filter(Boolean)) {
        assert.ok(ex.has(sym), `${f} imports missing export ${sym} from ${resolved}`);
      }
    }
  }
});

test("cli/freeredirect_host.py native messaging framing round-trip and >64KB socket limit", () => {
  const pyCode = `
import io, json, struct, sys
sys.path.insert(0, "cli")
import freeredirect_host as h

# 1. Round-trip encode_native_frame -> read_native with a 120 KB payload
big = {"cmd": "send", "args": {"job": {"payload": "A" * 120000}}}
frame = h.encode_native_frame(big)
length = struct.unpack("<I", frame[:4])[0]
assert length == len(frame) - 4 and length > 120000

orig_stdin = sys.stdin
class FakeStdin:
    def __init__(self, b): self.buffer = io.BytesIO(b)
try:
    sys.stdin = FakeStdin(frame)
    decoded = h.read_native()
finally:
    sys.stdin = orig_stdin
assert decoded == big

# 2. Verify handle_client source cap supports >64 KB
src = open("cli/freeredirect_host.py", encoding="utf-8").read()
assert "32 * 1024 * 1024" in src
print("CLI_FRAME_OK")
`;
  const out = execFileSync("python3", ["-c", pyCode], { cwd: ROOT, encoding: "utf8" });
  assert.match(out, /CLI_FRAME_OK/);
});
