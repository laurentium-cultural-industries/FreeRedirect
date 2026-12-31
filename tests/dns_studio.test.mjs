import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import {
  DNS_TYPE, encodeDnsQuery, decodeDnsResponse, createWireDohResolver,
  createTcpDnsResolver, checkDnsPropagation, ipToReversePtr, checkFcrDns, checkDnsbl,
} from "../lib/dns_wire.js";
import {
  ipv4InCidr, ipv6InCidr, parseSpfRecord, adjustSpfRecord, lintSpfRecord,
  evaluateSpf, flattenSpf, buildDmarcRecord, lintDmarcRecord,
  checkDmarcExternalReporting, simulateDmarc, parseDmarcRuaXml,
  buildDkimTxtRecord, auditDkimTxtRecord, scanDkimSelectors, planDkimRotation,
  buildMtaStsBundle, buildTlsRptRecord, buildBimiRecord,
  buildDaneTlsaFromCertPem, exportDnsRecords,
} from "../lib/dns_studio.js";
import { publishDnsRecord, diffDnsRecords } from "../lib/dns_publish.js";
import { redactExportData } from "../profiles.js";
import { generateDkimKeyPair } from "../lib/dkim.js";

function encodeWireName(name) {
  const parts = String(name).replace(/\.$/, "").split(".").filter(Boolean);
  const out = [];
  for (const p of parts) { const b = Buffer.from(p); out.push(b.length, ...b); }
  out.push(0);
  return Buffer.from(out);
}

function buildMockDnsResponse(queryBuf, answerRecords = [], { ad = true, aa = true, rcode = 0 } = {}) {
  const qid = queryBuf.readUInt16BE(0);
  let off = 12;
  while (off < queryBuf.length && queryBuf[off] !== 0) off += 1 + queryBuf[off];
  off += 5; // null + qtype + qclass
  const question = queryBuf.subarray(12, off);
  const hdr = Buffer.alloc(12);
  hdr.writeUInt16BE(qid, 0);
  hdr.writeUInt16BE(0x8100 | (aa ? 0x0400 : 0) | (ad ? 0x0020 : 0) | rcode, 2);
  hdr.writeUInt16BE(1, 4);
  hdr.writeUInt16BE(answerRecords.length, 6);

  const rrParts = [];
  for (const rr of answerRecords) {
    // Use RFC 1035 compression pointer 0xC0 0x0C back to question name!
    const namePtr = Buffer.from([0xc0, 0x0c]);
    const meta = Buffer.alloc(10);
    meta.writeUInt16BE(rr.typeCode, 0);
    meta.writeUInt16BE(1, 2); // IN
    meta.writeUInt32BE(rr.ttl ?? 300, 4);
    meta.writeUInt16BE(rr.rdata.length, 8);
    rrParts.push(namePtr, meta, rr.rdata);
  }
  return Buffer.concat([hdr, question, ...rrParts]);
}

function txtRdata(...chunks) {
  const parts = chunks.map(c => { const b = Buffer.from(c); return Buffer.concat([Buffer.from([b.length]), b]); });
  return Buffer.concat(parts);
}

test("RFC 1035 DNS Wire & Live TCP DNS Server (A/AAAA/MX/TXT-multi/PTR/TLSA/SRV/compression/AD/AA)", async () => {
  const q = encodeDnsQuery("example.org", "TXT", { id: 0x1234, doBit: true });
  assert.equal((q[0] << 8) | q[1], 0x1234);

  const srv = net.createServer((sock) => {
    let buf = Buffer.alloc(0);
    sock.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length < 2) return;
      const qLen = buf.readUInt16BE(0);
      if (buf.length < 2 + qLen) return;
      const query = buf.subarray(2, 2 + qLen);
      let off = 12;
      while (query[off] !== 0) off += 1 + query[off];
      const qtype = query.readUInt16BE(off + 1);
      let answers = [];
      if (qtype === DNS_TYPE.TXT) {
        answers = [{ typeCode: DNS_TYPE.TXT, ttl: 600, rdata: txtRdata("v=DMARC1; ", "p=reject") }];
      } else if (qtype === DNS_TYPE.A) {
        answers = [{ typeCode: DNS_TYPE.A, ttl: 120, rdata: Buffer.from([203, 0, 113, 10]) }];
      } else if (qtype === DNS_TYPE.AAAA) {
        answers = [{ typeCode: DNS_TYPE.AAAA, ttl: 120, rdata: Buffer.from("20010db8000000000000000000000001", "hex") }];
      } else if (qtype === DNS_TYPE.MX) {
        const mxHost = encodeWireName("mail.example.org");
        answers = [{ typeCode: DNS_TYPE.MX, ttl: 300, rdata: Buffer.concat([Buffer.from([0x00, 0x0a]), mxHost]) }];
      } else if (qtype === DNS_TYPE.PTR) {
        answers = [{ typeCode: DNS_TYPE.PTR, ttl: 300, rdata: encodeWireName("mail.example.org") }];
      } else if (qtype === DNS_TYPE.TLSA) {
        answers = [{ typeCode: DNS_TYPE.TLSA, ttl: 300, rdata: Buffer.concat([Buffer.from([3, 1, 1]), Buffer.alloc(32, 0xab)]) }];
      } else if (qtype === DNS_TYPE.SRV) {
        const meta = Buffer.alloc(6); meta.writeUInt16BE(10, 0); meta.writeUInt16BE(5, 2); meta.writeUInt16BE(587, 4);
        answers = [{ typeCode: DNS_TYPE.SRV, ttl: 300, rdata: Buffer.concat([meta, encodeWireName("smtp.example.org")]) }];
      }
      const resp = buildMockDnsResponse(query, answers, { ad: true, aa: true });
      const frame = Buffer.alloc(2 + resp.length);
      frame.writeUInt16BE(resp.length, 0);
      resp.copy(frame, 2);
      sock.write(frame);
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();

  const queryTcpFn = ({ host, port: p, queryBytes }) => new Promise((resolve, reject) => {
    const s = net.connect(p, host);
    const frame = Buffer.alloc(2 + queryBytes.length);
    frame.writeUInt16BE(queryBytes.length, 0);
    Buffer.from(queryBytes).copy(frame, 2);
    let buf = Buffer.alloc(0);
    s.on("connect", () => s.write(frame));
    s.on("data", (c) => {
      buf = Buffer.concat([buf, c]);
      if (buf.length >= 2 && buf.length >= 2 + buf.readUInt16BE(0)) {
        const payload = new Uint8Array(buf.subarray(2, 2 + buf.readUInt16BE(0)));
        s.end();
        resolve(payload);
      }
    });
    s.on("error", reject);
  });

  try {
    const r = createTcpDnsResolver({ host: "127.0.0.1", port, queryTcpFn });
    const rawResp = await r.resolve("example.org", "TXT");
    assert.equal(rawResp.ad, true);
    assert.equal(rawResp.aa, true);
    assert.deepEqual(await r.resolveTxt("example.org"), ["v=DMARC1; p=reject"]);
    assert.deepEqual(await r.resolveA("example.org"), ["203.0.113.10"]);
    assert.deepEqual(await r.resolveAaaa("example.org"), ["2001:db8::1"]);
    assert.deepEqual(await r.resolveMx("example.org"), [{ prio: 10, host: "mail.example.org" }]);
    assert.deepEqual(await r.resolvePtr("10.113.0.203.in-addr.arpa"), ["mail.example.org"]);
    assert.ok((await r.resolveTlsa("_25._tcp.mail.example.org"))[0].startsWith("3 1 1 abab"));
    assert.deepEqual(await r.resolveSrv("_submission._tcp.example.org"), [{ prio: 10, weight: 5, port: 587, host: "smtp.example.org" }]);
  } finally {
    srv.close();
    srv.closeAllConnections?.();
  }
});

test("RFC 8484 Wire DoH, Propagation Diff, FCrDNS (IPv4/IPv6) & User DNSBL", async () => {
  const wireFetch = async (_url, init) => {
    assert.equal(init.headers["Content-Type"], "application/dns-message");
    const q = Buffer.from(init.body);
    const resp = buildMockDnsResponse(q, [{ typeCode: DNS_TYPE.TXT, ttl: 600, rdata: txtRdata("v=spf1 -all") }]);
    return new Response(resp, { status: 200, headers: { "Content-Type": "application/dns-message" } });
  };
  const doh = createWireDohResolver("https://dns.example.local/dns-query", wireFetch);
  assert.deepEqual(await doh.resolveTxt("example.org"), ["v=spf1 -all"]);

  // Propagation diff: converged vs drift
  const conv = await checkDnsPropagation("example.org", "TXT", [
    { label: "ns1", resolver: { resolveTxt: async () => ["v=spf1 -all"] } },
    { label: "ns2", resolver: { resolveTxt: async () => ["v=spf1 -all"] } },
  ]);
  assert.equal(conv.converged, true);

  const drift = await checkDnsPropagation("example.org", "TXT", [
    { label: "ns1", resolver: { resolveTxt: async () => ["v=DMARC1; p=none"] } },
    { label: "ns2", resolver: { resolveTxt: async () => ["v=DMARC1; p=reject"] } },
  ]);
  assert.equal(drift.converged, false);

  // Reverse PTR IPv4 + compressed IPv6
  assert.equal(ipToReversePtr("203.0.113.10"), "10.113.0.203.in-addr.arpa");
  assert.equal(ipToReversePtr("2001:db8::1"), "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa");

  const mockNet = {
    resolvePtr: async () => ["mail.example.org"],
    resolveA: async (n) => (n === "mail.example.org" ? ["203.0.113.10"] : (n.endsWith(".bl.local") ? ["127.0.0.2"] : [])),
    resolveAaaa: async (n) => (n === "mail.example.org" ? ["2001:db8::1"] : []),
    resolveTxt: async () => ["Listed in local test DNSBL"],
  };
  const fcr4 = await checkFcrDns("203.0.113.10", mockNet);
  assert.equal(fcr4.fcrDnsPass, true);
  assert.equal(fcr4.genericPtr, false);
  const fcr6 = await checkFcrDns("2001:db8::1", mockNet);
  assert.equal(fcr6.fcrDnsPass, true);
  const bl = await checkDnsbl("203.0.113.10", ["bl.local"], mockNet);
  assert.equal(bl.listedCount, 1);
  assert.equal(bl.results[0].reason, "Listed in local test DNSBL");
});

test("SPF: IPv4/IPv6 CIDR, Adjuster, Linter, Evaluator (10-lookup PermError & void warning) & Flattener", async () => {
  assert.equal(ipv4InCidr("203.0.113.55", "203.0.113.0/24"), true);
  assert.equal(ipv4InCidr("198.51.100.1", "203.0.113.0/24"), false);
  assert.equal(ipv6InCidr("2001:db8:abcd::42", "2001:db8:abcd::/48"), true);
  assert.equal(ipv6InCidr("2001:db8:beef::1", "2001:db8:abcd::/48"), false);

  const adj = adjustSpfRecord("v=spf1 include:a.example ~all", { add: ["include:b.example", "ip4:203.0.113.10"], remove: "include:a.example", allQualifier: "-" });
  assert.equal(adj, "v=spf1 include:b.example ip4:203.0.113.10 -all");
  assert.equal(parseSpfRecord(adj).mechanisms.length, 3);
  assert.equal(lintSpfRecord("v=spf1 +all ptr").ok, false);

  const zone = {
    "example.org": ["v=spf1 include:_s1.example.org include:_s2.example.org -all"],
    "_s1.example.org": ["v=spf1 ip4:203.0.113.0/24 ~all"],
    "_s2.example.org": ["v=spf1 ip6:2001:db8::/32 a:smtp.example.org ~all"],
  };
  const resolver = {
    resolveTxt: async (n) => zone[n.toLowerCase()] || [],
    resolveA: async (n) => (n === "smtp.example.org" ? ["198.51.100.9"] : []),
    resolveAaaa: async () => [],
    resolveMx: async () => [],
  };

  const pass4 = await evaluateSpf({ ip: "203.0.113.5", domain: "example.org", ...resolver });
  assert.equal(pass4.verdict, "pass");
  const pass6 = await evaluateSpf({ ip: "2001:db8::99", domain: "example.org", ...resolver });
  assert.equal(pass6.verdict, "pass");
  const fail = await evaluateSpf({ ip: "192.0.2.1", domain: "example.org", ...resolver });
  assert.equal(fail.verdict, "fail");

  // 10-lookup PermError enforcement
  const many = Array.from({ length: 12 }, (_, i) => `include:h${i}.example`).join(" ");
  const perm = await evaluateSpf({ ip: "192.0.2.1", domain: "example.org", draftRecord: `v=spf1 ${many} -all`, resolveTxt: async () => ["v=spf1 ~all"] });
  assert.equal(perm.permError, true);

  // Flattener drops 3 lookups -> 0 lookups
  const flat = await flattenSpf({ domain: "example.org", ...resolver });
  assert.equal(flat.flattenedLookups, 0);
  assert.ok(flat.originalLookups >= 3);
  assert.ok(flat.flattenedRecord.includes("ip4:198.51.100.9"));
  assert.ok(flat.flattenedRecord.includes("ip4:203.0.113.0/24"));
  assert.ok(flat.flattenedRecord.includes("ip6:2001:db8::/32"));
});

test("DMARCbis (RFC 9989): Adjuster/Linter, External _report._dmarc, What-If Simulator & RUA XML + .xml.gz", async () => {
  const rec = buildDmarcRecord({
    p: "reject", sp: "quarantine", np: "reject", psd: "n", t: true,
    adkim: "s", aspf: "s", rua: "mailto:dmarc@reports.example", auth: "dkim2",
    pct: "50", rf: "afrf", stripHistoricTags: true,
  });
  assert.ok(rec.includes("t=y"));
  assert.ok(rec.includes("np=reject"));
  assert.ok(rec.includes("auth=dkim2"));
  assert.ok(!rec.includes("pct="));
  assert.equal(lintDmarcRecord(rec).ok, true);
  assert.ok(lintDmarcRecord("v=DMARC1; p=reject; pct=50").issues.some(i => i.message.includes("pct")));

  const ext = await checkDmarcExternalReporting("example.org", rec, async (n) =>
    n === "example.org._report._dmarc.reports.example" ? ["v=DMARC1"] : []
  );
  assert.equal(ext.allAuthorized, true);

  // What-If: t=y lowers reject -> quarantine when both fail strict alignment
  const simFail = await simulateDmarc({
    fromAddr: "alice@sub.example.org",
    mailFromAddr: "bounce@example.org",
    sendingIp: "192.0.2.1",
    dkimResults: [{ status: "pass", d: "example.org" }],
    draftDmarc: "v=DMARC1; p=reject; t=y; adkim=s; aspf=s",
    draftSpf: "v=spf1 -all",
  });
  assert.equal(simFail.verdict, "fail");
  assert.equal(simFail.disposition, "quarantine");

  // RUA XML + real gzip (.xml.gz)
  const xml = `<?xml version="1.0"?><feedback>
    <report_metadata><org_name>TestReceiver</org_name><report_id>r-1</report_id><date_range><begin>1767139200</begin><end>1767225600</end></date_range></report_metadata>
    <policy_published><domain>example.org</domain><p>reject</p></policy_published>
    <record><row><source_ip>203.0.113.10</source_ip><count>8</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row></record>
    <record><row><source_ip>192.0.2.9</source_ip><count>2</count><policy_evaluated><disposition>reject</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row></record>
  </feedback>`;
  const r1 = await parseDmarcRuaXml(xml);
  assert.equal(r1.totalMessages, 10);
  assert.equal(r1.passRatePct, 80);
  const gz = new Uint8Array(zlib.gzipSync(Buffer.from(xml, "utf8")));
  const r2 = await parseDmarcRuaXml(gz);
  assert.equal(r2.orgName, "TestReceiver");
  assert.equal(r2.passRatePct, 80);
});

test("DKIM Auditor (1024 weak vs 2048 strong vs Ed25519), Scanner, Revocation & 3-Step Rotation Planner", async () => {
  const rsa2048 = await generateDkimKeyPair({ algorithm: "rsa-2048" });
  const ed = await generateDkimKeyPair({ algorithm: "ed25519" });

  // Generate 1024-bit RSA key via openssl to confirm weak audit detection
  const weakPub = execFileSync("openssl", ["genrsa", "1024"], { stdio: ["pipe", "pipe", "pipe"] });
  const weakSpki = execFileSync("openssl", ["rsa", "-pubout", "-outform", "DER"], { input: weakPub, stdio: ["pipe", "pipe", "pipe"] });
  const weakTxt = buildDkimTxtRecord({ k: "rsa", publicKeyB64: weakSpki.toString("base64") }).record;
  const weakAudit = auditDkimTxtRecord(weakTxt);
  assert.equal(weakAudit.strength, "weak");
  assert.equal(weakAudit.keyBits, 1024);

  const strongAudit = auditDkimTxtRecord(rsa2048.dnsRecord, { localPublicKeyB64: rsa2048.publicKeyB64 });
  assert.equal(strongAudit.strength, "strong");
  assert.equal(strongAudit.localMatch, true);

  const edAudit = auditDkimTxtRecord(ed.dnsRecord);
  assert.equal(edAudit.k, "ed25519");
  assert.equal(edAudit.keyBits, 256);

  const rev = buildDkimTxtRecord({ revoke: true });
  assert.equal(auditDkimTxtRecord(rev.record).strength, "revoked");

  const scan = await scanDkimSelectors("example.org", ["s1", "missing"], async (q) =>
    q === "s1._domainkey.example.org" ? [rsa2048.dnsRecord] : []
  );
  assert.equal(scan.found.length, 1);

  const plan = await planDkimRotation({ domain: "example.org", oldSelector: "s1", newSelector: "s2", dualEd25519: true });
  assert.equal(plan.records.length, 2);
  assert.equal(plan.steps.length, 3);
});

test("DANE TLSA (3 1 1 cross-verified with openssl!), MTA-STS/TLS-RPT/BIMI & Zone Exporter", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fr-dane-"));
  try {
    const keyPath = path.join(tmpDir, "k.pem");
    const certPath = path.join(tmpDir, "c.pem");
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", keyPath, "-out", certPath, "-days", "30", "-subj", "/CN=mail.example.org"], { stdio: "pipe" });
    const certPem = fs.readFileSync(certPath, "utf8");

    // Cross-verify SHA-256 of SPKI DER against OpenSSL!
    const spkiDer = execFileSync("openssl", ["x509", "-in", certPath, "-pubkey", "-noout"], { stdio: ["pipe", "pipe", "pipe"] });
    const spkiRaw = execFileSync("openssl", ["pkey", "-pubin", "-outform", "DER"], { input: spkiDer, stdio: ["pipe", "pipe", "pipe"] });
    const opensslHash = execFileSync("openssl", ["dgst", "-sha256", "-r"], { input: spkiRaw, encoding: "utf8" }).trim().split(/\s+/)[0];

    const tlsa = await buildDaneTlsaFromCertPem(certPem, { host: "mail.example.org", port: 25, usage: 3, selector: 1, matchingType: 1 });
    assert.equal(tlsa.qname, "_25._tcp.mail.example.org");
    assert.equal(tlsa.certDataHex, opensslHash);

    const tlsa512 = await buildDaneTlsaFromCertPem(certPem, { host: "mail.example.org", selector: 0, matchingType: 2 });
    assert.equal(tlsa512.certDataHex.length, 128);

    const sts = buildMtaStsBundle({ domain: "example.org", mode: "enforce", mxPatterns: ["mail.example.org"] });
    const rpt = buildTlsRptRecord({ domain: "example.org", rua: "tls@example.org" });
    const bimi = buildBimiRecord({ domain: "example.org", logoUrl: "https://example.org/logo.svg" });
    const records = [
      { name: sts.txtName, type: "TXT", value: sts.txtValue },
      { name: rpt.txtName, type: "TXT", value: rpt.txtValue },
      { name: bimi.txtName, type: "TXT", value: bimi.txtValue },
      { name: tlsa.qname, type: "TLSA", value: tlsa.record },
    ];
    assert.ok(exportDnsRecords(records, "bind").includes("IN TLSA 3 1 1"));
    assert.equal(JSON.parse(exportDnsRecords(records, "json")).length, 4);
    assert.ok(exportDnsRecords(records, "terraform").includes('resource "dns_record"'));
    assert.ok(exportDnsRecords(records, "markdown").includes("| Name | Type |"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Live DNS Publisher (Cloudflare/PowerDNS/deSEC/Webhook dry-run + upsert) & export redaction", async () => {
  assert.equal(diffDnsRecords(["v=DMARC1; p=none"], "v=DMARC1; p=none").action, "noop");
  assert.equal(diffDnsRecords(["v=DMARC1; p=none"], "v=DMARC1; p=reject").action, "update");
  assert.equal(diffDnsRecords([], "v=DMARC1; p=none").action, "create");

  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url: String(url), method: init?.method || "GET", body: init?.body });
    if (String(url).includes("api.cloudflare.com") && (!init?.method || init.method === "GET")) {
      return new Response(JSON.stringify({ success: true, result: [{ id: "rec1", content: "v=DMARC1; p=none" }] }), { status: 200 });
    }
    return new Response(JSON.stringify({ success: true, result: { id: "rec1" } }), { status: 200 });
  };

  // Dry-run must NOT mutate
  const dry = await publishDnsRecord({ provider: "cloudflare", zone: "z1", name: "_dmarc.example.org", value: "v=DMARC1; p=reject", apiToken: "tok", dryRun: true }, mockFetch);
  assert.equal(dry.diff.action, "update");
  assert.equal(calls.length, 1);

  const liveCf = await publishDnsRecord({ provider: "cloudflare", zone: "z1", name: "_dmarc.example.org", value: "v=DMARC1; p=reject", apiToken: "tok", dryRun: false }, mockFetch);
  assert.equal(liveCf.ok, true);
  assert.equal(calls[2].method, "PUT");

  const pdns = await publishDnsRecord({ provider: "powerdns", zone: "example.org", name: "_dmarc.example.org", value: "v=DMARC1; p=reject", apiUrl: "https://pdns.local", apiToken: "key" }, mockFetch);
  assert.equal(pdns.ok, true);
  const desec = await publishDnsRecord({ provider: "desec", zone: "example.org", name: "_dmarc.example.org", value: "v=DMARC1; p=reject", apiToken: "tok" }, mockFetch);
  assert.equal(desec.ok, true);
  const wh = await publishDnsRecord({ provider: "webhook", zone: "example.org", name: "_dmarc.example.org", value: "v=DMARC1; p=reject", apiUrl: "https://dns-hook.local" }, mockFetch);
  assert.equal(wh.ok, true);

  // Redaction check for dnsPublisher.apiToken
  const red = redactExportData({ dnsPublisher: { provider: "cloudflare", apiToken: "SUPER_SECRET_DNS_TOKEN" } });
  assert.ok(!JSON.stringify(red).includes("SUPER_SECRET_DNS_TOKEN"));
});
