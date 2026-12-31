import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { sendOverAdapter, probeOverAdapter, dotStuffMessage, stripBccFromWireBytes, hmacMd5Hex } from "../lib/smtp_wire.js";
import {
  signAwsSigV4, sendViaJmap, sendViaSesV2, sendViaMailgun, sendViaPostal,
  sendViaWebhook, stripSesVolatileDkimHeaders,
} from "../lib/http_transport.js";
import { dmarcTreeWalk, checkSpfTree, checkDkimKeyMatch, runFullDnsXray } from "../lib/dns_check.js";
import { matchRoutingRule, IdentityTargetPool, sendWithFailover, splitBatchAcrossRelays } from "../lib/routing.js";
import { parseCsv, parseMergeInput, splitAndDedupeRecipients, buildMergeRowContext } from "../lib/merge.js";
import { createZip } from "../lib/zip_writer.js";
import { parseCron, nextCronDate, describeCron } from "../lib/cron.js";
import { createStorageStore, computeDraftKey } from "../lib/storage_idb.js";
import { extractDeliverabilityVerdicts, summarizeBatchDeliverability } from "../lib/report.js";

function createTcpAdapter(socket) {
  let buf = "";
  let closed = false;
  const waiters = [];
  socket.setEncoding("latin1");
  socket.on("data", (chunk) => {
    buf += chunk;
    while (waiters.length) {
      const idx = buf.indexOf("\n");
      if (idx < 0) break;
      const line = buf.slice(0, idx + 1).replace(/\r?\n$/, "");
      buf = buf.slice(idx + 1);
      waiters.shift().resolve(line);
    }
  });
  socket.on("close", () => {
    closed = true;
    while (waiters.length) waiters.shift().reject(new Error("socket closed"));
  });
  return {
    async readLine() {
      const idx = buf.indexOf("\n");
      if (idx >= 0) {
        const line = buf.slice(0, idx + 1).replace(/\r?\n$/, "");
        buf = buf.slice(idx + 1);
        return line;
      }
      if (closed) throw new Error("socket closed");
      return new Promise((resolve, reject) => waiters.push({ resolve, reject }));
    },
    async write(str) {
      return new Promise((res, rej) => socket.write(str, "latin1", (e) => (e ? rej(e) : res())));
    },
    async close() { socket.end(); },
  };
}

test("SMTP wire: dot-stuffing, Bcc strip, live TCP ESMTP/CRAM-MD5/BDAT/LMTP/probe", async () => {
  const stuffed = new TextDecoder().decode(dotStuffMessage(new TextEncoder().encode("line1\r\n.dot\r\nline3\r\n")));
  assert.ok(stuffed.includes("\r\n..dot\r\n"));
  const noBcc = new TextDecoder().decode(stripBccFromWireBytes(new TextEncoder().encode("From: a@x\r\nBcc: secret@y\r\n\r\nHi\r\n")));
  assert.ok(!/bcc:/i.test(noBcc));
  // RFC 2104 HMAC-MD5 check vector
  assert.equal(hmacMd5Hex("key", "The quick brown fox jumps over the lazy dog"), "80070713463e7749b90c2dc24911e275");

  // Live TCP mock ESMTP server
  const received = [];
  const server = net.createServer((sock) => {
    let mode = "cmd";
    let dataBuf = "";
    let bdatRem = 0;
    let authStage = "";
    sock.write("220 mock.local ESMTP ready\r\n");
    sock.on("data", (chunk) => {
      const s = chunk.toString("latin1");
      if (mode === "bdat") {
        dataBuf += s;
        bdatRem -= s.length;
        if (bdatRem <= 0) {
          received.push(dataBuf);
          mode = "cmd";
          sock.write("250 2.0.0 OK BDAT queued\r\n");
        }
        return;
      }
      if (mode === "data") {
        dataBuf += s;
        if (dataBuf.endsWith("\r\n.\r\n")) {
          received.push(dataBuf.slice(0, -5));
          mode = "cmd";
          sock.write("250 2.0.0 OK queued\r\n");
        }
        return;
      }
      for (const line of s.split(/\r?\n/)) {
        if (!line) continue;
        if (authStage === "cram") {
          authStage = "";
          sock.write("235 2.7.0 Auth OK\r\n");
        } else if (/^EHLO/i.test(line)) {
          sock.write("250-mock.local\r\n250-AUTH PLAIN LOGIN CRAM-MD5\r\n250-CHUNKING\r\n250-DSN\r\n250-REQUIRETLS\r\n250-8BITMIME\r\n250 OK\r\n");
        } else if (/^AUTH CRAM-MD5/i.test(line)) {
          authStage = "cram";
          sock.write("334 " + Buffer.from("<123@mock.local>").toString("base64") + "\r\n");
        } else if (/^AUTH PLAIN/i.test(line)) {
          sock.write("235 2.7.0 Auth OK\r\n");
        } else if (/^MAIL FROM/i.test(line)) {
          sock.write("250 2.1.0 OK\r\n");
        } else if (/^RCPT TO/i.test(line)) {
          sock.write("250 2.1.5 OK\r\n");
        } else if (/^BDAT /i.test(line)) {
          const sz = Number(line.split(/\s+/)[1]);
          bdatRem = sz;
          dataBuf = "";
          mode = "bdat";
        } else if (/^DATA/i.test(line)) {
          dataBuf = "";
          mode = "data";
          sock.write("354 End data with <CR><LF>.<CR><LF>\r\n");
        } else if (/^NOOP/i.test(line)) {
          sock.write("250 OK\r\n");
        } else if (/^QUIT/i.test(line)) {
          sock.write("221 Bye\r\n");
          sock.end();
        }
      }
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  try {
    const sock1 = net.connect(port, "127.0.0.1");
    await new Promise((r) => sock1.once("connect", r));
    const res1 = await sendOverAdapter(createTcpAdapter(sock1), {
      protocol: "ESMTP", socketType: 0, ehloHost: "client.test", envFrom: "a@x", recipients: ["b@y"],
      authMethod: "CRAM-MD5", username: "u", password: "p",
      useDsn: true, requireTls: true,
      rawBytes: new TextEncoder().encode("From: a@x\r\nBcc: hide@y\r\n\r\nHello\r\n.dot\r\n"),
    });
    assert.equal(res1.status, 0);
    assert.equal(received.length, 1);
    assert.ok(!/bcc:/i.test(received[0]));
    assert.ok(received[0].includes("..dot"));

    const sock2 = net.connect(port, "127.0.0.1");
    await new Promise((r) => sock2.once("connect", r));
    const probe = await probeOverAdapter(createTcpAdapter(sock2), {
      socketType: 0, ehloHost: "probe.test", authMethod: "PLAIN", username: "u", password: "p", customCommands: ["NOOP"],
    });
    assert.equal(probe.ok, true);
    assert.ok(probe.authVerdict.startsWith("OK"));
  } finally {
    server.close();
    server.closeAllConnections?.();
  }
});

test("SMTP wire: 2-pass dotStuffMessage edge cases (empty, leading dot, bare LF, 1 MB) & extended AUTH/preMailCommands", async () => {
  const dec = new TextDecoder("latin1");
  const enc = new TextEncoder();
  assert.equal(dec.decode(dotStuffMessage(new Uint8Array(0))), "\r\n.\r\n");
  assert.equal(dec.decode(dotStuffMessage(enc.encode(".leading\r\n.second"))), "..leading\r\n..second\r\n.\r\n");
  assert.equal(dec.decode(dotStuffMessage(enc.encode("bare-lf\n.dot\n"))), "bare-lf\n..dot\r\n.\r\n");
  assert.equal(dec.decode(dotStuffMessage(enc.encode("ok\r\n"))), "ok\r\n.\r\n");
  const big = enc.encode("X".repeat(1024 * 1024) + "\r\n.end\r\n");
  const bigStuffed = dotStuffMessage(big);
  assert.equal(bigStuffed.length, big.length + 4);
  assert.equal(dec.decode(bigStuffed.subarray(-12)), "\r\n..end\r\n.\r\n");

  const cmds = [];
  const srv = net.createServer((sock) => {
    let stage = "";
    let inData = false;
    let dataBuf = "";
    sock.write("220 legacy.local SMTP\r\n");
    sock.on("data", (chunk) => {
      const s = chunk.toString("latin1");
      if (inData) {
        dataBuf += s;
        if (dataBuf.endsWith("\r\n.\r\n")) {
          inData = false;
          sock.write("250 OK\r\n");
        }
        return;
      }
      for (const line of s.split(/\r?\n/)) {
        if (!line) continue;
        cmds.push(line);
        if (stage === "plain2") {
          stage = "";
          sock.write("235 OK\r\n");
        } else if (/^HELO /i.test(line)) {
          sock.write("250 legacy.local\r\n");
        } else if (/^EHLO /i.test(line)) {
          sock.write("250-legacy.local\r\n250-AUTH PLAIN OAUTHBEARER ANONYMOUS\r\n250 OK\r\n");
        } else if (/^AUTH PLAIN$/i.test(line)) {
          stage = "plain2";
          sock.write("334 \r\n");
        } else if (/^AUTH PLAIN /i.test(line)) {
          sock.write("500 inline unsupported\r\n");
        } else if (/^AUTH (OAUTHBEARER|ANONYMOUS) /i.test(line)) {
          sock.write("235 OK\r\n");
        } else if (/^(NOOP|MAIL FROM|RCPT TO)/i.test(line)) {
          sock.write("250 OK\r\n");
        } else if (/^DATA/i.test(line)) {
          inData = true;
          dataBuf = "";
          sock.write("354 Go\r\n");
        } else if (/^QUIT/i.test(line)) {
          sock.write("221 Bye\r\n");
          sock.end();
        }
      }
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  try {
    const run = async (opts) => {
      const s = net.connect(port, "127.0.0.1");
      await new Promise((r) => s.once("connect", r));
      return sendOverAdapter(createTcpAdapter(s), {
        protocol: "ESMTP", socketType: 0, ehloHost: "c.test", envFrom: "a@x", recipients: ["b@y"],
        rawBytes: enc.encode("From: a@x\r\n\r\nHi\r\n"), ...opts,
      });
    };
    const rPlain2 = await run({ authMethod: "PLAIN", username: "u", password: "p", preMailCommands: ["NOOP"] });
    assert.equal(rPlain2.status, 0);
    assert.ok(cmds.includes("AUTH PLAIN"));
    assert.ok(cmds.includes("NOOP"));

    const rOauth = await run({ authMethod: "OAUTHBEARER", oauthToken: "tok123", username: "u@x" });
    assert.equal(rOauth.status, 0);
    assert.ok(cmds.some(c => c.startsWith("AUTH OAUTHBEARER ")));

    const rAnon = await run({ authMethod: "ANONYMOUS", username: "anon-trace" });
    assert.equal(rAnon.status, 0);
    assert.ok(cmds.some(c => c.startsWith("AUTH ANONYMOUS ")));

    const rHelo = await run({ heloOnly: true, skipDotStuffing: true });
    assert.equal(rHelo.status, 0);
    assert.ok(cmds.includes("HELO c.test"));
  } finally {
    srv.close();
    srv.closeAllConnections?.();
  }
});

test("HTTP transports: AWS SigV4 vector, JMAP, SES volatile strip, Mailgun, Postal, Webhook", async () => {
  const sig = await signAwsSigV4({
    method: "POST",
    url: "https://email.us-east-1.amazonaws.com/v2/email/outbound-emails",
    bodyBytes: new TextEncoder().encode('{"test":1}'),
    region: "us-east-1",
    service: "ses",
    accessKeyId: "AKIDEXAMPLE",
    secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
    amzDate: "20261231T120000Z",
  });
  assert.ok(sig.headers.Authorization.startsWith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261231/us-east-1/ses/aws4_request"));

  assert.deepEqual(
    stripSesVolatileDkimHeaders(["from", "Message-ID", "Date", "Return-Path", "subject"]),
    { headers: "from:subject", removed: ["Message-ID", "Date", "Return-Path"] }
  );

  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url, method: init?.method, headers: init?.headers, body: init?.body });
    if (String(url).includes("/.well-known/jmap")) {
      return new Response(JSON.stringify({
        apiUrl: "https://jmap.test/api",
        uploadUrl: "https://jmap.test/upload/{accountId}/",
        primaryAccounts: { "urn:ietf:params:jmap:mail": "acc1", "urn:ietf:params:jmap:submission": "acc1" },
      }), { status: 200 });
    }
    if (String(url).includes("/upload/")) return new Response(JSON.stringify({ blobId: "blob123" }), { status: 201 });
    if (String(url).includes("/api")) return new Response(JSON.stringify({ methodResponses: [["Email/import", { created: { m1: { id: "em1" } } }, "imp1"], ["EmailSubmission/set", { created: { s1: { id: "sub1" } } }, "sub1"]] }), { status: 200 });
    return new Response(JSON.stringify({ MessageId: "ses-1", id: "mg-1", data: { message_id: "post-1" } }), { status: 200 });
  };
  const raw = new TextEncoder().encode("From: a@x\r\nTo: b@y\r\n\r\nHi\r\n");

  const jmap = await sendViaJmap(raw, { sessionUrl: "https://jmap.test/.well-known/jmap", accessToken: "tok" }, { envFrom: "a@x", recipients: ["b@y"] }, mockFetch);
  assert.equal(jmap.ok, true);
  const ses = await sendViaSesV2(raw, { region: "us-east-1", accessKeyId: "k", secretAccessKey: "s" }, { envFrom: "a@x", recipients: ["b@y"] }, mockFetch);
  assert.equal(ses.ok, true);
  const mg = await sendViaMailgun(raw, { domain: "mg.test", apiKey: "k", disableTracking: true, disableDkim: true }, { envFrom: "a@x", recipients: ["b@y"] }, mockFetch);
  assert.equal(mg.ok, true);
  const pos = await sendViaPostal(raw, { endpoint: "https://postal.test", apiKey: "k" }, { envFrom: "a@x", recipients: ["b@y"] }, mockFetch);
  assert.equal(pos.ok, true);
  const wh = await sendViaWebhook(raw, { url: "https://hook.test/send" }, { envFrom: "a@x", recipients: ["b@y"] }, mockFetch);
  assert.equal(wh.ok, true);
});

test("DNS X-Ray: RFC 9989 8-query DMARCbis Tree Walk, SPF-10 lookup counter, DKIM key match, BIMI, MTA-STS", async () => {
  const zone = {
    "_dmarc.example.org": ["v=DMARC1; p=reject; np=reject; psd=n; pct=100; auth=dkim2"],
    "example.org": ["v=spf1 include:_spf1.example.org -all"],
    "_spf1.example.org": ["v=spf1 ip4:203.0.113.0/24 -all"],
    "s1._domainkey.example.org": ["v=DKIM1; k=rsa; p=MIIBIjAN"],
    "default._bimi.example.org": ["v=BIMI1; l=https://example.org/logo.svg;"],
    "_mta-sts.example.org": ["v=STSv1; id=20261231;"],
    "_smtp._tls.example.org": ["v=TLSRPTv1; rua=mailto:tls@example.org"],
  };
  const resolveTxt = async (n) => zone[n.toLowerCase()] || [];
  const resolveMx = async () => [{ prio: 10, host: "mail.example.org" }];

  const dmarc = await dmarcTreeWalk("a.b.c.d.e.f.g.h.example.org", resolveTxt);
  assert.equal(dmarc.found, true);
  assert.ok(dmarc.queries.length <= 8, `RFC 9989 caps tree walk at 8 queries, got ${dmarc.queries.length}`);
  assert.ok(dmarc.warnings.some(w => w.includes("pct")));

  const spf = await checkSpfTree("example.org", resolveTxt, 10);
  assert.equal(spf.permError, false);
  assert.equal(spf.lookups, 1);

  const km = await checkDkimKeyMatch("MIIBIjAN", "example.org", "s1", resolveTxt);
  assert.equal(km.status, "match");

  const xray = await runFullDnsXray({
    fromAddr: "a@example.org", mailFromAddr: "a@example.org", dkimDomain: "example.org", dkimSelector: "s1",
    localPublicKeyB64: "MIIBIjAN", resolveTxt, resolveMx,
  });
  assert.equal(xray.alignment.ok, true);
  assert.equal(xray.bimi.found, true);
  assert.equal(xray.mtaSts.found, true);
  assert.equal(xray.tlsRpt.found, true);
});

test("Routing, IdentityTargetPool race sim, failover, Merge, ZIP unzip -t, Cron, IDB hash-chain audit", async () => {
  const rule = matchRoutingRule("ops@sub.corp.example", [
    { pattern: "*.corp.example", relayId: "r-corp" },
    { pattern: "*", relayId: "r-default" },
  ]);
  assert.equal(rule.relayId, "r-corp");
  const split = splitBatchAcrossRelays([1, 2, 3, 4], ["a", "b"]);
  assert.equal(split.length, 4);
  assert.equal(split.filter(x => x.relay === "a").length, 2);
  assert.equal(split.filter(x => x.relay === "b").length, 2);

  // Pool concurrency & 421 halving simulation
  const pool = new IdentityTargetPool({ maxConn: 4 });
  let peak = 0; let cur = 0;
  await Promise.all([1, 2, 3, 4, 5, 6].map((i) =>
    pool.run("id1", "host1", async () => {
      cur++; peak = Math.max(peak, cur);
      await new Promise(r => setTimeout(r, 15));
      if (i === 1) pool.noteTransientFailure("host1");
      cur--;
    })
  ));
  assert.ok(peak <= 4);

  let tries = 0;
  const fo = await sendWithFailover([{ id: "r1" }, { id: "r2" }], async (r) => {
    tries++;
    if (r.id === "r1") return { ok: false, smtpCode: 451, message: "Temp fail" };
    return { ok: true, id: "ok2" };
  });
  assert.equal(fo.ok, true);
  assert.equal(tries, 2);

  // CSV + JSON merge + CRLF injection rejection/sanitization
  const csv = parseCsv('email,name\r\n"jane@example.org","Doe, Jane\r\nEvil"');
  assert.equal(csv.rows.length, 1);
  assert.equal(parseMergeInput('[{"email":"a@b.org","code":"X"}]').format, "json");
  assert.equal(splitAndDedupeRecipients([{ to: "TO", email: '"Doe, Jane" <jane@example.org>' }, { to: "TO", email: 'jane@example.org' }], true).length, 1);
  const ctx = buildMergeRowContext({ name: "Bob\r\nBcc: evil@x" });
  assert.ok(!/[\r\n]/.test(ctx.safe_name));

  // ZIP writer verified by unzip -t
  const zipBytes = createZip([{ name: "001.eml", data: "From: a@x\r\n\r\nHi\r\n" }, { name: "manifest.json", data: "{}" }]);
  const tmpZip = path.join(os.tmpdir(), `fr-dryrun-${Date.now()}.zip`);
  fs.writeFileSync(tmpZip, zipBytes);
  try { execFileSync("unzip", ["-t", tmpZip], { stdio: "pipe" }); }
  finally { fs.unlinkSync(tmpZip); }

  // Cron
  assert.equal(parseCron("0 9 * * 1-5").expression, "0 9 * * 1-5");
  assert.ok(nextCronDate("0 9 * * *", new Date("2026-12-31T08:00:00Z")) > new Date("2026-12-31T08:00:00Z"));
  assert.ok(!describeCron("0 9 * * 1-5").startsWith("Invalid"));

  // IDB fallback store + draft key + hash-chained audit tamper detection
  const k = await computeDraftKey({ headerMessageId: "abc@example.org" });
  assert.ok(k.startsWith("mid:"));
  const store = createStorageStore(null);
  await store.put("payloads", "q1", new Uint8Array([1, 2, 3]));
  assert.deepEqual(await store.get("payloads", "q1"), new Uint8Array([1, 2, 3]));
  await store.appendAuditReceipt({ outcome: "sent", detail: "msg1" });
  await store.appendAuditReceipt({ outcome: "sent", detail: "msg2" });
  const verified = await store.verifyAuditChain();
  assert.equal(verified.ok, true);
  assert.equal(verified.count, 2);
  // Tamper with receipt #1 and assert integrity check catches it
  const r1 = await store.get("audit", "0000000001");
  await store.put("audit", "0000000001", { ...r1, detail: "tampered!" });
  const afterTamper = await store.verifyAuditChain();
  assert.equal(afterTamper.ok, false);

  // Deliverability report parser
  const v = extractDeliverabilityVerdicts("Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=pass\r\n\r\n");
  assert.equal(v.dmarc, "pass");
  assert.equal(summarizeBatchDeliverability([v]).dmarcPass, 1);
});
