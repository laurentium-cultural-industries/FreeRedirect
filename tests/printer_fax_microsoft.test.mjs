import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import {
  IPP_OP, encodeIppRequest, decodeIppResponse, ippGetPrinterAttributes, ippPrintJob,
  buildJetDirectPayload, buildLprJobFrames, formatMessageForPrintGateway,
  normalizeFaxE164, formatFaxAddress, buildFaxCoverSheet, formatMessageForFaxGateway,
  MICROSOFT_RELAY_PRESETS, buildMicrosoftHeaders, parseTnefWinmailDat,
} from "../lib/printer_fax.js";
import {
  fetchMicrosoftOAuthToken, sendViaMicrosoftGraph, sendViaAzureCommServices, sendViaFaxApi,
} from "../lib/http_transport.js";

test("IPP/IPPS (RFC 8010/8011): binary encoder/decoder & live HTTP mock printer", async () => {
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      const opId = body.readUInt16BE(2);
      const reqId = body.readUInt32BE(4);
      // Construct valid IPP 1.1 successful response (status 0x0000)
      const parts = [Buffer.from([0x01, 0x01, 0x00, 0x00, (reqId >>> 24) & 0xff, (reqId >>> 16) & 0xff, (reqId >>> 8) & 0xff, reqId & 0xff])];
      parts.push(Buffer.from([0x01])); // operation-attributes-tag
      const addAttr = (tag, name, val) => {
        const nb = Buffer.from(name);
        const vb = Buffer.isBuffer(val) ? val : Buffer.from(val);
        const b = Buffer.alloc(1 + 2 + nb.length + 2 + vb.length);
        b[0] = tag;
        b.writeUInt16BE(nb.length, 1); nb.copy(b, 3);
        b.writeUInt16BE(vb.length, 3 + nb.length); vb.copy(b, 5 + nb.length);
        parts.push(b);
      };
      addAttr(0x47, "attributes-charset", "utf-8");
      addAttr(0x48, "attributes-natural-language", "en");
      if (opId === IPP_OP.GET_PRINTER_ATTRIBUTES) {
        parts.push(Buffer.from([0x04])); // printer-attributes-tag
        addAttr(0x42, "printer-name", "MockLaserJet");
      } else if (opId === IPP_OP.PRINT_JOB) {
        parts.push(Buffer.from([0x02])); // job-attributes-tag
        const jid = Buffer.alloc(4); jid.writeUInt32BE(42, 0);
        addAttr(0x21, "job-id", jid);
      }
      parts.push(Buffer.from([0x03])); // end-of-attributes-tag
      res.writeHead(200, { "Content-Type": "application/ipp" });
      res.end(Buffer.concat(parts));
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  try {
    const uri = `ipp://127.0.0.1:${port}/ipp/print`;
    const reqBytes = encodeIppRequest({ operationId: IPP_OP.PRINT_JOB, printerUri: uri, copies: 2 });
    assert.equal(reqBytes[0], 0x01);
    assert.equal(reqBytes[1], 0x01);

    const attrs = await ippGetPrinterAttributes({ printerUri: uri });
    assert.equal(attrs.ok, true);
    assert.equal(attrs.attributes.printer["printer-name"], "MockLaserJet");

    const job = await ippPrintJob({
      printerUri: uri,
      documentBytes: new TextEncoder().encode("Hello printer!"),
      documentFormat: "text/plain",
      copies: 2,
      sides: "two-sided-long-edge",
    });
    assert.equal(job.ok, true);
    assert.equal(job.jobId, 42);
  } finally {
    server.close();
    server.closeAllConnections?.();
  }
});

test("JetDirect 9100 (PJL) & LPR 515 live TCP mock printer", async () => {
  const jdData = [];
  const jdSrv = net.createServer((s) => { s.on("data", (c) => jdData.push(c)); });
  await new Promise((r) => jdSrv.listen(0, "127.0.0.1", r));
  const jdPort = jdSrv.address().port;

  const lprData = [];
  const lprSrv = net.createServer((s) => {
    s.on("data", (c) => {
      lprData.push(c);
      s.write(Buffer.from([0x00])); // LPR ACK
    });
  });
  await new Promise((r) => lprSrv.listen(0, "127.0.0.1", r));
  const lprPort = lprSrv.address().port;

  try {
    const jdPayload = buildJetDirectPayload(new TextEncoder().encode("Print me"), { pjlWrap: true, addFormFeed: true, jobName: "Invoice" });
    assert.ok(new TextDecoder().decode(jdPayload).includes("@PJL JOB NAME="));
    const jdSock = net.connect(jdPort, "127.0.0.1");
    await new Promise((r) => jdSock.once("connect", r));
    jdSock.end(jdPayload);
    await new Promise((r) => setTimeout(r, 50));
    assert.ok(Buffer.concat(jdData).toString("utf8").includes("Print me"));

    const lpr = buildLprJobFrames({ queue: "lp", host: "client", jobName: "Doc", dataBytes: new TextEncoder().encode("LPR body") });
    assert.equal(lpr.frames.length, 5);
    assert.equal(lpr.frames[0][0], 0x02);
    const lprSock = net.connect(lprPort, "127.0.0.1");
    await new Promise((r) => lprSock.once("connect", r));
    lprSock.end(Buffer.concat(lpr.frames));
    await new Promise((r) => setTimeout(r, 50));
    assert.ok(Buffer.concat(lprData).toString("latin1").includes("LPR body"));
  } finally {
    jdSrv.close();
    jdSrv.closeAllConnections?.();
    lprSrv.close();
    lprSrv.closeAllConnections?.();
  }
});

test("Email-to-Print, Email-to-Fax (RFC 3192/3965 + Cover Sheet), Microsoft Relays/Headers & TNEF winmail.dat", () => {
  const raw = new TextEncoder().encode("From: a@x\r\nSubject: Report\r\n\r\nPrint/fax body.\r\n");
  const printed = new TextDecoder().decode(formatMessageForPrintGateway(raw, { subject: "Report" }));
  assert.ok(printed.includes("multipart/mixed"));
  assert.ok(printed.includes("base64"));

  assert.equal(normalizeFaxE164("(555) 123-4567"), "+15551234567");
  assert.equal(formatFaxAddress("+1 555 123 4567", "efax"), "15551234567@efaxsend.com");
  const rfcAddr = formatFaxAddress("+15551234567", "rfc3192", "fax.corp.example");
  assert.ok(rfcAddr.includes("FAX=+15551234567@fax.corp.example"));

  const cover = buildFaxCoverSheet({ toName: "Ops", faxNumber: "+15551234567", subject: "PO 99" });
  assert.ok(cover.includes("FACSIMILE TRANSMITTAL"));
  const faxMsg = new TextDecoder().decode(formatMessageForFaxGateway(raw, {
    presetId: "efax", faxNumber: "+15551234567", coverSheet: { toName: "Ops", faxNumber: "+15551234567", subject: "PO 99" },
  }));
  const coverPartMatch = faxMsg.match(/filename="cover\.txt"\r\nContent-Transfer-Encoding: base64\r\n\r\n([\s\S]*?)\r\n--/);
  assert.ok(coverPartMatch, "expected cover.txt base64 MIME part");
  const decodedCover = Buffer.from(coverPartMatch[1].replace(/\s+/g, ""), "base64").toString("utf8");
  assert.ok(decodedCover.includes("FACSIMILE TRANSMITTAL"));

  assert.ok(MICROSOFT_RELAY_PRESETS.some(p => p.host === "smtp.hve.mx.microsoft"));
  const msHdrs = buildMicrosoftHeaders({ importance: "high", sensitivity: "Company-Confidential", readReceiptTo: "a@x", threadTopic: "Q4" });
  assert.ok(msHdrs.some(h => h.startsWith("X-Priority: 1")));
  assert.ok(msHdrs.includes("Sensitivity: Company-Confidential"));

  // Construct synthetic minimal TNEF (winmail.dat) stream w/ 1 attachment
  const buildTnefAttr = (lvl, id, type, data) => {
    const out = Buffer.alloc(1 + 4 + 4 + data.length + 2);
    out[0] = lvl;
    out.writeUInt32LE((type << 16) | id, 1);
    out.writeUInt32LE(data.length, 5);
    Buffer.from(data).copy(out, 9);
    const sum = Buffer.from(data).reduce((a, b) => (a + b) & 0xffff, 0);
    out.writeUInt16LE(sum, 9 + data.length);
    return out;
  };
  const tnef = Buffer.concat([
    Buffer.from([0x78, 0x9f, 0x3e, 0x22, 0x01, 0x00]), // magic + key
    buildTnefAttr(0x01, 0x8004, 0x0001, Buffer.from("TNEF Subject\0")), // attSubject
    buildTnefAttr(0x02, 0x8010, 0x0001, Buffer.from("hello.txt\0")),    // attAttachTitle
    buildTnefAttr(0x02, 0x800f, 0x0006, Buffer.from("TNEF content!")),  // attAttachData
  ]);
  const parsed = parseTnefWinmailDat(tnef);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.subject, "TNEF Subject");
  assert.equal(parsed.attachments.length, 1);
  assert.equal(parsed.attachments[0].filename, "hello.txt");
  assert.equal(new TextDecoder().decode(parsed.attachments[0].bytes), "TNEF content!");
});

test("Microsoft Graph raw MIME (202), Azure ACS HMAC-SHA256, Phaxio & Telnyx Fax APIs", async () => {
  const raw = new TextEncoder().encode("From: a@x\r\nTo: b@y\r\n\r\nHello Graph\r\n");
  const mockFetch = async (url, init) => {
    const u = String(url);
    if (u.includes("oauth2/v2.0/token")) return new Response(JSON.stringify({ access_token: "tok-ms", expires_in: 3600 }), { status: 200 });
    if (u.includes("graph.microsoft.com")) {
      assert.equal(init.headers["Content-Type"], "text/plain");
      return new Response("", { status: 202 });
    }
    if (u.includes("azure.com")) {
      assert.ok(init.headers.Authorization.startsWith("HMAC-SHA256 "));
      return new Response(JSON.stringify({ id: "acs-1", status: "Running" }), { status: 202 });
    }
    return new Response(JSON.stringify({ success: true, data: { id: "fax-1" } }), { status: 200 });
  };

  const tok = await fetchMicrosoftOAuthToken({ tenantId: "t1", clientId: "c1", clientSecret: "s1" }, mockFetch);
  assert.equal(tok.accessToken, "tok-ms");

  const g = await sendViaMicrosoftGraph(raw, { accessToken: tok.accessToken, user: "me" }, mockFetch);
  assert.equal(g.ok, true);

  const acs = await sendViaAzureCommServices(raw, {
    endpoint: "https://my-acs.communication.azure.com",
    accessKey: Buffer.from("0123456789abcdef0123456789abcdef").toString("base64"),
  }, { envFrom: "sender@contoso.com", recipients: ["bob@example.org"] }, mockFetch);
  assert.equal(acs.ok, true);

  const px = await sendViaFaxApi(raw, { provider: "phaxio", apiKey: "k", apiSecret: "s", faxNumber: "+15551234567" }, {}, mockFetch);
  assert.equal(px.ok, true);
  const tx = await sendViaFaxApi(raw, { provider: "telnyx-fax", apiKey: "k", connectionId: "c1", faxNumber: "+15551234567", mediaUrl: "https://example.org/f.pdf" }, {}, mockFetch);
  assert.equal(tx.ok, true);
});
