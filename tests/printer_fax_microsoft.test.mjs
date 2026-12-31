import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import {
  IPP_OP, encodeIppRequest, decodeIppResponse, ippGetPrinterAttributes, ippPrintJob,
  ippValidateJob, ippCreateJob, ippSendDocument, ippGetJobs, ippGetJobAttributes, ippCancelJob,
  buildJetDirectPayload, buildPjlQuery, parsePjlResponse, buildPlainTextToPcl, buildPlainTextToPostScript, buildZplLabelPayload,
  buildLprJobFrames, buildLprQueueQuery, buildLprRemoveJob, formatMessageForPrintGateway,
  PRINTER_GATEWAY_PRESETS, FAX_GATEWAY_PRESETS,
  parseEsclScannerCapabilities, buildEsclScanSettingsXml, esclGetCapabilities, esclScanDocument,
  normalizeFaxE164, formatFaxAddress, buildFaxCoverSheet, formatMessageForFaxGateway,
  formatMessageForT37Fax, parseFaxStatusDsn, buildHylafaxJobCommands,
  MICROSOFT_RELAY_PRESETS, buildMicrosoftHeaders, parseTnefWinmailDat,
  uuencode, uudecode, packRfc934Digest, burstRfc934Digest, parseMboxrd, transliterateToAscii7Bit,
} from "../lib/printer_fax.js";
import {
  fetchMicrosoftOAuthToken, sendViaMicrosoftGraph, sendViaAzureCommServices, sendViaFaxApi,
} from "../lib/http_transport.js";

test("IPP/IPPS (RFC 8010/8011): full lifecycle encoder/decoder & live HTTP mock printer", async () => {
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      const opId = body.readUInt16BE(2);
      const reqId = body.readUInt32BE(4);
      const parts = [Buffer.from([0x01, 0x01, 0x00, 0x00, (reqId >>> 24) & 0xff, (reqId >>> 16) & 0xff, (reqId >>> 8) & 0xff, reqId & 0xff])];
      parts.push(Buffer.from([0x01]));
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
        parts.push(Buffer.from([0x04]));
        addAttr(0x42, "printer-name", "MockLaserJet");
      } else if (opId === IPP_OP.PRINT_JOB || opId === IPP_OP.CREATE_JOB || opId === IPP_OP.SEND_DOCUMENT) {
        parts.push(Buffer.from([0x02]));
        const jid = Buffer.alloc(4); jid.writeUInt32BE(42, 0);
        addAttr(0x21, "job-id", jid);
      } else if (opId === IPP_OP.GET_JOBS) {
        for (const id of [10, 11]) {
          parts.push(Buffer.from([0x02]));
          const jid = Buffer.alloc(4); jid.writeUInt32BE(id, 0);
          addAttr(0x21, "job-id", jid);
          addAttr(0x42, "job-name", `Job ${id}`);
        }
      } else if (opId === IPP_OP.GET_JOB_ATTRIBUTES) {
        parts.push(Buffer.from([0x02]));
        const jid = Buffer.alloc(4); jid.writeUInt32BE(42, 0);
        addAttr(0x21, "job-id", jid);
        addAttr(0x23, "job-state", Buffer.from([0, 0, 0, 9]));
      }
      parts.push(Buffer.from([0x03]));
      res.writeHead(200, { "Content-Type": "application/ipp" });
      res.end(Buffer.concat(parts));
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  try {
    const uri = `ipp://127.0.0.1:${port}/ipp/print`;
    const reqBytes = encodeIppRequest({
      operationId: IPP_OP.PRINT_JOB, printerUri: uri, copies: 2,
      orientation: 4, printQuality: 5, colorMode: "monochrome",
    });
    assert.equal(reqBytes[0], 0x01);
    assert.equal(reqBytes[1], 0x01);

    const attrs = await ippGetPrinterAttributes({ printerUri: uri });
    assert.equal(attrs.ok, true);
    assert.equal(attrs.attributes.printer["printer-name"], "MockLaserJet");

    const val = await ippValidateJob({ printerUri: uri, documentFormat: "application/pdf", copies: 2 });
    assert.equal(val.ok, true);

    const created = await ippCreateJob({ printerUri: uri, jobName: "MultiDoc" });
    assert.equal(created.ok, true);
    assert.equal(created.jobId, 42);

    const sent = await ippSendDocument({ printerUri: uri, jobId: 42, documentBytes: new TextEncoder().encode("Part 1"), lastDocument: true });
    assert.equal(sent.ok, true);

    const jobs = await ippGetJobs({ printerUri: uri });
    assert.equal(jobs.ok, true);
    assert.equal(jobs.attributes.jobs.length, 2);
    assert.equal(jobs.attributes.jobs[1]["job-id"], 11);

    const jAttr = await ippGetJobAttributes({ printerUri: uri, jobId: 42 });
    assert.equal(jAttr.ok, true);
    assert.equal(jAttr.attributes.job["job-state"], 9);

    const cancelled = await ippCancelJob({ printerUri: uri, jobId: 42 });
    assert.equal(cancelled.ok, true);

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

test("JetDirect 9100 (PJL/PCL5/PS/ZPL), LPR 515 queue/remove & live TCP mock printer", async () => {
  const jdData = [];
  const jdSrv = net.createServer((s) => { s.on("data", (c) => jdData.push(c)); });
  await new Promise((r) => jdSrv.listen(0, "127.0.0.1", r));
  const jdPort = jdSrv.address().port;

  const lprData = [];
  const lprSrv = net.createServer((s) => {
    s.on("data", (c) => {
      lprData.push(c);
      s.write(Buffer.from([0x00]));
    });
  });
  await new Promise((r) => lprSrv.listen(0, "127.0.0.1", r));
  const lprPort = lprSrv.address().port;

  try {
    const jdPayload = buildJetDirectPayload(new TextEncoder().encode("Print me"), {
      pjlWrap: true, addFormFeed: true, jobName: "Invoice",
      copies: 3, duplex: "long-edge", jobPin: "1234", economode: true, displayMessage: "FREEREDIRECT",
    });
    const jdStr = new TextDecoder().decode(jdPayload);
    assert.ok(jdStr.includes("@PJL JOB NAME="));
    assert.ok(jdStr.includes("@PJL SET COPIES=3"));
    assert.ok(jdStr.includes('@PJL SET HOLD=ON'));
    assert.ok(jdStr.includes('HOLDKEY="1234"'));
    assert.ok(jdStr.includes("@PJL SET ECONOMODE=ON"));
    const pjlQ = new TextDecoder().decode(buildPjlQuery("INFO STATUS"));
    assert.ok(pjlQ.includes("@PJL INFO STATUS"));
    const pjlParsed = parsePjlResponse('@PJL INFO ID\r\n"HP LaserJet Pro"\r\nCODE=10001\r\nREADY=YES\r\n\x0c');
    assert.equal(pjlParsed.raw.includes("HP LaserJet Pro"), true);
    assert.equal(pjlParsed.fields.CODE, "10001");
    assert.equal(pjlParsed.code, 10001);

    const pcl = new TextDecoder("latin1").decode(buildPlainTextToPcl("Line 1\nLine 2", { duplex: "long-edge" }));
    assert.ok(pcl.includes("\x1bE") && pcl.includes("Line 1"));
    const ps = new TextDecoder("latin1").decode(buildPlainTextToPostScript("Hello PS (test)", { title: "Memo", duplex: true }));
    assert.ok(ps.startsWith("%!PS-Adobe-3.0") && ps.includes("\\(test\\)") && ps.includes("showpage"));
    const zpl = new TextDecoder("latin1").decode(buildZplLabelPayload({ title: "SHIP", lines: ["Box 1"], qrData: "https://example.org", barcode: "12345", copies: 2 }));
    assert.ok(zpl.startsWith("^XA") && zpl.includes("^PQ2") && zpl.includes("^XZ"));

    const jdSock = net.connect(jdPort, "127.0.0.1");
    await new Promise((r) => jdSock.once("connect", r));
    jdSock.end(jdPayload);
    await new Promise((r) => setTimeout(r, 50));
    assert.ok(Buffer.concat(jdData).toString("utf8").includes("Print me"));

    const lpr = buildLprJobFrames({ queue: "lp", host: "client", user: "ops", jobName: "Doc", copies: 2, mailWhenDone: true, dataBytes: new TextEncoder().encode("LPR body") });
    assert.equal(lpr.frames.length, 5);
    assert.equal(lpr.frames[0][0], 0x02);
    assert.equal(new TextDecoder().decode(lpr.frames[2]).includes("Mops"), true);
    assert.equal(buildLprQueueQuery("lp", true)[0], 0x04);
    assert.equal(buildLprRemoveJob("lp", "ops", ["42"])[0], 0x05);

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

test("eSCL/AirScan scanner REST+XML client vs mock HTTP server", async () => {
  const capsXml = `<?xml version="1.0" encoding="UTF-8"?>
<scan:ScannerCapabilities xmlns:scan="http://schemas.hp.com/imaging/escl/2011/05/03" xmlns:pwg="http://www.pwg.org/schemas/2010/12/sm">
  <pwg:MakeAndModel>MockMFP 9000</pwg:MakeAndModel>
  <scan:DocumentFormat>application/pdf</scan:DocumentFormat>
  <scan:DocumentFormat>image/jpeg</scan:DocumentFormat>
  <scan:ColorMode>RGB24</scan:ColorMode>
  <scan:XResolution>300</scan:XResolution>
  <scan:Platen><scan:PlatenInputCaps><scan:MaxWidth>2550</scan:MaxWidth><scan:MaxHeight>3300</scan:MaxHeight></scan:PlatenInputCaps></scan:Platen>
  <scan:Adf></scan:Adf>
</scan:ScannerCapabilities>`;
  const parsedCaps = parseEsclScannerCapabilities(capsXml);
  assert.equal(parsedCaps.makeAndModel, "MockMFP 9000");
  assert.equal(parsedCaps.hasAdf, true);
  assert.ok(parsedCaps.resolutions.includes(300));
  const settingsXml = buildEsclScanSettingsXml({ dpi: 300, colorMode: "RGB24", source: "Feeder", format: "application/pdf" });
  assert.ok(settingsXml.includes("<scan:XResolution>300</scan:XResolution>"));
  assert.ok(settingsXml.includes("<pwg:InputSource>Feeder</pwg:InputSource>"));

  const srv = http.createServer((req, res) => {
    if (req.url === "/eSCL/ScannerCapabilities") {
      res.writeHead(200, { "Content-Type": "text/xml" });
      res.end(capsXml);
    } else if (req.url === "/eSCL/ScanJobs" && req.method === "POST") {
      res.writeHead(201, { Location: `http://127.0.0.1:${srv.address().port}/eSCL/ScanJobs/job-7` });
      res.end();
    } else if (req.url === "/eSCL/ScanJobs/job-7/NextDocument") {
      res.writeHead(200, { "Content-Type": "application/pdf" });
      res.end(Buffer.from("%PDF-1.4 MOCKSCAN"));
    } else {
      res.writeHead(404);
      res.end();
    }
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  try {
    const base = `http://127.0.0.1:${srv.address().port}`;
    const caps = await esclGetCapabilities(base);
    assert.equal(caps.ok, true);
    assert.equal(caps.makeAndModel, "MockMFP 9000");
    const doc = await esclScanDocument(base, { dpi: 300, colorMode: "RGB24", source: "Platen", format: "application/pdf" });
    assert.equal(doc.ok, true);
    assert.equal(new TextDecoder().decode(doc.bytes), "%PDF-1.4 MOCKSCAN");
  } finally {
    srv.close();
    srv.closeAllConnections?.();
  }
});

test("Email-to-Print (11), Email-to-Fax (14), T.37, Fax DSN, HylaFAX, Microsoft Relays/Headers, TNEF & Legacy Codecs", () => {
  assert.ok(PRINTER_GATEWAY_PRESETS.length >= 11);
  assert.ok(FAX_GATEWAY_PRESETS.length >= 14);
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

  const t37 = new TextDecoder().decode(formatMessageForT37Fax(raw, { faxNumber: "+15551234567", customDomain: "ifx.corp.test", profile: "F" }));
  assert.ok(t37.includes("FAX=+15551234567@ifx.corp.test"));
  const dsn = parseFaxStatusDsn("From: fax@gw.test\r\nSubject: Fax Delivered\r\n\r\nStatus: 2.0.0\r\nPages: 4\r\n");
  assert.equal(dsn.ok, true);
  assert.equal(dsn.action, "delivered");
  assert.equal(dsn.pages, 4);
  const hyla = buildHylafaxJobCommands({ dialString: "+15551234567", notifyAddr: "ops@example.org", vres: 196 });
  assert.ok(hyla.some(c => c.includes("DIALSTRING") && c.includes("15551234567")));

  // Legacy codecs
  const bin = new Uint8Array([0, 1, 2, 65, 66, 67, 250, 255]);
  const uu = uuencode(bin, "test.bin", "644");
  assert.ok(uu.startsWith("begin 644 test.bin\r\n"));
  const uud = uudecode(uu);
  assert.equal(uud.filename, "test.bin");
  assert.deepEqual(uud.bytes, bin);

  const digest = packRfc934Digest(["From: a@x\r\nSubject: One\r\n\r\nBody 1", "From: b@x\r\nSubject: Two\r\n\r\n- Dash line"], { title: "List" });
  const burst = burstRfc934Digest(digest);
  assert.equal(burst.count, 2);
  assert.ok(burst.messages[1].includes("- Dash line"));

  const mbox = parseMboxrd("From a@x Thu Dec 31 10:00:00 2026\nFrom: a@x\n\n>From quoted\n\nFrom b@x Thu Dec 31 11:00:00 2026\nFrom: b@x\n\nSecond\n");
  assert.equal(mbox.length, 2);
  assert.ok(mbox[0].includes("\nFrom quoted"));

  const ascii = transliterateToAscii7Bit("Café — “quoted” test line that should stay pure 7-bit ASCII", { wrapCols: 40 });
  assert.ok(/^[\x09\x0a\x0d\x20-\x7e]*$/.test(ascii));
  assert.ok(ascii.includes("Cafe"));

  assert.ok(MICROSOFT_RELAY_PRESETS.some(p => p.host === "smtp.hve.mx.microsoft"));
  const msHdrs = buildMicrosoftHeaders({ importance: "high", sensitivity: "Company-Confidential", readReceiptTo: "a@x", threadTopic: "Q4" });
  assert.ok(msHdrs.some(h => h.startsWith("X-Priority: 1")));
  assert.ok(msHdrs.includes("Sensitivity: Company-Confidential"));

  // Synthetic minimal TNEF (winmail.dat)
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
    Buffer.from([0x78, 0x9f, 0x3e, 0x22, 0x01, 0x00]),
    buildTnefAttr(0x01, 0x8004, 0x0001, Buffer.from("TNEF Subject\0")),
    buildTnefAttr(0x02, 0x8010, 0x0001, Buffer.from("hello.txt\0")),
    buildTnefAttr(0x02, 0x800f, 0x0006, Buffer.from("TNEF content!")),
  ]);
  const parsed = parseTnefWinmailDat(tnef);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.subject, "TNEF Subject");
  assert.equal(parsed.attachments.length, 1);
  assert.equal(parsed.attachments[0].filename, "hello.txt");
  assert.equal(new TextDecoder().decode(parsed.attachments[0].bytes), "TNEF content!");
});

test("Microsoft Graph raw MIME (202), Azure ACS HMAC-SHA256 (HTML + attachments), Phaxio, Telnyx, SRFax & InterFAX", async () => {
  const raw = new TextEncoder().encode(
    "From: a@x\r\nTo: b@y\r\nSubject: Multi\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n" +
    "--B\r\nContent-Type: text/plain\r\n\r\nHello plain\r\n" +
    "--B\r\nContent-Type: text/html\r\n\r\n<b>Hello html</b>\r\n" +
    "--B\r\nContent-Type: text/plain; name=\"a.txt\"\r\nContent-Disposition: attachment; filename=\"a.txt\"\r\nContent-Transfer-Encoding: base64\r\n\r\nSGk=\r\n--B--\r\n"
  );
  let acsPayload = null;
  const mockFetch = async (url, init) => {
    const u = String(url);
    if (u.includes("oauth2/v2.0/token")) return new Response(JSON.stringify({ access_token: "tok-ms", expires_in: 3600 }), { status: 200 });
    if (u.includes("graph.microsoft.com")) {
      assert.equal(init.headers["Content-Type"], "text/plain");
      return new Response("", { status: 202 });
    }
    if (u.includes("azure.com")) {
      assert.ok(init.headers.Authorization.startsWith("HMAC-SHA256 "));
      acsPayload = JSON.parse(init.body);
      return new Response(JSON.stringify({ id: "acs-1", status: "Running" }), { status: 202 });
    }
    return new Response(JSON.stringify({ Success: true, success: true, data: { id: "fax-1" } }), { status: 200 });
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
  assert.ok(acsPayload.content.plainText.includes("Hello plain"));
  assert.ok(acsPayload.content.html.includes("<b>Hello html</b>"));
  assert.equal(acsPayload.attachments.length, 1);
  assert.equal(acsPayload.attachments[0].name, "a.txt");

  const px = await sendViaFaxApi(raw, { provider: "phaxio", apiKey: "k", apiSecret: "s", faxNumber: "+15551234567" }, {}, mockFetch);
  assert.equal(px.ok, true);
  const tx = await sendViaFaxApi(raw, { provider: "telnyx-fax", apiKey: "k", connectionId: "c1", faxNumber: "+15551234567", mediaUrl: "https://example.org/f.pdf" }, {}, mockFetch);
  assert.equal(tx.ok, true);
  const sr = await sendViaFaxApi(raw, { provider: "srfax", apiKey: "12345", apiSecret: "pw", faxNumber: "+15551234567", senderEmail: "ops@example.org" }, {}, mockFetch);
  assert.equal(sr.ok, true);
  const ix = await sendViaFaxApi(raw, { provider: "interfax", username: "u", password: "p", faxNumber: "+15551234567" }, {}, mockFetch);
  assert.equal(ix.ok, true);
});
