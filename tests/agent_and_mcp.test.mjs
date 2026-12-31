import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { execFileSync } from "node:child_process";

import { AGENT_TOOLS, exportToolSchemas, executeAgentTool, runAgentLoop } from "../lib/agent.js";
import { redactExportData } from "../profiles.js";

const ROOT = path.resolve(import.meta.dirname, "..");

function buildSyntheticTnef(subject, filename, payloadBytes) {
  const enc = new TextEncoder();
  const makeAttr = (level, attrId, data) => {
    const out = new Uint8Array(9 + data.length + 2);
    const dv = new DataView(out.buffer);
    out[0] = level;
    dv.setUint32(1, attrId, true);
    dv.setUint32(5, data.length, true);
    out.set(data, 9);
    return out;
  };
  const header = new Uint8Array([0x78, 0x9f, 0x3e, 0x22, 0x01, 0x00]); // 0x223E9F78 LE
  const aSubj = makeAttr(0x01, 0x00018004, enc.encode(subject + "\0"));
  const aRend = makeAttr(0x02, 0x00069002, new Uint8Array([0x01, 0x00]));
  const aName = makeAttr(0x02, 0x00018010, enc.encode(filename + "\0"));
  const aData = makeAttr(0x02, 0x0006800f, payloadBytes);
  const total = header.length + aSubj.length + aRend.length + aName.length + aData.length;
  const buf = new Uint8Array(total);
  let off = 0;
  for (const part of [header, aSubj, aRend, aName, aData]) {
    buf.set(part, off);
    off += part.length;
  }
  return buf;
}

test("lib/agent.js exports 17 tool schemas across MCP, OpenAI, Anthropic, and Gemini formats + redacts agentConfig", () => {
  assert.equal(AGENT_TOOLS.length, 17);
  const mcp = exportToolSchemas("mcp");
  const openai = exportToolSchemas("openai");
  const anthropic = exportToolSchemas("anthropic");
  const gemini = exportToolSchemas("gemini");
  assert.equal(mcp.length, 17);
  assert.ok(mcp.every(t => t.name && t.description && t.inputSchema));
  assert.ok(openai.every(t => t.type === "function" && t.function.name && t.function.parameters));
  assert.ok(anthropic.every(t => t.name && t.input_schema));
  assert.ok(Array.isArray(gemini.functionDeclarations) && gemini.functionDeclarations.length === 17);

  const redacted = redactExportData({
    agentConfig: { provider: "gemini", endpoint: "https://example.invalid/v1/generate", model: "gemini-test", apiKey: "SECRET_LLM_KEY" },
  });
  assert.equal("apiKey" in redacted.agentConfig, false);
  assert.equal(redacted.agentConfig.model, "gemini-test");
});

test("lib/agent.js executes craft (incl. Expert Mode), stealth redirect, scrub, forensics, DKIM/ARC/DKIM2, PGP, surgical MIME, TNEF, DNS Studio, print/fax, and uncapped merge", async () => {
  // Expert Mode craft_email without From or Subject
  const bareDraft = await executeAgentTool("craft_email", {
    body: "Raw operator payload",
    expertMode: true,
  });
  assert.equal(bareDraft.ok, true);
  assert.equal(bareDraft.lint.canSend, true);
  assert.equal(/^From:/im.test(bareDraft.rawEmail), false);

  const crafted = await executeAgentTool("craft_email", {
    from: "Alice <alice@example.org>",
    to: "mid@intermediary.test",
    subject: "Quarterly Report",
    body: "# Summary\nHello **world**",
    format: "markdown",
    msImportance: "high",
  });
  assert.equal(crafted.ok, true);
  assert.match(crafted.rawEmail, /^From: Alice <alice@example\.org>/m);
  assert.match(crafted.rawEmail, /^Importance: high/m);

  // Surgical MIME CRUD
  const withPart = await executeAgentTool("surgical_mime", {
    op: "add_part",
    rawEmail: crafted.rawEmail,
    text: "Attached note content",
    contentType: "text/plain",
    disposition: "attachment",
    filename: "note.txt",
  });
  assert.equal(withPart.ok, true);
  const listed = await executeAgentTool("surgical_mime", { op: "list", rawEmail: withPart.rawEmail });
  assert.equal(listed.ok, true);
  assert.ok(listed.partCount >= 3);
  const hex = await executeAgentTool("surgical_mime", { op: "hex_dump", rawEmail: crafted.rawEmail, maxBytes: 128 });
  assert.equal(hex.ok, true);
  assert.ok(hex.hex.length > 0);
  const edited = await executeAgentTool("surgical_mime", {
    op: "replace_text",
    rawEmail: "From: a@example.org\r\nSubject: S\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nOld\r\n",
    partPath: "1",
    text: "Surgically Replaced",
  });
  assert.equal(edited.ok, true);
  assert.match(edited.rawEmail, /Surgically Replaced/);
  const deleted = await executeAgentTool("surgical_mime", {
    op: "delete_part",
    rawEmail: withPart.rawEmail,
    partPath: "1.2",
  });
  assert.equal(deleted.ok, true);

  // Simulate intermediary message with Received, Delivered-To, Return-Path, Resent-*
  const receivedMsg =
    "Return-Path: <alice@example.org>\r\n" +
    "Delivered-To: mid@intermediary.test\r\n" +
    "Received: from mx.intermediary.test by box.intermediary.test; Thu, 31 Dec 2026 10:00:00 +0000\r\n" +
    "Resent-From: mid@intermediary.test\r\n" +
    "X-Custom-Mid: leak-me\r\n" +
    crafted.rawEmail;

  const redirected = await executeAgentTool("plan_stealth_redirect", {
    rawEmail: receivedMsg,
    to: "dest@final.test",
    date: "Fri, 01 Jan 2027 12:00:00 +0000",
    newBodyText: "Updated tomorrow body.",
    messageIdDomain: "example.org",
    removeHeaders: ["X-Custom-Mid"],
  });
  assert.equal(redirected.ok, true);
  assert.equal(redirected.lint.canSend, true);
  assert.equal(redirected.rawEmail.includes("intermediary.test"), false);
  assert.equal(/^Resent-/im.test(redirected.rawEmail), false);
  assert.equal(/^Received:/im.test(redirected.rawEmail), false);
  assert.equal(/^X-Custom-Mid:/im.test(redirected.rawEmail), false);
  assert.match(redirected.rawEmail, /^To: dest@final\.test/m);
  assert.match(redirected.rawEmail, /^Date: Fri, 01 Jan 2027 12:00:00 \+0000/m);
  assert.match(redirected.rawEmail, /Updated tomorrow body\./);

  // DKIM keygen + sign + crypto_auth verify_dkim + ARC seal/verify + DKIM2 sign/verify
  const kp = await executeAgentTool("keygen_dkim", { algorithm: "ed25519" });
  assert.equal(kp.ok, true);
  assert.match(kp.dnsRecord, /k=ed25519/);

  const signed = await executeAgentTool("sign_dkim", {
    rawEmail: redirected.rawEmail,
    domain: "example.org",
    selector: "ed2027",
    privateKey: kp.privateKeyPem,
    algorithm: "ed25519-sha256",
  });
  assert.equal(signed.ok, true);
  assert.match(signed.rawEmail, /^DKIM-Signature:/m);

  const dnsTxt = { "ed2027._domainkey.example.org": kp.dnsRecord };
  const verifiedDkim = await executeAgentTool("crypto_auth", {
    op: "verify_dkim",
    rawEmail: signed.rawEmail,
    dnsTxtRecords: dnsTxt,
  });
  assert.equal(verifiedDkim.ok, true);
  assert.equal(verifiedDkim.results[0].status, "pass");

  const arcSealed = await executeAgentTool("crypto_auth", {
    op: "seal_arc",
    rawEmail: signed.rawEmail,
    domain: "example.org",
    selector: "ed2027",
    privateKey: kp.privateKeyPem,
    algorithm: "ed25519-sha256",
    expertAllowSyntheticAr: true,
  });
  assert.equal(arcSealed.ok, true);
  assert.match(arcSealed.rawEmail, /^ARC-Seal:/m);

  const arcVerified = await executeAgentTool("crypto_auth", {
    op: "verify_arc",
    rawEmail: arcSealed.rawEmail,
    dnsTxtRecords: dnsTxt,
  });
  assert.equal(arcVerified.ok, true);
  assert.equal(arcVerified.cv, "pass");

  const dkim2Signed = await executeAgentTool("crypto_auth", {
    op: "sign_dkim2",
    rawEmail: redirected.rawEmail,
    domain: "example.org",
    selector: "ed2027",
    privateKey: kp.privateKeyPem,
    algorithm: "ed25519-sha256",
    mailFrom: "alice@example.org",
    rcptTo: "dest@final.test",
  });
  assert.equal(dkim2Signed.ok, true);
  assert.match(dkim2Signed.rawEmail, /^DKIM2-Signature:/m);
  const dkim2Verified = await executeAgentTool("crypto_auth", {
    op: "verify_dkim2",
    rawEmail: dkim2Signed.rawEmail,
    dnsTxtRecords: dnsTxt,
  });
  assert.equal(dkim2Verified.ok, true);

  // OpenPGP v6 keygen + inline clearsign + verify
  const pgpKp = await executeAgentTool("pgp_smime", { op: "pgp_keygen", name: "Alice", email: "alice@example.org" });
  assert.equal(pgpKp.ok, true);
  const pgpSigned = await executeAgentTool("pgp_smime", {
    op: "pgp_sign_inline",
    text: "Hello OpenPGP",
    privateKeyArmored: pgpKp.privateKeyArmored,
  });
  assert.equal(pgpSigned.ok, true);
  const pgpVer = await executeAgentTool("pgp_smime", {
    op: "pgp_verify",
    text: pgpSigned.armored || pgpSigned.signed,
    publicKeyArmored: pgpKp.publicKeyArmored,
  });
  assert.equal(pgpVer.ok, true);

  // Synthetic TNEF (winmail.dat) unpack
  const tnefBytes = buildSyntheticTnef("Board Memo", "memo.txt", new TextEncoder().encode("TNEF payload!"));
  const tnefRes = await executeAgentTool("unpack_tnef", { tnefBase64: Buffer.from(tnefBytes).toString("base64") });
  assert.equal(tnefRes.ok, true);
  assert.equal(tnefRes.subject, "Board Memo");
  assert.equal(tnefRes.attachments.length, 1);
  assert.equal(tnefRes.attachments[0].filename, "memo.txt");
  assert.equal(Buffer.from(tnefRes.attachments[0].base64, "base64").toString("utf8"), "TNEF payload!");

  const forensics = await executeAgentTool("inspect_forensics", { rawEmail: signed.rawEmail });
  assert.equal(forensics.ok, true);
  assert.equal(forensics.forensics.dkimSigCount, 1);

  const dmarc = await executeAgentTool("dns_studio", {
    op: "dmarc_build",
    params: { p: "reject", np: "reject", adkim: "s", aspf: "s" },
  });
  assert.equal(dmarc.ok, true);
  assert.match(dmarc.record, /v=DMARC1;.*p=reject;.*np=reject/);

  const fax = await executeAgentTool("format_print_fax", {
    mode: "email-fax",
    rawEmail: redirected.rawEmail,
    faxNumber: "+1 (555) 123-4567",
    coverToName: "Legal Dept",
  });
  assert.equal(fax.ok, true);
  assert.match(fax.faxAddress, /15551234567/);

  // Uncapped dry_run_merge (>50 rows with limit: 0)
  const csvRows = ["name,id", ...Array.from({ length: 60 }, (_, i) => `User${i + 1},${1000 + i}`)].join("\n");
  const merge = await executeAgentTool("dry_run_merge", {
    templateEmail: "From: ops@example.org\r\nSubject: Hi {{name}}\r\n\r\nOrder {{id}}\r\n",
    mergeData: csvRows,
    limit: 0,
  });
  assert.equal(merge.ok, true);
  assert.equal(merge.totalRows, 60);
  assert.equal(merge.returnedRows, 60);
  assert.match(merge.previews[59].rendered, /Order 1059/);

  // Extended format_print_fax modes
  const zpl = await executeAgentTool("format_print_fax", { mode: "zpl-label", title: "PKG", lines: ["Line 1"], barcode: "999", copies: 2 });
  assert.equal(zpl.ok, true);
  assert.match(zpl.zpl, /\^XA.*\^PQ2.*\^XZ/s);
  const t37 = await executeAgentTool("format_print_fax", { mode: "t37-fax", rawEmail: redirected.rawEmail, faxNumber: "+15551234567", customDomain: "ifx.test" });
  assert.equal(t37.ok, true);
  assert.match(t37.rawEmail, /FAX=\+15551234567@ifx\.test/);
  const escl = await executeAgentTool("format_print_fax", { mode: "escl-settings", dpi: 300, colorMode: "RGB24" });
  assert.equal(escl.ok, true);
  assert.match(escl.xml, /<scan:XResolution>300<\/scan:XResolution>/);
  const fdsn = await executeAgentTool("format_print_fax", { mode: "fax-dsn-parse", rawEmail: "Subject: Fax OK\r\n\r\nStatus: 2.0.0\r\nPages: 2\r\n" });
  assert.equal(fdsn.ok, true);
  assert.equal(fdsn.action, "delivered");
  assert.equal(fdsn.pages, 2);

  // 17th tool: legacy_codec
  const uuEnc = await executeAgentTool("legacy_codec", { op: "uuencode", base64: Buffer.from("Hello UU!").toString("base64"), filename: "hi.txt" });
  assert.equal(uuEnc.ok, true);
  assert.match(uuEnc.encoded, /^begin 644 hi\.txt\r\n/);
  const uuDec = await executeAgentTool("legacy_codec", { op: "uudecode", text: uuEnc.encoded });
  assert.equal(uuDec.ok, true);
  assert.equal(Buffer.from(uuDec.base64, "base64").toString("utf8"), "Hello UU!");
  const asc = await executeAgentTool("legacy_codec", { op: "ascii_7bit", text: "Café — test" });
  assert.equal(asc.ok, true);
  assert.match(asc.text, /Cafe/);
});

test("lib/agent.js runAgentLoop drives multi-turn OpenAI-compatible, Anthropic, & Gemini tool loops (incl. maxSteps: 0)", async () => {
  // 1. OpenAI-compatible (Ollama / LM Studio / OpenAI) mock
  let turn = 0;
  const mockOpenAiFetch = async (_url, init) => {
    turn++;
    const body = JSON.parse(init.body);
    assert.ok(Array.isArray(body.tools) && body.tools.length === 17);
    if (turn === 1) {
      return {
        ok: true,
        json: async () => ({
          choices: [{
            message: {
              role: "assistant",
              content: null,
              tool_calls: [{
                id: "call_1",
                type: "function",
                function: {
                  name: "edit_headers",
                  arguments: JSON.stringify({
                    set: { Date: "Fri, 01 Jan 2027 09:00:00 +0000" },
                    stripResent: true,
                  }),
                },
              }],
            },
          }],
        }),
      };
    }
    return {
      ok: true,
      json: async () => ({
        choices: [{ message: { role: "assistant", content: "Updated Date and stripped Resent headers; staged for review." } }],
      }),
    };
  };

  const resOai = await runAgentLoop({
    goal: "Set Date to Jan 1 2027 and strip Resent headers",
    messageRaw: "Resent-From: mid@x.test\r\nFrom: a@example.org\r\nSubject: Test\r\nDate: Thu, 31 Dec 2026 09:00:00 +0000\r\n\r\nHello\r\n",
    endpoint: "http://127.0.0.1:11434/v1/chat/completions",
    model: "qwen2.5:14b",
    provider: "openai",
    maxSteps: 0,
    fetchImpl: mockOpenAiFetch,
  });
  assert.equal(resOai.ok, true);
  assert.equal(resOai.changed, true);
  assert.equal(resOai.toolCallsCount, 1);
  assert.match(resOai.mutatedRawText, /^Date: Fri, 01 Jan 2027 09:00:00 \+0000/m);
  assert.equal(/^Resent-From:/im.test(resOai.mutatedRawText), false);

  // 2. Anthropic Messages API mock
  let aTurn = 0;
  const mockAnthropicFetch = async () => {
    aTurn++;
    if (aTurn === 1) {
      return {
        ok: true,
        json: async () => ({
          content: [{ type: "tool_use", id: "tu_1", name: "lint_email", input: { expertMode: false } }],
        }),
      };
    }
    return {
      ok: true,
      json: async () => ({
        content: [{ type: "text", text: "Lint checked cleanly." }],
      }),
    };
  };
  const resAnth = await runAgentLoop({
    goal: "Lint the active email",
    messageRaw: "From: a@example.org\r\nSubject: Hi\r\nDate: Thu, 31 Dec 2026 09:00:00 +0000\r\n\r\nHello\r\n",
    endpoint: "https://example.invalid/v1/messages",
    model: "claude-sonnet",
    provider: "anthropic",
    fetchImpl: mockAnthropicFetch,
  });
  assert.equal(resAnth.ok, true);
  assert.equal(resAnth.toolCallsCount, 1);
  assert.equal(resAnth.changed, false);
  assert.match(resAnth.finalAnswer, /Lint checked/);

  // 3. Google Gemini generateContent mock (BYO endpoint, x-goog-api-key header)
  let gTurn = 0;
  const mockGeminiFetch = async (_url, init) => {
    gTurn++;
    assert.equal(init.headers["x-goog-api-key"], "TEST_GEM_KEY");
    const body = JSON.parse(init.body);
    assert.equal(body.tools[0].functionDeclarations.length, 17);
    if (gTurn === 1) {
      return {
        ok: true,
        json: async () => ({
          candidates: [{
            content: {
              role: "model",
              parts: [{ functionCall: { name: "edit_headers", args: { set: { "X-Gemini": "verified" } } } }],
            },
          }],
        }),
      };
    }
    return {
      ok: true,
      json: async () => ({
        candidates: [{
          content: {
            role: "model",
            parts: [{ text: "Gemini tagged X-Gemini header cleanly." }],
          },
        }],
      }),
    };
  };
  const resGem = await runAgentLoop({
    goal: "Add X-Gemini: verified header",
    messageRaw: "From: a@example.org\r\nSubject: Hi\r\nDate: Thu, 31 Dec 2026 09:00:00 +0000\r\n\r\nHello\r\n",
    endpoint: "https://example.invalid/v1beta/models/gemini:generateContent",
    model: "gemini-test",
    apiKey: "TEST_GEM_KEY",
    provider: "gemini",
    fetchImpl: mockGeminiFetch,
  });
  assert.equal(resGem.ok, true);
  assert.equal(resGem.changed, true);
  assert.equal(resGem.toolCallsCount, 1);
  assert.match(resGem.mutatedRawText, /^X-Gemini: verified/m);
  assert.match(resGem.finalAnswer, /Gemini tagged/);
});

test("cli/freeredirect_mcp.py stdio MCP server handles 29 tools, 10 resources, 5 prompts, warm worker, dry_run safety, and legacy_codec", () => {
  const requests = [
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", clientInfo: { name: "test", version: "1.0" } } },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "dns_studio", arguments: { op: "spf_lint", params: { record: "v=spf1 include:_spf.example.org -all" } } } },
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "tb_send_job", arguments: { job: { items: [{ subject: "Dry" }] } } } },
    { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "run_workflow", arguments: { action: "list_presets" } } },
    { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "legacy_codec", arguments: { op: "uuencode", base64: Buffer.from("warm").toString("base64"), filename: "w.txt" } } },
    { jsonrpc: "2.0", id: 7, method: "resources/list" },
    { jsonrpc: "2.0", id: 8, method: "resources/read", params: { uri: "freeredirect://references/thunderbird-dual-track" } },
    { jsonrpc: "2.0", id: 9, method: "prompts/list" },
    { jsonrpc: "2.0", id: 10, method: "prompts/get", params: { name: "run-durable-email-workflow", arguments: { preset: "stealth-redirect-and-sign", to: "dest@example.org" } } },
  ];

  const stdout = execFileSync("python3", [path.join(ROOT, "cli/freeredirect_mcp.py")], {
    cwd: ROOT,
    input: requests.map(r => JSON.stringify(r)).join("\n") + "\n",
    encoding: "utf8",
  });
  const responses = stdout.trim().split("\n").map(line => JSON.parse(line));
  assert.equal(responses.length, 10);

  assert.equal(responses[0].result.serverInfo.name, "freeredirect-mcp");
  assert.equal(responses[1].result.tools.length, 29);

  const spfRes = JSON.parse(responses[2].result.content[0].text);
  assert.equal(spfRes.ok, true);

  const dryRes = JSON.parse(responses[3].result.content[0].text);
  assert.equal(dryRes.ok, true);
  assert.equal(dryRes.dryRun, true);
  assert.equal(dryRes.itemCount, 1);

  const wfPresets = JSON.parse(responses[4].result.content[0].text);
  assert.equal(wfPresets.ok, true);
  assert.ok(wfPresets.presets.some(p => p.name === "stealth-redirect-and-sign"));

  const uuRes = JSON.parse(responses[5].result.content[0].text);
  assert.equal(uuRes.ok, true);
  assert.match(uuRes.encoded, /^begin 644 w\.txt\r\n/);

  assert.equal(responses[6].result.resources.length, 10);
  assert.match(responses[7].result.contents[0].text, /Thunderbird 128–162/);
  assert.equal(responses[8].result.prompts.length, 5);
  assert.match(responses[9].result.messages[0].content.text, /stealth-redirect-and-sign/);
});
