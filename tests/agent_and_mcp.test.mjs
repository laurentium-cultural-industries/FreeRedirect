import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { execFileSync } from "node:child_process";

import { AGENT_TOOLS, exportToolSchemas, executeAgentTool, runAgentLoop } from "../lib/agent.js";
import { redactExportData } from "../profiles.js";

const ROOT = path.resolve(import.meta.dirname, "..");

test("lib/agent.js exports 11 tool schemas across MCP, OpenAI, and Anthropic formats + redacts agentConfig", () => {
  assert.equal(AGENT_TOOLS.length, 11);
  const mcp = exportToolSchemas("mcp");
  const openai = exportToolSchemas("openai");
  const anthropic = exportToolSchemas("anthropic");
  assert.equal(mcp.length, 11);
  assert.ok(mcp.every(t => t.name && t.description && t.inputSchema));
  assert.ok(openai.every(t => t.type === "function" && t.function.name && t.function.parameters));
  assert.ok(anthropic.every(t => t.name && t.input_schema));

  const redacted = redactExportData({
    agentConfig: { provider: "openai", endpoint: "http://127.0.0.1:11434/v1/chat/completions", model: "qwen2.5", apiKey: "SECRET_LLM_KEY" },
  });
  assert.equal("apiKey" in redacted.agentConfig, false);
  assert.equal(redacted.agentConfig.model, "qwen2.5");
});

test("lib/agent.js executes craft, stealth redirect, scrub, forensics, DKIM keygen/sign, DNS Studio, print/fax, and merge tools", async () => {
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

  // Simulate an intermediary message with Received, Delivered-To, Return-Path, Resent-*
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

  const merge = await executeAgentTool("dry_run_merge", {
    templateEmail: "From: ops@example.org\r\nSubject: Hi {{name}}\r\n\r\nOrder {{id}}\r\n",
    mergeData: "name,id\nAda,101\nGrace,202\n",
  });
  assert.equal(merge.ok, true);
  assert.equal(merge.totalRows, 2);
  assert.match(merge.previews[1].rendered, /Order 202/);
});

test("lib/agent.js runAgentLoop drives multi-turn OpenAI-compatible & Anthropic tool loops in memory", async () => {
  // 1. OpenAI-compatible (Ollama / LM Studio / OpenAI) mock
  let turn = 0;
  const mockOpenAiFetch = async (_url, init) => {
    turn++;
    const body = JSON.parse(init.body);
    assert.ok(Array.isArray(body.tools) && body.tools.length === 11);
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
});

test("cli/freeredirect_mcp.py stdio MCP server handles initialize, tools/list (18 tools), tools/call, dry_run safety, resources & prompts", () => {
  const requests = [
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", clientInfo: { name: "test", version: "1.0" } } },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "dns_studio", arguments: { op: "spf_lint", params: { record: "v=spf1 include:_spf.example.org -all" } } } },
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "tb_send_job", arguments: { job: { items: [{ subject: "Dry" }] } } } },
    { jsonrpc: "2.0", id: 5, method: "resources/list" },
    { jsonrpc: "2.0", id: 6, method: "resources/read", params: { uri: "freeredirect://manifest" } },
    { jsonrpc: "2.0", id: 7, method: "prompts/list" },
    { jsonrpc: "2.0", id: 8, method: "prompts/get", params: { name: "scrub-and-redirect", arguments: { to: "dest@example.org" } } },
  ];

  const stdout = execFileSync("python3", [path.join(ROOT, "cli/freeredirect_mcp.py")], {
    cwd: ROOT,
    input: requests.map(r => JSON.stringify(r)).join("\n") + "\n",
    encoding: "utf8",
  });
  const responses = stdout.trim().split("\n").map(line => JSON.parse(line));
  assert.equal(responses.length, 8); // notification yields no response

  assert.equal(responses[0].result.serverInfo.name, "freeredirect-mcp");
  assert.equal(responses[1].result.tools.length, 18);

  const spfRes = JSON.parse(responses[2].result.content[0].text);
  assert.equal(spfRes.ok, true);

  // tb_send_job must default to dry_run: true without touching Thunderbird socket!
  const dryRes = JSON.parse(responses[3].result.content[0].text);
  assert.equal(dryRes.ok, true);
  assert.equal(dryRes.dryRun, true);
  assert.equal(dryRes.itemCount, 1);

  assert.equal(responses[4].result.resources.length, 6);
  assert.match(responses[5].result.contents[0].text, /"freeredirect@laurentium\.co"/);
  assert.equal(responses[6].result.prompts.length, 4);
  assert.match(responses[7].result.messages[0].content.text, /plan_stealth_redirect/);
});
