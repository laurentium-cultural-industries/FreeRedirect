import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";

import fs from "node:fs";
import path from "node:path";
import {
  createWorkflowRun, runWorkflow, resumeWorkflow, WorkflowFatalError, BUILTIN_WORKFLOW_PRESETS,
} from "../lib/workflow.js";
import { executeAgentTool } from "../lib/agent.js";
import { latin1ToBytes, bytesToLatin1 } from "../lib/dkim.js";
import { sendOverAdapter } from "../lib/smtp_wire.js";

test("lib/workflow.js: retries transient failures, short-circuits WorkflowFatalError, suspends/resumes without replaying completed steps, and cancels cleanly", async () => {
  const seen = [];
  let flakyCount = 0;

  const run = createWorkflowRun({
    name: "retry-and-gate",
    steps: [
      { id: "s1", tool: "step_one", args: {} },
      { id: "s2", tool: "flaky_step", args: {}, maxRetries: 2, pauseAfter: true, pauseReason: "Operator check" },
      { id: "s3", tool: "final_step", args: {} },
    ],
    initialState: { rawEmail: "START" },
  });

  const exec = async (step, state) => {
    seen.push(step.id);
    if (step.id === "s1") return { rawEmail: `${state.rawEmail}->1` };
    if (step.id === "s2") {
      flakyCount++;
      if (flakyCount === 1) throw new Error("transient network blip");
      return { rawEmail: `${state.rawEmail}->2` };
    }
    if (step.id === "s3") return { rawEmail: `${state.rawEmail}->3` };
    throw new WorkflowFatalError(`unexpected ${step.id}`);
  };

  const suspended = await runWorkflow(run, exec, { baseBackoffMs: 1 });
  assert.equal(suspended.status, "suspended");
  assert.equal(suspended.cursor, 2);
  assert.equal(suspended.state.rawEmail, "START->1->2");
  assert.equal(flakyCount, 2);

  // Round-trip through JSON to verify durability
  const persisted = JSON.parse(JSON.stringify(suspended));
  seen.length = 0;

  const completed = await resumeWorkflow(persisted, { approval: true, executeStep: exec, baseBackoffMs: 1 });
  assert.equal(completed.status, "completed");
  assert.deepEqual(seen, ["s3"]); // s1 and s2 MUST NOT replay
  assert.equal(completed.state.rawEmail, "START->1->2->3");

  // Rejection cancels cleanly
  const rejected = await resumeWorkflow(persisted, { approval: false, executeStep: exec });
  assert.equal(rejected.status, "cancelled");

  // Fatal error stops immediately with 1 attempt
  let fatalAttempts = 0;
  const fatalRun = createWorkflowRun({ steps: [{ id: "f1", tool: "boom", maxRetries: 3 }] });
  const failed = await runWorkflow(fatalRun, async () => {
    fatalAttempts++;
    throw new WorkflowFatalError("bad config");
  }, { baseBackoffMs: 1 });
  assert.equal(failed.status, "failed");
  assert.equal(fatalAttempts, 1);
  assert.match(failed.error, /bad config/);
});

test("End-to-end durable workflow -> Ed25519 DKIM sign -> verify_dkim -> pause/resume -> live localhost TCP SMTP delivery", async () => {
  const kp = await executeAgentTool("keygen_dkim", { algorithm: "ed25519" });
  const incoming =
    "Return-Path: <alice@example.org>\r\n" +
    "Received: from mid.leak.test by box.leak.test; Thu, 31 Dec 2026 10:00:00 +0000\r\n" +
    "Resent-From: mid@leak.test\r\n" +
    "From: Alice <alice@example.org>\r\n" +
    "To: mid@leak.test\r\n" +
    "Subject: Wire E2E Test\r\n" +
    "Date: Thu, 31 Dec 2026 10:00:00 +0000\r\n\r\n" +
    "Old intermediary body.\r\n";

  // 1. Run stealth-redirect-and-sign preset paused for operator approval
  const paused = await executeAgentTool("run_workflow", {
    action: "run",
    preset: "stealth-redirect-and-sign",
    initialRawEmail: incoming,
    params: {
      to: "dest@target.test",
      date: "Fri, 01 Jan 2027 12:00:00 +0000",
      newBodyText: "Clean signed wire body.",
      messageIdDomain: "example.org",
      dkimDomain: "example.org",
      dkimSelector: "e2e",
      dkimPrivateKey: kp.privateKeyPem,
      dkimAlgorithm: "ed25519-sha256",
      pauseForApproval: true,
    },
  });
  assert.equal(paused.ok, true);
  assert.equal(paused.status, "suspended");
  assert.equal(paused.finalRawEmail.includes("leak.test"), false);
  assert.match(paused.finalRawEmail, /^DKIM-Signature:/m);

  // 2. Resume with approval
  const done = await executeAgentTool("run_workflow", {
    action: "resume",
    checkpoint: paused.checkpoint,
    approval: true,
  });
  assert.equal(done.ok, true);
  assert.equal(done.status, "completed");

  // 3. Verify DKIM signature offline
  const verify = await executeAgentTool("crypto_auth", {
    op: "verify_dkim",
    rawEmail: done.finalRawEmail,
    dnsTxtRecords: { "e2e._domainkey.example.org": kp.dnsRecord },
  });
  assert.equal(verify.ok, true);
  assert.equal(verify.results[0].status, "pass");

  // 4. Spin up a real localhost TCP SMTP server and deliver byte-exact wire message
  let capturedWire = "";
  const srv = net.createServer((sock) => {
    let inData = false;
    let buf = "";
    let dataBuf = "";
    sock.write("220 localhost ESMTP ready\r\n");
    sock.on("data", (chunk) => {
      const text = chunk.toString("latin1");
      if (inData) {
        dataBuf += text;
        const endIdx = dataBuf.indexOf("\r\n.\r\n");
        if (endIdx >= 0) {
          capturedWire = dataBuf.slice(0, endIdx + 2);
          inData = false;
          sock.write("250 2.0.0 OK queued\r\n");
        }
        return;
      }
      buf += text;
      while (buf.includes("\r\n")) {
        const idx = buf.indexOf("\r\n");
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 2);
        if (/^EHLO/i.test(line)) sock.write("250-localhost\r\n250 8BITMIME\r\n");
        else if (/^MAIL FROM/i.test(line) || /^RCPT TO/i.test(line)) sock.write("250 OK\r\n");
        else if (/^DATA$/i.test(line)) { inData = true; sock.write("354 End data with <CR><LF>.<CR><LF>\r\n"); }
        else if (/^QUIT$/i.test(line)) { sock.write("221 Bye\r\n"); sock.end(); }
      }
    });
  });
  await new Promise(r => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;

  try {
    const sock = net.connect(port, "127.0.0.1");
    await new Promise((res, rej) => { sock.once("connect", res); sock.once("error", rej); });
    let buf = "";
    let closed = false;
    const waiters = [];
    sock.setEncoding("latin1");
    sock.on("data", (chunk) => {
      buf += chunk;
      while (waiters.length) {
        const idx = buf.indexOf("\n");
        if (idx < 0) break;
        const line = buf.slice(0, idx + 1).replace(/\r?\n$/, "");
        buf = buf.slice(idx + 1);
        waiters.shift().resolve(line);
      }
    });
    sock.on("close", () => {
      closed = true;
      while (waiters.length) waiters.shift().reject(new Error("socket closed"));
    });
    const adapter = {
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
        return new Promise((res, rej) => sock.write(str, "latin1", (e) => (e ? rej(e) : res())));
      },
      async writeBytes(u8) {
        return new Promise((res, rej) => sock.write(Buffer.from(u8), (e) => (e ? rej(e) : res())));
      },
      async upgradeToTls() {},
      async close() {
        sock.end();
      },
    };

    const wireBytes = latin1ToBytes(done.finalRawEmail);
    const sendRes = await sendOverAdapter(adapter, {
      protocol: "ESMTP",
      socketType: 0,
      ehloHost: "test.local",
      envFrom: "alice@example.org",
      recipients: ["dest@target.test"],
      authMethod: "NONE",
      rawBytes: wireBytes,
    });
    assert.equal(sendRes.status, 0);
    // Give localhost server loop a tick to finish flushing dataBuf
    await new Promise(r => setTimeout(r, 20));
    assert.equal(capturedWire, bytesToLatin1(wireBytes));

    // Re-verify DKIM on the bytes received over TCP!
    const wireVerify = await executeAgentTool("crypto_auth", {
      op: "verify_dkim",
      rawEmail: capturedWire,
      dnsTxtRecords: { "e2e._domainkey.example.org": kp.dnsRecord },
    });
    assert.equal(wireVerify.results[0].status, "pass");
  } finally {
    srv.close();
  }
});

test("All 10 built-in presets and A1-A6 premade workflow JSONs run cleanly (Angela -> Lexi -> Madeline -> Lexxxi)", async () => {
  const names = Object.keys(BUILTIN_WORKFLOW_PRESETS);
  assert.equal(names.length, 10, `Expected 10 presets, got ${names.length}: ${names.join(", ")}`);

  const wfDir = path.resolve(import.meta.dirname, "..", "workflows");
  const jsonFiles = fs.readdirSync(wfDir).filter(f => f.endsWith(".json")).sort();
  assert.equal(jsonFiles.length, 6);

  for (const f of jsonFiles) {
    const spec = JSON.parse(fs.readFileSync(path.join(wfDir, f), "utf8"));
    const res = await executeAgentTool("run_workflow", spec);
    assert.equal(res.ok, true, `${f} failed: ${res.error}`);
    assert.equal(res.status, "completed", `${f} status=${res.status}`);

    if (f.startsWith("a1-")) {
      const out = res.finalRawEmail;
      assert.match(out, /^From: Angela White <angela\.white@example\.org>/m);
      assert.match(out, /^To: lexxxilow@onlyfriends\.xxx/m);
      assert.match(out, /^Date: Thu, 31 Dec 2026 14:00:00 -0500/m);
      assert.match(out, /penthouse lounge today at 4:00 PM/);
      assert.equal(out.includes("rooftop terrace"), false);
      assert.equal(out.includes("lexi.laurent"), false);
      assert.equal(out.includes("madeline.marlowe"), false);
      assert.equal(out.includes("fake.domain"), false);
      assert.equal(/^Resent-/im.test(out), false);
      assert.equal(/^Received:/im.test(out), false);
      assert.equal(/^Delivered-To:/im.test(out), false);
      assert.equal(/^Return-Path:/im.test(out), false);
      assert.equal(/^X-Mailer:/im.test(out), false);
      assert.equal(/^X-Original-To:/im.test(out), false);
      const lint = res.checkpoint.state.outputs.lint_final;
      assert.equal(lint.canSend, true);
      assert.equal(lint.errors.length, 0);
    }
  }
});
