#!/usr/bin/env node
/**
 * FreeRedirect 5.0 Headless Agent Bridge (zero npm dependencies).
 * Exposes all 17 pure-ESM lib/agent.js tools & the BYO-LLM ReAct loop to:
 *   - cli/freeredirect_mcp.py (persistent NDJSON `serve` mode -> <5ms warm tool calls!)
 *   - cli/freeredirect_cli.py (unified CLI)
 *   - Shell scripts, cron jobs, CI pipelines, and external AI agent frameworks
 *
 * Usage:
 *   node cli/freeredirect_agent_bridge.mjs serve
 *   node cli/freeredirect_agent_bridge.mjs tools [--format openai|anthropic|gemini|mcp]
 *   node cli/freeredirect_agent_bridge.mjs call <toolName> [--args '{"..."}']   (or JSON on stdin)
 *   node cli/freeredirect_agent_bridge.mjs run --endpoint <url> --model <id> --goal <prompt> [--provider openai|anthropic|gemini] [--api-key <key>] [--input in.eml] [--output out.eml]
 */
import fs from "node:fs";
import readline from "node:readline";
import { exportToolSchemas, executeAgentTool, runAgentLoop } from "../lib/agent.js";

function parseFlags(argv) {
  const flags = {};
  const pos = [];
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok.startsWith("--")) {
      const k = tok.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags[k] = next;
        i++;
      } else {
        flags[k] = true;
      }
    } else {
      pos.push(tok);
    }
  }
  return { flags, pos };
}

async function readStdinText() {
  if (process.stdin.isTTY) return "";
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8").trim();
}

async function serveNdjson() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const rawLine of rl) {
    const line = rawLine.trim();
    if (!line) continue;
    let id = null;
    try {
      const req = JSON.parse(line);
      id = req.id ?? null;
      if (req.cmd === "tools") {
        const result = exportToolSchemas(String(req.format || "mcp"));
        process.stdout.write(JSON.stringify({ id, ok: true, result }) + "\n");
      } else if (req.cmd === "call") {
        const result = await executeAgentTool(String(req.name || ""), req.args || {});
        process.stdout.write(JSON.stringify({ id, ok: true, result }) + "\n");
      } else if (req.cmd === "ping") {
        process.stdout.write(JSON.stringify({ id, ok: true, result: { pong: true } }) + "\n");
      } else {
        process.stdout.write(JSON.stringify({ id, ok: false, error: `Unknown serve cmd: ${req.cmd}` }) + "\n");
      }
    } catch (err) {
      process.stdout.write(JSON.stringify({ id, ok: false, error: err?.message || String(err) }) + "\n");
    }
  }
}

async function main() {
  const { flags, pos } = parseFlags(process.argv.slice(2));
  const cmd = pos[0];

  if (cmd === "serve") {
    await serveNdjson();
    return;
  }

  if (!cmd || cmd === "help" || flags.help) {
    console.log(JSON.stringify({
      ok: true,
      usage: [
        "node cli/freeredirect_agent_bridge.mjs serve",
        "node cli/freeredirect_agent_bridge.mjs tools [--format openai|anthropic|gemini|mcp]",
        "node cli/freeredirect_agent_bridge.mjs call <toolName> [--args '<json>']",
        "node cli/freeredirect_agent_bridge.mjs run --endpoint <url> --model <id> --goal <prompt> [--input in.eml] [--output out.eml]",
      ],
    }, null, 2));
    return;
  }

  if (cmd === "tools") {
    const format = String(flags.format || "mcp");
    console.log(JSON.stringify(exportToolSchemas(format), null, 2));
    return;
  }

  if (cmd === "call") {
    const toolName = pos[1];
    if (!toolName) throw new Error("Missing <toolName>.");
    const rawJson = typeof flags.args === "string" ? flags.args : await readStdinText();
    const args = rawJson ? JSON.parse(rawJson) : {};
    const result = await executeAgentTool(toolName, args);
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (cmd === "run") {
    const inputRaw = flags.input ? fs.readFileSync(String(flags.input), "utf8") : "";
    const apiKey = String(flags["api-key"] || process.env.FREEREDIRECT_LLM_API_KEY || "");
    const res = await runAgentLoop({
      goal: String(flags.goal || ""),
      messageRaw: inputRaw,
      endpoint: String(flags.endpoint || process.env.FREEREDIRECT_LLM_ENDPOINT || ""),
      model: String(flags.model || process.env.FREEREDIRECT_LLM_MODEL || ""),
      provider: String(flags.provider || "openai"),
      apiKey,
      maxSteps: flags["max-steps"] !== undefined ? Number(flags["max-steps"]) : 12,
    });
    if (flags.output && res.mutatedRawText) {
      fs.writeFileSync(String(flags.output), res.mutatedRawText, "utf8");
    }
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  throw new Error(`Unknown bridge command: ${cmd}`);
}

main().catch((err) => {
  console.error(JSON.stringify({ ok: false, error: err.message || String(err) }));
  process.exit(1);
});
