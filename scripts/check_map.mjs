#!/usr/bin/env node
// Zero-drift codebase map validator for FreeRedirect 5.0.
// Asserts docs/CODEBASE_MAP.md, llms.txt, and cli/freeredirect_mcp.py match the live tree.
import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const read = (p) => fs.readFileSync(path.join(ROOT, p), "utf8");

const mapMd = read("docs/CODEBASE_MAP.md");
const llmsTxt = read("llms.txt");
const mcpPy = read("cli/freeredirect_mcp.py");
const schema = JSON.parse(read("schema.json"));

const errors = [];

// 1. Every lib/*.js and ui/*.js file must appear in docs/CODEBASE_MAP.md
const libFiles = fs.readdirSync(path.join(ROOT, "lib")).filter(f => f.endsWith(".js")).sort();
for (const f of libFiles) {
  if (!mapMd.includes(`lib/${f}`)) errors.push(`docs/CODEBASE_MAP.md missing lib/${f}`);
}
const uiFiles = fs.readdirSync(path.join(ROOT, "ui")).filter(f => f.endsWith(".js")).sort();
for (const f of uiFiles) {
  if (!mapMd.includes(`ui/${f}`)) errors.push(`docs/CODEBASE_MAP.md missing ui/${f}`);
}

// 2. Every tests/*.test.mjs and tests/cross_verify_python.py must appear in docs/CODEBASE_MAP.md
const testFiles = fs.readdirSync(path.join(ROOT, "tests")).filter(f => f.endsWith(".test.mjs") || f === "cross_verify_python.py").sort();
for (const f of testFiles) {
  if (!mapMd.includes(`tests/${f}`)) errors.push(`docs/CODEBASE_MAP.md missing tests/${f}`);
}

// 3. Every docs/references/*.md must appear in llms.txt and cli/freeredirect_mcp.py
const refDir = path.join(ROOT, "docs/references");
const refFiles = fs.existsSync(refDir) ? fs.readdirSync(refDir).filter(f => f.endsWith(".md")).sort() : [];
for (const f of refFiles) {
  if (!llmsTxt.includes(`docs/references/${f}`)) errors.push(`llms.txt missing docs/references/${f}`);
  if (!mcpPy.includes(`docs/references/${f}`)) errors.push(`cli/freeredirect_mcp.py missing docs/references/${f}`);
  if (!mapMd.includes(`docs/references/${f}`)) errors.push(`docs/CODEBASE_MAP.md missing docs/references/${f}`);
}

// 4. Exact counts check in docs/CODEBASE_MAP.md
const fnCount = schema[0]?.functions?.length ?? 0;
const evCount = schema[0]?.events?.length ?? 0;
if (!mapMd.includes(`${libFiles.length} Pure ES Modules`) && !mapMd.includes(`${libFiles.length} pure ES modules`)) {
  errors.push(`docs/CODEBASE_MAP.md does not state exact lib module count (${libFiles.length})`);
}
if (!mapMd.includes(`**${fnCount} Functions:**`)) {
  errors.push(`docs/CODEBASE_MAP.md does not state exact Experiment API function count (${fnCount})`);
}
if (!mapMd.includes(`**${evCount} Events:**`)) {
  errors.push(`docs/CODEBASE_MAP.md does not state exact Experiment API event count (${evCount})`);
}

if (errors.length > 0) {
  console.error("FAILED: Codebase map drift detected:\n" + errors.map(e => `  - ${e}`).join("\n"));
  process.exit(1);
}

console.log(`PASSED: check_map.mjs (${libFiles.length} lib, ${uiFiles.length} ui, ${testFiles.length} tests, ${refFiles.length} refs, ${fnCount} fns / ${evCount} events).`);
