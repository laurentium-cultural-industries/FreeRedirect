// RFC 4180 CSV + JSON array mail-merge importer, quoted-aware comma recipient splitter/deduper,
// and header-injection-safe JIT row context builder.
// Pure ES module.

import { parseMailboxList } from "./mime_tools.js";

/**
 * RFC 4180 compliant CSV parser (handles quoted fields, escaped `""`, embedded newlines, BOM, CRLF).
 */
export function parseCsv(text) {
  let s = String(text || "").replace(/^\uFEFF/, "");
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (inQuotes) {
      if (ch === '"') {
        if (s[i + 1] === '"') { field += '"'; i++; }
        else inQuotes = false;
      } else {
        field += ch;
      }
    } else {
      if (ch === '"') inQuotes = true;
      else if (ch === ",") { row.push(field); field = ""; }
      else if (ch === "\r" && s[i + 1] === "\n") { row.push(field); rows.push(row); row = []; field = ""; i++; }
      else if (ch === "\n" || ch === "\r") { row.push(field); rows.push(row); row = []; field = ""; }
      else field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  const nonEmpty = rows.filter(r => r.some(c => c.length > 0));
  if (!nonEmpty.length) return { headers: [], rows: [] };
  const headers = nonEmpty[0].map(h => h.trim());
  const records = nonEmpty.slice(1).map(vals => {
    const obj = {};
    headers.forEach((h, idx) => { obj[h] = vals[idx] ?? ""; });
    return obj;
  });
  return { headers, rows: records };
}

/**
 * Parse either RFC 4180 CSV or a JSON array of objects into `{ headers, rows, format }`.
 */
export function parseMergeInput(input) {
  const s = String(input || "").trim().replace(/^\uFEFF/, "");
  if (!s) return { headers: [], rows: [], format: "empty" };
  if (s.startsWith("[")) {
    const arr = JSON.parse(s);
    if (!Array.isArray(arr)) throw new Error("JSON merge input must be an array of objects.");
    const headerSet = new Set();
    const rows = arr.map(item => {
      const obj = {};
      if (item && typeof item === "object") {
        for (const [k, v] of Object.entries(item)) {
          headerSet.add(k);
          obj[k] = v === null || v === undefined ? "" : String(v);
        }
      }
      return obj;
    });
    return { headers: [...headerSet], rows, format: "json" };
  }
  const parsed = parseCsv(s);
  return { ...parsed, format: "csv" };
}

/**
 * Split delivery rows with within-row quoted-aware comma splitting and deduplicate per field (TO/CC/BCC).
 */
export function splitAndDedupeRecipients(entries = [], dedupe = true) {
  const expanded = [];
  for (const entry of entries) {
    const to = String(entry.to || "TO").toUpperCase();
    const parts = parseMailboxList(entry.email || "");
    for (const p of parts) expanded.push({ to, email: p });
  }
  if (!dedupe) return expanded;
  const seen = new Set();
  return expanded.filter(({ to, email }) => {
    const box = (email.match(/<([^<>]+)>\s*$/)?.[1] || email).trim();
    const key = `${to}|${box.replace(/@[^@]+$/, d => d.toLowerCase())}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/**
 * Normalize a CSV/JSON row into lowercase `{{token}}` keys, stripping CR/LF/NUL from header-safe copies.
 */
export function buildMergeRowContext(row = {}, baseCtx = {}) {
  const ctx = { ...baseCtx };
  for (const [k, v] of Object.entries(row)) {
    const cleanKey = k.trim().toLowerCase().replace(/[^a-z0-9_]/g, "_");
    const val = String(v ?? "");
    ctx[cleanKey] = val;
    ctx[`safe_${cleanKey}`] = val.replace(/[\r\n\0]+/g, " ").trim();
  }
  return ctx;
}
