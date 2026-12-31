// Pipeline Scripting Engine (Web Worker sandbox by default, opt-in Full-Trust mode)
// + Portable `.frjob.json` blueprint serializer/validator.
// Strictly local scripts only — NEVER fetches scripts from remote URLs.
// Pure ES module (Worker constructor gracefully adapts between browser/Thunderbird and Node).

export const HOOK_EVENTS = Object.freeze([
  "beforeBuild",
  "buildHeaders",
  "buildBody",
  "afterBuild",
  "perRecipient",
  "beforeQueue",
]);

export const BUILTIN_EXAMPLE_SCRIPTS = Object.freeze([
  {
    id: "date-normalizer",
    name: "Date normalizer (UTC + RFC 5322)",
    event: "buildHeaders",
    mode: "sandbox",
    code: `// Receives (msg, ctx, utils). Return modified msg.
const d = msg.date ? new Date(msg.date) : new Date();
if (!Number.isNaN(d.getTime())) {
  msg.rawText = msg.rawText.replace(/^Date:.*$/mi, "Date: " + d.toUTCString().replace("GMT", "+0000"));
}
return msg;`,
  },
  {
    id: "per-tenant-footer",
    name: "Per-recipient domain footer",
    event: "perRecipient",
    mode: "sandbox",
    code: `const domain = (ctx.recipient_email || "").split("@")[1] || "partner";
msg.rawText = msg.rawText.replace(/\\r?\\n$/, "") + "\\r\\n\\r\\n-- Prepared for " + domain + "\\r\\n";
return msg;`,
  },
  {
    id: "strip-x-headers",
    name: "Strip all X-* headers",
    event: "afterBuild",
    mode: "sandbox",
    code: `const sep = msg.rawText.indexOf("\\r\\n\\r\\n");
if (sep > 0) {
  const hdrs = msg.rawText.slice(0, sep).split(/\\r\\n(?![ \\t])/).filter(l => !/^X-/i.test(l));
  msg.rawText = hdrs.join("\\r\\n") + msg.rawText.slice(sep);
}
return msg;`,
  },
]);

function buildWorkerBootstrapSource(userCode) {
  return `"use strict";
// Strip ambient dangerous/network globals inside sandboxed hook worker
for (const g of ["fetch", "XMLHttpRequest", "WebSocket", "EventSource", "importScripts", "indexedDB", "caches", "navigator", "messenger", "browser", "chrome"]) {
  try { Object.defineProperty(self, g, { value: undefined, writable: false, configurable: false }); } catch {}
}
const __fn = new Function("msg", "ctx", "utils", ${JSON.stringify(String(userCode || "return msg;"))});
self.onmessage = async (ev) => {
  try {
    const { msg, ctx } = ev.data || {};
    const utils = Object.freeze({
      nowIso: () => new Date().toISOString(),
      toUpper: s => String(s ?? "").toUpperCase(),
      toLower: s => String(s ?? "").toLowerCase(),
      stripCrlf: s => String(s ?? "").replace(/[\\r\\n\\0]+/g, " "),
    });
    const clone = JSON.parse(JSON.stringify(msg ?? {}));
    const res = await __fn(clone, Object.freeze(ctx ?? {}), utils);
    self.postMessage({ ok: true, result: res === undefined ? clone : res });
  } catch (e) {
    self.postMessage({ ok: false, error: e && e.message ? e.message : String(e) });
  }
};
`;
}

/**
 * Runs a user script in a strictly isolated Web Worker sandbox (zero DOM/messenger/storage/network access)
 * with hard `worker.terminate()` timeout.
 * Falls back cleanly to a `vm`-like locked WorkerFactory if provided (for headless Node testing).
 */
export async function runSandboxedHook(code, msg, ctx = {}, { timeoutMs = 2000, WorkerCtor = globalThis.Worker, blobFactory = null } = {}) {
  const src = buildWorkerBootstrapSource(code);
  if (typeof blobFactory === "function") {
    return blobFactory(src, msg, ctx, timeoutMs);
  }
  if (typeof WorkerCtor !== "function") {
    throw new Error("Web Worker sandbox unavailable in this runtime (supply a worker factory in headless tests).");
  }
  const blob = new Blob([src], { type: "text/javascript" });
  const url = URL.createObjectURL(blob);
  const worker = new WorkerCtor(url);
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      worker.terminate();
      URL.revokeObjectURL(url);
      reject(new Error(`Sandboxed hook timed out after ${timeoutMs} ms and was terminated.`));
    }, timeoutMs);
    worker.onmessage = (ev) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      worker.terminate();
      URL.revokeObjectURL(url);
      if (ev.data?.ok) resolve(ev.data.result);
      else reject(new Error(ev.data?.error || "Hook execution failed."));
    };
    worker.onerror = (ev) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      worker.terminate();
      URL.revokeObjectURL(url);
      reject(new Error(ev.message || "Hook worker error."));
    };
    worker.postMessage({ msg, ctx });
  });
}

/**
 * Opt-in Full-Trust mode: runs user script async in-page with optional `messenger` access.
 * Strictly local-only code — NEVER pass remote URLs.
 */
export async function runFullTrustHook(code, msg, ctx = {}, { messenger = null } = {}) {
  const fn = new Function("msg", "ctx", "messenger", `return (async () => {\n${String(code || "return msg;")}\n})();`);
  const res = await fn(msg, ctx, messenger);
  return res === undefined ? msg : res;
}

/**
 * Serialize a portable `.frjob.json` blueprint (strips secrets automatically!).
 */
export function serializeBlueprint(recipe = {}) {
  const clone = JSON.parse(JSON.stringify(recipe));
  // Strip sensitive keys defensively
  for (const k of ["password", "privateKey", "apiKey", "secretKey", "secretAccessKey", "accessToken", "clientSecret"]) {
    delete clone[k];
    if (clone.relay) delete clone.relay[k];
    if (clone.backend) delete clone.backend[k];
    if (clone.dkim) delete clone.dkim[k];
  }
  return JSON.stringify({
    format: "freeredirect-blueprint",
    version: 1,
    exportedAt: new Date().toISOString(),
    ...clone,
  }, null, 2);
}

export function validateBlueprint(jsonText) {
  const obj = typeof jsonText === "string" ? JSON.parse(jsonText) : jsonText;
  if (!obj || typeof obj !== "object" || obj.format !== "freeredirect-blueprint") {
    throw new Error("Not a valid .frjob.json blueprint (expected format: 'freeredirect-blueprint').");
  }
  return obj;
}
