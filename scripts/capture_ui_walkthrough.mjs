#!/usr/bin/env node
/**
 * Captures REAL live screenshots of FreeRedirect 5.0 "Sovereign" workbench being
 * used and clicked for the A1 flagship workflow:
 *   angela.white@example.org -> lexi.laurent@fake.domain (Dec 30 12:30 PM)
 *   -> madeline.marlowe@fake.domain edits body, Date, strips Resent-* & traces
 *   -> lexxxilow@onlyfriends.xxx
 *
 * Uses zero npm dependencies: Node 22 native http + WebSocket CDP -> /usr/bin/google-chrome.
 */
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import { spawn } from "node:child_process";

const ROOT = path.resolve(import.meta.dirname, "..");
const OUT_DIR = path.join(ROOT, "guides", "hyperframes-a1-guide", "assets", "screens");
fs.mkdirSync(OUT_DIR, { recursive: true });

const SAMPLE_EML = fs.readFileSync(path.join(ROOT, "workflows", "samples", "angela-to-lexi-dec30.eml"), "utf8");
const LOCALE_EN = JSON.parse(fs.readFileSync(path.join(ROOT, "_locales", "en-US", "messages.json"), "utf8"));

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".woff2": "font/woff2",
};

function buildMockScript() {
  return `<script>
(() => {
  const SAMPLE_RAW = ${JSON.stringify(SAMPLE_EML.replace(/\r?\n/g, "\r\n"))};
  const LOCALE = ${JSON.stringify(LOCALE_EN)};
  const mem = {
    relays: [{ id: "r-demo", name: "example.org Direct / Relay", host: "mail.example.org", port: 587, socketType: 2, username: "angela.white@example.org", password: "" }],
    dkimProfiles: [],
    presets: { "A1 Stealth No-DMARC": { scrubReceived: true, scrubClient: true, scrubCanaries: true, block: false } },
    templates: [],
    routingRules: [],
    scripts: [],
    agentConfig: null,
    prefs: { autocompleteMinChars: 1, autocompleteDropAt: true, autocompleteMaxRows: 10 },
    recipientGroups: {},
    saved: {},
    aliases: ["madeline.marlowe@fake.domain", "lexi.laurent@fake.domain"],
    closeonsuccess: true,
  };
  const msgObj = {
    id: 101,
    headerMessageId: "dec30-brunch-2026@example.org",
    author: "Angela White <angela.white@example.org>",
    recipients: ["Lexi Laurent <lexi.laurent@fake.domain>"],
    subject: "Secret Brunch Plans & VIP Pass",
    date: new Date("2026-12-30T12:30:00-05:00"),
    folder: { id: "inbox-lexi", name: "Inbox", path: "/fake.domain/Inbox" },
  };
  const mockApi = {
    i18n: {
      getMessage: (k) => LOCALE[k]?.message || k,
    },
    storage: {
      local: {
        get: async (defaults = {}) => {
          const out = { ...defaults };
          for (const k of Object.keys(defaults || {})) if (k in mem) out[k] = mem[k];
          if (!defaults || typeof defaults === "string" || Array.isArray(defaults)) return { ...mem };
          return out;
        },
        set: async (obj) => { Object.assign(mem, obj || {}); },
        remove: async () => {},
      },
    },
    runtime: {
      getURL: (p) => "/" + String(p || "").replace(new RegExp("^/+"), ""),
      sendMessage: async (m) => {
        if (m?.action === "requestData") return { msgs: [msgObj] };
        if (m?.action === "getQueue") return [];
        if (m?.action === "getCapabilities") return { experiment: true, nativeDns: true, tcpSocket: true, socks5Proxy: true, serverSocket: true, watchFolder: true, directMx: true };
        if (m?.action === "listAuditReceipts") return [];
        if (m?.action === "verifyAuditChain") return { ok: true, count: 0 };
        return { ok: true };
      },
      onMessage: { addListener: () => {} },
    },
    accounts: {
      list: async () => [{
        id: "acc-fake",
        name: "fake.domain",
        identities: [{ id: "id-madeline", name: "Madeline Marlowe", email: "madeline.marlowe@fake.domain" }],
        folders: [
          { id: "inbox-lexi", name: "Inbox", path: "/fake.domain/Inbox" },
          { id: "sent-mad", name: "Sent", path: "/fake.domain/Sent" },
        ],
      }],
    },
    messages: {
      getRaw: async () => SAMPLE_RAW,
      get: async () => msgObj,
      import: async () => msgObj,
      delete: async () => {},
    },
    contacts: { quickSearch: async () => [] },
    addressBooks: { openUI: () => {} },
    permissions: { request: async () => true, contains: async () => true },
    smr: {
      listSmtpServers: async () => [{ id: "smtp-fake", key: "smtp-fake", hostname: "mail.fake.domain", host: "mail.fake.domain", port: 587, description: "fake.domain SMTP" }],
      getCapabilities: async () => ({ experiment: true, nativeDns: true, tcpSocket: true, socks5Proxy: true, serverSocket: true, watchFolder: true, directMx: true }),
      getLoopbackCaptures: async () => [],
      resolveTxt: async () => [],
      resolveMx: async () => [],
      resolveSrv: async () => [],
    },
  };
  globalThis.messenger = mockApi;
  globalThis.browser = mockApi;
  globalThis.chrome = mockApi;
})();
</script>`;
}

function startStaticServer() {
  const htmlRaw = fs.readFileSync(path.join(ROOT, "smr_addresses.html"), "utf8");
  const patchedHtml = htmlRaw.replace("<head>", `<head>\n${buildMockScript()}`);
  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    if (reqUrl.pathname === "/__demo__/smr_addresses.html" || reqUrl.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(patchedHtml);
      return;
    }
    const cleanPath = reqUrl.pathname.replace(/^\/__demo__\//, "/");
    const fp = path.join(ROOT, path.normalize(cleanPath));
    if (!fp.startsWith(ROOT) || !fs.existsSync(fp) || fs.statSync(fp).isDirectory()) {
      res.writeHead(404);
      res.end("Not found");
      return;
    }
    const ext = path.extname(fp).toLowerCase();
    res.writeHead(200, { "Content-Type": MIME_TYPES[ext] || "application/octet-stream" });
    fs.createReadStream(fp).pipe(res);
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

class CdpClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.seq = 0;
    this.pending = new Map();
    this.ready = new Promise((res, rej) => {
      this.ws.addEventListener("open", res);
      this.ws.addEventListener("error", rej);
    });
    this.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
        else resolve(msg.result);
      }
    });
  }
  async send(method, params = {}) {
    await this.ready;
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expression) {
    const res = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (res.exceptionDetails) throw new Error(res.exceptionDetails.text || JSON.stringify(res.exceptionDetails));
    return res.result?.value;
  }
  async shot(filename) {
    const res = await this.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
    fs.writeFileSync(path.join(OUT_DIR, filename), Buffer.from(res.data, "base64"));
    console.log("Captured", filename);
  }
  async box(selector) {
    return this.eval(`(() => {
      const e = document.querySelector(${JSON.stringify(selector)});
      if (!e) return null;
      e.scrollIntoView({ block: "center", behavior: "instant" });
      const r = e.getBoundingClientRect();
      return { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height), cx: Math.round(r.x + r.width/2), cy: Math.round(r.y + r.height/2) };
    })()`);
  }
  close() {
    try { this.ws.close(); } catch {}
  }
}

async function waitForPort(url, retries = 40) {
  for (let i = 0; i < retries; i++) {
    try {
      const r = await fetch(url);
      if (r.ok) return r.json();
    } catch {}
    await new Promise(r => setTimeout(r, 150));
  }
  throw new Error("Chrome CDP endpoint never became ready.");
}

async function main() {
  const srv = await startStaticServer();
  const port = srv.address().port;
  const pageUrl = `http://127.0.0.1:${port}/__demo__/smr_addresses.html`;

  const cdpPort = 9222 + Math.floor(Math.random() * 500);
  const chrome = spawn("/usr/bin/google-chrome", [
    "--headless=new",
    "--no-sandbox",
    "--disable-gpu",
    "--disable-dev-shm-usage",
    "--window-size=1920,1080",
    `--remote-debugging-port=${cdpPort}`,
    "--user-data-dir=/tmp/fr_ui_cap_" + process.pid,
    "about:blank",
  ], { stdio: "ignore" });

  const coords = {};
  let cdp;
  try {
    const targets = await waitForPort(`http://127.0.0.1:${cdpPort}/json/list`);
    const page = targets.find(t => t.type === "page") || targets[0];
    cdp = new CdpClient(page.webSocketDebuggerUrl);
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    cdp.ws.addEventListener("message", (ev) => {
      const m = JSON.parse(String(ev.data));
      if (m.method === "Runtime.exceptionThrown") console.error("PAGE ERR:", m.params?.exceptionDetails?.url, m.params?.exceptionDetails?.lineNumber, m.params?.exceptionDetails?.exception?.description || m.params?.exceptionDetails?.text);
      if (m.method === "Runtime.consoleAPICalled" && m.params?.type === "error") console.error("CONSOLE ERR:", m.params.args?.map(a => a.value || a.description).join(" "));
    });
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1920, height: 1080, deviceScaleFactor: 1, mobile: false });
    await cdp.send("Page.navigate", { url: pageUrl });
    await new Promise(r => setTimeout(r, 1400));

    // 1. Loaded workbench
    await cdp.eval(`document.documentElement.dataset.theme = "light"; document.body.style.fontSize = "15px";`);
    coords.emailInput = await cdp.box("#email");
    await cdp.shot("01_loaded_workbench.png");

    // 2. Type recipient lexxxilow@onlyfriends.xxx + open Resent-* & UNCHECK #block
    await cdp.eval(`(() => {
      const em = document.querySelector("#email");
      em.value = "lexxxilow@onlyfriends.xxx";
      em.dispatchEvent(new Event("input", { bubbles: true }));
      em.dispatchEvent(new Event("change", { bubbles: true }));
      const det = document.querySelector("#block").closest("details");
      det.open = true;
      const blk = document.querySelector("#block");
      blk.checked = false;
      blk.dispatchEvent(new Event("change", { bubbles: true }));
      blk.style.outline = "3px solid #e04f7f";
      blk.style.outlineOffset = "3px";
    })()`);
    await new Promise(r => setTimeout(r, 350));
    coords.blockCheckbox = await cdp.box("#block");
    await cdp.shot("02_recipient_lexxxi.png");

    // 3. Visible headers: copy selected, set To -> lexxxilow@onlyfriends.xxx & Date -> Thu, 31 Dec 2026 14:00:00 -0500
    await cdp.eval(`(() => {
      document.querySelector("#block").style.outline = "";
      const hc = document.querySelector("#headersCard");
      hc.open = true;
      document.querySelector("#fillEdit").click();
      const setMode = (key, mode, val) => {
        const ms = document.querySelector("#" + key + "Mode");
        const mv = document.querySelector("#" + key + "Value");
        if (ms) { ms.value = mode; ms.dispatchEvent(new Event("change", { bubbles: true })); }
        if (mv && val !== undefined) { mv.value = val; mv.dispatchEvent(new Event("input", { bubbles: true })); mv.dispatchEvent(new Event("change", { bubbles: true })); mv.style.outline = "2px solid #5b4de0"; }
      };
      setMode("to", "Replace", "lexxxilow@onlyfriends.xxx");
      setMode("date", "Replace", "Thu, 31 Dec 2026 14:00:00 -0500");
      const mfe = document.querySelector("#matchFromEnv");
      if (mfe) { mfe.checked = true; mfe.dispatchEvent(new Event("change", { bubbles: true })); }
    })()`);
    await new Promise(r => setTimeout(r, 400));
    coords.dateValue = await cdp.box("#dateValue");
    coords.toValue = await cdp.box("#toValue");
    await cdp.shot("03_headers_date_to.png");

    // 4. Body editor: click #startEdit and enter Madeline's updated text
    await cdp.eval(`(() => {
      document.querySelector("#headersCard").open = false;
      document.querySelector("#startEdit").click();
      const te = document.querySelector("#textEdit");
      te.value = "Hey Lexxxi!\\n\\nMeet me at the penthouse lounge today at 4:00 PM — VIP pass is waiting under your name.\\n\\nxo,\\nAngela";
      te.dispatchEvent(new Event("input", { bubbles: true }));
      te.dispatchEvent(new Event("change", { bubbles: true }));
      te.style.outline = "3px solid #0e9f76";
    })()`);
    await new Promise(r => setTimeout(r, 350));
    coords.bodyEditor = await cdp.box("#textEdit");
    await cdp.shot("04_body_editor.png");

    // 5. Tab 3: Crypto, DNS & Scrub — enable scrub checkboxes + regen Message-ID example.org
    await cdp.eval(`(() => {
      document.querySelector("#textEdit").style.outline = "";
      document.querySelector("#tab-crypto").click();
      for (const id of ["scrubReceived", "scrubClient", "scrubPixels", "scrubUtm", "scrubUnwrap", "scrubCanaries", "scrubMid"]) {
        const cb = document.querySelector("#" + id);
        if (cb) { cb.checked = true; cb.dispatchEvent(new Event("change", { bubbles: true })); cb.style.outline = "2px solid #e04f7f"; }
      }
      const dom = document.querySelector("#scrubMidDomain");
      if (dom) { dom.value = "example.org"; dom.dispatchEvent(new Event("input", { bubbles: true })); dom.style.outline = "2px solid #0e9f76"; }
    })()`);
    await new Promise(r => setTimeout(r, 400));
    coords.scrubReceived = await cdp.box("#scrubReceived");
    coords.scrubMidDomain = await cdp.box("#scrubMidDomain");
    await cdp.shot("05_tab3_scrub.png");

    // 6. Click Compare / Wire Diff (#pfPreviewBtn) — switch back to compose & show real diff!
    await cdp.eval(`(() => {
      document.querySelector("#tab-compose").click();
      document.querySelector("#pfPreviewBtn").click();
    })()`);
    await new Promise(r => setTimeout(r, 800));
    await cdp.eval(`document.querySelector("#comparison")?.scrollIntoView({ block: "start", behavior: "instant" });`);
    await new Promise(r => setTimeout(r, 300));
    coords.comparison = await cdp.box("#comparison");
    await cdp.shot("06_wire_diff.png");

    // 7. Outgoing clean wire bytes + green Pre-Flight Strip
    await cdp.eval(`(() => { const v = document.querySelector("#view"); if (v) { v.value = "Outgoing"; v.dispatchEvent(new Event("change", { bubbles: true })); } })()`);
    await new Promise(r => setTimeout(r, 350));
    coords.preflightStrip = await cdp.box("#preflightStrip");
    coords.sendBtn = await cdp.box("#send");
    await cdp.shot("07_send_ready.png");

    // Verify no leaked __MSG_ placeholders in visible body text
    const leakedMsg = await cdp.eval(`(document.body.innerText.match(/__MSG_[a-zA-Z0-9_]+__/g) || []).slice(0, 5)`);
    console.log("Leaked __MSG_ tokens:", leakedMsg);
    const pfText = await cdp.eval(`document.querySelector("#preflightStrip")?.innerText?.replace(/\\s+/g, " ")`);
    console.log("Pre-Flight Strip:", pfText);

    fs.writeFileSync(path.join(OUT_DIR, "coords.json"), JSON.stringify(coords, null, 2));
    console.log("Saved coords.json with", Object.keys(coords).length, "boxes.");
  } finally {
    if (cdp) cdp.close();
    chrome.kill("SIGTERM");
    srv.close();
    try { fs.rmSync("/tmp/fr_ui_cap_" + process.pid, { recursive: true, force: true }); } catch {}
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
