// FreeRedirect 5.0 "Sovereign" — Main 4-Tab Workbench Orchestrator
// Pure ESM importing lib/* and ui/*; guarantees preview === wire byte-for-byte.

import {
  normalizeCRLF, splitHeaderBody, parseHeadersList, formatRfc5322Date,
  parseMailboxList, encodeRfc2047, parseMimeTree, flattenMimeTree,
  buildMultipartMessage, foldBinaryPartsForEditor, unfoldBinaryPartsFromEditor,
  buildThreadHeaders, buildListHeaders, parseMbox, generateMessageId,
  scrubMessage, parseFindReplaceRules, applyMessageTransforms,
} from "./lib/mime_tools.js";
import { shouldStripHeaderLine } from "./lib/strip_rules.js";
import { compileMarkdownEmail } from "./lib/markdown.js";
import { buildIcsInvite } from "./lib/calendar.js";
import { scrubCanaries } from "./lib/canary_scrub.js";
import { scrubMessageAttachments } from "./lib/exif_strip.js";
import { signMessageBytesDetailed, latin1ToBytes, bytesToLatin1 } from "./lib/dkim.js";
import { signDkim2MessageBytes } from "./lib/dkim2.js";
import { sealMessageBytes } from "./lib/arc.js";
import { signPgpMime, encryptPgpMime } from "./lib/pgp.js";
import { signSmimeDetached } from "./lib/smime.js";
import { lintMessage } from "./lib/lint.js";
import { buildMergeRowContext, splitAndDedupeRecipients } from "./lib/merge.js";
import { matchRoutingRule } from "./lib/routing.js";
import { stripSesVolatileDkimHeaders } from "./lib/http_transport.js";
import { buildMicrosoftHeaders } from "./lib/printer_fax.js";
import { runSandboxedHook, runFullTrustHook } from "./lib/hooks.js";
import { exportToolSchemas, executeAgentTool, runAgentLoop } from "./lib/agent.js";
import { computeDraftKey } from "./lib/storage_idb.js";
import { initTabsAndPreflight, updatePreflightStrip } from "./ui/preflight.js";
import { initCommandPalette } from "./ui/palette.js";
import { wireComposeTab } from "./ui/tab_compose.js";
import { wireTransportTab } from "./ui/tab_transport.js";
import { wireCryptoTab } from "./ui/tab_crypto.js";
import { wireAutomationTab } from "./ui/tab_automation.js";
import { wireDnsStudioTab } from "./ui/tab_dns_studio.js";

const el = (id) => document.getElementById(id);
const encLatin1 = (s) => latin1ToBytes(String(s || ""));
const decLatin1 = (b) => bytesToLatin1(b instanceof Uint8Array ? b : new Uint8Array(b));

function bytesToB64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < arr.length; i += 24576) bin += String.fromCharCode(...arr.subarray(i, i + 24576));
  return btoa(bin);
}

const state = {
  msgs: [],
  identities: [],
  smtpServers: [],
  folders: [],
  savedRelays: [],
  savedDkimProfiles: [],
  presets: {},
  saved: {},
  aliases: [],
  routingRules: [],
  scripts: [],
  agentConfig: null,
  prefs: {},
  mergeHeaders: [],
  mergeRows: [],
  mergeIndex: 0,
  drafts: new Map(),      // msg.id -> draft object
  origRawCache: new Map(), // msg.id -> { text, bytes }
  importedRaw: new Map(),  // synthetic negative msg.id -> raw text
  nextSynthId: -1,
  buildTimer: null,
  lastBuild: null,
  waitCancel: null,
  waitResolve: null,
};

const api = {
  refreshSurgicalParts: () => {},
  renderSmtpSelector: () => {},
  renderDkimProfiles: () => {},
  selectTab: () => {},
};

// ---------------- Utility Helpers ----------------

function setStatus(msg, isError = false) {
  const out = el("sendDiagnostics");
  if (out) out.textContent = msg || "";
  if (isError) el("problem").textContent = msg || "";
  else if (!msg) el("problem").textContent = "";
}

function guard(fn) {
  return async (...args) => {
    try {
      el("problem").textContent = "";
      return await fn(...args);
    } catch (e) {
      const text = e?.message || String(e);
      el("problem").textContent = text;
      setStatus(text, true);
      return undefined;
    }
  };
}

function download(filename, blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

function selected() {
  const id = Number(el("pick").value);
  return state.msgs.find(m => m.id === id) || state.msgs[0] || null;
}

function getCurrentIdentity() {
  const id = el("accountsel").value;
  return state.identities.find(i => i.id === id) || state.identities[0] || null;
}

function getCurrentIdentityEmail() {
  const ident = getCurrentIdentity();
  return ident?.email || "";
}

function makeSyntheticMessage(subject = "New message", rawText = "") {
  const id = state.nextSynthId--;
  const now = new Date();
  const mid = generateMessageId((getCurrentIdentityEmail().split("@")[1]) || "localhost").replace(/[<>]/g, "");
  const m = {
    id,
    subject,
    author: getCurrentIdentityEmail() || "operator@localhost",
    date: now,
    headerMessageId: mid,
    synthetic: true,
    status: "new",
  };
  if (rawText) state.importedRaw.set(id, normalizeCRLF(rawText));
  return m;
}

async function loadOriginalRaw(msgId) {
  if (state.origRawCache.has(msgId)) return state.origRawCache.get(msgId);
  let text = "";
  if (msgId < 0) {
    text = state.importedRaw.get(msgId) ||
      `From: ${getCurrentIdentityEmail() || "operator@localhost"}\r\n` +
      `Subject: ${(state.msgs.find(m => m.id === msgId)?.subject) || "New message"}\r\n` +
      `Date: ${formatRfc5322Date(new Date())}\r\n` +
      `Message-ID: ${generateMessageId("localhost")}\r\n` +
      `MIME-Version: 1.0\r\nContent-Type: text/plain; charset="UTF-8"\r\n\r\n`;
  } else {
    const raw = await messenger.messages.getRaw(msgId, { data_format: "BinaryString" });
    text = normalizeCRLF(raw || "");
  }
  const obj = { text, bytes: encLatin1(text) };
  state.origRawCache.set(msgId, obj);
  return obj;
}

function renderMessagesTable() {
  const pick = el("pick");
  const keepId = Number(pick.value);
  pick.replaceChildren();
  const tbody = el("mails").querySelector("tbody");
  tbody.replaceChildren();
  for (const m of state.msgs) {
    const label = `${m.subject || "(no subject)"} — ${m.author || ""}`;
    pick.add(new Option(label, String(m.id)));
    const tr = document.createElement("tr");
    tr.dataset.id = String(m.id);
    const tdChk = document.createElement("td");
    const chk = document.createElement("input");
    chk.type = "checkbox";
    chk.checked = m._checked !== false;
    chk.onchange = () => { m._checked = chk.checked; invalidate(); };
    tdChk.append(chk);

    const tdSub = document.createElement("td");
    tdSub.textContent = m.subject || "(no subject)";
    tdSub.style.cursor = "pointer";
    tdSub.onclick = () => { pick.value = String(m.id); displayDraft(); invalidate(); };

    const tdSt = document.createElement("td");
    tdSt.textContent = m.synthetic ? (state.importedRaw.has(m.id) ? "imported" : "new") : (m.status || "ready");

    const tdFrom = document.createElement("td");
    tdFrom.textContent = m.author || "";

    const tdDate = document.createElement("td");
    tdDate.textContent = m.date ? new Date(m.date).toLocaleString() : "";

    tr.append(tdChk, tdSub, tdSt, tdFrom, tdDate);
    tbody.append(tr);
  }
  if (state.msgs.some(m => m.id === keepId)) pick.value = String(keepId);
  else if (state.msgs.length) pick.value = String(state.msgs[0].id);
}

function checkedMessages() {
  const list = state.msgs.filter(m => m._checked !== false);
  return list.length ? list : (selected() ? [selected()] : []);
}

// ---------------- Recipient Rows & Autocomplete ----------------

function getRecipientEntries() {
  const rows = [...el("addressList").querySelectorAll(".address")];
  const out = [];
  for (const row of rows) {
    const type = row.querySelector("select").value;
    const raw = row.querySelector("input").value.trim();
    if (!raw) continue;
    const parsed = parseMailboxList(raw);
    if (parsed.length) {
      for (const item of parsed) out.push({ type, value: item });
    } else {
      out.push({ type, value: raw });
    }
  }
  const dedupe = el("unique").checked;
  if (!dedupe) return out;
  const byType = { TO: [], CC: [], BCC: [] };
  for (const e of out) (byType[e.type] ||= []).push(e.value);
  const final = [];
  for (const type of ["TO", "CC", "BCC"]) {
    const unique = splitAndDedupeRecipients(byType[type].map(v => ({ to: type, email: v })), true);
    for (const v of unique) final.push({ type: v.to, value: v.email });
  }
  return final;
}

function getAllRecipientAddresses() {
  return getRecipientEntries().map(e => {
    const m = e.value.match(/<([^>]+)>/);
    return (m ? m[1] : e.value).trim();
  }).filter(Boolean);
}

function isLikelyEmail(addr) {
  const m = String(addr || "").match(/<([^>]+)>/);
  const bare = (m ? m[1] : String(addr || "")).trim();
  return /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(bare);
}

function validateRecipientsAndFooter() {
  const entries = getRecipientEntries();
  const expert = el("expertMode").checked;
  const invalid = entries.filter(e => !isLikelyEmail(e.value));
  const okBtn = el("addressOK");
  const mode = el("transportMode").value;
  const isHttpDirect = (["phaxio", "telnyx-fax", "email-fax"].includes(mode) && !!el("httpFaxNumber").value.trim())
    || ["ipp", "jetdirect", "lpr"].includes(mode);

  if (invalid.length > 0 && !expert) {
    el("problem").textContent = `Recipient looks non-standard: ${invalid.map(x => x.value).join(", ")} (enable Expert Mode to let server decide).`;
    el("problem").className = "err";
  } else if (invalid.length > 0 && expert) {
    el("problem").textContent = `Warning (Expert override): unverified recipient(s) ${invalid.map(x => x.value).join(", ")} — server decides.`;
    el("problem").className = "warn";
  } else if (el("problem").className === "warn" || el("problem").textContent.startsWith("Recipient looks non-standard")) {
    el("problem").textContent = "";
    el("problem").className = "err";
  }

  okBtn.disabled = !(entries.length > 0 || isHttpDirect || (expert && checkedMessages().length > 0));
  if (entries.length > 0 && invalid.length > 0 && !expert) {
    okBtn.disabled = false; // warn, do not hard-block when user wants to inspect or fix; Expert removes warning style
  }
}

function ensureTrailingEmptyAddressRow() {
  const list = el("addressList");
  const rows = [...list.querySelectorAll(".address")];
  const last = rows[rows.length - 1];
  if (last && last.querySelector("input").value.trim()) {
    addAddressRow("TO", "");
  }
}

function addAddressRow(type = "TO", value = "") {
  const list = el("addressList");
  const div = document.createElement("div");
  div.className = "address";
  const sel = document.createElement("select");
  sel.setAttribute("aria-label", "Recipient type");
  for (const [val, lbl] of [["TO", "TO:"], ["CC", "Cc:"], ["BCC", "Bcc:"]]) {
    sel.add(new Option(lbl, val));
  }
  sel.value = type;
  const inp = document.createElement("input");
  inp.type = "text";
  inp.value = value;
  inp.autocomplete = "off";
  inp.placeholder = 'name@example.org or "Doe, Jane" <jane@example.org>';
  wireAddressRowInput(sel, inp);
  div.append(sel, inp);
  list.append(div);
  return div;
}

function setFirstRecipient(value) {
  const first = el("addressList").querySelector(".address input");
  if (first) first.value = value;
  else addAddressRow("TO", value);
  ensureTrailingEmptyAddressRow();
  invalidate();
}

let acTargetInput = null;
async function runAutocomplete(input) {
  const q = input.value.trim();
  const minChars = Number(state.prefs.autocompleteMinChars ?? 2);
  const dropAt = !!state.prefs.autocompleteDropAt;
  const maxRows = Number(state.prefs.autocompleteMaxRows ?? 12);
  const results = el("results");
  if (!messenger.contacts?.quickSearch || q.length < minChars) {
    results.style.display = "none";
    return;
  }
  const needle = dropAt ? q.replace(/@.*$/, "") : q;
  if (!needle) { results.style.display = "none"; return; }
  const contacts = await messenger.contacts.quickSearch(needle).catch(() => []);
  const items = [];
  for (const c of contacts) {
    const email = c.properties?.PrimaryEmail || "";
    const disp = c.properties?.DisplayName || "";
    if (!email) continue;
    items.push(disp ? `${disp} <${email}>` : email);
    if (items.length >= maxRows) break;
  }
  results.replaceChildren();
  if (!items.length) { results.style.display = "none"; return; }
  for (const it of items) results.add(new Option(it, it));
  acTargetInput = input;
  results.style.display = "block";
}

function wireAddressRowInput(sel, inp) {
  sel.onchange = () => invalidate();
  inp.oninput = () => {
    ensureTrailingEmptyAddressRow();
    runAutocomplete(inp);
    validateRecipientsAndFooter();
    invalidate();
  };
  inp.onkeydown = (e) => {
    const results = el("results");
    if (e.key === "ArrowDown" && results.style.display === "block") {
      e.preventDefault();
      results.focus();
      results.selectedIndex = 0;
    }
  };
}

// ---------------- Draft Display & Render ----------------

function displayDraft() {
  const m = selected();
  const d = m ? state.drafts.get(m.id) : null;
  el("draftArea").hidden = !d || d.mode !== "body";
  el("surgicalArea").hidden = !d || d.mode !== "surgical";
  el("rawDraftArea").hidden = !d || d.mode !== "raw";
  if (!d) return;
  if (d.mode === "body") {
    el("format").value = d.format || "plain";
    el("textEdit").value = d.content || "";
    renderDraft();
    const fl = el("fileList");
    fl.replaceChildren();
    const allFiles = [
      ...(d.inlineImages || []).map((x, idx) => ({ x, idx, kind: "inline" })),
      ...(d.attachments || []).map((x, idx) => ({ x, idx, kind: "att" })),
    ];
    for (const { x, idx, kind } of allFiles) {
      const chip = document.createElement("span");
      chip.className = "pf-pill";
      chip.style.marginInlineEnd = "4px";
      chip.textContent = `${kind === "inline" ? "cid: " : "att: "}${x.name} (${x.size}B) `;
      const rm = document.createElement("button");
      rm.type = "button";
      rm.textContent = "×";
      rm.onclick = () => {
        if (kind === "inline") d.inlineImages.splice(idx, 1);
        else d.attachments.splice(idx, 1);
        displayDraft();
        invalidate();
      };
      chip.append(rm);
      fl.append(chip);
    }
  } else if (d.mode === "surgical") {
    api.refreshSurgicalParts();
  } else if (d.mode === "raw") {
    el("rawPrependResent").checked = !!d.rawPrependResent;
    el("rawPassthrough").checked = !!d.rawPassthrough;
    el("rawStats").textContent = `${(d.rawContent || "").length} bytes`;
  }
}

function renderDraft() {
  const d = state.drafts.get(selected()?.id);
  const box = el("rendered");
  if (!d || d.mode !== "body") { box.replaceChildren(); return; }
  if (d.format === "markdown") {
    const compiled = compileMarkdownEmail(d.content || "", el("mdTheme").value || "clean");
    const pre = document.createElement("pre");
    pre.className = "mono";
    pre.textContent = `HTML preview compiled (${compiled.html.length} chars, theme=${el("mdTheme").value})`;
    box.replaceChildren(pre);
  } else {
    box.replaceChildren();
  }
}

function setRawDraftForMessage(msgId, rawText) {
  state.drafts.set(msgId, {
    mode: "raw",
    rawContent: normalizeCRLF(rawText),
    rawPrependResent: false,
    rawPassthrough: true,
    tokenMap: {},
    uid: crypto.randomUUID(),
  });
  displayDraft();
  invalidate();
}

// ---------------- Selectors (SMTP, Identities, Folders) ----------------

function renderSmtpSelector(keepVal = "") {
  const sel = el("smtpServerSel");
  const keep = keepVal || sel.value;
  sel.replaceChildren();
  sel.add(new Option("(Identity default SMTP)", ""));
  for (const s of state.smtpServers) {
    const host = s.hostname || s.host || "";
    sel.add(new Option(`TB: ${s.description || host} (${host}:${s.port})`, "tb:" + s.key));
  }
  for (const r of state.savedRelays) {
    sel.add(new Option(`Relay: ${r.name} (${r.host}:${r.port})`, "relay:" + r.id));
  }
  sel.add(new Option("Ad-hoc / Custom Direct SMTP…", "adhoc"));
  if ([...sel.options].some(o => o.value === keep)) sel.value = keep;
  el("adHocBox").hidden = !(sel.value === "adhoc" || sel.value.startsWith("relay:"));
}

function loadRelayFieldsFromSelection() {
  const val = el("smtpServerSel").value;
  el("adHocBox").hidden = !(val === "adhoc" || val.startsWith("relay:"));
  if (!val.startsWith("relay:")) return;
  const r = state.savedRelays.find(x => x.id === val.slice(6));
  if (!r) return;
  el("relayName").value = r.name || "";
  el("relayHost").value = r.host || "";
  el("relayPort").value = r.port || 587;
  el("relaySecurity").value = String(r.socketType ?? 2);
  el("relayProtocol").value = r.protocol || "ESMTP";
  el("relayAuthMethod").value = r.authMethod || "AUTO";
  el("relayUser").value = r.username || "";
  el("relayPass").value = r.password || "";
  el("ehloHost").value = r.ehloHost || "localhost";
  el("proxyHost").value = r.proxy?.host || "";
  el("proxyPort").value = r.proxy?.port || "";
}

function buildActiveRelayConfig() {
  const mode = el("transportMode").value;
  if (mode === "direct-mx") return { type: "direct-mx", ehloHost: el("ehloHost").value.trim() || "localhost" };
  if (mode !== "smtp") {
    return {
      type: mode,
      endpoint: el("httpEndpoint").value.trim(),
      sessionUrl: el("httpEndpoint").value.trim(),
      url: el("httpEndpoint").value.trim(),
      apiKey: el("httpApiKey").value.trim(),
      accessToken: el("httpApiKey").value.trim(),
      accessKeyId: el("httpApiKey").value.trim(),
      secretKey: el("httpSecretKey").value.trim(),
      secretAccessKey: el("httpSecretKey").value.trim(),
      clientSecret: el("httpSecretKey").value.trim(),
      domain: el("httpDomainRegion").value.trim(),
      region: el("httpDomainRegion").value.trim() || "us-east-1",
      tenantId: el("httpDomainRegion").value.trim(),
      user: el("httpUserOrClient").value.trim(),
      clientId: el("httpUserOrClient").value.trim(),
      connectionString: el("httpUserOrClient").value.trim(),
      faxNumber: el("httpFaxNumber").value.trim(),
      disableTracking: el("mgDisableTrack").checked,
      disableDkim: el("mgDisableDkim").checked,
      sesDkimGuard: el("sesDkimGuard").checked,
    };
  }
  const selVal = el("smtpServerSel").value;
  if (selVal === "adhoc" || selVal.startsWith("relay:")) {
    return {
      type: "direct-smtp",
      host: el("relayHost").value.trim(),
      port: Number(el("relayPort").value) || 587,
      socketType: Number(el("relaySecurity").value),
      protocol: el("relayProtocol").value,
      authMethod: el("relayAuthMethod").value,
      username: el("relayUser").value.trim(),
      password: el("relayPass").value,
      ehloHost: el("ehloHost").value.trim() || "localhost",
      proxy: el("proxyHost").value.trim()
        ? { type: "socks", host: el("proxyHost").value.trim(), port: Number(el("proxyPort").value) || 9050 }
        : null,
      requireTls: el("useRequireTls").checked,
      useChunking: el("useChunking").checked,
      useDsn: el("useDsn").checked,
      keepBccWire: el("keepBccWire").checked,
    };
  }
  if (selVal.startsWith("tb:")) {
    return { type: "tb-smtp", smtpServerKey: selVal.slice(3) };
  }
  return { type: "identity-default" };
}

// ---------------- Unified In-Memory Message Builder (preview === wire) ----------------

function parseRawHeaderDirectives(text) {
  const ops = [];
  const rawLines = String(text || "").replace(/\r\n|\r|\n/g, "\n").split("\n");
  for (const line of rawLines) {
    if (!line.trim()) continue;
    if (/^[ \t]/.test(line) && ops.length && ops[ops.length - 1].kind !== "remove") {
      ops[ops.length - 1].line += `\r\n${line}`;
      continue;
    }
    if (line.startsWith("-") && !line.includes(":")) {
      ops.push({ kind: "remove", name: line.slice(1).trim().toLowerCase() });
      continue;
    }
    const isAdd = line.startsWith("+");
    const clean = isAdd ? line.slice(1) : line;
    const colon = clean.indexOf(":");
    if (colon <= 0) continue;
    const name = clean.slice(0, colon).trim();
    const val = clean.slice(colon + 1).trim();
    ops.push({ kind: isAdd ? "append" : "replace", name: name.toLowerCase(), headerName: name, line: `${name}: ${val}` });
  }
  return ops;
}

function getActiveDkimConfigs() {
  if (!el("dkimEnable").checked) return [];
  const key = el("dkimKey").value.trim();
  const domain = el("dkimDomain").value.trim().toLowerCase();
  const selector = el("dkimSelector").value.trim();
  if (!key || !domain || !selector) return [];
  let headers = el("dkimHeaders").value.trim();
  if (el("transportMode").value === "ses" && el("sesDkimGuard").checked) {
    const list = headers.split(/[:\s,]+/).filter(Boolean);
    headers = stripSesVolatileDkimHeaders(list).headers;
  }
  return [{
    enabled: true,
    algorithm: el("dkimAlgo").value,
    domain,
    selector,
    canon: el("dkimCanon").value,
    headers,
    privateKey: key,
    expertAllowNoFrom: el("expertMode").checked,
  }];
}

function applyHeaderEditsToLines(lines, recipientEntries, ident, ctx) {
  let out = [...lines];
  const removeByName = (nameLower) => {
    out = out.filter(l => {
      const c = l.indexOf(":");
      return c <= 0 || l.slice(0, c).trim().toLowerCase() !== nameLower;
    });
  };
  const setHeader = (name, val) => {
    removeByName(name.toLowerCase());
    if (val !== undefined && val !== null && val !== "") {
      out.push(`${name}: ${encodeRfc2047(String(val))}`);
    }
  };

  // Visible header overrides
  const ovMap = { from: "From", to: "To", cc: "Cc", subject: "Subject", date: "Date" };
  for (const [k, hdrName] of Object.entries(ovMap)) {
    const mode = el(k + "Mode")?.value || "Keep";
    const val = el(k + "Value")?.value?.trim() || "";
    if (mode === "Remove") removeByName(k);
    else if (mode === "Replace") setHeader(hdrName, val);
  }

  // Rewrite From to identity
  if (el("changefrom").checked && ident?.email) {
    const fmt = ident.name ? `${ident.name} <${ident.email}>` : ident.email;
    setHeader("From", fmt);
  }

  // Individual Set To override
  if (el("sendIndividual").checked && el("individualSetTo").checked && ctx.recipientAddr) {
    setHeader("To", ctx.recipientAddr);
  }

  // Reply-To override / drop
  if (el("dropReply").checked) removeByName("reply-to");
  else if (el("reply").value.trim()) setHeader("Reply-To", el("reply").value.trim());

  // Thread stitching
  if (el("inReplyTo").value.trim()) setHeader("In-Reply-To", el("inReplyTo").value.trim());
  if (el("references").value.trim()) setHeader("References", el("references").value.trim());

  // RFC 8058 List headers
  for (const h of buildListHeaders({
    listUnsubscribe: el("listUnsub").value.trim(),
    listUnsubscribePost: el("listUnsubPost").checked,
    listId: el("listId").value.trim(),
  })) {
    const c = h.indexOf(":");
    setHeader(h.slice(0, c), h.slice(c + 1).trim());
  }

  // Microsoft headers
  for (const h of buildMicrosoftHeaders({
    importance: el("msImportance").value,
    sensitivity: el("msSensitivity").value,
    readReceiptTo: el("msReadReceipt").value.trim(),
    threadTopic: el("msThreadTopic").value.trim(),
  })) {
    const c = h.indexOf(":");
    setHeader(h.slice(0, c), h.slice(c + 1).trim());
  }

  // Raw header directives (supports folded lines, +append, -remove)
  for (const op of parseRawHeaderDirectives(el("rawHeaders").value)) {
    if (op.kind === "remove") removeByName(op.name);
    else if (op.kind === "replace") { removeByName(op.name); out.push(op.line); }
    else out.push(op.line);
  }

  // Resent-* block
  if (el("block").checked) {
    const resent = [];
    const rFrom = el("alias").value.trim() || (ident?.name ? `${ident.name} <${ident.email}>` : ident?.email || "");
    if (rFrom) resent.push(`Resent-From: ${encodeRfc2047(rFrom)}`);
    if (el("agent").value.trim()) resent.push(`Resent-Sender: ${encodeRfc2047(el("agent").value.trim())}`);
    const rDate = el("resentDate").value.trim() || formatRfc5322Date(new Date());
    resent.push(`Resent-Date: ${rDate}`);

    const toList = recipientEntries.filter(e => e.type === "TO").map(e => e.value);
    const ccList = recipientEntries.filter(e => e.type === "CC").map(e => e.value);
    const bccList = recipientEntries.filter(e => e.type === "BCC").map(e => e.value);
    if (toList.length) resent.push(`Resent-To: ${toList.join(", ")}`);
    if (ccList.length) resent.push(`Resent-Cc: ${ccList.join(", ")}`);
    if (!toList.length && !ccList.length) {
      const um = el("undisclosedMode").value;
      if (um === "inject") resent.push("Resent-To: undisclosed-recipients:;");
      else if (um === "custom" && el("undisclosedCustom").value.trim()) {
        resent.push(`Resent-To: ${el("undisclosedCustom").value.trim()}`);
      }
    }
    if (el("emitResentBcc").checked && bccList.length) {
      resent.push(`Resent-Bcc: ${bccList.join(", ")}`);
    }
    if (el("mid").checked) {
      const rMid = el("resentMid").value.trim() || generateMessageId((ident?.email?.split("@")[1]) || "localhost");
      resent.push(`Resent-Message-ID: ${rMid}`);
    }
    out = [...resent, ...out];
  }

  return out;
}

async function buildFinalMessageBytes(msg, recipientAddr = "", mergeRow = null) {
  const ident = getCurrentIdentity();
  const d = state.drafts.get(msg.id);
  const recipientEntries = getRecipientEntries();
  const mergeCtx = mergeRow ? buildMergeRowContext(mergeRow, { recipient_email: recipientAddr, from: ident?.email || "" }) : { recipient_email: recipientAddr, from: ident?.email || "" };
  const warnings = [];

  // 1. Source bytes
  let rawStr = "";
  let skipScrubAndHeaders = false;
  if (d?.mode === "raw") {
    rawStr = el("expandBinaryTokens").checked
      ? (d.rawContent || "")
      : unfoldBinaryPartsFromEditor(d.rawContent || "", d.tokenMap || {});
    if (!d.rawPassthrough) rawStr = normalizeCRLF(rawStr);
    skipScrubAndHeaders = !d.rawPrependResent;
  } else if (d?.mode === "surgical") {
    rawStr = normalizeCRLF(d.rawContent || "");
  } else if (d?.mode === "body") {
    let plainText = "";
    let htmlText = "";
    if (d.format === "markdown") {
      const compiled = compileMarkdownEmail(d.content || "", el("mdTheme").value || "clean");
      plainText = d.content || "";
      htmlText = compiled.html;
    } else if (d.format === "html") {
      htmlText = d.content || "";
      plainText = htmlText.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
    } else {
      plainText = d.content || "";
    }
    let calendarIcs = "";
    if (el("icsSummary").value.trim()) {
      calendarIcs = buildIcsInvite({
        summary: el("icsSummary").value.trim(),
        location: el("icsLocation").value.trim(),
        start: el("icsStart").value ? new Date(el("icsStart").value) : new Date(),
        end: el("icsEnd").value ? new Date(el("icsEnd").value) : new Date(Date.now() + 3600000),
        organizer: ident?.email || "operator@localhost",
      });
    }
    const built = buildMultipartMessage({
      plainText,
      htmlText,
      ampHtml: el("ampHtml").value.trim(),
      calendarIcs,
      inlineImages: d.inlineImages || [],
      attachments: d.attachments || [],
      structure: el("mimeStructure").value,
      cte: el("bodyCte").value,
      charset: el("bodyCharset").value.trim() || "UTF-8",
      boundaryPrefix: el("boundaryPrefix").value.trim() || "fr",
    });
    const baseOrig = await loadOriginalRaw(msg.id);
    const { header } = splitHeaderBody(baseOrig.text);
    const keepHdrs = header.split(/\r\n(?![ \t])/).filter(l => l && !/^(?:content-type|content-transfer-encoding|mime-version):/i.test(l));
    rawStr = `${keepHdrs.join("\r\n")}\r\n${built.bodyHeader}\r\n${built.bodyData}`;
  } else {
    rawStr = (await loadOriginalRaw(msg.id)).text;
  }

  // 2. Scrub headers/body & apply header edits
  const stripOpts = {
    useStripRules: true,
    stripTbInternal: el("scrubTbInternal").checked,
    stripMbox: el("scrubMbox").checked,
    keepTransport: el("keepTransport").checked,
    stripReceived: el("scrubReceived").checked,
    stripClient: el("scrubClient").checked,
    stripPixels: el("scrubPixels").checked,
    stripUtm: el("scrubUtm").checked,
    regenMessageId: el("scrubMid").checked,
    messageIdDomain: el("scrubMidDomain").value.trim(),
    emitResentBcc: el("emitResentBcc").checked,
  };

  if (!skipScrubAndHeaders) {
    rawStr = scrubMessage(rawStr, stripOpts);
    const { header, sep, body } = splitHeaderBody(rawStr);
    const hdrLines = header ? header.split(/\r\n(?![ \t])/).filter(Boolean) : [];
    const nextLines = applyHeaderEditsToLines(hdrLines, recipientEntries, ident, { recipientAddr });
    rawStr = `${nextLines.join("\r\n")}${sep || "\r\n\r\n"}${body}`;
  } else if (d?.rawPrependResent && el("block").checked) {
    const { header, sep, body } = splitHeaderBody(rawStr);
    const hdrLines = header ? header.split(/\r\n(?![ \t])/).filter(Boolean) : [];
    const nextLines = applyHeaderEditsToLines(hdrLines, recipientEntries, ident, { recipientAddr });
    rawStr = `${nextLines.join("\r\n")}${sep || "\r\n\r\n"}${body}`;
  }

  // 3. Canary / SafeLinks / EXIF/Office scrubbing
  if (el("scrubUnwrap").checked || el("scrubCanaries").checked) {
    const res = scrubCanaries(rawStr, {
      unwrapLinks: el("scrubUnwrap").checked,
      stripUtm: el("scrubUtm").checked,
      stripZeroWidth: el("scrubCanaries").checked,
      stripSoftHyphens: el("scrubCanaries").checked,
      stripUnicodeTags: el("scrubCanaries").checked,
      stripBidi: el("scrubCanaries").checked,
      stripHtmlComments: el("scrubCanaries").checked,
      stripHiddenSpans: el("scrubCanaries").checked,
      stripCssBeacons: el("scrubCanaries").checked,
    });
    rawStr = res.rawText;
  }
  if (el("scrubExif").checked) {
    rawStr = scrubMessageAttachments(rawStr, { keepOrientation: el("keepExifOrient").checked }).rawText || rawStr;
  }

  // 4. Find & Replace / Token & Merge Row transforms
  const rules = parseFindReplaceRules(el("findReplaceRules").value);
  if (rules.length || mergeRow) {
    rawStr = applyMessageTransforms(rawStr, mergeCtx, rules, el("transformScope").value);
  }

  // 5. Pipeline hooks (Web Worker sandbox default, opt-in Full-Trust)
  for (const script of state.scripts) {
    if (!script?.code?.trim()) continue;
    const msgObj = { rawText: rawStr, recipient: recipientAddr, mergeRow, subject: msg.subject || "", from: ident?.email || "" };
    const res = script.fullTrust
      ? await runFullTrustHook(script.code, msgObj, mergeCtx, { messenger })
      : await runSandboxedHook(script.code, msgObj, mergeCtx, { timeoutMs: 2000 });
    if (res && typeof res.rawText === "string") rawStr = res.rawText;
  }

  // Ensure outgoing From header domain alignment check
  const hdrsMap = parseHeadersList(splitHeaderBody(rawStr).header);
  const outFrom = hdrsMap.find(h => h.name === "from")?.value || "";
  const outEnvFrom = el("matchFromEnv").checked
    ? (outFrom.match(/<([^>]+)>/)?.[1] || outFrom)
    : (el("mailFrom").value.trim() || ident?.email || "");

  // 6. Optional OpenPGP v6 signing / encryption
  if (el("pgpEncryptEnable").checked && el("pgpPubKey").value.trim()) {
    const encRes = await encryptPgpMime(rawStr, {
      recipientPublicKeysArmored: el("pgpPubKey").value.trim(),
      signingPrivateKeyArmored: el("pgpSignEnable").checked ? el("pgpPrivKey").value.trim() : "",
      signingPassphrase: el("pgpPass").value,
      fromAddr: outFrom,
    });
    rawStr = encRes.rawText;
    if (encRes.uidCheck && !encRes.uidCheck.matched) warnings.push(encRes.uidCheck.warning || "PGP UID mismatch (override allowed)");
  } else if (el("pgpSignEnable").checked && el("pgpPrivKey").value.trim()) {
    const sigRes = await signPgpMime(rawStr, {
      privateKeyArmored: el("pgpPrivKey").value.trim(),
      passphrase: el("pgpPass").value,
      fromAddr: outFrom,
    });
    rawStr = sigRes.rawText;
    if (sigRes.uidCheck && !sigRes.uidCheck.matched) warnings.push(sigRes.uidCheck.warning || "PGP UID mismatch (override allowed)");
  }

  let wireBytes = encLatin1(rawStr);

  // 7. Optional S/MIME CMS detached signing
  if (el("smimeSignEnable").checked && el("smimeCertPem").value.trim() && el("smimeKeyPem").value.trim()) {
    const sm = await signSmimeDetached(wireBytes, {
      certPem: el("smimeCertPem").value.trim(),
      privateKeyPem: el("smimeKeyPem").value.trim(),
      fromAddr: outFrom,
    });
    wireBytes = sm.bytes;
    if (sm.sanCheck && !sm.sanCheck.matched) warnings.push(sm.sanCheck.warning || "S/MIME SAN mismatch (override allowed)");
  }

  // 8. Optional DKIM (single / dual-sign)
  const dkimConfigs = getActiveDkimConfigs();
  if (dkimConfigs.length) {
    const signed = await signMessageBytesDetailed(wireBytes, dkimConfigs);
    wireBytes = signed.bytes;
    if (signed.warnings?.length) warnings.push(...signed.warnings);
  }

  // 9. Optional DKIM2 (draft-12)
  if (el("dkim2Enable").checked && el("dkimKey").value.trim() && el("dkimDomain").value.trim()) {
    wireBytes = await signDkim2MessageBytes(wireBytes, {
      domain: el("dkimDomain").value.trim(),
      selector: el("dkimSelector").value.trim() || "s1",
      privateKey: el("dkimKey").value.trim(),
      algorithm: el("dkimAlgo").value,
      mailFrom: outEnvFrom,
      rcptTo: recipientAddr ? [recipientAddr] : getAllRecipientAddresses(),
    });
  }

  // 10. Optional ARC seal (RFC 8617)
  if (el("arcEnable").checked && el("dkimKey").value.trim() && el("dkimDomain").value.trim()) {
    wireBytes = await sealMessageBytes(wireBytes, {
      domain: el("dkimDomain").value.trim(),
      selector: el("dkimSelector").value.trim() || "s1",
      privateKey: el("dkimKey").value.trim(),
      algorithm: el("dkimAlgo").value,
      customArResults: el("arcCustomAr").value.trim(),
      expertAllowSyntheticAr: el("expertMode").checked,
    });
  }

  // 11. Pre-send Lint
  const lint = lintMessage(wireBytes, {
    expertMode: el("expertMode").checked,
    dkimEnabled: dkimConfigs.length > 0,
    transportMode: el("transportMode").value,
  });

  return { bytes: wireBytes, rawText: decLatin1(wireBytes), from: outFrom, envFrom: outEnvFrom, lint, warnings };
}

// ---------------- Live Pre-Flight & Compare / Wire Diff ----------------

function invalidate() {
  validateRecipientsAndFooter();
  clearTimeout(state.buildTimer);
  state.buildTimer = setTimeout(() => { refreshPreflight(); }, 180);
}

async function refreshPreflight() {
  const m = selected();
  const ident = getCurrentIdentity();
  const recips = getAllRecipientAddresses();
  const cryptoTags = [];
  if (el("dkimEnable").checked && el("dkimDomain").value.trim()) cryptoTags.push("DKIM");
  if (el("dkim2Enable").checked) cryptoTags.push("DKIM2");
  if (el("arcEnable").checked) cryptoTags.push("ARC");
  if (el("pgpSignEnable").checked) cryptoTags.push("PGP-S");
  if (el("pgpEncryptEnable").checked) cryptoTags.push("PGP-E");
  if (el("smimeSignEnable").checked) cryptoTags.push("S/MIME");

  const relayCfg = buildActiveRelayConfig();
  const via = relayCfg.type === "direct-smtp" ? `${relayCfg.host || "?"}:${relayCfg.port}` : relayCfg.type;

  let lintInfo = { lintOk: false, lintErrorCount: 0, lintWarnCount: 0 };
  let outFrom = el("fromValue")?.value?.trim() || m?.author || ident?.email || "—";
  let outEnv = el("mailFrom").value.trim() || ident?.email || "—";

  if (m) {
    try {
      const mergeRow = state.mergeRows.length ? state.mergeRows[state.mergeIndex] : null;
      const built = await buildFinalMessageBytes(m, recips[0] || "", mergeRow);
      state.lastBuild = built;
      outFrom = built.from || outFrom;
      outEnv = built.envFrom || outEnv;
      lintInfo = {
        lintOk: built.lint.ok,
        lintErrorCount: built.lint.errors.length,
        lintWarnCount: built.lint.warnings.length + built.warnings.length,
      };
      renderLintBox(built.lint, built.warnings);
    } catch (e) {
      lintInfo = { lintOk: false, lintErrorCount: 1, lintWarnCount: 0 };
      const box = el("lintOutput");
      box.hidden = false;
      box.textContent = `Build error: ${e.message || e}`;
    }
  }

  updatePreflightStrip(el, {
    from: outFrom,
    envFrom: outEnv,
    via,
    crypto: cryptoTags.length ? cryptoTags.join("+") : "none",
    recipientCount: recips.length,
    ...lintInfo,
  });
}

function renderLintBox(lint, extraWarnings = []) {
  const box = el("lintOutput");
  const items = [
    ...lint.errors.map(x => `ERR [${x.code}]: ${x.message}`),
    ...lint.warnings.map(x => `WARN [${x.code}]: ${x.message}`),
    ...extraWarnings.map(x => `WARN: ${x}`),
  ];
  if (!items.length) {
    box.hidden = true;
    box.replaceChildren();
    return;
  }
  box.hidden = false;
  box.replaceChildren();
  for (const line of items) {
    const div = document.createElement("div");
    div.className = `badge-row ${line.startsWith("ERR") ? "err" : "warn"}`;
    div.textContent = line;
    box.append(div);
  }
}

async function renderComparison() {
  const m = selected();
  if (!m) return;
  const orig = await loadOriginalRaw(m.id);
  const mergeRow = state.mergeRows.length ? state.mergeRows[state.mergeIndex] : null;
  const built = await buildFinalMessageBytes(m, getAllRecipientAddresses()[0] || "", mergeRow);
  state.lastBuild = built;

  const comp = el("comparison");
  comp.hidden = false;
  const view = el("view").value;
  const filter = el("filter").value.trim().toLowerCase();
  el("envelope").textContent = `Wire size: ${built.bytes.length} B (orig: ${orig.bytes.length} B) · MAIL FROM: ${built.envFrom || "—"} · RCPT TO: ${getAllRecipientAddresses().join(", ") || "—"}`;

  const origLines = orig.text.split(/\r\n/);
  const outLines = built.rawText.split(/\r\n/);
  const matchFilter = (l) => !filter || l.toLowerCase().includes(filter);

  const pre = document.createElement("pre");
  pre.className = "mono";
  if (view === "Original") {
    pre.textContent = origLines.filter(matchFilter).join("\n");
  } else if (view === "Outgoing") {
    pre.textContent = outLines.filter(matchFilter).join("\n");
  } else if (view === "Side by side") {
    const max = Math.max(origLines.length, outLines.length);
    const out = [];
    for (let i = 0; i < max; i++) {
      const a = origLines[i] ?? "";
      const b = outLines[i] ?? "";
      if (filter && !matchFilter(a) && !matchFilter(b)) continue;
      out.push(`${a === b ? " " : "|"} ${a.slice(0, 48).padEnd(48)}  ${b.slice(0, 64)}`);
    }
    pre.textContent = out.join("\n");
  } else {
    const origSet = new Set(origLines);
    const outSet = new Set(outLines);
    const diff = [];
    for (const l of origLines) if (!outSet.has(l) && matchFilter(l)) diff.push(`- ${l}`);
    for (const l of outLines) if (!origSet.has(l) && matchFilter(l)) diff.push(`+ ${l}`);
    pre.textContent = diff.length ? diff.join("\n") : "(No byte differences)";
  }
  el("raw").replaceChildren(pre);
}

// ---------------- Presets, Groups, Queue & Draft Persistence ----------------

async function savePreset() {
  const name = el("preset").value.trim();
  if (!name) throw new Error("Enter a preset name.");
  state.presets[name] = {
    transportMode: el("transportMode").value,
    smtpServer: el("smtpServerSel").value,
    ehloHost: el("ehloHost").value,
    mailFrom: el("mailFrom").value,
    reply: el("reply").value,
    changefrom: el("changefrom").checked,
    block: el("block").checked,
    mid: el("mid").checked,
    undisclosedMode: el("undisclosedMode").value,
    dkimEnable: el("dkimEnable").checked,
    dkimProfileId: el("dkimProfileSel").value,
    findReplaceRules: el("findReplaceRules").value,
    rawHeaders: el("rawHeaders").value,
    scrubReceived: el("scrubReceived").checked,
    scrubClient: el("scrubClient").checked,
    scrubExif: el("scrubExif").checked,
    scrubCanaries: el("scrubCanaries").checked,
    scrubUnwrap: el("scrubUnwrap").checked,
  };
  await messenger.storage.local.set({
    presets: state.presets,
    templates: Object.entries(state.presets),
  });
  await messenger.runtime.sendMessage({ action: "syncFilterPreset" }).catch(() => {});
  renderPresetNames();
  el("notice").textContent = `Saved preset "${name}".`;
}

function renderPresetNames() {
  const dl = el("names");
  dl.replaceChildren();
  for (const name of Object.keys(state.presets)) dl.append(new Option(name));
}

function renderAliases() {
  const dl = el("aliases");
  if (!dl) return;
  dl.replaceChildren();
  for (const a of state.aliases || []) dl.append(new Option(a));
}

function applyRememberedForIdentity(identId) {
  const cfg = state.saved?.[identId];
  if (!cfg) return false;
  if (cfg.transportMode) el("transportMode").value = cfg.transportMode;
  if (cfg.smtpServer !== undefined) { el("smtpServerSel").value = cfg.smtpServer; loadRelayFieldsFromSelection(); }
  if (cfg.mailFrom !== undefined) el("mailFrom").value = cfg.mailFrom;
  if (cfg.reply !== undefined) el("reply").value = cfg.reply;
  if (cfg.alias !== undefined) el("alias").value = cfg.alias;
  if (cfg.agent !== undefined) el("agent").value = cfg.agent;
  if (cfg.changefrom !== undefined) el("changefrom").checked = !!cfg.changefrom;
  if (cfg.matchFromEnv !== undefined) { el("matchFromEnv").checked = !!cfg.matchFromEnv; el("mailFrom").disabled = !!cfg.matchFromEnv; }
  if (cfg.copy !== undefined) el("copy").checked = !!cfg.copy;
  if (cfg.block !== undefined) el("block").checked = cfg.block !== false;
  if (cfg.mid !== undefined) el("mid").checked = cfg.mid !== false;
  if (cfg.undisclosedMode) el("undisclosedMode").value = cfg.undisclosedMode;
  if (cfg.dkimEnable !== undefined) el("dkimEnable").checked = !!cfg.dkimEnable;
  if (cfg.dkimProfileId) { el("dkimProfileSel").value = cfg.dkimProfileId; el("dkimProfileSel").onchange?.(); }
  return true;
}

async function persistRememberedForIdentity(identId) {
  if (!identId) return;
  state.saved[identId] = {
    transportMode: el("transportMode").value,
    smtpServer: el("smtpServerSel").value,
    mailFrom: el("mailFrom").value,
    reply: el("reply").value,
    alias: el("alias").value,
    agent: el("agent").value,
    changefrom: el("changefrom").checked,
    matchFromEnv: el("matchFromEnv").checked,
    copy: el("copy").checked,
    block: el("block").checked,
    mid: el("mid").checked,
    undisclosedMode: el("undisclosedMode").value,
    dkimEnable: el("dkimEnable").checked,
    dkimProfileId: el("dkimProfileSel").value,
  };
  await messenger.storage.local.set({ saved: state.saved });
}

function loadPreset() {
  const p = state.presets[el("preset").value.trim()];
  if (!p) throw new Error("Preset not found.");
  if (p.transportMode) el("transportMode").value = p.transportMode;
  if (p.smtpServer !== undefined) { el("smtpServerSel").value = p.smtpServer; loadRelayFieldsFromSelection(); }
  if (p.ehloHost !== undefined) el("ehloHost").value = p.ehloHost;
  if (p.mailFrom !== undefined) el("mailFrom").value = p.mailFrom;
  if (p.reply !== undefined) el("reply").value = p.reply;
  el("changefrom").checked = !!p.changefrom;
  el("block").checked = p.block !== false;
  el("mid").checked = p.mid !== false;
  if (p.undisclosedMode) el("undisclosedMode").value = p.undisclosedMode;
  el("dkimEnable").checked = !!p.dkimEnable;
  if (p.dkimProfileId) { el("dkimProfileSel").value = p.dkimProfileId; el("dkimProfileSel").onchange(); }
  if (p.findReplaceRules !== undefined) el("findReplaceRules").value = p.findReplaceRules;
  if (p.rawHeaders !== undefined) el("rawHeaders").value = p.rawHeaders;
  el("scrubReceived").checked = !!p.scrubReceived;
  el("scrubClient").checked = !!p.scrubClient;
  el("scrubExif").checked = !!p.scrubExif;
  el("scrubCanaries").checked = !!p.scrubCanaries;
  el("scrubUnwrap").checked = !!p.scrubUnwrap;
  el("notice").textContent = `Loaded preset "${el("preset").value.trim()}".`;
  invalidate();
}

async function deletePreset() {
  const name = el("preset").value.trim();
  if (!name || !state.presets[name]) return;
  delete state.presets[name];
  await messenger.storage.local.set({
    presets: state.presets,
    templates: Object.entries(state.presets),
  });
  await messenger.runtime.sendMessage({ action: "syncFilterPreset" }).catch(() => {});
  renderPresetNames();
  el("notice").textContent = `Deleted preset "${name}".`;
}

async function renderQueue() {
  const box = el("queueList");
  const jobs = (await messenger.runtime.sendMessage({ action: "getQueue" }).catch(() => [])) || [];
  if (!jobs.length) {
    box.innerHTML = '<span class="hint">No queued jobs.</span>';
    return;
  }
  box.replaceChildren();
  for (const job of jobs) {
    const row = document.createElement("div");
    row.className = "toolbar";
    const span = document.createElement("span");
    span.style.flex = "1";
    span.textContent = `[${job.status}] ${job.label || job.id} (${(job.items || []).filter(i => i.status === "done").length}/${(job.items || []).length} sent)`;
    row.append(span);
    if (["queued", "scheduled", "interrupted"].includes(job.status)) {
      const go = document.createElement("button");
      go.type = "button"; go.textContent = "Send now";
      go.onclick = async () => { await messenger.runtime.sendMessage({ action: "sendJobNow", id: job.id }); renderQueue(); };
      row.append(go);
    }
    if ((job.items || []).some(i => i.status === "failed" || i.status === "interrupted")) {
      const retry = document.createElement("button");
      retry.type = "button"; retry.textContent = "Retry failed";
      retry.onclick = async () => { await messenger.runtime.sendMessage({ action: "retryFailedItems", id: job.id }); renderQueue(); };
      row.append(retry);
    }
    if (["queued", "scheduled", "sending"].includes(job.status)) {
      const cancel = document.createElement("button");
      cancel.type = "button"; cancel.textContent = "Cancel";
      cancel.onclick = async () => { await messenger.runtime.sendMessage({ action: "cancelJob", id: job.id }); renderQueue(); };
      row.append(cancel);
    }
    box.append(row);
  }
}

async function importEmlOrMboxFile(file) {
  const txt = await file.text();
  if (/\.mbox$/i.test(file.name) || /^From \S+ /m.test(txt)) {
    const parts = parseMbox(txt);
    for (const p of parts) {
      const subj = p.match(/^Subject:\s*(.+)$/im)?.[1]?.trim() || file.name;
      state.msgs.push(makeSyntheticMessage(subj, p));
    }
    setStatus(`Imported ${parts.length} message(s) from mbox "${file.name}".`);
  } else {
    const subj = txt.match(/^Subject:\s*(.+)$/im)?.[1]?.trim() || file.name;
    state.msgs.push(makeSyntheticMessage(subj, txt));
    setStatus(`Imported "${file.name}".`);
  }
  renderMessagesTable();
  invalidate();
}

// ---------------- Undo Wait Dialog ----------------

function runUndoCountdown(seconds) {
  return new Promise((resolve) => {
    const dlg = el("waitbox");
    const timerEl = el("timer");
    el("waitinfo").textContent = `Sending ${checkedMessages().length} message(s) to ${getAllRecipientAddresses().length} recipient(s)…`;
    let rem = seconds;
    timerEl.textContent = `${rem}s remaining`;
    if (typeof dlg.showModal === "function") dlg.showModal();
    else dlg.setAttribute("open", "");
    const iv = setInterval(() => {
      rem--;
      timerEl.textContent = `${rem}s remaining`;
      if (rem <= 0) { clearInterval(iv); dlg.close("send"); }
    }, 1000);
    dlg.onclose = () => {
      clearInterval(iv);
      resolve(dlg.returnValue !== "cancel");
    };
  });
}

// ---------------- Send Action ----------------

async function executeSend() {
  const undoSec = Number(el("undoSec").value) || 0;
  if (undoSec > 0) {
    const go = await runUndoCountdown(undoSec);
    if (!go) { setStatus("Send cancelled."); return; }
  }

  const targets = checkedMessages();
  if (!targets.length) throw new Error("No message selected.");
  const recipientEntries = getRecipientEntries();
  const relayCfg = buildActiveRelayConfig();
  const ident = getCurrentIdentity();
  const laterStr = el("later").value;
  const runAt = laterStr ? new Date(laterStr).getTime() : 0;
  const useIndividual = el("sendIndividual").checked;

  // Save new Resent-From alias into datalist history
  const aliasVal = el("alias").value.trim();
  if (aliasVal && !state.aliases.includes(aliasVal)) {
    state.aliases.push(aliasVal);
    await messenger.storage.local.set({ aliases: state.aliases });
    renderAliases();
  }
  if (el("remember").checked && ident?.id) {
    await persistRememberedForIdentity(ident.id);
  }

  const bareOf = (val) => {
    const m = String(val || "").match(/<([^>]+)>/);
    return (m ? m[1] : String(val || "")).trim();
  };

  const jobItems = [];
  for (const m of targets) {
    const rows = state.mergeRows.length ? state.mergeRows : [null];
    for (const row of rows) {
      const targetRecips = useIndividual && recipientEntries.length
        ? recipientEntries.map(e => [e])
        : [recipientEntries];
      for (const rList of targetRecips) {
        const firstBare = bareOf(rList[0]?.value || "");
        const built = await buildFinalMessageBytes(m, firstBare, row);
        if (!built.lint.canSend && !el("expertMode").checked) {
          throw new Error(`Pre-send lint blocked: ${built.lint.errors.map(e => e.code).join(", ")}. Enable Expert Mode to override.`);
        }
        jobItems.push({
          id: crypto.randomUUID(),
          msgId: m.id,
          subject: m.subject || "",
          envFrom: built.envFrom,
          recipients: rList.map(e => ({ to: e.type || "TO", type: e.type || "TO", email: e.value })),
          rawB64: bytesToB64(built.bytes),
          size: built.bytes.length,
          status: "queued",
        });
      }
    }
  }

  const job = {
    id: crypto.randomUUID(),
    label: `${targets[0].subject || "Message"} (${jobItems.length} item${jobItems.length === 1 ? "" : "s"})`,
    createdAt: Date.now(),
    sendAt: runAt || Date.now(),
    status: "queued",
    accountId: ident?.accountId || "",
    identityId: ident?.id || "",
    copy2sent: el("copy").checked,
    fccFolderId: el("fccFolderSel").value || "",
    fccFolderUri: el("fccFolderUri").value.trim(),
    ehloHost: el("ehloHost").value.trim() || "localhost",
    requireTls: el("useRequireTls").checked,
    useChunking: el("useChunking").checked,
    dsn: el("useDsn").checked ? { notify: "SUCCESS,FAILURE,DELAY", ret: "HDRS" } : null,
    keepBccHeader: el("keepBccWire").checked,
    directMx: relayCfg.type === "direct-mx",
    adHocRelay: relayCfg.type === "direct-smtp" ? relayCfg : null,
    smtpServerKey: relayCfg.type === "tb-smtp" ? relayCfg.smtpServerKey : "",
    httpBackend: (!["direct-mx", "direct-smtp", "tb-smtp", "identity-default"].includes(relayCfg.type)) ? relayCfg : null,
    maxConn: Math.max(1, Number(el("maxConn").value) || 1),
    delayMinMs: (Number(el("delayMinSec").value) || 0) * 1000,
    delayMaxMs: (Number(el("delayMaxSec").value) || 0) * 1000,
    items: jobItems,
  };

  if (el("useBgQueue").checked || runAt > Date.now()) {
    await messenger.runtime.sendMessage({ action: "enqueueJob", job });
    setStatus(`Queued ${jobItems.length} item(s) in persistent IDB queue.`);
    renderQueue();
    if (el("closeonsuccess").checked && !runAt) window.close();
  } else {
    const enq = await messenger.runtime.sendMessage({ action: "enqueueJob", job });
    await messenger.runtime.sendMessage({ action: "sendJobNow", id: enq?.id || job.id });
    setStatus(`Dispatched ${jobItems.length} item(s).`);
    renderQueue();
    if (el("closeonsuccess").checked) window.close();
  }
}

// ---------------- Startup Wiring ----------------

async function init() {
  const { selectTab } = initTabsAndPreflight(el, () => invalidate());
  api.selectTab = selectTab;

  // Wire initial recipient row
  const firstRow = el("addressList").querySelector(".address");
  wireAddressRowInput(firstRow.querySelector("select"), firstRow.querySelector("input"));
  el("results").onchange = () => {
    if (acTargetInput && el("results").value) {
      acTargetInput.value = el("results").value;
      el("results").style.display = "none";
      ensureTrailingEmptyAddressRow();
      invalidate();
      acTargetInput.focus();
    }
  };

  // Load initial data from background + storage (unifying presets/templates & top-level Options prefs)
  const [reqData, stored] = await Promise.all([
    messenger.runtime.sendMessage({ action: "requestData" }).catch(() => ({})),
    messenger.storage.local.get({
      relays: [], dkimProfiles: [], presets: {}, templates: [], routingRules: [],
      scripts: [], agentConfig: null, prefs: {}, recipientGroups: {}, saved: {}, aliases: [],
      closeonsuccess: true, autocompleteMinChars: null, autocompleteDropAt: null, autocompleteMaxRows: null,
    }),
  ]);

  state.savedRelays = stored.relays || [];
  state.savedDkimProfiles = stored.dkimProfiles || [];
  const fromTemplates = Object.fromEntries(
    (Array.isArray(stored.templates) ? stored.templates : []).filter(e => Array.isArray(e) && e.length >= 2)
  );
  state.presets = { ...fromTemplates, ...(stored.presets || {}) };
  state.saved = stored.saved || {};
  state.aliases = Array.isArray(stored.aliases) ? [...stored.aliases] : [];
  state.routingRules = stored.routingRules || [];
  state.scripts = stored.scripts || [];
  state.agentConfig = stored.agentConfig || null;
  state.prefs = {
    ...(stored.prefs || {}),
    autocompleteMinChars: stored.autocompleteMinChars ?? stored.prefs?.autocompleteMinChars ?? 1,
    autocompleteDropAt: stored.autocompleteDropAt ?? stored.prefs?.autocompleteDropAt ?? true,
    autocompleteMaxRows: stored.autocompleteMaxRows ?? stored.prefs?.autocompleteMaxRows ?? 10,
  };

  if (el("closeonsuccess")) {
    el("closeonsuccess").checked = stored.closeonsuccess !== false;
    el("closeonsuccess").onchange = () => {
      messenger.storage.local.set({ closeonsuccess: el("closeonsuccess").checked });
    };
  }
  renderAliases();

  state.msgs = (reqData?.msgs || reqData?.messages || []).map(m => ({ ...m, _checked: true }));
  if (reqData?.composeHandoff?.details) {
    const det = reqData.composeHandoff.details;
    const hm = makeSyntheticMessage(det.subject || "New message");
    state.msgs.unshift(hm);
    const decodedAtts = (reqData.composeHandoff.attachments || []).map(a => {
      const bin = atob(String(a.dataB64 || "").replace(/\s+/g, ""));
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return { name: a.name, type: a.type || "application/octet-stream", size: a.size || bytes.length, bytes };
    });
    state.drafts.set(hm.id, {
      mode: "body",
      format: det.isPlainText ? "plain" : "html",
      content: det.isPlainText ? (det.plainTextBody || "") : (det.body || ""),
      attachments: decodedAtts,
      inlineImages: [],
      uid: crypto.randomUUID(),
    });
    const recips = [
      ...(Array.isArray(det.to) ? det.to : (det.to ? [det.to] : [])).map(v => ["TO", v]),
      ...(Array.isArray(det.cc) ? det.cc : (det.cc ? [det.cc] : [])).map(v => ["CC", v]),
      ...(Array.isArray(det.bcc) ? det.bcc : (det.bcc ? [det.bcc] : [])).map(v => ["BCC", v]),
    ];
    if (recips.length) {
      el("addressList").replaceChildren();
      for (const [type, val] of recips) addAddressRow(type, typeof val === "string" ? val : (val?.email || ""));
      ensureTrailingEmptyAddressRow();
    }
  }
  if (!state.msgs.length) state.msgs.push(makeSyntheticMessage("New message"));

  // Populate accounts/identities
  const accounts = (await messenger.accounts?.list?.().catch(() => [])) || [];
  state.identities = accounts.flatMap(a => (a.identities || []).map(i => ({ ...i, accountId: a.id, accountName: a.name })));
  const accSel = el("accountsel");
  accSel.replaceChildren();
  for (const ident of state.identities) {
    accSel.add(new Option(`${ident.name ? ident.name + " " : ""}<${ident.email}>`, ident.id));
  }
  accSel.onchange = () => {
    const curId = accSel.value;
    const restored = applyRememberedForIdentity(curId);
    if (el("remember")) el("remember").checked = restored;
    // Domain auto-routing on identity change
    const rule = matchRoutingRule(getCurrentIdentityEmail(), state.routingRules);
    if (rule) {
      if (rule.mailFrom) el("mailFrom").value = rule.mailFrom;
      if (rule.dkimProfileId) { el("dkimEnable").checked = true; el("dkimProfileSel").value = rule.dkimProfileId; el("dkimProfileSel").onchange(); }
      if (rule.relayId) { el("smtpServerSel").value = "relay:" + rule.relayId; loadRelayFieldsFromSelection(); }
    }
    invalidate();
  };
  if (el("remember")) {
    el("remember").onchange = () => {
      const ident = getCurrentIdentity();
      if (!ident?.id) return;
      if (el("remember").checked) {
        persistRememberedForIdentity(ident.id);
      } else {
        delete state.saved[ident.id];
        messenger.storage.local.set({ saved: state.saved });
      }
    };
  }

  // Populate TB SMTP servers (matches schema.json & smr_implementation.js listSmtpServers)
  state.smtpServers = (await messenger.smr?.listSmtpServers?.().catch(() => [])) || [];
  renderSmtpSelector("");
  el("smtpServerSel").onchange = () => { loadRelayFieldsFromSelection(); invalidate(); };

  // Populate folders (target + FCC override)
  const addFolders = (list, targetSel, fccSel) => {
    for (const f of list || []) {
      targetSel.add(new Option(f.path || f.name, f.id));
      fccSel.add(new Option(f.path || f.name, f.id));
      if (f.subFolders?.length) addFolders(f.subFolders, targetSel, fccSel);
    }
  };
  el("fccFolderSel").add(new Option("(Identity default Sent folder)", ""));
  for (const a of accounts) addFolders(a.folders, el("targetFolder"), el("fccFolderSel"));

  renderMessagesTable();
  renderPresetNames();

  // Wire all 4 tab modules + DNS Studio
  const composeCtx = {
    guard, invalidate, selected, drafts: state.drafts, msgs: state.msgs,
    loadOriginalRaw, displayDraft, renderDraft, setStatus, download,
    updatePreflight: refreshPreflight,
    importEmlOrMboxFile,
    buildForMessage: buildFinalMessageBytes,
  };
  const composeApi = wireComposeTab(el, composeCtx);
  api.refreshSurgicalParts = composeApi.refreshSurgicalParts;

  wireTransportTab(el, {
    guard, invalidate, selected, buildForMessage: buildFinalMessageBytes,
    setStatus, download, state,
    renderSmtpSelector, setRawDraftForMessage, setFirstRecipient,
    savePreset, loadPreset, deletePreset, renderQueue,
  });
  api.renderSmtpSelector = renderSmtpSelector;

  const cryptoApi = wireCryptoTab(el, {
    guard, invalidate, selected, buildForMessage: buildFinalMessageBytes,
    loadOriginalRaw, state, getCurrentIdentityEmail,
  });
  api.renderDkimProfiles = cryptoApi.renderDkimProfiles;
  cryptoApi.renderDkimProfiles("");

  const dnsStudioApi = wireDnsStudioTab(el, {
    guard, selected, download, getCurrentIdentityEmail,
  });
  api.dnsStudio = dnsStudioApi;

  wireAutomationTab(el, {
    guard, invalidate, selected, download, state,
    buildForMessage: buildFinalMessageBytes, setRawDraftForMessage,
    renderSmtpSelector, renderDkimProfiles: cryptoApi.renderDkimProfiles,
  });

  // Apply remembered per-identity defaults after all tabs are wired
  if (state.identities[0]?.id && applyRememberedForIdentity(state.identities[0].id) && el("remember")) {
    el("remember").checked = true;
  }

  // Top-level & Compose buttons
  el("pick").onchange = () => { displayDraft(); invalidate(); };
  el("newMsgBtn").onclick = () => {
    const nm = makeSyntheticMessage("New message");
    state.msgs.push(nm);
    renderMessagesTable();
    el("pick").value = String(nm.id);
    state.drafts.set(nm.id, { mode: "body", format: "plain", content: "", attachments: [], inlineImages: [], uid: crypto.randomUUID() });
    displayDraft();
    invalidate();
  };
  el("inspectBtn").onclick = guard(async () => {
    const m = selected(); if (!m) return;
    const raw = (await loadOriginalRaw(m.id)).text;
    const leaves = flattenMimeTree(parseMimeTree(raw)).filter(p => !p.isMultipart);
    const box = el("parts");
    box.hidden = false;
    const pre = document.createElement("pre");
    pre.className = "mono";
    pre.textContent = leaves.map(p => `${p.path} · ${p.contentType} (${p.transferEncoding}) ${p.size}B ${p.filename || ""}`).join("\n");
    box.replaceChildren(pre);
  });
  el("originalBtn").onclick = guard(async () => {
    const m = selected(); if (!m) return;
    const orig = await loadOriginalRaw(m.id);
    download(`${(m.subject || "message").replace(/[^a-z0-9._-]+/gi, "_")}.eml`, new Blob([orig.bytes], { type: "message/rfc822" }));
  });
  el("saveToFolderBtn").onclick = guard(async () => {
    const folderId = el("targetFolder").value;
    if (!folderId) throw new Error("Choose a target folder.");
    let saved = 0;
    for (const m of checkedMessages()) {
      const built = await buildFinalMessageBytes(m, getAllRecipientAddresses()[0] || "", null);
      const file = new File([built.bytes], `freeredirect-${saved}.eml`, { type: "message/rfc822" });
      await messenger.messages.import(file, folderId);
      saved++;
    }
    setStatus(`Saved ${saved} message(s) to folder (zero network I/O).`);
  });
  el("replaceInPlaceBtn").onclick = guard(async () => {
    let replaced = 0;
    for (const m of checkedMessages()) {
      if (m.id < 0 || !m.folder) continue;
      if (m.folder.type === "virtual" || m.folder.readOnly) {
        throw new Error(`Cannot replace in place inside virtual/read-only folder "${m.folder.name}".`);
      }
      const built = await buildFinalMessageBytes(m, getAllRecipientAddresses()[0] || "", null);
      const file = new File([built.bytes], "replace.eml", { type: "message/rfc822" });
      const imported = await messenger.messages.import(file, m.folder.id);
      if (!imported?.id) throw new Error("Folder import failed; original message preserved.");
      const verified = await messenger.messages.get(imported.id);
      if (!verified) throw new Error("Imported message verification failed; original preserved.");
      await messenger.messages.delete([m.id], el("permDeleteOpt").checked);
      replaced++;
    }
    setStatus(`Safely replaced ${replaced} message(s) (${el("permDeleteOpt").checked ? "permanently deleted originals" : "originals moved to Trash"}).`);
  });
  el("persistDraftsBtn").onclick = guard(async () => {
    for (const [msgId, d] of state.drafts.entries()) {
      const m = state.msgs.find(x => x.id === msgId);
      if (!m) continue;
      const key = await computeDraftKey(m);
      await messenger.runtime.sendMessage({ action: "saveDraft", key, draft: d });
    }
    setStatus("Drafts persisted to IndexedDB keyed by Message-ID.");
  });
  el("restoreDraftsBtn").onclick = guard(async () => {
    let count = 0;
    for (const m of state.msgs) {
      const key = await computeDraftKey(m);
      const res = await messenger.runtime.sendMessage({ action: "getDraft", key });
      if (res) { state.drafts.set(m.id, res); count++; }
    }
    displayDraft();
    invalidate();
    setStatus(`Restored ${count} draft(s) from IndexedDB.`);
  });

  // Recipient Groups
  const renderGroups = (groups = {}) => {
    const dl = el("defNames"); dl.replaceChildren();
    for (const k of Object.keys(groups)) dl.append(new Option(k));
  };
  renderGroups(stored.recipientGroups || {});
  el("defaultBtn").onclick = guard(async () => {
    const name = el("defName").value.trim() || "*";
    const { recipientGroups = {} } = await messenger.storage.local.get({ recipientGroups: {} });
    recipientGroups[name] = getRecipientEntries();
    await messenger.storage.local.set({ recipientGroups });
    renderGroups(recipientGroups);
    setStatus(`Saved recipient group "${name}".`);
  });
  el("restoreBtn").onclick = guard(async () => {
    const name = el("defName").value.trim() || "*";
    const { recipientGroups = {} } = await messenger.storage.local.get({ recipientGroups: {} });
    const entries = recipientGroups[name];
    if (!entries?.length) throw new Error(`Group "${name}" not found.`);
    el("addressList").replaceChildren();
    for (const e of entries) addAddressRow(e.type || "TO", e.value);
    ensureTrailingEmptyAddressRow();
    invalidate();
  });
  el("openAbBtn").onclick = () => messenger.addressBooks?.openUI?.();

  // Editor Mode Switching
  el("startEdit").onclick = guard(async () => {
    const m = selected(); if (!m) return;
    if (!state.drafts.has(m.id) || state.drafts.get(m.id).mode !== "body") {
      state.drafts.set(m.id, { mode: "body", format: "plain", content: "", attachments: [], inlineImages: [], uid: crypto.randomUUID() });
    }
    displayDraft(); invalidate();
  });
  el("startSurgicalEdit").onclick = guard(async () => {
    const m = selected(); if (!m) return;
    const raw = (await loadOriginalRaw(m.id)).text;
    state.drafts.set(m.id, { mode: "surgical", rawContent: raw, selectedPart: "", uid: crypto.randomUUID() });
    displayDraft(); invalidate();
  });
  el("startRawEdit").onclick = guard(async () => {
    const m = selected(); if (!m) return;
    const raw = (await loadOriginalRaw(m.id)).text;
    const folded = await foldBinaryPartsForEditor(raw, 131072);
    state.drafts.set(m.id, { mode: "raw", rawContent: raw, rawPrependResent: false, rawPassthrough: false, tokenMap: folded.tokenMap, uid: crypto.randomUUID() });
    el("rawSourceEdit").value = el("expandBinaryTokens").checked ? raw : folded.text;
    displayDraft(); invalidate();
  });
  el("toRawEdit").onclick = guard(async () => {
    const m = selected(); if (!m) return;
    const built = await buildFinalMessageBytes(m, "", null);
    const folded = await foldBinaryPartsForEditor(built.rawText, 131072);
    state.drafts.set(m.id, { mode: "raw", rawContent: built.rawText, rawPrependResent: false, rawPassthrough: false, tokenMap: folded.tokenMap, uid: crypto.randomUUID() });
    el("rawSourceEdit").value = el("expandBinaryTokens").checked ? built.rawText : folded.text;
    displayDraft(); invalidate();
  });
  el("discardDraftBtn").onclick = () => {
    const m = selected(); if (m) state.drafts.delete(m.id);
    displayDraft(); invalidate();
  };

  // Compare / Wire Diff
  el("pfPreviewBtn").onclick = guard(renderComparison);
  el("view").onchange = guard(renderComparison);
  el("filter").oninput = () => { if (!el("comparison").hidden) renderComparison(); };
  el("dismissDiff").onclick = () => { el("comparison").hidden = true; };
  el("downloadDiff").onclick = () => {
    download("FreeRedirect-wire-preview.eml", new Blob([state.lastBuild?.bytes || new Uint8Array()], { type: "message/rfc822" }));
  };

  // Global change triggers
  for (const id of [
    "expertMode", "mailFrom", "reply", "changefrom", "matchFromEnv", "block", "mid",
    "emitResentBcc", "undisclosedMode", "undisclosedCustom", "alias", "agent",
    "resentDate", "resentMid", "rawHeaders", "inReplyTo", "references", "listUnsub",
    "listUnsubPost", "listId", "msImportance", "msSensitivity", "msReadReceipt", "msThreadTopic",
    "ampHtml", "icsSummary", "icsLocation", "icsStart", "icsEnd", "bodyCte", "bodyCharset",
    "mimeStructure", "boundaryPrefix", "dkimEnable", "dkimAlgo", "dkimDomain", "dkimSelector",
    "dkimCanon", "dkimHeaders", "dkimKey", "dkim2Enable", "arcEnable", "arcCustomAr",
    "pgpSignEnable", "pgpEncryptEnable", "smimeSignEnable", "scrubTbInternal", "scrubMbox",
    "keepTransport", "scrubReceived", "scrubClient", "scrubPixels", "scrubUtm", "scrubUnwrap",
    "scrubCanaries", "scrubExif", "keepExifOrient", "scrubMid", "scrubMidDomain",
    "findReplaceRules", "transformScope", "sesDkimGuard", "sendIndividual", "individualSetTo",
  ]) {
    const node = el(id);
    if (!node) continue;
    node.addEventListener("change", invalidate);
    if (node.tagName === "INPUT" && ["text", "url"].includes(node.type) || node.tagName === "TEXTAREA") {
      node.addEventListener("input", invalidate);
    }
  }

  // Send & Cancel
  el("addressOK").onclick = guard(executeSend);
  el("addressCANCEL").onclick = () => window.close();

  // Command Palette (Ctrl+K)
  initCommandPalette(el, [
    { group: "Tab", label: "Compose & MIME", run: () => selectTab(el("tab-compose")) },
    { group: "Tab", label: "Transport, Print & Fax", run: () => selectTab(el("tab-transport")) },
    { group: "Tab", label: "Crypto, DNS & Scrub", run: () => selectTab(el("tab-crypto")) },
    { group: "Tab", label: "Automation & Audit", run: () => selectTab(el("tab-automation")) },
    { group: "Action", label: "Compare / Wire Diff", run: () => el("pfPreviewBtn").click() },
    { group: "Action", label: "New Message", run: () => el("newMsgBtn").click() },
    { group: "Action", label: "Run Full DNS X-Ray", run: () => { selectTab(el("tab-crypto")); el("dnsCheckBtn").click(); } },
    { group: "Action", label: "Open Agentic Copilot (BYO LLM)", run: () => { selectTab(el("tab-automation")); el("agentGoal").focus(); } },
    { group: "Action", label: "Verify Hash-Chained Audit Log", run: () => { selectTab(el("tab-automation")); el("verifyAuditBtn").click(); } },
    { group: "Action", label: "Send / Queue Messages", run: () => el("addressOK").click() },
  ]);

  // REPL SDK
  globalThis.freeredirect = {
    version: "5.0.0",
    getState: () => ({
      messages: state.msgs.length,
      recipients: getAllRecipientAddresses(),
      transportMode: el("transportMode").value,
      expertMode: el("expertMode").checked,
      mergeRows: state.mergeRows.length,
      relays: state.savedRelays.length,
      dkimProfiles: state.savedDkimProfiles.length,
    }),
    buildCurrent: async () => {
      const m = selected();
      if (!m) return null;
      const b = await buildFinalMessageBytes(m, getAllRecipientAddresses()[0] || "", state.mergeRows[state.mergeIndex] || null);
      return { size: b.bytes.length, from: b.from, envFrom: b.envFrom, lint: b.lint, warnings: b.warnings };
    },
    lintCurrent: async () => (await globalThis.freeredirect.buildCurrent())?.lint || null,
    listRelays: () => state.savedRelays.map(r => ({ id: r.id, name: r.name, host: r.host, port: r.port })),
    listDkimProfiles: () => state.savedDkimProfiles.map(p => ({ id: p.id, name: p.name, domain: p.domain, selector: p.selector, algorithm: p.algorithm })),
    getQueue: () => messenger.runtime.sendMessage({ action: "getQueue" }),
    dnsStudio: {
      getDomain: () => api.dnsStudio?.getActiveDomain?.() || "",
      getResolver: () => api.dnsStudio?.getResolver?.() || null,
    },
    agent: {
      listTools: (format = "mcp") => exportToolSchemas(format),
      callTool: async (name, args = {}) => {
        const m = selected();
        const curRaw = m ? (await buildFinalMessageBytes(m, "", null)).rawText : "";
        return executeAgentTool(name, args, { currentRawEmail: curRaw });
      },
      run: async (opts = {}) => {
        const m = selected();
        const curRaw = m ? (await buildFinalMessageBytes(m, "", null)).rawText : "";
        return runAgentLoop({ messageRaw: curRaw, ...(state.agentConfig || {}), ...opts });
      },
      runWorkflow: async (args = {}) => {
        const m = selected();
        const curRaw = m ? (await buildFinalMessageBytes(m, "", null)).rawText : "";
        return executeAgentTool("run_workflow", { action: "run", initialRawEmail: curRaw, ...args }, { currentRawEmail: curRaw });
      },
      resumeWorkflow: async (checkpoint, opts = {}) => executeAgentTool("run_workflow", { action: "resume", checkpoint, ...opts }),
    },
  };

  renderQueue();
  invalidate();
}

init().catch((e) => {
  el("problem").textContent = `Init error: ${e.message || e}`;
});
