// Pure-JS Custom DNS / SPF / DMARCbis (RFC 9989) / DKIM / Companion Records
// Adjuster, Linter, What-If Simulator, RUA Analyzer, Rotation Planner & Zone Exporter.
// Pure ES module (zero XPCOM / DOM imports; zero hardcoded third-party DNS URLs).

import { formatBindSplitTxt, generateDkimKeyPair } from "./dkim.js";
import { parseDkimPublicKeyTxt } from "./dkim_verify.js";
import { dmarcTreeWalk } from "./dns_check.js";

const UTF8_DEC = new TextDecoder("utf-8");

function bytesToHex(bytes) {
  return [...bytes].map(b => b.toString(16).padStart(2, "0")).join("");
}

function b64ToBytes(b64) {
  const bin = atob(String(b64 || "").replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function getDomain(input) {
  const s = String(input || "").trim();
  const box = (s.match(/<([^<>]+)>\s*$/)?.[1] || s).trim();
  const at = box.lastIndexOf("@");
  return (at >= 0 ? box.slice(at + 1) : box.replace(/^@/, "")).toLowerCase().replace(/\.$/, "");
}

// ============================================================
// 1. IPv4 / IPv6 CIDR Helpers (pure BigInt)
// ============================================================

function parseIpv4Int(ip) {
  const s = String(ip || "").trim();
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const v = Number(p);
    if (v < 0 || v > 255) return null;
    n = (n * 256) + v;
  }
  return n >>> 0;
}

function parseIpv6BigInt(ip) {
  let clean = String(ip || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!clean.includes(":")) return null;
  if (clean.includes(".")) {
    const idx = clean.lastIndexOf(":");
    const v4 = parseIpv4Int(clean.slice(idx + 1));
    if (v4 === null) return null;
    clean = `${clean.slice(0, idx)}:${((v4 >>> 16) & 0xffff).toString(16)}:${(v4 & 0xffff).toString(16)}`;
  }
  const halves = clean.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  const fill = 8 - left.length - right.length;
  if ((halves.length === 1 && fill !== 0) || (halves.length === 2 && fill < 0)) return null;
  const groups = [...left, ...Array(Math.max(0, fill)).fill("0"), ...right];
  if (groups.length !== 8 || groups.some(g => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  let val = 0n;
  for (const g of groups) val = (val << 16n) | BigInt("0x" + g);
  return val;
}

export function ipv4InCidr(ip, cidr) {
  const addr = parseIpv4Int(ip);
  if (addr === null) return false;
  const [baseStr, prefixStr] = String(cidr || "").trim().split("/");
  const base = parseIpv4Int(baseStr);
  if (base === null) return false;
  const prefix = prefixStr === undefined ? 32 : Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  if (prefix === 0) return true;
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return (addr & mask) === (base & mask);
}

export function ipv6InCidr(ip, cidr) {
  const addr = parseIpv6BigInt(ip);
  if (addr === null) return false;
  const [baseStr, prefixStr] = String(cidr || "").trim().split("/");
  const base = parseIpv6BigInt(baseStr);
  if (base === null) return false;
  const prefix = prefixStr === undefined ? 128 : Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return false;
  if (prefix === 0) return true;
  const shift = BigInt(128 - prefix);
  return (addr >> shift) === (base >> shift);
}

// ============================================================
// 2. SPF Adjuster, Linter, RFC 7208 Evaluator & Flattener
// ============================================================

export function parseSpfRecord(raw) {
  const trimmed = String(raw || "").trim();
  const tokens = trimmed.split(/\s+/).filter(Boolean);
  const version = tokens[0]?.toLowerCase() === "v=spf1" ? "v=spf1" : "";
  const mechanisms = [];
  const modifiers = [];
  for (const tok of (version ? tokens.slice(1) : tokens)) {
    const modMatch = tok.match(/^([a-z][a-z0-9_.-]*)=(.+)$/i);
    if (modMatch && !/^[+\-~?]/.test(tok)) {
      modifiers.push({ key: modMatch[1].toLowerCase(), value: modMatch[2], raw: tok });
    } else {
      const qual = /^[+\-~?]/.test(tok) ? tok[0] : "+";
      const bare = /^[+\-~?]/.test(tok) ? tok.slice(1) : tok;
      mechanisms.push({ qualifier: qual, bare, raw: tok });
    }
  }
  return { version: version || "v=spf1", mechanisms, modifiers };
}

export function buildSpfRecord(parsed) {
  const mechs = (parsed.mechanisms || []).map(m => typeof m === "string" ? m.trim() : m.raw).filter(Boolean);
  const mods = (parsed.modifiers || []).map(m => typeof m === "string" ? m.trim() : `${m.key}=${m.value}`).filter(Boolean);
  return ["v=spf1", ...mechs, ...mods].join(" ");
}

export function adjustSpfRecord(raw, { add = [], remove = [], allQualifier = "", dedupe = true } = {}) {
  const parsed = parseSpfRecord(raw);
  const removeSet = new Set((Array.isArray(remove) ? remove : [remove]).map(x => String(x || "").trim().toLowerCase()).filter(Boolean));
  let allTok = null;
  const body = [];
  const mods = [...parsed.modifiers];

  for (const m of parsed.mechanisms) {
    if (removeSet.has(m.raw.toLowerCase()) || removeSet.has(m.bare.toLowerCase())) continue;
    if (m.bare.toLowerCase() === "all") { allTok = m.raw; continue; }
    body.push(m.raw);
  }
  const addList = (Array.isArray(add) ? add : String(add || "").split(/\s+/)).map(x => x.trim()).filter(Boolean);
  for (const tok of addList) {
    if (/^[+\-~?]?all$/i.test(tok)) { allTok = tok; continue; }
    if (/^redirect=/i.test(tok)) {
      const idx = mods.findIndex(x => x.key === "redirect");
      if (idx >= 0) mods.splice(idx, 1);
      mods.push({ key: "redirect", value: tok.slice(9), raw: tok });
      continue;
    }
    body.push(tok);
  }
  if (allQualifier) allTok = `${allQualifier.replace(/all$/i, "")}all`;
  const finalBody = dedupe ? [...new Set(body)] : body;
  if (allTok) finalBody.push(allTok);
  return buildSpfRecord({ mechanisms: finalBody, modifiers: mods });
}

export function lintSpfRecord(raw) {
  const s = String(raw || "").trim();
  const issues = [];
  if (!/^v=spf1(?:\s|$)/i.test(s)) issues.push({ severity: "error", message: "Record must start with v=spf1." });
  const parsed = parseSpfRecord(s);
  const seen = new Set();
  let allCount = 0;
  let hasRedirect = parsed.modifiers.some(m => m.key === "redirect");

  for (const m of parsed.mechanisms) {
    const low = m.bare.toLowerCase();
    if (seen.has(low)) issues.push({ severity: "warning", message: `Duplicate SPF mechanism: ${m.raw}` });
    seen.add(low);
    if (low === "all") {
      allCount++;
      if (m.qualifier === "+") issues.push({ severity: "error", message: "Dangerous '+all' allows ANY IP on the internet to spoof this domain." });
      if (m.qualifier === "?") issues.push({ severity: "warning", message: "'?all' (neutral) provides weak protection; consider '~all' or '-all'." });
    } else if (/^ptr(?::|$)/i.test(low)) {
      issues.push({ severity: "warning", message: `Deprecated 'ptr' mechanism (${m.raw}) hurts latency and fails RFC 7208 best practice.` });
    } else if (/^ip4:/i.test(low)) {
      const val = low.slice(4);
      const [ip, pref] = val.split("/");
      if (parseIpv4Int(ip) === null || (pref !== undefined && (!/^\d+$/.test(pref) || Number(pref) > 32))) {
        issues.push({ severity: "error", message: `Invalid IPv4/CIDR in ${m.raw}` });
      }
    } else if (/^ip6:/i.test(low)) {
      const val = low.slice(4);
      const [ip, pref] = val.split("/");
      if (parseIpv6BigInt(ip) === null || (pref !== undefined && (!/^\d+$/.test(pref) || Number(pref) > 128))) {
        issues.push({ severity: "error", message: `Invalid IPv6/CIDR in ${m.raw}` });
      }
    }
  }
  if (allCount > 1) issues.push({ severity: "error", message: `Multiple 'all' mechanisms (${allCount}) — only the first takes effect.` });
  if (allCount > 0 && hasRedirect) issues.push({ severity: "warning", message: "'redirect=' is ignored when 'all' is present." });
  if (s.length > 255) issues.push({ severity: "info", message: `Record is ${s.length} bytes (>255): must be split into multiple quoted TXT strings in DNS.` });
  if (s.length > 450) issues.push({ severity: "warning", message: `Record is ${s.length} bytes (>450B): risk of UDP truncation / TCP fallback.` });
  return { ok: !issues.some(i => i.severity === "error"), length: s.length, issues, bindSplit: formatBindSplitTxt(s) };
}

function qualToVerdict(q) {
  if (q === "-") return "fail";
  if (q === "~") return "softfail";
  if (q === "?") return "neutral";
  return "pass";
}

function expandSpfMacro(str, { ip = "", mailFrom = "", domain = "", helo = "" } = {}) {
  const [local = "postmaster", senderDom = domain] = String(mailFrom || `postmaster@${domain}`).split("@");
  return String(str || "").replace(/%\{([slodivhp])(\d*)(r?)([.\-+,/_=]*)\}|%%|%_|%-/gi, (m, code) => {
    if (m === "%%") return "%";
    if (m === "%_") return " ";
    if (m === "%-") return "%20";
    switch (code.toLowerCase()) {
      case "s": return mailFrom || `postmaster@${domain}`;
      case "l": return local;
      case "o": return senderDom;
      case "d": return domain;
      case "i": return ip;
      case "v": return String(ip).includes(":") ? "ip6" : "in-addr";
      case "h": return helo || domain;
      default: return m;
    }
  });
}

async function resolveHostIps(host, { resolveA, resolveAaaa }) {
  const [v4, v6] = await Promise.all([
    resolveA ? resolveA(host).catch(() => []) : [],
    resolveAaaa ? resolveAaaa(host).catch(() => []) : [],
  ]);
  return { v4: v4 || [], v6: v6 || [] };
}

/**
 * Full RFC 7208 SPF evaluator supporting draft overrides, IPv4/IPv6 CIDR matching,
 * `a`/`mx`/`include:`/`redirect=`/`exists:`, 10-lookup limit, and void-lookup counting.
 */
export async function evaluateSpf({
  ip,
  mailFrom = "",
  helo = "",
  domain = "",
  draftRecord = "",
  resolveTxt = null,
  resolveA = null,
  resolveAaaa = null,
  resolveMx = null,
  maxLookups = 10,
}) {
  const cleanIp = String(ip || "").trim();
  const isV6 = cleanIp.includes(":");
  const rootDom = getDomain(domain || mailFrom || helo);
  const trace = [];
  const warnings = [];
  let lookups = 0;
  let voidLookups = 0;

  const checkHost = async (dom, overrideRec = "", depth = 0) => {
    if (depth > 10) return { verdict: "permerror", matched: "max-depth" };
    let rec = overrideRec;
    if (!rec) {
      if (!resolveTxt) return { verdict: "temperror", matched: "" };
      let txts = [];
      try { txts = (await resolveTxt(dom)) || []; }
      catch (e) { warnings.push(`TXT lookup error for ${dom}: ${e.message}`); return { verdict: "temperror", matched: "" }; }
      const spfs = txts.filter(t => /^v=spf1(?:\s|$)/i.test(String(t).trim()));
      if (!spfs.length) return { verdict: "none", matched: "" };
      if (spfs.length > 1) return { verdict: "permerror", matched: "multiple-spf-records" };
      rec = spfs[0];
    }
    trace.push({ domain: dom, record: rec, depth });
    const parsed = parseSpfRecord(rec);

    for (const m of parsed.mechanisms) {
      const low = m.bare.toLowerCase();
      if (low === "all") {
        return { verdict: qualToVerdict(m.qualifier), matched: m.raw };
      }
      if (low.startsWith("ip4:")) {
        if (!isV6 && ipv4InCidr(cleanIp, m.bare.slice(4))) {
          return { verdict: qualToVerdict(m.qualifier), matched: m.raw };
        }
        continue;
      }
      if (low.startsWith("ip6:")) {
        if (isV6 && ipv6InCidr(cleanIp, m.bare.slice(4))) {
          return { verdict: qualToVerdict(m.qualifier), matched: m.raw };
        }
        continue;
      }
      if (low.startsWith("include:")) {
        if (++lookups > maxLookups) return { verdict: "permerror", matched: `lookup-limit(${lookups})` };
        const incDom = expandSpfMacro(m.bare.slice(8), { ip: cleanIp, mailFrom, domain: dom, helo });
        const sub = await checkHost(incDom, "", depth + 1);
        if (sub.verdict === "pass") return { verdict: qualToVerdict(m.qualifier), matched: `${m.raw} -> ${sub.matched}` };
        if (sub.verdict === "permerror" || sub.verdict === "none") {
          if (sub.verdict === "none") voidLookups++;
          return { verdict: "permerror", matched: m.raw };
        }
        if (sub.verdict === "temperror") return { verdict: "temperror", matched: m.raw };
        continue;
      }
      if (/^a(?::|\/|$)/i.test(m.bare)) {
        if (++lookups > maxLookups) return { verdict: "permerror", matched: `lookup-limit(${lookups})` };
        const rest = m.bare.slice(1);
        const [domPart, cidrPart] = rest.startsWith(":") ? rest.slice(1).split("/") : ["", rest.replace(/^\//, "")];
        const targetDom = domPart ? expandSpfMacro(domPart, { ip: cleanIp, mailFrom, domain: dom, helo }) : dom;
        const ips = await resolveHostIps(targetDom, { resolveA, resolveAaaa });
        if (!ips.v4.length && !ips.v6.length) voidLookups++;
        const list = isV6 ? ips.v6 : ips.v4;
        const prefix = cidrPart || (isV6 ? "128" : "32");
        if (list.some(a => isV6 ? ipv6InCidr(cleanIp, `${a}/${prefix}`) : ipv4InCidr(cleanIp, `${a}/${prefix}`))) {
          return { verdict: qualToVerdict(m.qualifier), matched: m.raw };
        }
        continue;
      }
      if (/^mx(?::|\/|$)/i.test(m.bare)) {
        if (++lookups > maxLookups) return { verdict: "permerror", matched: `lookup-limit(${lookups})` };
        const rest = m.bare.slice(2);
        const [domPart, cidrPart] = rest.startsWith(":") ? rest.slice(1).split("/") : ["", rest.replace(/^\//, "")];
        const targetDom = domPart ? expandSpfMacro(domPart, { ip: cleanIp, mailFrom, domain: dom, helo }) : dom;
        const mxs = resolveMx ? (await resolveMx(targetDom).catch(() => [])) : [];
        if (!mxs.length) voidLookups++;
        const prefix = cidrPart || (isV6 ? "128" : "32");
        for (const mx of mxs.slice(0, 10)) {
          const host = typeof mx === "string" ? mx : mx.host;
          const ips = await resolveHostIps(host, { resolveA, resolveAaaa });
          const list = isV6 ? ips.v6 : ips.v4;
          if (list.some(a => isV6 ? ipv6InCidr(cleanIp, `${a}/${prefix}`) : ipv4InCidr(cleanIp, `${a}/${prefix}`))) {
            return { verdict: qualToVerdict(m.qualifier), matched: `${m.raw} (${host})` };
          }
        }
        continue;
      }
      if (low.startsWith("exists:")) {
        if (++lookups > maxLookups) return { verdict: "permerror", matched: `lookup-limit(${lookups})` };
        const target = expandSpfMacro(m.bare.slice(7), { ip: cleanIp, mailFrom, domain: dom, helo });
        const hits = resolveA ? (await resolveA(target).catch(() => [])) : [];
        if (!hits.length) voidLookups++;
        else return { verdict: qualToVerdict(m.qualifier), matched: m.raw };
        continue;
      }
      if (low.startsWith("ptr")) {
        if (++lookups > maxLookups) return { verdict: "permerror", matched: `lookup-limit(${lookups})` };
        warnings.push(`Skipped deprecated mechanism ${m.raw} in offline evaluator.`);
      }
    }

    const redir = parsed.modifiers.find(x => x.key === "redirect");
    if (redir) {
      if (++lookups > maxLookups) return { verdict: "permerror", matched: `lookup-limit(${lookups})` };
      const target = expandSpfMacro(redir.value, { ip: cleanIp, mailFrom, domain: dom, helo });
      return checkHost(target, "", depth + 1);
    }
    return { verdict: "neutral", matched: "default-fallthrough" };
  };

  const res = await checkHost(rootDom, draftRecord, 0);
  if (voidLookups > 2) warnings.push(`Void lookup count is ${voidLookups} (>2 limit per RFC 7208 §4.6.4 risk).`);
  return {
    domain: rootDom,
    ip: cleanIp,
    verdict: res.verdict,
    matchedMechanism: res.matched,
    lookups,
    voidLookups,
    permError: res.verdict === "permerror",
    trace,
    warnings,
  };
}

/**
 * Flatten an SPF tree into deduplicated `ip4:` / `ip6:` CIDRs to eliminate the 10-lookup ceiling.
 */
export async function flattenSpf({
  domain,
  record = "",
  resolveTxt = null,
  resolveA = null,
  resolveAaaa = null,
  resolveMx = null,
  keepIncludes = [],
}) {
  const rootDom = getDomain(domain);
  const keepSet = new Set((keepIncludes || []).map(x => String(x).toLowerCase()));
  const v4Set = new Set();
  const v6Set = new Set();
  const kept = [];
  const warnings = [];
  const seen = new Set();
  let allQual = "~all";
  let originalLookups = 0;

  const walk = async (dom, overrideRec = "", depth = 0) => {
    if (depth > 10 || seen.has(dom)) return;
    seen.add(dom);
    let rec = overrideRec;
    if (!rec) {
      const txts = resolveTxt ? ((await resolveTxt(dom).catch(() => [])) || []) : [];
      const spfs = txts.filter(t => /^v=spf1(?:\s|$)/i.test(String(t).trim()));
      if (!spfs.length) { warnings.push(`No SPF record found at ${dom}`); return; }
      rec = spfs[0];
    }
    const parsed = parseSpfRecord(rec);
    for (const m of parsed.mechanisms) {
      const low = m.bare.toLowerCase();
      if (low === "all") { if (depth === 0) allQual = m.raw; continue; }
      if (low.startsWith("ip4:")) { if (m.qualifier === "+") v4Set.add(m.bare); continue; }
      if (low.startsWith("ip6:")) { if (m.qualifier === "+") v6Set.add(m.bare); continue; }
      if (low.startsWith("include:")) {
        originalLookups++;
        const inc = m.bare.slice(8).toLowerCase();
        if (keepSet.has(inc)) kept.push(`include:${inc}`);
        else await walk(inc, "", depth + 1);
        continue;
      }
      if (/^a(?::|\/|$)/i.test(m.bare)) {
        originalLookups++;
        const rest = m.bare.slice(1);
        const [domPart, cidr] = rest.startsWith(":") ? rest.slice(1).split("/") : ["", rest.replace(/^\//, "")];
        const ips = await resolveHostIps(domPart || dom, { resolveA, resolveAaaa });
        for (const a of ips.v4) v4Set.add(`ip4:${a}${cidr && Number(cidr) < 32 ? "/" + cidr : ""}`);
        for (const a of ips.v6) v6Set.add(`ip6:${a}${cidr && Number(cidr) < 128 ? "/" + cidr : ""}`);
        continue;
      }
      if (/^mx(?::|\/|$)/i.test(m.bare)) {
        originalLookups++;
        const rest = m.bare.slice(2);
        const [domPart, cidr] = rest.startsWith(":") ? rest.slice(1).split("/") : ["", rest.replace(/^\//, "")];
        const mxs = resolveMx ? (await resolveMx(domPart || dom).catch(() => [])) : [];
        for (const mx of mxs) {
          const ips = await resolveHostIps(typeof mx === "string" ? mx : mx.host, { resolveA, resolveAaaa });
          for (const a of ips.v4) v4Set.add(`ip4:${a}${cidr && Number(cidr) < 32 ? "/" + cidr : ""}`);
          for (const a of ips.v6) v6Set.add(`ip6:${a}${cidr && Number(cidr) < 128 ? "/" + cidr : ""}`);
        }
      }
    }
    const redir = parsed.modifiers.find(x => x.key === "redirect");
    if (redir) {
      originalLookups++;
      await walk(redir.value.toLowerCase(), "", depth + 1);
    }
  };

  await walk(rootDom, record, 0);
  const parts = ["v=spf1", ...kept, ...[...v4Set].sort(), ...[...v6Set].sort(), allQual];
  const flattenedRecord = parts.join(" ");
  if (flattenedRecord.length > 450) {
    warnings.push(`Flattened SPF is ${flattenedRecord.length} bytes (>450B UDP risk); consider keeping volatile includes.`);
  }
  return {
    domain: rootDom,
    flattenedRecord,
    bindSplit: formatBindSplitTxt(flattenedRecord),
    originalLookups,
    flattenedLookups: kept.length,
    ipv4Count: v4Set.size,
    ipv6Count: v6Set.size,
    byteLength: flattenedRecord.length,
    warnings,
  };
}

// ============================================================
// 3. DMARCbis (RFC 9989, May 2026) Adjuster, Simulator & RUA XML
// ============================================================

export function parseDmarcTags(raw) {
  const tags = {};
  for (const seg of String(raw || "").split(";")) {
    const eq = seg.indexOf("=");
    if (eq <= 0) continue;
    tags[seg.slice(0, eq).trim().toLowerCase()] = seg.slice(eq + 1).trim();
  }
  return tags;
}

export function buildDmarcRecord(spec = {}) {
  const parts = ["v=DMARC1"];
  const p = String(spec.p || "none").toLowerCase();
  parts.push(`p=${p}`);
  if (spec.sp) parts.push(`sp=${String(spec.sp).toLowerCase()}`);
  if (spec.np) parts.push(`np=${String(spec.np).toLowerCase()}`);
  if (spec.psd && spec.psd !== "u") parts.push(`psd=${String(spec.psd).toLowerCase()}`);
  if (spec.t === true || spec.t === "y") parts.push("t=y");
  if (spec.adkim) parts.push(`adkim=${String(spec.adkim).toLowerCase()}`);
  if (spec.aspf) parts.push(`aspf=${String(spec.aspf).toLowerCase()}`);
  if (spec.fo && spec.fo !== "0") parts.push(`fo=${spec.fo}`);
  if (spec.rua) parts.push(`rua=${String(spec.rua).trim()}`);
  if (spec.ruf) parts.push(`ruf=${String(spec.ruf).trim()}`);
  if (spec.auth) parts.push(`auth=${String(spec.auth).trim()}`);
  if (!spec.stripHistoricTags) {
    if (spec.pct !== undefined && spec.pct !== "") parts.push(`pct=${spec.pct}`);
    if (spec.rf) parts.push(`rf=${spec.rf}`);
    if (spec.ri) parts.push(`ri=${spec.ri}`);
  }
  return parts.join("; ");
}

export function lintDmarcRecord(raw) {
  const tags = parseDmarcTags(raw);
  const issues = [];
  if (tags.v !== "DMARC1") issues.push({ severity: "error", message: "DMARC record must start with v=DMARC1." });
  const p = (tags.p || "none").toLowerCase();
  if (!["none", "quarantine", "reject"].includes(p)) issues.push({ severity: "error", message: `Invalid p=${p}` });
  for (const k of ["sp", "np"]) {
    if (tags[k] && !["none", "quarantine", "reject"].includes(tags[k].toLowerCase())) {
      issues.push({ severity: "error", message: `Invalid ${k}=${tags[k]}` });
    }
  }
  for (const k of ["adkim", "aspf"]) {
    if (tags[k] && !["r", "s"].includes(tags[k].toLowerCase())) {
      issues.push({ severity: "error", message: `Invalid ${k}=${tags[k]} (expected r or s).` });
    }
  }
  if (tags.psd && !["y", "n", "u"].includes(tags.psd.toLowerCase())) {
    issues.push({ severity: "error", message: `Invalid psd=${tags.psd} (expected y, n, or u).` });
  }
  for (const hist of ["pct", "rf", "ri"]) {
    if (tags[hist] !== undefined) issues.push({ severity: "warning", message: `Historic RFC 7489 tag "${hist}=" was removed in RFC 9989 (DMARCbis).` });
  }
  if (!tags.rua) issues.push({ severity: "info", message: "No rua= aggregate reporting URI configured." });
  return { ok: !issues.some(i => i.severity === "error"), tags, issues };
}

/**
 * RFC 9989 §7.1 external report authorization verification:
 * checks `<authorDomain>._report._dmarc.<reportDomain>`.
 */
export async function checkDmarcExternalReporting(authorDomain, dmarcRaw, resolveTxt) {
  const aDom = getDomain(authorDomain);
  const tags = parseDmarcTags(dmarcRaw);
  const uris = [...(tags.rua || "").split(","), ...(tags.ruf || "").split(",")].map(s => s.trim()).filter(Boolean);
  const checks = [];
  for (const uri of uris) {
    const addr = uri.replace(/^mailto:/i, "").split("!")[0].trim();
    const rDom = getDomain(addr);
    if (!rDom || rDom === aDom) continue;
    const qname = `${aDom}._report._dmarc.${rDom}`;
    try {
      const txts = (await resolveTxt(qname)) || [];
      const authorized = txts.some(t => /^v=DMARC1\b/i.test(String(t).trim()));
      checks.push({ uri, reportDomain: rDom, qname, authorized, records: txts });
    } catch (e) {
      checks.push({ uri, reportDomain: rDom, qname, authorized: false, error: e.message });
    }
  }
  return { authorDomain: aDom, checks, allAuthorized: checks.every(c => c.authorized) };
}

function isDomainAligned(d1, d2, org1, org2, strict = false) {
  if (!d1 || !d2) return false;
  if (strict) return d1 === d2;
  return d1 === d2 || (org1 && org2 && org1 === org2) || d1.endsWith("." + org2) || d2.endsWith("." + org1);
}

/**
 * Full DMARCbis What-If Simulator (supports live DNS OR draft DMARC/SPF overrides!).
 */
export async function simulateDmarc({
  fromAddr,
  mailFromAddr = "",
  sendingIp = "",
  dkimResults = [],
  draftDmarc = "",
  draftSpf = "",
  resolver = {},
}) {
  const fromDom = getDomain(fromAddr);
  const envDom = getDomain(mailFromAddr) || fromDom;
  const resolveTxt = resolver.resolveTxt || null;

  let dmarcInfo;
  if (draftDmarc) {
    const tags = parseDmarcTags(draftDmarc);
    const p = (tags.p || "none").toLowerCase();
    const testMode = (tags.t || "n").toLowerCase() === "y";
    const eff = testMode ? (p === "reject" ? "quarantine" : "none") : p;
    const labels = fromDom.split(".");
    dmarcInfo = {
      found: true,
      policy: p,
      effectivePolicy: eff,
      testMode,
      adkim: (tags.adkim || "r").toLowerCase(),
      aspf: (tags.aspf || "r").toLowerCase(),
      orgDomain: labels.length >= 2 ? labels.slice(-2).join(".") : fromDom,
      source: "draft",
    };
  } else if (resolveTxt) {
    dmarcInfo = await dmarcTreeWalk(fromDom, resolveTxt);
  } else {
    dmarcInfo = { found: false, policy: "none", effectivePolicy: "none", adkim: "r", aspf: "r", orgDomain: fromDom };
  }

  let spfEval = { verdict: "none", matchedMechanism: "", lookups: 0 };
  if (sendingIp || draftSpf) {
    spfEval = await evaluateSpf({
      ip: sendingIp || "0.0.0.0",
      mailFrom: mailFromAddr || fromAddr,
      domain: envDom,
      draftRecord: draftSpf,
      resolveTxt,
      resolveA: resolver.resolveA || null,
      resolveAaaa: resolver.resolveAaaa || null,
      resolveMx: resolver.resolveMx || null,
    });
  }
  const envLabels = envDom.split(".");
  const envOrg = envLabels.length >= 2 ? envLabels.slice(-2).join(".") : envDom;
  const spfAligned = spfEval.verdict === "pass" && isDomainAligned(fromDom, envDom, dmarcInfo.orgDomain, envOrg, dmarcInfo.aspf === "s");

  let dkimPass = false;
  let dkimAligned = false;
  for (const dr of dkimResults || []) {
    if (dr.status === "pass" || dr.result === "pass") {
      dkimPass = true;
      const dDom = getDomain(dr.d || dr.domain || "");
      const dLabels = dDom.split(".");
      const dOrg = dLabels.length >= 2 ? dLabels.slice(-2).join(".") : dDom;
      if (isDomainAligned(fromDom, dDom, dmarcInfo.orgDomain, dOrg, dmarcInfo.adkim === "s")) {
        dkimAligned = true;
      }
    }
  }

  const pass = spfAligned || dkimAligned;
  const disposition = pass ? "none" : dmarcInfo.effectivePolicy;
  return {
    fromDomain: fromDom,
    mailFromDomain: envDom,
    verdict: pass ? "pass" : "fail",
    disposition,
    policy: dmarcInfo.policy,
    effectivePolicy: dmarcInfo.effectivePolicy,
    testMode: !!dmarcInfo.testMode,
    orgDomain: dmarcInfo.orgDomain,
    spfVerdict: spfEval.verdict,
    spfMatched: spfEval.matchedMechanism,
    spfLookups: spfEval.lookups,
    spfAligned,
    dkimPass,
    dkimAligned,
  };
}

/**
 * Parse DMARC aggregate RUA report XML or gzip-compressed `.xml.gz` (`Uint8Array`).
 */
export async function parseDmarcRuaXml(input) {
  let xml = "";
  if (input instanceof Uint8Array) {
    // Check gzip magic 0x1F 0x8B
    if (input.length >= 2 && input[0] === 0x1f && input[1] === 0x8b) {
      if (typeof DecompressionStream === "undefined") {
        throw new Error("DecompressionStream('gzip') unavailable in this runtime.");
      }
      const stream = new Blob([input]).stream().pipeThrough(new DecompressionStream("gzip"));
      xml = await new Response(stream).text();
    } else {
      xml = UTF8_DEC.decode(input);
    }
  } else {
    xml = String(input || "");
  }

  const tagVal = (block, tag) => block.match(new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`, "i"))?.[1]?.trim() || "";
  const meta = tagVal(xml, "report_metadata");
  const pol = tagVal(xml, "policy_published");

  let totalMessages = 0, spfPass = 0, dkimPass = 0, alignedPass = 0;
  const dispositions = {};
  const sourceMap = new Map();

  for (const m of xml.matchAll(/<record>([\s\S]*?)<\/record>/gi)) {
    const rec = m[1];
    const ip = tagVal(rec, "source_ip");
    const count = Number(tagVal(rec, "count")) || 0;
    const disp = tagVal(rec, "disposition") || "none";
    const dkimEv = tagVal(rec, "dkim").toLowerCase();
    const spfEv = tagVal(rec, "spf").toLowerCase();
    totalMessages += count;
    dispositions[disp] = (dispositions[disp] || 0) + count;
    if (spfEv === "pass") spfPass += count;
    if (dkimEv === "pass") dkimPass += count;
    if (spfEv === "pass" || dkimEv === "pass") alignedPass += count;
    const prev = sourceMap.get(ip) || { ip, count: 0, spf: spfEv, dkim: dkimEv, disposition: disp };
    prev.count += count;
    sourceMap.set(ip, prev);
  }

  const beginSec = Number(tagVal(meta, "begin")) || 0;
  const endSec = Number(tagVal(meta, "end")) || 0;
  return {
    orgName: tagVal(meta, "org_name"),
    reportId: tagVal(meta, "report_id"),
    dateBegin: beginSec ? new Date(beginSec * 1000).toISOString() : "",
    dateEnd: endSec ? new Date(endSec * 1000).toISOString() : "",
    domain: tagVal(pol, "domain"),
    policy: tagVal(pol, "p"),
    totalMessages,
    passRatePct: totalMessages ? Math.round((alignedPass / totalMessages) * 1000) / 10 : 0,
    spfPass,
    dkimPass,
    alignedPass,
    dispositions,
    sources: [...sourceMap.values()].sort((a, b) => b.count - a.count),
  };
}

// ============================================================
// 4. DKIM Record Builder, SPKI Bit Auditor, Scanner & Rotation
// ============================================================

export const DEFAULT_DKIM_SELECTORS = Object.freeze([
  "default", "selector1", "selector2", "google", "s1", "s2", "k1", "k2",
  "mail", "dkim", "smtp", "mandrill", "mg", "fm1", "fm2", "zmail", "brevo1",
  "pm", "protonmail", "ses", "ed25519", "rsa", "2026", "2025",
]);

export function buildDkimTxtRecord({
  k = "rsa",
  publicKeyB64 = "",
  testing = false,
  strictSubdomain = false,
  hashes = "",
  notes = "",
  revoke = false,
} = {}) {
  if (revoke) {
    const record = "v=DKIM1; p=";
    return { record, bindSplit: formatBindSplitTxt(record) };
  }
  const parts = ["v=DKIM1", `k=${String(k || "rsa").toLowerCase()}`];
  if (hashes) parts.push(`h=${hashes}`);
  const flags = [];
  if (testing) flags.push("y");
  if (strictSubdomain) flags.push("s");
  if (flags.length) parts.push(`t=${flags.join(":")}`);
  if (notes) parts.push(`n=${notes}`);
  parts.push(`p=${String(publicKeyB64 || "").replace(/\s+/g, "")}`);
  const record = parts.join("; ");
  return { record, bindSplit: formatBindSplitTxt(record) };
}

function readDerTlv(b, off) {
  if (off >= b.length) return null;
  const tag = b[off];
  let len = b[off + 1];
  if (len === undefined) return null;
  let hdr = 2;
  if (len >= 0x80) {
    const n = len & 0x7f;
    if (!n || n > 4 || off + 2 + n > b.length) return null;
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | b[off + 2 + i];
    hdr = 2 + n;
  }
  const valueStart = off + hdr;
  const valueEnd = valueStart + len;
  if (valueEnd > b.length) return null;
  return { tag, start: off, valueStart, valueEnd, end: valueEnd, value: b.subarray(valueStart, valueEnd) };
}

function rsaModulusBitsFromSpkiDer(spkiDer) {
  const outer = readDerTlv(spkiDer, 0);
  if (!outer || outer.tag !== 0x30) return 0;
  const algId = readDerTlv(spkiDer, outer.valueStart);
  if (!algId) return 0;
  const bitStr = readDerTlv(spkiDer, algId.end);
  if (!bitStr || bitStr.tag !== 0x03 || bitStr.value.length < 2) return 0;
  const rsaPub = bitStr.value.subarray(1); // skip unused-bits byte
  const rsaSeq = readDerTlv(rsaPub, 0);
  if (!rsaSeq || rsaSeq.tag !== 0x30) return 0;
  const modInt = readDerTlv(rsaPub, rsaSeq.valueStart);
  if (!modInt || modInt.tag !== 0x02) return 0;
  let modBytes = modInt.value;
  while (modBytes.length > 0 && modBytes[0] === 0) modBytes = modBytes.subarray(1);
  return modBytes.length * 8;
}

export function auditDkimTxtRecord(rawTxt, { localPublicKeyB64 = "" } = {}) {
  const parsed = parseDkimPublicKeyTxt(rawTxt);
  const issues = [];
  if (parsed.revoked) {
    return { valid: false, revoked: true, k: parsed.k || "rsa", keyBits: 0, strength: "revoked", flags: parsed.t || "", localMatch: null, issues: ["Key is revoked (empty p=)."] };
  }
  if (!parsed.valid) {
    return { valid: false, revoked: false, k: "", keyBits: 0, strength: "critical", flags: "", localMatch: null, issues: [parsed.error || "Invalid DKIM TXT record."] };
  }
  let keyBits = 0;
  let strength = "strong";
  const k = (parsed.k || "rsa").toLowerCase();
  if (k === "ed25519") {
    const raw = b64ToBytes(parsed.p);
    keyBits = raw.length * 8;
    if (raw.length !== 32) { strength = "critical"; issues.push(`Invalid Ed25519 public key length: ${raw.length} bytes (expected 32).`); }
  } else {
    try {
      keyBits = rsaModulusBitsFromSpkiDer(b64ToBytes(parsed.p));
      if (keyBits < 1024) { strength = "critical"; issues.push(`RSA key is dangerously short (${keyBits}-bit).`); }
      else if (keyBits < 2048) { strength = "weak"; issues.push(`RSA-${keyBits} is weak/deprecated; upgrade to RSA-2048+.`); }
    } catch (e) {
      strength = "critical";
      issues.push(`Failed to decode SPKI DER: ${e.message}`);
    }
  }
  if ((parsed.t || "").includes("y")) issues.push("Testing flag t=y is enabled; receivers may treat DKIM failures softly.");
  let localMatch = null;
  if (localPublicKeyB64) {
    localMatch = parsed.p === String(localPublicKeyB64).replace(/\s+/g, "");
    if (!localMatch) issues.push("Local private key does NOT match published DNS p= value.");
  }
  return { valid: true, revoked: false, k, keyBits, strength, flags: parsed.t || "", localMatch, issues };
}

export async function scanDkimSelectors(domain, selectors = DEFAULT_DKIM_SELECTORS, resolveTxt) {
  const dom = getDomain(domain);
  const list = (Array.isArray(selectors) ? selectors : String(selectors || "").split(/[\s,;]+/))
    .map(s => s.trim()).filter(Boolean);
  const found = [];
  await Promise.all(list.map(async (sel) => {
    const qname = `${sel}._domainkey.${dom}`;
    try {
      const txts = (await resolveTxt(qname)) || [];
      const dkimTxt = txts.find(t => /p=|v=DKIM1/i.test(String(t)));
      if (dkimTxt) found.push({ selector: sel, qname, raw: dkimTxt, audit: auditDkimTxtRecord(dkimTxt) });
    } catch {}
  }));
  found.sort((a, b) => a.selector.localeCompare(b.selector));
  return { domain: dom, scannedCount: list.length, found };
}

export async function planDkimRotation({ domain, oldSelector = "s1", newSelector = "s2", dualEd25519 = true, ttl = 3600 } = {}) {
  const dom = getDomain(domain);
  const rsa = await generateDkimKeyPair({ algorithm: "rsa-2048" });
  const ed = dualEd25519 ? await generateDkimKeyPair({ algorithm: "ed25519" }) : null;
  const records = [
    { name: `${newSelector}._domainkey.${dom}`, type: "TXT", value: rsa.dnsRecord, ttl },
  ];
  if (ed) {
    records.push({ name: `${newSelector}-ed._domainkey.${dom}`, type: "TXT", value: ed.dnsRecord, ttl });
  }
  return {
    domain: dom,
    oldSelector,
    newSelector,
    rsaKey: rsa,
    edKey: ed,
    records,
    steps: [
      `1. Publish new TXT record(s) at ${records.map(r => r.name).join(" and ")} (TTL ${ttl}s) and wait for propagation.`,
      `2. Switch FreeRedirect signing to selector "${newSelector}"${ed ? ` (+ dual Ed25519 "${newSelector}-ed")` : ""} and verify via Test / Bcc-SMTP.`,
      `3. After 48h, revoke "${oldSelector}._domainkey.${dom}" by replacing it with "v=DKIM1; p=" (then delete after 7 days).`,
    ],
  };
}

// ============================================================
// 5. Companion Builders (MTA-STS / TLS-RPT / BIMI / DANE TLSA)
// ============================================================

export function buildMtaStsBundle({ domain, mode = "testing", mxPatterns = [], maxAge = 604800, id = "" }) {
  const dom = getDomain(domain);
  const verId = id || new Date().toISOString().replace(/\D/g, "").slice(0, 14);
  const mxs = (Array.isArray(mxPatterns) ? mxPatterns : String(mxPatterns || "").split(/[\s,;]+/)).map(x => x.trim()).filter(Boolean);
  const policyLines = [
    "version: STSv1",
    `mode: ${mode}`,
    ...mxs.map(mx => `mx: ${mx}`),
    `max_age: ${Number(maxAge) || 604800}`,
  ];
  return {
    txtName: `_mta-sts.${dom}`,
    txtValue: `v=STSv1; id=${verId}`,
    policyUrl: `https://mta-sts.${dom}/.well-known/mta-sts.txt`,
    policyText: policyLines.join("\n") + "\n",
  };
}

export function buildTlsRptRecord({ domain, rua }) {
  const dom = getDomain(domain);
  const val = String(rua || "").trim();
  const formatted = /^mailto:|^https:/i.test(val) ? val : `mailto:${val}`;
  return { txtName: `_smtp._tls.${dom}`, txtValue: `v=TLSRPTv1; rua=${formatted}` };
}

export function buildBimiRecord({ domain, selector = "default", logoUrl, vmcUrl = "" }) {
  const dom = getDomain(domain);
  return {
    txtName: `${selector}._bimi.${dom}`,
    txtValue: `v=BIMI1; l=${String(logoUrl || "").trim()}; a=${String(vmcUrl || "").trim()}`,
  };
}

/**
 * Compute an RFC 7671 / RFC 6698 DANE TLSA record directly from an X.509 PEM certificate.
 * `selector=1` extracts SubjectPublicKeyInfo (recommended); `selector=0` uses full certificate DER.
 * `matchingType=1` = SHA-256; `matchingType=2` = SHA-512; `matchingType=0` = exact DER hex.
 */
export async function buildDaneTlsaFromCertPem(certPem, { host, port = 25, usage = 3, selector = 1, matchingType = 1 } = {}) {
  const m = String(certPem || "").match(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/);
  if (!m) throw new Error("Expected PEM X.509 certificate (-----BEGIN CERTIFICATE-----).");
  const certDer = b64ToBytes(m[1]);
  let target = certDer;
  if (Number(selector) === 1) {
    const cert = readDerTlv(certDer, 0);
    const tbs = readDerTlv(certDer, cert.valueStart);
    let off = tbs.valueStart;
    let t = readDerTlv(certDer, off);
    if (t.tag === 0xa0) { off = t.end; t = readDerTlv(certDer, off); } // skip optional version [0]
    for (let i = 0; i < 5; i++) { off = t.end; t = readDerTlv(certDer, off); } // serial, alg, issuer, validity, subject -> SPKI
    target = certDer.subarray(t.start, t.end);
  }
  let digest = target;
  if (Number(matchingType) === 1) digest = new Uint8Array(await crypto.subtle.digest("SHA-256", target));
  else if (Number(matchingType) === 2) digest = new Uint8Array(await crypto.subtle.digest("SHA-512", target));
  const certDataHex = bytesToHex(digest);
  const cleanHost = String(host || "").trim().toLowerCase().replace(/\.$/, "");
  const qname = `_${Number(port) || 25}._tcp.${cleanHost}`;
  return {
    qname,
    usage: Number(usage),
    selector: Number(selector),
    matchingType: Number(matchingType),
    certDataHex,
    record: `${Number(usage)} ${Number(selector)} ${Number(matchingType)} ${certDataHex}`,
  };
}

// ============================================================
// 6. Zone-File Exporter (BIND / JSON / Terraform / Markdown)
// ============================================================

export function exportDnsRecords(records = [], format = "bind", { ttl = 3600 } = {}) {
  const fmt = String(format || "bind").toLowerCase();
  if (fmt === "json") return JSON.stringify(records, null, 2);
  if (fmt === "markdown") {
    const rows = [
      "| Name | Type | TTL | Value |",
      "| :--- | :--- | ---: | :--- |",
      ...records.map(r => `| \`${r.name}\` | ${r.type || "TXT"} | ${r.ttl || ttl} | \`${String(r.value).replace(/\|/g, "\\|")}\` |`),
    ];
    return rows.join("\n") + "\n";
  }
  if (fmt === "terraform") {
    return records.map((r, i) => {
      const id = `fr_${i}_${String(r.type || "txt").toLowerCase()}`;
      return `resource "dns_record" "${id}" {\n  name  = ${JSON.stringify(r.name)}\n  type  = ${JSON.stringify(r.type || "TXT")}\n  ttl   = ${r.ttl || ttl}\n  value = ${JSON.stringify(r.value)}\n}`;
    }).join("\n\n") + "\n";
  }
  // BIND zone file (splits TXT >250 chars per RFC 1035)
  return records.map(r => {
    const type = String(r.type || "TXT").toUpperCase();
    const val = type === "TXT" ? formatBindSplitTxt(String(r.value || ""), 250) : String(r.value || "");
    const fqdn = String(r.name || "").endsWith(".") ? r.name : `${r.name}.`;
    return `${fqdn} ${r.ttl || ttl} IN ${type} ${val}`;
  }).join("\n") + "\n";
}
