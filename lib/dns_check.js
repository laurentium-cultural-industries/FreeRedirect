// Native-first DNS alignment & RFC 9989 (DMARCbis, May 2026) X-Ray module.
// Zero hardcoded third-party DNS URLs: callers pass a resolver (native DNS.sys.mjs
// or a user-configured custom DoH URL).
// Pure ES module (zero XPCOM / DOM imports).

import { parseDkimPublicKeyTxt } from "./dkim_verify.js";

function unquoteTxtData(data) {
  if (typeof data !== "string") return "";
  const chunks = data.match(/"(?:[^"\\]|\\.)*"/g);
  if (chunks) return chunks.map(c => c.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, "\\")).join("");
  return data.replace(/^"|"$/g, "");
}

/**
 * Create a DoH resolver ONLY for a user-supplied URL (e.g. corporate/self-hosted DoH).
 * No third-party endpoints are hardcoded anywhere in this module.
 */
export function createDohResolver(dohUrl, fetchImpl = globalThis.fetch) {
  const base = String(dohUrl || "").trim();
  if (!base) throw new Error("Custom DoH URL is empty.");
  const sep = base.includes("?") ? "&" : "?";
  const query = async (name, typeName, typeCode) => {
    const url = `${base}${sep}name=${encodeURIComponent(name)}&type=${encodeURIComponent(typeName)}`;
    const res = await fetchImpl(url, { headers: { Accept: "application/dns-json" } });
    if (!res.ok) throw new Error(`DoH HTTP ${res.status}`);
    const json = await res.json();
    return (json.Answer || []).filter(a => a.type === typeCode);
  };
  return {
    async resolveTxt(name) {
      const answers = await query(name, "TXT", 16);
      return answers.map(a => unquoteTxtData(a.data));
    },
    async resolveMx(name) {
      const answers = await query(name, "MX", 15);
      return answers.map(a => {
        const m = String(a.data || "").trim().match(/^(\d+)\s+(\S+?)\.?$/);
        return m ? { prio: Number(m[1]), host: m[2].toLowerCase() } : null;
      }).filter(Boolean).sort((x, y) => x.prio - y.prio);
    },
    async resolveTlsa(name) {
      const answers = await query(name, "TLSA", 52);
      return answers.map(a => String(a.data || "").trim());
    },
  };
}

function getDomain(addr) {
  const s = String(addr || "").trim();
  const box = (s.match(/<([^<>]+)>\s*$/)?.[1] || s).trim();
  const at = box.lastIndexOf("@");
  if (at < 0) return box.replace(/^@/, "").toLowerCase().replace(/\.$/, "");
  return box.slice(at + 1).toLowerCase().replace(/\.$/, "");
}

function parseDmarcRecord(raw) {
  const tags = {};
  for (const seg of String(raw || "").split(";")) {
    const eq = seg.indexOf("=");
    if (eq <= 0) continue;
    tags[seg.slice(0, eq).trim().toLowerCase()] = seg.slice(eq + 1).trim();
  }
  const historicTags = ["pct", "rf", "ri"].filter(t => Object.prototype.hasOwnProperty.call(tags, t));
  const rawPolicy = (tags.p || "none").toLowerCase();
  const testMode = (tags.t || "n").toLowerCase() === "y";
  // RFC 9989 §4.7: t=y requests receivers apply one level below published policy
  const effectivePolicy = testMode
    ? (rawPolicy === "reject" ? "quarantine" : (rawPolicy === "quarantine" ? "none" : "none"))
    : rawPolicy;
  const authMethods = tags.auth ? tags.auth.split(",").map(x => x.trim().toLowerCase()).filter(Boolean) : null;
  return {
    raw,
    tags,
    version: tags.v || "",
    policy: rawPolicy,
    effectivePolicy,
    subdomainPolicy: (tags.sp || rawPolicy).toLowerCase(),
    nonExistentPolicy: (tags.np || tags.sp || rawPolicy).toLowerCase(),
    psd: (tags.psd || "u").toLowerCase(),
    testMode,
    adkim: (tags.adkim || "r").toLowerCase(),
    aspf: (tags.aspf || "r").toLowerCase(),
    rua: tags.rua || "",
    ruf: tags.ruf || "",
    fo: tags.fo || "0",
    authMethods, // draft-chuang-dkim2-sender-policy-05 (Nov 2026)
    historicTags,
  };
}

/**
 * RFC 9989 (DMARCbis, May 2026) §4.10 DNS Tree Walk (max 8 queries).
 * Replaces the static Public Suffix List with live `_dmarc` traversal.
 */
export async function dmarcTreeWalk(authorDomain, resolveTxt) {
  const clean = getDomain(authorDomain);
  if (!clean) return { found: false, queries: [], policy: "none", effectivePolicy: "none", orgDomain: "", warnings: [] };

  const labels = clean.split(".").filter(Boolean);
  const queryOrder = [clean];
  // RFC 9989 §4.10: <=8 labels strip one label at a time; >8 labels jump straight to 7 labels
  if (labels.length > 8) {
    let cur = labels.slice(-7);
    while (cur.length >= 2 && queryOrder.length < 8) {
      queryOrder.push(cur.join("."));
      cur = cur.slice(1);
    }
  } else {
    let cur = labels.slice(1);
    while (cur.length >= 2 && queryOrder.length < 8) {
      queryOrder.push(cur.join("."));
      cur = cur.slice(1);
    }
  }

  const hits = [];
  const queries = [];
  const warnings = [];
  for (const dom of queryOrder) {
    const qname = `_dmarc.${dom}`;
    queries.push(qname);
    let txts = [];
    try {
      txts = (await resolveTxt(qname)) || [];
    } catch {
      continue;
    }
    const valid = txts.filter(r => /^v=DMARC1(?:\s*;|\s*$)/i.test(String(r).trim()));
    if (valid.length > 1) {
      warnings.push(`Multiple DMARC records at ${qname} — discarded per RFC 9989 §4.10.`);
      continue;
    }
    if (valid.length === 1) {
      const parsed = parseDmarcRecord(valid[0]);
      hits.push({ domain: dom, qname, ...parsed });
      if (parsed.historicTags.length) {
        warnings.push(`${qname} uses historic RFC 7489 tag(s) removed in RFC 9989: ${parsed.historicTags.join(", ")}.`);
      }
      if (parsed.psd === "n" || parsed.psd === "y") break;
    }
  }

  if (!hits.length) {
    return {
      found: false,
      authorDomain: clean,
      orgDomain: labels.length <= 2 ? clean : labels.slice(-2).join("."),
      queries,
      queryCount: queries.length,
      policy: "none",
      effectivePolicy: "none",
      warnings,
      hits: [],
    };
  }

  // Determine Organizational Domain from longest to shortest hit (RFC 9989 §4.10)
  let orgDomain = hits[hits.length - 1].domain;
  for (const h of hits) {
    if (h.psd === "n") { orgDomain = h.domain; break; }
    if (h.psd === "y" && h.domain !== clean) {
      const idx = labels.length - h.domain.split(".").length;
      if (idx > 0) orgDomain = labels.slice(idx - 1).join(".");
      break;
    }
  }

  const chosen = hits[0]; // exact author hit or closest ancestor
  return {
    found: true,
    authorDomain: clean,
    checkedAt: chosen.domain,
    qname: chosen.qname,
    orgDomain,
    queries,
    queryCount: queries.length,
    ...chosen,
    warnings,
    hits,
  };
}

/**
 * Recursive SPF lookup counter (RFC 7208 §4.6.4 max 10 DNS-querying mechanisms).
 */
export async function checkSpfTree(domain, resolveTxt, maxLookups = 10) {
  const seen = new Set();
  let lookups = 0;
  let rootRecord = "";
  let multipleRecords = 0;
  const warnings = [];
  const trace = [];

  async function walk(dom, depth) {
    if (depth > 10 || seen.has(dom)) return;
    seen.add(dom);
    let txts = [];
    try { txts = (await resolveTxt(dom)) || []; }
    catch (e) { warnings.push(`SPF lookup failed for ${dom}: ${e.message}`); return; }
    const spfs = txts.filter(r => /^v=spf1(?:\s|$)/i.test(String(r).trim()));
    if (!spfs.length) {
      if (depth === 0) warnings.push(`No v=spf1 record at ${dom}.`);
      return;
    }
    if (spfs.length > 1) {
      multipleRecords = spfs.length;
      warnings.push(`Multiple (${spfs.length}) SPF records at ${dom} — PermError!`);
    }
    const rec = spfs[0];
    if (depth === 0) rootRecord = rec;
    trace.push({ domain: dom, record: rec, depth });
    const terms = rec.trim().split(/\s+/).slice(1);
    for (const term of terms) {
      const bare = term.replace(/^[+\-~?]/, "");
      if (/^include:/i.test(bare)) {
        lookups++;
        if (lookups <= maxLookups + 2) await walk(bare.slice(8).toLowerCase(), depth + 1);
      } else if (/^(a|mx|ptr|exists)(?::|\/|$)/i.test(bare)) {
        lookups++;
      } else if (/^redirect=/i.test(bare)) {
        lookups++;
        if (lookups <= maxLookups + 2) await walk(bare.slice(9).toLowerCase(), depth + 1);
      }
      if (/^ptr(?::|$)/i.test(bare)) {
        warnings.push(`Deprecated SPF mechanism "ptr" found at ${dom}.`);
      }
    }
  }

  await walk(getDomain(domain), 0);
  const permError = multipleRecords > 1 || lookups > maxLookups;
  if (lookups > maxLookups) warnings.push(`SPF exceeds RFC 7208 10-lookup limit (${lookups} lookups — PermError).`);
  const qual = rootRecord.match(/([~\-?+])all\b/i)?.[1] || "";
  return {
    domain: getDomain(domain),
    record: rootRecord,
    lookups,
    limit: maxLookups,
    qualifier: qual,
    multipleRecords,
    permError,
    warnings,
    trace,
  };
}

/**
 * Compare a local DKIM public key (base64 SPKI for RSA or raw 32-byte for Ed25519) against DNS.
 */
export async function checkDkimKeyMatch(localPublicKeyB64, domain, selector, resolveTxt) {
  const d = getDomain(domain);
  const s = String(selector || "").trim();
  const qname = `${s}._domainkey.${d}`;
  if (!d || !s) return { status: "info", qname, detail: "Provide DKIM domain and selector." };
  if (!resolveTxt) return { status: "warn", qname, detail: "No DNS resolver configured." };
  let txts;
  try { txts = (await resolveTxt(qname)) || []; }
  catch (e) { return { status: "warn", qname, detail: `DNS lookup failed: ${e.message}` }; }
  const parsed = txts.map(parseDkimPublicKeyTxt);
  const rec = parsed.find(k => k.valid) || parsed.find(k => k.revoked);
  if (!rec) return { status: "missing", qname, detail: `No DKIM TXT record published at ${qname}.` };
  if (rec.revoked) return { status: "revoked", qname, detail: `DKIM key at ${qname} is revoked (empty p=).` };
  if (!localPublicKeyB64) {
    return { status: "published", qname, k: rec.k, detail: `Public key published at ${qname} (k=${rec.k}).` };
  }
  const normLocal = String(localPublicKeyB64).replace(/\s+/g, "");
  const match = rec.p === normLocal;
  return {
    status: match ? "match" : "mismatch",
    qname,
    k: rec.k,
    detail: match
      ? `Local key matches DNS record at ${qname} byte-for-byte.`
      : `MISMATCH: Local public key differs from published DNS p= at ${qname}. Recipients will fail DKIM verification!`,
  };
}

export async function checkBimi(domain, resolveTxt, selector = "default") {
  const qname = `${selector}._bimi.${getDomain(domain)}`;
  try {
    const txts = (await resolveTxt(qname)) || [];
    const rec = txts.find(t => /^v=BIMI1\b/i.test(String(t).trim()));
    if (!rec) return { found: false, qname, detail: "No BIMI record published." };
    const l = rec.match(/\bl=([^;\s]*)/i)?.[1] || "";
    const a = rec.match(/\ba=([^;\s]*)/i)?.[1] || "";
    return { found: true, qname, record: rec, logoUrl: l, vmcUrl: a, detail: `BIMI found (l=${l || "empty"}, a=${a || "none"}).` };
  } catch (e) {
    return { found: false, qname, detail: `BIMI lookup failed: ${e.message}` };
  }
}

export async function checkMtaStsAndTlsRpt(domain, resolveTxt, fetchImpl = null) {
  const d = getDomain(domain);
  const stsQ = `_mta-sts.${d}`;
  const rptQ = `_smtp._tls.${d}`;
  let sts = { found: false, qname: stsQ };
  let rpt = { found: false, qname: rptQ };
  try {
    const txts = (await resolveTxt(stsQ)) || [];
    const rec = txts.find(t => /^v=STSv1\b/i.test(String(t).trim()));
    if (rec) {
      sts = { found: true, qname: stsQ, record: rec, id: rec.match(/\bid=([^;\s]+)/i)?.[1] || "" };
      if (fetchImpl) {
        try {
          const res = await fetchImpl(`https://mta-sts.${d}/.well-known/mta-sts.txt`);
          if (res.ok) sts.policy = await res.text();
        } catch {}
      }
    }
  } catch {}
  try {
    const txts = (await resolveTxt(rptQ)) || [];
    const rec = txts.find(t => /^v=TLSRPTv1\b/i.test(String(t).trim()));
    if (rec) rpt = { found: true, qname: rptQ, record: rec, rua: rec.match(/\brua=([^;]+)/i)?.[1]?.trim() || "" };
  } catch {}
  return { mtaSts: sts, tlsRpt: rpt };
}

export async function checkDaneTlsa(mxHosts = [], resolveTlsa = null) {
  if (!resolveTlsa) return { supported: false, records: [], detail: "TLSA resolver not available on this DNS backend (use custom DoH for DANE/TLSA)." };
  const records = [];
  for (const mx of mxHosts.slice(0, 5)) {
    const host = typeof mx === "string" ? mx : mx.host;
    const qname = `_25._tcp.${host.replace(/\.$/, "")}`;
    try {
      const ans = (await resolveTlsa(qname)) || [];
      records.push({ host, qname, count: ans.length, records: ans });
    } catch (e) {
      records.push({ host, qname, count: 0, error: e.message });
    }
  }
  return { supported: true, records };
}

function isAligned(d1, d2, org1, org2, strict = false) {
  if (!d1 || !d2) return false;
  if (strict) return d1 === d2;
  return d1 === d2 || (org1 && org2 && org1 === org2) || d1.endsWith("." + org2) || d2.endsWith("." + org1);
}

/**
 * Full alignment check compatible with 3.5.0 callers, upgraded to RFC 9989 Tree Walk + SPF-10 + key-match.
 */
export async function checkDnsAlignment({
  fromAddr, mailFromAddr, dkimDomain, dkimSelector, localPublicKeyB64 = "",
  resolveTxt, dohUrl = "",
}) {
  const txtFn = resolveTxt || (dohUrl ? createDohResolver(dohUrl).resolveTxt : null);
  if (!txtFn) {
    return {
      ok: false,
      summary: "No DNS resolver available. Enable Thunderbird Experiment API (native OS DNS) or set a custom DoH URL.",
      checks: [{ label: "DNS Resolver", status: "warn", detail: "Zero third-party DoH endpoints are hardcoded. Configure a custom DoH URL or use TB 153 ESR native DNS." }],
    };
  }

  const fromDomain = getDomain(fromAddr);
  const envDomain = getDomain(mailFromAddr) || fromDomain;
  const checks = [];
  if (!fromDomain) {
    return {
      ok: false,
      summary: "No outgoing From domain found to check.",
      checks: [{ label: "From domain", status: "fail", detail: "Could not extract domain from outgoing From header." }],
    };
  }

  // 1. SPF (recursive 10-lookup check on MAIL FROM only — RFC 9989 strict)
  const spf = await checkSpfTree(envDomain, txtFn);
  checks.push({
    label: `SPF (${envDomain})`,
    status: spf.permError ? "fail" : (spf.record ? (spf.qualifier === "+" ? "warn" : "pass") : "warn"),
    detail: spf.record
      ? `${spf.lookups}/${spf.limit} DNS lookups · ${spf.record}${spf.warnings.length ? " | " + spf.warnings.join(" ") : ""}`
      : spf.warnings.join(" ") || "No v=spf1 TXT record published.",
  });

  // 2. DMARCbis RFC 9989 Tree Walk
  const dmarc = await dmarcTreeWalk(fromDomain, txtFn);
  if (!dmarc.found) {
    checks.push({ label: `DMARC (_dmarc.${fromDomain})`, status: "warn", detail: `No DMARC policy found (${dmarc.queryCount} Tree Walk queries).` });
  } else {
    const authInfo = dmarc.authMethods ? ` · auth=${dmarc.authMethods.join(",")}` : "";
    checks.push({
      label: `DMARC (${dmarc.qname}, ${dmarc.queryCount} q)`,
      status: dmarc.warnings.length ? "warn" : "pass",
      detail: `p=${dmarc.policy}${dmarc.testMode ? ` (t=y → effective ${dmarc.effectivePolicy})` : ""} · org=${dmarc.orgDomain} · adkim=${dmarc.adkim} · aspf=${dmarc.aspf}${authInfo}${dmarc.warnings.length ? " | " + dmarc.warnings.join(" ") : ""}`,
    });
  }

  // 3. SPF alignment (MAIL FROM vs From)
  const envWalk = envDomain === fromDomain ? dmarc : await dmarcTreeWalk(envDomain, txtFn);
  const spfAligned = isAligned(fromDomain, envDomain, dmarc.orgDomain, envWalk.orgDomain, dmarc.aspf === "s");
  checks.push({
    label: "SPF alignment (MAIL FROM)",
    status: spfAligned ? "pass" : (dmarc.effectivePolicy === "reject" || dmarc.effectivePolicy === "quarantine" ? "fail" : "warn"),
    detail: spfAligned
      ? `From (${fromDomain}) aligns with MAIL FROM (${envDomain}).`
      : `From (${fromDomain}) does NOT align with MAIL FROM (${envDomain}); rely on aligned DKIM.`,
  });

  // 4. DKIM selector & optional byte-for-byte local key match
  const effDkimDomain = getDomain(dkimDomain);
  const effSelector = String(dkimSelector || "").trim();
  let dkimOk = false;
  if (effSelector && effDkimDomain) {
    const km = await checkDkimKeyMatch(localPublicKeyB64, effDkimDomain, effSelector, txtFn);
    const dkWalk = effDkimDomain === fromDomain ? dmarc : await dmarcTreeWalk(effDkimDomain, txtFn);
    const dkimAligned = isAligned(fromDomain, effDkimDomain, dmarc.orgDomain, dkWalk.orgDomain, dmarc.adkim === "s");
    if (km.status === "match" || km.status === "published") {
      dkimOk = dkimAligned;
      checks.push({
        label: `DKIM (${km.qname})`,
        status: dkimAligned ? "pass" : "warn",
        detail: `${km.detail}${dkimAligned ? " Aligned with From." : ` WARNING: d=${effDkimDomain} does not align with ${fromDomain}.`}`,
      });
    } else {
      checks.push({ label: `DKIM (${km.qname})`, status: km.status === "missing" || km.status === "mismatch" || km.status === "revoked" ? "fail" : "warn", detail: km.detail });
    }
  } else {
    checks.push({ label: "DKIM check", status: "info", detail: "Provide a DKIM selector & domain to verify published key and local match." });
  }

  const dmarcPassLikely = (spfAligned && !!spf.record && !spf.permError) || dkimOk;
  const hasFail = checks.some(c => c.status === "fail");
  return {
    ok: !hasFail && dmarcPassLikely,
    dmarc,
    spf,
    summary: dmarcPassLikely
      ? `Alignment looks healthy for ${fromDomain} (MAIL FROM: ${envDomain}).`
      : `Potential delivery/alignment issue for ${fromDomain} (MAIL FROM: ${envDomain}, DMARC p=${dmarc.effectivePolicy}).`,
    checks,
  };
}

export async function runFullDnsXray({ fromAddr, mailFromAddr, dkimDomain, dkimSelector, localPublicKeyB64, resolveTxt, resolveMx, resolveTlsa, fetchImpl, dohUrl }) {
  const resolver = resolveTxt ? { resolveTxt, resolveMx, resolveTlsa } : (dohUrl ? createDohResolver(dohUrl) : null);
  if (!resolver?.resolveTxt) throw new Error("No DNS resolver available.");
  const fromDomain = getDomain(fromAddr);
  const alignment = await checkDnsAlignment({ fromAddr, mailFromAddr, dkimDomain, dkimSelector, localPublicKeyB64, resolveTxt: resolver.resolveTxt });
  const mx = resolver.resolveMx ? await resolver.resolveMx(fromDomain).catch(() => []) : [];
  const bimi = await checkBimi(fromDomain, resolver.resolveTxt);
  const transport = await checkMtaStsAndTlsRpt(fromDomain, resolver.resolveTxt, fetchImpl);
  const dane = await checkDaneTlsa(mx, resolver.resolveTlsa || null);
  return { fromDomain, alignment, mx, bimi, ...transport, dane };
}
