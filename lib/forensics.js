// Forensic Received: hop waterfall timeline, TLS/latency/clock-skew analyzer,
// and Authentication-Results parser.
// Pure ES module.

function splitHeaders(rawText) {
  const str = typeof rawText === "string" ? rawText : new TextDecoder("iso-8859-1").decode(rawText);
  const norm = str.replace(/\r\n|\r|\n/g, "\r\n");
  const hdrBlock = norm.split(/\r\n\r\n/, 1)[0];
  return hdrBlock ? hdrBlock.split(/\r\n(?![ \t])/) : [];
}

/**
 * Parse all `Received:` headers into chronological hop order (origin -> final destination)
 * with per-hop latency, clock skew warnings, IP extraction, and TLS protocol info.
 */
export function parseReceivedHops(rawText) {
  const lines = splitHeaders(rawText);
  const receivedRaw = lines
    .filter(l => /^received:/i.test(l))
    .map(l => l.replace(/^received:\s*/i, "").replace(/\r\n[ \t]+/g, " ").trim());

  // Reverse so hop 1 is earliest (origin) and last hop is newest (final receiver)
  const hops = receivedRaw.reverse().map((val, idx) => {
    const semi = val.lastIndexOf(";");
    const body = semi >= 0 ? val.slice(0, semi).trim() : val;
    const dateStr = semi >= 0 ? val.slice(semi + 1).trim() : "";
    const ts = dateStr ? Date.parse(dateStr) : NaN;

    const from = body.match(/\bfrom\s+([^\s(]+)(?:\s*\(([^)]+)\))?/i);
    const by = body.match(/\bby\s+([^\s(]+)(?:\s*\(([^)]+)\))?/i);
    const proto = body.match(/\bwith\s+([A-Z0-9_-]+)/i)?.[1] || "";
    const tls = body.match(/\b(TLSv?\d(?:\.\d)?|SSLv\d)\b/i)?.[1]
      || (body.match(/cipher=([^\s)]+)/i) ? "TLS" : "")
      || (/ESMTPS/i.test(proto) ? "TLS" : "");
    const ip = body.match(/\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{3,})\]/i)?.[1] || "";
    const queueId = body.match(/\bid\s+([^\s;]+)/i)?.[1] || "";

    return {
      hop: idx + 1,
      fromHost: from?.[1] || "",
      fromInfo: from?.[2] || "",
      byHost: by?.[1] || "",
      byInfo: by?.[2] || "",
      protocol: proto,
      tls: tls || "none/unknown",
      ip,
      queueId,
      dateStr,
      timestamp: Number.isNaN(ts) ? null : ts,
      deltaMs: null,
      clockSkew: false,
      raw: val,
    };
  });

  for (let i = 1; i < hops.length; i++) {
    const prev = hops[i - 1].timestamp;
    const curr = hops[i].timestamp;
    if (prev !== null && curr !== null) {
      hops[i].deltaMs = curr - prev;
      if (hops[i].deltaMs < -1000) hops[i].clockSkew = true;
    }
  }
  return hops;
}

/**
 * Parse every `Authentication-Results` header into structured method verdicts.
 */
export function parseAuthenticationResults(rawText) {
  const lines = splitHeaders(rawText);
  const out = [];
  for (const l of lines) {
    if (!/^authentication-results:/i.test(l)) continue;
    const val = l.replace(/^authentication-results:\s*/i, "").replace(/\r\n[ \t]+/g, " ").trim();
    const parts = val.split(";").map(p => p.trim()).filter(Boolean);
    const authservId = parts.shift() || "";
    const results = {};
    const details = [];
    for (const p of parts) {
      const m = p.match(/^([a-z0-9-]+)\s*=\s*([a-z0-9_-]+)(?:\s*(.*))?$/i);
      if (m) {
        const method = m[1].toLowerCase();
        const verdict = m[2].toLowerCase();
        const extra = (m[3] || "").trim();
        if (!results[method]) results[method] = verdict;
        details.push({ method, verdict, extra, raw: p });
      }
    }
    out.push({ authservId, results, details, raw: val });
  }
  return out;
}

export function analyzeMessageForensics(rawBytes) {
  const str = typeof rawBytes === "string" ? rawBytes : new TextDecoder("iso-8859-1").decode(rawBytes);
  const lines = splitHeaders(str);
  const get = (n) => lines.find(l => new RegExp(`^${n}:`, "i").test(l))?.replace(/^[^:]+:\s*/, "").replace(/\r\n[ \t]+/g, " ").trim() || "";
  const hops = parseReceivedHops(str);
  const authResults = parseAuthenticationResults(str);

  const clientHeaders = {};
  for (const h of ["User-Agent", "X-Mailer", "X-Originating-IP", "X-MimeOLE", "X-PHP-Originating-Script", "Organization", "Return-Path", "Message-ID", "Date", "From", "Reply-To", "Sender"]) {
    const v = get(h);
    if (v) clientHeaders[h] = v;
  }

  let totalTransitMs = null;
  const timed = hops.filter(h => h.timestamp !== null);
  if (timed.length >= 2) {
    totalTransitMs = timed[timed.length - 1].timestamp - timed[0].timestamp;
  }

  return {
    hopCount: hops.length,
    totalTransitMs,
    hasClockSkew: hops.some(h => h.clockSkew),
    hops,
    authResults,
    clientHeaders,
    dkimSigCount: lines.filter(l => /^dkim-signature:/i.test(l)).length,
    dkim2SigCount: lines.filter(l => /^dkim2-signature:/i.test(l)).length,
    arcSealCount: lines.filter(l => /^arc-seal:/i.test(l)).length,
  };
}
