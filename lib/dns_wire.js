// Pure-JS RFC 1035 / RFC 8484 DNS Wire Protocol, Custom TCP/DoT/DoH Resolvers,
// Multi-Resolver Propagation Diff, FCrDNS (IPv4/IPv6), and User-Configured DNSBL Checker.
// ZERO hardcoded third-party DNS or RBL endpoints!
// Pure ES module (zero XPCOM / DOM imports).

export const DNS_TYPE = Object.freeze({
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  PTR: 12,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  SRV: 33,
  OPT: 41,
  TLSA: 52,
  CAA: 257,
});

const TYPE_BY_CODE = Object.freeze(
  Object.fromEntries(Object.entries(DNS_TYPE).map(([k, v]) => [v, k]))
);

export const RCODE_NAMES = Object.freeze({
  0: "NOERROR",
  1: "FORMERR",
  2: "SERVFAIL",
  3: "NXDOMAIN",
  4: "NOTIMP",
  5: "REFUSED",
  6: "YXDOMAIN",
  7: "YXRRSET",
  8: "NXRRSET",
  9: "NOTAUTH",
  10: "NOTZONE",
});

function resolveTypeCode(qtype) {
  if (typeof qtype === "number") return qtype;
  const upper = String(qtype || "TXT").trim().toUpperCase();
  if (DNS_TYPE[upper] !== undefined) return DNS_TYPE[upper];
  const n = Number(upper);
  if (Number.isInteger(n) && n > 0 && n < 65536) return n;
  throw new Error(`Unsupported DNS record type: ${qtype}`);
}

const UTF8_ENC = new TextEncoder();
const UTF8_DEC = new TextDecoder("utf-8", { fatal: false });

function encodeDnsName(name) {
  const clean = String(name || "").trim().replace(/\.$/, "");
  if (!clean) return new Uint8Array([0]);
  const labels = clean.split(".").filter(Boolean);
  const bytes = [];
  for (const label of labels) {
    const lb = UTF8_ENC.encode(label);
    if (lb.length > 63) throw new Error(`DNS label exceeds 63 octets: "${label}"`);
    bytes.push(lb.length, ...lb);
  }
  bytes.push(0);
  return new Uint8Array(bytes);
}

function readDnsName(buf, startOffset, maxJumps = 32) {
  const labels = [];
  let offset = startOffset;
  let endOffset = -1;
  let jumps = 0;
  while (offset < buf.length) {
    const len = buf[offset];
    if (len === 0) {
      if (endOffset < 0) endOffset = offset + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (offset + 1 >= buf.length) throw new Error("Truncated DNS name compression pointer.");
      if (++jumps > maxJumps) throw new Error("DNS compression pointer loop detected.");
      const ptr = ((len & 0x3f) << 8) | buf[offset + 1];
      if (endOffset < 0) endOffset = offset + 2;
      offset = ptr;
      continue;
    }
    if ((len & 0xc0) !== 0) throw new Error(`Invalid DNS label length prefix: 0x${len.toString(16)}`);
    offset++;
    if (offset + len > buf.length) throw new Error("Truncated DNS label.");
    labels.push(UTF8_DEC.decode(buf.subarray(offset, offset + len)));
    offset += len;
  }
  return { name: labels.join(".").toLowerCase(), nextOffset: endOffset >= 0 ? endOffset : offset };
}

function u16be(n) { return [(n >>> 8) & 0xff, n & 0xff]; }
function r16be(b, o) { return (b[o] << 8) | b[o + 1]; }
function r32be(b, o) { return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; }

function bytesToHex(bytes) {
  return [...bytes].map(b => b.toString(16).padStart(2, "0")).join("");
}

function formatIpv6(bytes) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(r16be(bytes, i).toString(16));
  // Compress longest run of zeros per RFC 5952
  let bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === "0") {
      if (curStart < 0) { curStart = i; curLen = 1; } else curLen++;
      if (curLen > bestLen) { bestStart = curStart; bestLen = curLen; }
    } else {
      curStart = -1; curLen = 0;
    }
  }
  if (bestLen >= 2) {
    const left = groups.slice(0, bestStart).join(":");
    const right = groups.slice(bestStart + bestLen).join(":");
    return `${left}::${right}`;
  }
  return groups.join(":");
}

/**
 * Encode an RFC 1035 DNS wire query with optional EDNS0 OPT record (UDP 4096 + DO bit).
 */
export function encodeDnsQuery(name, qtype = "TXT", { id = null, rd = true, doBit = true } = {}) {
  const typeCode = resolveTypeCode(qtype);
  const qid = id !== null ? (Number(id) & 0xffff) : (crypto.getRandomValues(new Uint16Array(1))[0]);
  const flags = rd ? 0x0100 : 0x0000;
  const arCount = doBit ? 1 : 0;
  const qname = encodeDnsName(name);
  const header = new Uint8Array([
    ...u16be(qid),
    ...u16be(flags),
    ...u16be(1), // QDCOUNT
    0, 0,        // ANCOUNT
    0, 0,        // NSCOUNT
    ...u16be(arCount),
  ]);
  const question = new Uint8Array([...qname, ...u16be(typeCode), 0x00, 0x01]); // IN class
  const ednsOpt = doBit
    ? new Uint8Array([
        0x00,                // root name
        ...u16be(DNS_TYPE.OPT),
        ...u16be(4096),      // UDP payload size
        0x00,                // extended rcode
        0x00,                // EDNS version 0
        0x80, 0x00,          // DO bit set
        0x00, 0x00,          // RDLENGTH = 0
      ])
    : new Uint8Array(0);

  const out = new Uint8Array(header.length + question.length + ednsOpt.length);
  out.set(header, 0);
  out.set(question, header.length);
  out.set(ednsOpt, header.length + question.length);
  return out;
}

function parseRdata(buf, typeCode, rdataStart, rdLen) {
  const rdata = buf.subarray(rdataStart, rdataStart + rdLen);
  switch (typeCode) {
    case DNS_TYPE.A:
      return rdLen === 4 ? `${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}` : bytesToHex(rdata);
    case DNS_TYPE.AAAA:
      return rdLen === 16 ? formatIpv6(rdata) : bytesToHex(rdata);
    case DNS_TYPE.TXT: {
      const chunks = [];
      let p = 0;
      while (p < rdata.length) {
        const l = rdata[p++];
        if (p + l > rdata.length) break;
        chunks.push(UTF8_DEC.decode(rdata.subarray(p, p + l)));
        p += l;
      }
      return chunks.join("");
    }
    case DNS_TYPE.MX: {
      if (rdLen < 3) return { prio: 0, host: "" };
      const prio = r16be(rdata, 0);
      const { name } = readDnsName(buf, rdataStart + 2);
      return { prio, host: name };
    }
    case DNS_TYPE.SRV: {
      if (rdLen < 7) return { prio: 0, weight: 0, port: 0, host: "" };
      const prio = r16be(rdata, 0);
      const weight = r16be(rdata, 2);
      const port = r16be(rdata, 4);
      const { name } = readDnsName(buf, rdataStart + 6);
      return { prio, weight, port, host: name };
    }
    case DNS_TYPE.TLSA: {
      if (rdLen < 3) return { usage: 0, selector: 0, matchingType: 0, certDataHex: "" };
      return {
        usage: rdata[0],
        selector: rdata[1],
        matchingType: rdata[2],
        certDataHex: bytesToHex(rdata.subarray(3)),
      };
    }
    case DNS_TYPE.CNAME:
    case DNS_TYPE.NS:
    case DNS_TYPE.PTR:
      return readDnsName(buf, rdataStart).name;
    case DNS_TYPE.SOA: {
      const mname = readDnsName(buf, rdataStart);
      const rname = readDnsName(buf, mname.nextOffset);
      const o = rname.nextOffset;
      if (o + 20 > rdataStart + rdLen) return { mname: mname.name, rname: rname.name };
      return {
        mname: mname.name,
        rname: rname.name,
        serial: r32be(buf, o),
        refresh: r32be(buf, o + 4),
        retry: r32be(buf, o + 8),
        expire: r32be(buf, o + 12),
        minimum: r32be(buf, o + 16),
      };
    }
    case DNS_TYPE.CAA: {
      if (rdLen < 2) return bytesToHex(rdata);
      const flags = rdata[0];
      const tagLen = rdata[1];
      const tag = dec.decode(rdata.subarray(2, 2 + tagLen));
      const value = dec.decode(rdata.subarray(2 + tagLen));
      return { flags, tag, value };
    }
    default:
      return bytesToHex(rdata);
  }
}

/**
 * Decode an RFC 1035 DNS wire response message (`Uint8Array`).
 */
export function decodeDnsResponse(bytes) {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (buf.length < 12) throw new Error("DNS wire response truncated (< 12 bytes).");
  const id = r16be(buf, 0);
  const flags = r16be(buf, 2);
  const rcode = flags & 0x0f;
  const aa = !!(flags & 0x0400);
  const tc = !!(flags & 0x0200);
  const rd = !!(flags & 0x0100);
  const ra = !!(flags & 0x0080);
  const ad = !!(flags & 0x0020);
  const cd = !!(flags & 0x0010);
  const qdCount = r16be(buf, 4);
  const anCount = r16be(buf, 6);
  const nsCount = r16be(buf, 8);
  const arCount = r16be(buf, 10);

  let offset = 12;
  const questions = [];
  for (let i = 0; i < qdCount; i++) {
    const qn = readDnsName(buf, offset);
    offset = qn.nextOffset;
    if (offset + 4 > buf.length) throw new Error("Truncated DNS question section.");
    const qtype = r16be(buf, offset);
    const qclass = r16be(buf, offset + 2);
    offset += 4;
    questions.push({ name: qn.name, type: TYPE_BY_CODE[qtype] || String(qtype), typeCode: qtype, class: qclass });
  }

  const readRrList = (count) => {
    const out = [];
    for (let i = 0; i < count; i++) {
      if (offset >= buf.length) break;
      const rn = readDnsName(buf, offset);
      offset = rn.nextOffset;
      if (offset + 10 > buf.length) break;
      const typeCode = r16be(buf, offset);
      const cls = r16be(buf, offset + 2);
      const ttl = r32be(buf, offset + 4);
      const rdLen = r16be(buf, offset + 8);
      offset += 10;
      if (offset + rdLen > buf.length) break;
      if (typeCode === DNS_TYPE.OPT) {
        offset += rdLen;
        continue;
      }
      const data = parseRdata(buf, typeCode, offset, rdLen);
      out.push({ name: rn.name, type: TYPE_BY_CODE[typeCode] || String(typeCode), typeCode, class: cls, ttl, data });
      offset += rdLen;
    }
    return out;
  };

  const answers = readRrList(anCount);
  const authority = readRrList(nsCount);
  const additional = readRrList(arCount);

  return {
    id,
    rcode,
    rcodeName: RCODE_NAMES[rcode] || `RCODE_${rcode}`,
    aa,
    tc,
    rd,
    ra,
    ad,
    cd,
    questions,
    answers,
    authority,
    additional,
  };
}

function unquoteJsonTxt(data) {
  if (typeof data !== "string") return "";
  const chunks = data.match(/"(?:[^"\\]|\\.)*"/g);
  if (chunks) return chunks.map(c => c.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, "\\")).join("");
  return data.replace(/^"|"$/g, "");
}

function wrapCommonResolver(resolveFn) {
  const getData = async (name, type) => {
    const res = await resolveFn(name, type);
    const tc = resolveTypeCode(type);
    return (res.answers || []).filter(a => a.typeCode === tc).map(a => a.data);
  };
  return {
    resolve: resolveFn,
    resolveTxt: (name) => getData(name, "TXT"),
    resolveMx: async (name) => (await getData(name, "MX")).sort((a, b) => a.prio - b.prio),
    resolveA: (name) => getData(name, "A"),
    resolveAaaa: (name) => getData(name, "AAAA"),
    resolvePtr: (name) => getData(name, "PTR"),
    resolveCname: (name) => getData(name, "CNAME"),
    resolveNs: (name) => getData(name, "NS"),
    resolveSrv: async (name) => (await getData(name, "SRV")).sort((a, b) => a.prio - b.prio || b.weight - a.weight),
    resolveTlsa: async (name) => (await getData(name, "TLSA")).map(t =>
      typeof t === "string" ? t : `${t.usage} ${t.selector} ${t.matchingType} ${t.certDataHex}`
    ),
  };
}

/**
 * RFC 8484 binary DoH resolver with automatic JSON DoH fallback for user-supplied URLs.
 */
export function createWireDohResolver(dohUrl, fetchImpl = globalThis.fetch) {
  const base = String(dohUrl || "").trim();
  if (!base) throw new Error("Custom DoH URL is empty.");
  const preferJson = /dns-json|\/resolve\b/i.test(base);

  const resolveJson = async (name, type) => {
    const sep = base.includes("?") ? "&" : "?";
    const typeCode = resolveTypeCode(type);
    const url = `${base}${sep}name=${encodeURIComponent(name)}&type=${encodeURIComponent(String(type).toUpperCase())}`;
    const res = await fetchImpl(url, { headers: { Accept: "application/dns-json" } });
    if (!res.ok) throw new Error(`DoH JSON HTTP ${res.status}`);
    const j = await res.json();
    const answers = (j.Answer || []).map(a => {
      let data = a.data;
      if (a.type === DNS_TYPE.TXT) data = unquoteJsonTxt(String(a.data || ""));
      else if (a.type === DNS_TYPE.MX) {
        const m = String(a.data || "").trim().match(/^(\d+)\s+(\S+?)\.?$/);
        data = m ? { prio: Number(m[1]), host: m[2].toLowerCase() } : { prio: 0, host: String(a.data || "") };
      } else if (a.type === DNS_TYPE.CNAME || a.type === DNS_TYPE.NS || a.type === DNS_TYPE.PTR) {
        data = String(a.data || "").trim().toLowerCase().replace(/\.$/, "");
      }
      return {
        name: String(a.name || name).toLowerCase().replace(/\.$/, ""),
        type: TYPE_BY_CODE[a.type] || String(a.type),
        typeCode: a.type,
        ttl: Number(a.TTL ?? a.ttl ?? 0),
        data,
      };
    });
    const rcode = Number(j.Status ?? 0);
    return {
      rcode,
      rcodeName: RCODE_NAMES[rcode] || `RCODE_${rcode}`,
      aa: !!j.AA,
      ad: !!j.AD,
      tc: !!j.TC,
      answers,
      authority: [],
      additional: [],
      _unused: typeCode,
    };
  };

  const resolve = async (name, type = "TXT") => {
    if (preferJson) return resolveJson(name, type);
    const queryBytes = encodeDnsQuery(name, type);
    const res = await fetchImpl(base, {
      method: "POST",
      headers: {
        "Content-Type": "application/dns-message",
        Accept: "application/dns-message, application/dns-json",
      },
      body: queryBytes,
    });
    if (!res.ok) throw new Error(`DoH wire HTTP ${res.status}`);
    const ct = (res.headers?.get?.("content-type") || "").toLowerCase();
    if (ct.includes("json")) {
      const j = await res.json();
      const rcode = Number(j.Status ?? 0);
      return {
        rcode,
        rcodeName: RCODE_NAMES[rcode] || `RCODE_${rcode}`,
        aa: !!j.AA,
        ad: !!j.AD,
        answers: (j.Answer || []).map(a => ({
          name: String(a.name || name).toLowerCase().replace(/\.$/, ""),
          type: TYPE_BY_CODE[a.type] || String(a.type),
          typeCode: a.type,
          ttl: Number(a.TTL ?? 0),
          data: a.type === DNS_TYPE.TXT ? unquoteJsonTxt(String(a.data || "")) : a.data,
        })),
        authority: [],
        additional: [],
      };
    }
    const respBytes = new Uint8Array(await res.arrayBuffer());
    return decodeDnsResponse(respBytes);
  };

  return wrapCommonResolver(resolve);
}

/**
 * Custom TCP (port 53) or DNS-over-TLS (port 853) resolver using a caller-supplied `queryTcpFn`.
 */
export function createTcpDnsResolver({ host, port = 53, tls = false, queryTcpFn, timeoutMs = 10000 }) {
  if (!host) throw new Error("Custom TCP/DoT DNS server host is required.");
  if (typeof queryTcpFn !== "function") {
    throw new Error("TCP/DoT DNS transport requires Thunderbird ESR Experiment API (queryDnsTcp).");
  }
  const resolve = async (name, type = "TXT") => {
    const queryBytes = encodeDnsQuery(name, type);
    const respBytes = await queryTcpFn({ host, port: Number(port) || (tls ? 853 : 53), tls: !!tls, queryBytes, timeoutMs });
    return decodeDnsResponse(respBytes);
  };
  return wrapCommonResolver(resolve);
}

function normalizeAnswerValue(val) {
  if (val && typeof val === "object") {
    if ("prio" in val && "host" in val && "port" in val) return `${val.prio} ${val.weight || 0} ${val.port} ${val.host}`;
    if ("prio" in val && "host" in val) return `${val.prio} ${val.host}`;
    if ("usage" in val && "certDataHex" in val) return `${val.usage} ${val.selector} ${val.matchingType} ${val.certDataHex}`;
    return JSON.stringify(val);
  }
  return String(val ?? "").trim();
}

/**
 * Compare answers for `(qname, qtype)` across multiple user-configured named resolvers.
 */
export async function checkDnsPropagation(qname, qtype = "TXT", namedResolvers = []) {
  const tc = resolveTypeCode(qtype);
  const results = await Promise.all(
    (namedResolvers || []).map(async ({ label, resolver }) => {
      const t0 = Date.now();
      try {
        let resp;
        if (typeof resolver.resolve === "function") {
          resp = await resolver.resolve(qname, qtype);
        } else if (String(qtype).toUpperCase() === "TXT" && resolver.resolveTxt) {
          const vals = await resolver.resolveTxt(qname);
          resp = { rcode: 0, rcodeName: "NOERROR", ad: false, aa: false, answers: vals.map(data => ({ typeCode: DNS_TYPE.TXT, ttl: 0, data })) };
        } else if (String(qtype).toUpperCase() === "MX" && resolver.resolveMx) {
          const vals = await resolver.resolveMx(qname);
          resp = { rcode: 0, rcodeName: "NOERROR", ad: false, aa: false, answers: vals.map(data => ({ typeCode: DNS_TYPE.MX, ttl: 0, data })) };
        } else {
          throw new Error(`Resolver "${label}" does not support ${qtype}`);
        }
        const matched = (resp.answers || []).filter(a => a.typeCode === tc);
        const values = matched.map(a => normalizeAnswerValue(a.data)).sort();
        const ttls = matched.map(a => Number(a.ttl) || 0).filter(t => t > 0);
        return {
          label,
          ok: true,
          latencyMs: Date.now() - t0,
          rcode: resp.rcodeName || RCODE_NAMES[resp.rcode] || "NOERROR",
          ad: !!resp.ad,
          aa: !!resp.aa,
          minTtl: ttls.length ? Math.min(...ttls) : 0,
          values,
          error: "",
        };
      } catch (e) {
        return {
          label,
          ok: false,
          latencyMs: Date.now() - t0,
          rcode: "ERROR",
          ad: false,
          aa: false,
          minTtl: 0,
          values: [],
          error: e.message || String(e),
        };
      }
    })
  );

  const okResults = results.filter(r => r.ok);
  const sigCounts = new Map();
  for (const r of okResults) {
    const sig = JSON.stringify(r.values);
    sigCounts.set(sig, (sigCounts.get(sig) || 0) + 1);
  }
  let consensusSig = "[]";
  let bestCount = -1;
  for (const [sig, cnt] of sigCounts.entries()) {
    if (cnt > bestCount) { bestCount = cnt; consensusSig = sig; }
  }
  const consensus = JSON.parse(consensusSig);
  for (const r of results) {
    r.matchesConsensus = r.ok && JSON.stringify(r.values) === consensusSig;
  }
  const converged = okResults.length > 0 && sigCounts.size === 1 && okResults.length === results.length;
  return { qname, qtype: String(qtype).toUpperCase(), converged, consensus, results };
}

function expandIpv6Groups(ip) {
  let clean = String(ip || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  // Handle IPv4-mapped suffix e.g. ::ffff:192.0.2.1
  if (clean.includes(".")) {
    const lastColon = clean.lastIndexOf(":");
    const v4 = clean.slice(lastColon + 1).split(".").map(Number);
    if (v4.length !== 4 || v4.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const h1 = ((v4[0] << 8) | v4[1]).toString(16);
    const h2 = ((v4[2] << 8) | v4[3]).toString(16);
    clean = `${clean.slice(0, lastColon)}:${h1}:${h2}`;
  }
  const halves = clean.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  const fillCount = 8 - left.length - right.length;
  if (halves.length === 1 && fillCount !== 0) return null;
  if (halves.length === 2 && fillCount < 0) return null;
  const full = [...left, ...Array(Math.max(0, fillCount)).fill("0"), ...right];
  if (full.length !== 8 || full.some(g => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return full.map(g => g.padStart(4, "0"));
}

/**
 * Convert an IPv4 or IPv6 address into its reverse DNS PTR name.
 */
export function ipToReversePtr(ip) {
  const s = String(ip || "").trim().replace(/^\[|\]$/g, "");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
    const octets = s.split(".").map(Number);
    if (octets.some(o => o < 0 || o > 255)) throw new Error(`Invalid IPv4 address: ${ip}`);
    return `${octets.reverse().join(".")}.in-addr.arpa`;
  }
  const groups = expandIpv6Groups(s);
  if (!groups) throw new Error(`Invalid IP address for PTR lookup: ${ip}`);
  const nibbles = groups.join("").split("").reverse();
  return `${nibbles.join(".")}.ip6.arpa`;
}

const GENERIC_PTR_RE = /(?:^|[.-])(dynamic|dhcp|pool|dsl|cable|broadband|pppoe|residential|dialup|cust|client|home|cpe|static-\d+-\d+)(?:[.-]|$)/i;

/**
 * Forward-Confirmed Reverse DNS (FCrDNS) check for a sending IPv4/IPv6 address.
 */
export async function checkFcrDns(ip, resolver) {
  const cleanIp = String(ip || "").trim().toLowerCase();
  const ptrName = ipToReversePtr(cleanIp);
  const isV6 = cleanIp.includes(":");
  let ptrHosts = [];
  try {
    ptrHosts = (await (resolver.resolvePtr ? resolver.resolvePtr(ptrName) : [])) || [];
  } catch (e) {
    return { ip: cleanIp, ptrName, ptrHosts: [], matchedHosts: [], genericPtr: false, fcrDnsPass: false, error: e.message };
  }
  const matchedHosts = [];
  const normTarget = isV6 ? expandIpv6Groups(cleanIp)?.join("") : cleanIp;
  for (const host of ptrHosts) {
    try {
      const addrs = isV6
        ? await (resolver.resolveAaaa ? resolver.resolveAaaa(host) : [])
        : await (resolver.resolveA ? resolver.resolveA(host) : []);
      const hit = addrs.some(a => {
        if (isV6) return expandIpv6Groups(a)?.join("") === normTarget;
        return String(a).trim() === normTarget;
      });
      if (hit) matchedHosts.push(host);
    } catch {}
  }
  const genericPtr = ptrHosts.some(h => GENERIC_PTR_RE.test(h));
  return {
    ip: cleanIp,
    ptrName,
    ptrHosts,
    matchedHosts,
    genericPtr,
    fcrDnsPass: matchedHosts.length > 0,
    error: "",
  };
}

/**
 * Query ONLY user-provided DNSBL zones (zero hardcoded third-party RBL lists).
 */
export async function checkDnsbl(ip, zones = [], resolver) {
  const ptr = ipToReversePtr(ip);
  const revLabel = ptr.replace(/\.(in-addr|ip6)\.arpa$/i, "");
  const cleanZones = (Array.isArray(zones) ? zones : String(zones || "").split(/[\s,;]+/))
    .map(z => z.trim().toLowerCase().replace(/\.$/, ""))
    .filter(Boolean);
  if (!cleanZones.length) return { ip, results: [], listedCount: 0 };

  const results = await Promise.all(cleanZones.map(async (zone) => {
    const qname = `${revLabel}.${zone}`;
    try {
      const aRecs = (await (resolver.resolveA ? resolver.resolveA(qname) : [])) || [];
      if (!aRecs.length) return { zone, qname, listed: false, codes: [], reason: "" };
      let reason = "";
      if (resolver.resolveTxt) {
        try {
          const txts = await resolver.resolveTxt(qname);
          reason = txts.join(" | ");
        } catch {}
      }
      return { zone, qname, listed: true, codes: aRecs, reason };
    } catch (e) {
      return { zone, qname, listed: false, codes: [], reason: "", error: e.message };
    }
  }));
  return { ip, results, listedCount: results.filter(r => r.listed).length };
}
