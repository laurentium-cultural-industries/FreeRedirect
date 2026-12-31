// Inbound cryptographic verifier for DKIM (RFC 6376 / RFC 8463) and ARC (RFC 8617)
// with oversigning-safe bottom-up header stack popping.
// Pure ES module (zero XPCOM / DOM imports).

import {
  bytesToB64, b64ToBytes, bytesToLatin1, latin1ToBytes,
  canonicalizeHeaderRelaxed, canonicalizeBody, parseLogicalHeaders,
} from "./dkim.js";

function parseTagMap(val) {
  const out = {};
  for (const seg of String(val || "").split(";")) {
    const eq = seg.indexOf("=");
    if (eq <= 0) continue;
    out[seg.slice(0, eq).trim().toLowerCase()] = seg.slice(eq + 1).trim();
  }
  return out;
}

/**
 * Parse a DKIM DNS TXT record (`v=DKIM1; k=rsa; p=...`) into structured fields.
 */
export function parseDkimPublicKeyTxt(txt) {
  const raw = Array.isArray(txt) ? txt.join("") : String(txt || "");
  if (!raw.trim()) return { valid: false, reason: "empty", p: "", k: "rsa", raw: "" };
  const tags = parseTagMap(raw);
  if (tags.v && tags.v.toUpperCase() !== "DKIM1") {
    return { valid: false, reason: "bad_version", v: tags.v, p: "", k: tags.k || "rsa", raw };
  }
  if (!Object.prototype.hasOwnProperty.call(tags, "p")) {
    return { valid: false, reason: "missing_p", p: "", k: tags.k || "rsa", raw };
  }
  const pClean = tags.p.replace(/\s+/g, "");
  if (!pClean) {
    return { valid: false, revoked: true, reason: "revoked", p: "", k: (tags.k || "rsa").toLowerCase(), tags, raw };
  }
  return {
    valid: true,
    revoked: false,
    k: (tags.k || "rsa").toLowerCase(),
    p: pClean,
    t: tags.t || "",
    h: tags.h || "",
    s: tags.s || "*",
    tags,
    raw,
  };
}

async function importDkimPublicKey(pubInfo, algo) {
  const keyBytes = b64ToBytes(pubInfo.p);
  const a = String(algo || "rsa-sha256").toLowerCase();
  if (a === "ed25519-sha256" || pubInfo.k === "ed25519") {
    const key = await crypto.subtle.importKey("raw", keyBytes, { name: "Ed25519" }, false, ["verify"]);
    return { key, algObj: { name: "Ed25519" }, isEd: true, hashAlgo: "SHA-256" };
  }
  const hashAlgo = a.endsWith("sha1") ? "SHA-1" : "SHA-256";
  const key = await crypto.subtle.importKey(
    "spki",
    keyBytes,
    { name: "RSASSA-PKCS1-v1_5", hash: hashAlgo },
    false,
    ["verify"]
  );
  return { key, algObj: { name: "RSASSA-PKCS1-v1_5" }, isEd: false, hashAlgo };
}

function buildHeaderStacks(headers) {
  const stacks = new Map();
  for (const h of headers) {
    if (!stacks.has(h.name)) stacks.set(h.name, []);
    stacks.get(h.name).push(h);
  }
  return stacks;
}

function blankSignatureBTag(rawHeader) {
  // Replace the value of b= (including any following fold/whitespace, stopping at next ';' or end)
  // while preserving exact physical folding elsewhere for c=simple.
  return rawHeader.replace(/([;\s]b\s*=)[\s\S]*?(?=;|$)/i, "$1");
}

async function verifySignatureAgainstHeaders(sigHeader, allHeaders, bodyStr, resolveTxt, kind = "dkim") {
  const val = sigHeader.unfolded.slice(sigHeader.unfolded.indexOf(":") + 1);
  const tags = parseTagMap(val);
  const d = (tags.d || "").toLowerCase();
  const s = tags.s || "";
  const a = (tags.a || "rsa-sha256").toLowerCase();
  const c = (tags.c || "simple/simple").toLowerCase();
  const bh = (tags.bh || "").replace(/\s+/g, "");
  const b = (tags.b || "").replace(/\s+/g, "");
  const hRaw = tags.h || "";

  if (!d || !s || !bh || !b || !hRaw) {
    return { kind, d, s, a, i: tags.i ? Number(tags.i) : undefined, status: "permerror", detail: "Missing required tag(s) (d/s/bh/b/h)." };
  }
  if (kind === "dkim" && tags.v && tags.v !== "1") {
    return { kind, d, s, a, status: "permerror", detail: `Unsupported DKIM version v=${tags.v}` };
  }
  const [hc, bc = "simple"] = c.split("/");
  if ((hc !== "relaxed" && hc !== "simple") || (bc !== "relaxed" && bc !== "simple")) {
    return { kind, d, s, a, status: "permerror", detail: `Unsupported canonicalization c=${c}` };
  }
  if (!resolveTxt) {
    return { kind, d, s, a, status: "temperror", detail: "No DNS resolver provided." };
  }

  // 1. Verify body hash bh=
  let canonBody = canonicalizeBody(bodyStr, bc);
  if (tags.l !== undefined) {
    const lNum = Number(tags.l);
    if (!Number.isInteger(lNum) || lNum < 0) {
      return { kind, d, s, a, status: "permerror", detail: `Invalid l=${tags.l}` };
    }
    canonBody = canonBody.slice(0, lNum);
  }
  const hashAlgo = a.endsWith("sha1") ? "SHA-1" : "SHA-256";
  const actualBh = bytesToB64(new Uint8Array(await crypto.subtle.digest(hashAlgo, latin1ToBytes(canonBody))));
  if (actualBh !== bh) {
    return {
      kind, d, s, a, i: tags.i ? Number(tags.i) : undefined,
      status: "fail",
      detail: `Body hash mismatch (expected ${bh.slice(0, 12)}..., got ${actualBh.slice(0, 12)}...).`,
    };
  }

  // 2. Lookup DNS key
  const qname = `${s}._domainkey.${d}`;
  let txts;
  try {
    txts = await resolveTxt(qname);
  } catch (e) {
    return { kind, d, s, a, i: tags.i ? Number(tags.i) : undefined, status: "temperror", detail: `DNS lookup failed for ${qname}: ${e.message}` };
  }
  const parsedKeys = (txts || []).map(parseDkimPublicKeyTxt);
  const pubInfo = parsedKeys.find(k => k.valid) || parsedKeys.find(k => k.revoked);
  if (!pubInfo) {
    return { kind, d, s, a, i: tags.i ? Number(tags.i) : undefined, status: "permerror", detail: `No valid DKIM TXT record at ${qname}.` };
  }
  if (pubInfo.revoked) {
    return { kind, d, s, a, i: tags.i ? Number(tags.i) : undefined, status: "fail", detail: `DKIM key revoked (empty p=) at ${qname}.` };
  }

  // 3. Reconstruct signing input: bottom-up stack popping WITHOUT deduplicating h= (RFC 6376 §5.4.2 oversigning!)
  const stacks = buildHeaderStacks(allHeaders);
  const hNames = hRaw.toLowerCase().split(":").map(x => x.trim()).filter(Boolean);
  if (kind === "dkim" && !hNames.includes("from")) {
    return { kind, d, s, a, status: "permerror", detail: "DKIM-Signature h= does not include From (RFC 6376 §5.4)." };
  }
  let signingInput = "";
  for (const name of hNames) {
    const stack = stacks.get(name);
    if (stack && stack.length > 0) {
      const h = stack.pop();
      signingInput += hc === "relaxed" ? canonicalizeHeaderRelaxed(h.unfolded) : `${h.raw}\r\n`;
    }
    // If absent (e.g., oversigned second occurrence of from:from), contributes 0 bytes per RFC 6376 §5.4.2
  }
  const blanked = blankSignatureBTag(sigHeader.raw);
  signingInput += hc === "relaxed"
    ? canonicalizeHeaderRelaxed(blanked.replace(/\r\n(?=[ \t])/g, "")).replace(/\r\n$/, "")
    : blanked;

  // 4. Cryptographic verify
  try {
    const { key, algObj, isEd } = await importDkimPublicKey(pubInfo, a);
    let dataBytes = latin1ToBytes(signingInput);
    if (isEd) {
      // RFC 8463: Ed25519 verifies against SHA-256 digest of signing input
      dataBytes = new Uint8Array(await crypto.subtle.digest("SHA-256", dataBytes));
    }
    const ok = await crypto.subtle.verify(algObj, key, b64ToBytes(b), dataBytes);
    // Check expiration tag x=
    const now = Math.floor(Date.now() / 1000);
    const expired = tags.x ? Number(tags.x) < now : false;
    return {
      kind,
      d,
      s,
      a,
      c,
      i: tags.i ? Number(tags.i) : undefined,
      status: ok ? (expired ? "fail" : "pass") : "fail",
      expired,
      detail: ok
        ? (expired ? `Signature valid cryptographically, but expired (x=${tags.x}).` : `Signature verified (${a}, d=${d}, s=${s}).`)
        : "Cryptographic signature verification failed.",
    };
  } catch (e) {
    return { kind, d, s, a, i: tags.i ? Number(tags.i) : undefined, status: "permerror", detail: e.message };
  }
}

export async function verifyDkimSignatures(rawBytes, resolveTxt) {
  const rawStr = bytesToLatin1(rawBytes).replace(/\r\n|\r|\n/g, "\r\n");
  const sepIdx = rawStr.indexOf("\r\n\r\n");
  const hdrBlock = sepIdx >= 0 ? rawStr.slice(0, sepIdx) : rawStr;
  const bodyStr = sepIdx >= 0 ? rawStr.slice(sepIdx + 4) : "";
  const allHeaders = parseLogicalHeaders(hdrBlock);
  const sigHeaders = allHeaders.filter(h => h.name === "dkim-signature");
  if (!sigHeaders.length) {
    return { status: "none", results: [] };
  }
  const results = [];
  for (const sh of sigHeaders) {
    results.push(await verifySignatureAgainstHeaders(sh, allHeaders, bodyStr, resolveTxt, "dkim"));
  }
  const anyPass = results.some(r => r.status === "pass");
  const anyFail = results.some(r => r.status === "fail");
  return { status: anyPass ? "pass" : (anyFail ? "fail" : results[0].status), results };
}

/**
 * Verifies an RFC 8617 ARC chain (i=1..N) including every AAR, AMS, and AS seal.
 */
export async function verifyArcChain(rawBytes, resolveTxt) {
  const rawStr = bytesToLatin1(rawBytes).replace(/\r\n|\r|\n/g, "\r\n");
  const sepIdx = rawStr.indexOf("\r\n\r\n");
  const hdrBlock = sepIdx >= 0 ? rawStr.slice(0, sepIdx) : rawStr;
  const bodyStr = sepIdx >= 0 ? rawStr.slice(sepIdx + 4) : "";
  const allHeaders = parseLogicalHeaders(hdrBlock);

  const aars = new Map();
  const amss = new Map();
  const seals = new Map();
  for (const h of allHeaders) {
    const val = h.unfolded.slice(h.unfolded.indexOf(":") + 1).trim();
    if (h.name === "arc-authentication-results") {
      const m = val.match(/^\s*i\s*=\s*(\d+)\s*;/i);
      if (m) aars.set(Number(m[1]), h);
    } else if (h.name === "arc-message-signature") {
      const tags = parseTagMap(val);
      if (tags.i) amss.set(Number(tags.i), { header: h, tags });
    } else if (h.name === "arc-seal") {
      const tags = parseTagMap(val);
      if (tags.i) seals.set(Number(tags.i), { header: h, tags });
    }
  }

  const maxI = Math.max(0, ...aars.keys(), ...amss.keys(), ...seals.keys());
  if (maxI === 0) return { cv: "none", detail: "No ARC headers present.", chain: [] };

  const chain = [];
  let chainCv = "pass";
  for (let i = 1; i <= maxI; i++) {
    const aar = aars.get(i);
    const ams = amss.get(i);
    const seal = seals.get(i);
    if (!aar || !ams || !seal) {
      return { cv: "fail", detail: `Incomplete ARC set at instance i=${i}.`, chain };
    }
    const expectedCv = i === 1 ? "none" : "pass";
    if ((seal.tags.cv || "").toLowerCase() === "fail") {
      chainCv = "fail";
    } else if (i === 1 && (seal.tags.cv || "").toLowerCase() !== "none") {
      chainCv = "fail";
    } else if (i > 1 && (seal.tags.cv || "").toLowerCase() !== expectedCv) {
      chainCv = "fail";
    }

    // Verify AS_i cryptographic signature
    const d = (seal.tags.d || "").toLowerCase();
    const s = seal.tags.s || "";
    const a = (seal.tags.a || "rsa-sha256").toLowerCase();
    const b = (seal.tags.b || "").replace(/\s+/g, "");
    let sealOk = false;
    let sealDetail = "";
    try {
      const txts = await resolveTxt(`${s}._domainkey.${d}`);
      const pubInfo = (txts || []).map(parseDkimPublicKeyTxt).find(k => k.valid);
      if (!pubInfo) throw new Error(`Missing/revoked ARC key ${s}._domainkey.${d}`);
      let asInput = "";
      for (let k = 1; k < i; k++) {
        asInput += canonicalizeHeaderRelaxed(aars.get(k).unfolded);
        asInput += canonicalizeHeaderRelaxed(amss.get(k).header.unfolded);
        asInput += canonicalizeHeaderRelaxed(seals.get(k).header.unfolded);
      }
      asInput += canonicalizeHeaderRelaxed(aar.unfolded);
      asInput += canonicalizeHeaderRelaxed(ams.header.unfolded);
      const blankedAs = blankSignatureBTag(seal.header.raw);
      asInput += canonicalizeHeaderRelaxed(blankedAs.replace(/\r\n(?=[ \t])/g, "")).replace(/\r\n$/, "");

      const { key, algObj, isEd } = await importDkimPublicKey(pubInfo, a);
      let dataBytes = latin1ToBytes(asInput);
      if (isEd) dataBytes = new Uint8Array(await crypto.subtle.digest("SHA-256", dataBytes));
      sealOk = await crypto.subtle.verify(algObj, key, b64ToBytes(b), dataBytes);
      sealDetail = sealOk ? "ARC-Seal verified" : "ARC-Seal signature mismatch";
    } catch (e) {
      sealDetail = e.message;
    }
    if (!sealOk) chainCv = "fail";

    // Verify AMS_i (for the highest instance i === maxI, body hash must match current message)
    let amsRes = { status: "pass", detail: "Earlier AMS skipped for body mutation" };
    if (i === maxI) {
      amsRes = await verifySignatureAgainstHeaders(ams.header, allHeaders, bodyStr, resolveTxt, "ams");
      if (amsRes.status !== "pass") chainCv = "fail";
    }

    chain.push({
      i,
      d,
      s,
      cv: seal.tags.cv,
      sealOk,
      sealDetail,
      amsStatus: amsRes.status,
      amsDetail: amsRes.detail,
    });
  }

  return {
    cv: chainCv,
    instances: maxI,
    detail: chainCv === "pass" ? `ARC chain i=1..${maxI} verified.` : "ARC chain validation failed.",
    chain,
  };
}

/**
 * Unified inbound auth verifier: DKIM + ARC + RFC 9989 alignment summary.
 */
export async function verifyAllAuth(rawBytes, { resolveTxt, dmarcTreeWalk } = {}) {
  const dkim = await verifyDkimSignatures(rawBytes, resolveTxt);
  const arc = await verifyArcChain(rawBytes, resolveTxt);

  const rawStr = bytesToLatin1(rawBytes).replace(/\r\n|\r|\n/g, "\r\n");
  const hdrBlock = rawStr.split(/\r\n\r\n/, 1)[0];
  const fromLine = parseLogicalHeaders(hdrBlock).find(h => h.name === "from");
  const fromVal = fromLine ? fromLine.unfolded.slice(fromLine.unfolded.indexOf(":") + 1) : "";
  const fromDomain = (fromVal.match(/@([a-zA-Z0-9.-]+)/)?.[1] || "").toLowerCase();

  let dmarc = null;
  if (fromDomain && dmarcTreeWalk) {
    dmarc = await dmarcTreeWalk(fromDomain, resolveTxt);
  }
  const adkimStrict = dmarc?.tags?.adkim === "s";
  const orgDomain = dmarc?.orgDomain || fromDomain.split(".").slice(-2).join(".");
  const alignedDkim = dkim.results.some(r => {
    if (r.status !== "pass") return false;
    if (adkimStrict) return r.d === fromDomain;
    return r.d === fromDomain || r.d === orgDomain || r.d.endsWith("." + orgDomain);
  });

  return {
    fromDomain,
    dkim,
    arc,
    dmarc,
    dkimAligned: alignedDkim,
    summary: `DKIM=${dkim.status}${alignedDkim ? " (aligned)" : ""} · ARC=${arc.cv}${dmarc ? ` · DMARC policy=${dmarc.effectivePolicy || dmarc.policy}` : ""}`,
  };
}
