// RFC 8617 Authenticated Received Chain (ARC) Sealer (dkimpy-verified ordering & semantics).
// Pure ES module (zero XPCOM / DOM imports).

import {
  bytesToB64, bytesToLatin1, latin1ToBytes, concatBytes,
  importDkimKey, publicKeyFromPrivate, canonicalizeHeaderRelaxed,
  canonicalizeBody, parseLogicalHeaders, foldBase64,
} from "./dkim.js";

const DEFAULT_AMS_HEADERS = "from:to:cc:subject:date:message-id:reply-to:mime-version:content-type:dkim-signature";

function parseArcTagMap(val) {
  const out = {};
  for (const seg of String(val || "").split(";")) {
    const eq = seg.indexOf("=");
    if (eq <= 0) continue;
    out[seg.slice(0, eq).trim().toLowerCase()] = seg.slice(eq + 1).trim();
  }
  return out;
}

/**
 * Inspect existing ARC sets and matching Authentication-Results header.
 */
export function detectArcState(rawBytes, authservId = "") {
  const rawStr = bytesToLatin1(rawBytes).replace(/\r\n|\r|\n/g, "\r\n");
  const sepIdx = rawStr.indexOf("\r\n\r\n");
  const hdrBlock = sepIdx >= 0 ? rawStr.slice(0, sepIdx) : rawStr;
  const headers = parseLogicalHeaders(hdrBlock);

  const aars = new Map();
  const amss = new Map();
  const seals = new Map();
  const authResults = [];

  for (const h of headers) {
    const val = h.unfolded.slice(h.unfolded.indexOf(":") + 1).trim();
    if (h.name === "authentication-results") {
      const srv = val.split(";")[0].trim().toLowerCase();
      authResults.push({ authservId: srv, value: val, raw: h.raw });
    } else if (h.name === "arc-authentication-results") {
      const m = val.match(/^\s*i\s*=\s*(\d+)\s*;/i);
      if (m) aars.set(Number(m[1]), h);
    } else if (h.name === "arc-message-signature") {
      const tags = parseArcTagMap(val);
      if (tags.i) amss.set(Number(tags.i), { header: h, tags });
    } else if (h.name === "arc-seal") {
      const tags = parseArcTagMap(val);
      if (tags.i) seals.set(Number(tags.i), { header: h, tags });
    }
  }

  const maxI = Math.max(0, ...aars.keys(), ...amss.keys(), ...seals.keys());
  const normSrv = String(authservId || "").trim().toLowerCase();
  const matchingAr = normSrv
    ? authResults.find(a => a.authservId === normSrv || a.authservId.endsWith("." + normSrv))
    : authResults[0] || null;

  return {
    existingCount: maxI,
    nextInstance: maxI + 1,
    aars,
    amss,
    seals,
    authResults,
    matchingAr,
    canAutoSeal: !!matchingAr,
    suggestedCv: maxI === 0 ? "none" : "pass",
  };
}

/**
 * Seal an RFC 5322 message with an RFC 8617 ARC set (AAR, AMS, AS).
 * Ordering follows RFC 8617 / dkimpy.ARC strictly:
 *  1. Capture Authentication-Results matching authservId (or customArResults in Expert mode).
 *  2. Construct ARC-Authentication-Results (i=N).
 *  3. Compute ARC-Message-Signature (i=N) over message headers (excluding Authentication-Results & ARC-Seal).
 *  4. Compute ARC-Seal (i=N, cv=none|pass|fail) over AAR_1..AS_{N-1}, AAR_N, AMS_N, and AS_N (b= empty, no trailing CRLF).
 */
export async function sealMessageBytes(rawBytes, opts) {
  const domain = String(opts?.domain || "").trim().toLowerCase();
  const selector = String(opts?.selector || "").trim();
  const pem = String(opts?.privateKey || "").trim();
  const authservId = String(opts?.authservId || domain).trim().toLowerCase();
  if (!domain || !selector || !pem) {
    throw new Error("ARC sealing requires domain (d=), selector (s=), and PEM private key.");
  }

  const imported = await importDkimKey(pem, opts.algorithm || "");
  const state = detectArcState(rawBytes, authservId);

  let arResultsBody = "";
  if (opts.customArResults !== undefined && opts.customArResults !== "") {
    arResultsBody = String(opts.customArResults).trim();
  } else if (state.matchingAr) {
    const val = state.matchingAr.value;
    const semi = val.indexOf(";");
    arResultsBody = semi >= 0 ? val.slice(semi + 1).trim() : "none";
  } else if (opts.expertAllowSyntheticAr) {
    arResultsBody = "dkim=none; spf=none; dmarc=none";
  } else {
    throw new Error(
      `ARC precondition not met: no Authentication-Results header matching authserv_id "${authservId}". ` +
      `Provide custom AR results in Expert mode or capture an inbound A-R header first.`
    );
  }

  const i = state.nextInstance;
  const cv = opts.cv || (i === 1 ? "none" : state.suggestedCv);
  if (!["none", "pass", "fail"].includes(cv)) {
    throw new Error(`Invalid ARC cv= value: ${cv}`);
  }
  const t = opts.timestamp !== undefined ? Math.floor(Number(opts.timestamp)) : Math.floor(Date.now() / 1000);

  // Strip authservId prefix if user pasted full AR value into customArResults
  const cleanResults = arResultsBody.replace(new RegExp(`^${authservId.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*;\\s*`, "i"), "");
  const aarHeader = `ARC-Authentication-Results: i=${i}; ${authservId}; ${cleanResults || "none"}`;

  // Split message
  const rawStr = bytesToLatin1(rawBytes).replace(/\r\n|\r|\n/g, "\r\n");
  const sepIdx = rawStr.indexOf("\r\n\r\n");
  const hdrBlock = sepIdx >= 0 ? rawStr.slice(0, sepIdx) : rawStr;
  const bodyBlock = sepIdx >= 0 ? rawStr.slice(sepIdx + 4) : "";

  // 1. Compute AMS (c=relaxed/relaxed)
  const bh = bytesToB64(new Uint8Array(
    await crypto.subtle.digest("SHA-256", latin1ToBytes(canonicalizeBody(bodyBlock, "relaxed")))
  ));
  const headers = parseLogicalHeaders(hdrBlock);
  const stacks = new Map();
  for (const h of headers) {
    if (!stacks.has(h.name)) stacks.set(h.name, []);
    stacks.get(h.name).push(h);
  }
  const wanted = String(opts.headers || DEFAULT_AMS_HEADERS)
    .toLowerCase()
    .split(/[^a-z0-9_-]+/)
    .filter(Boolean);
  // RFC 8617 §4.1.2: MUST NOT sign Authentication-Results or ARC-Seal in AMS
  const forbiddenInAms = new Set(["authentication-results", "arc-seal", "arc-message-signature", "arc-authentication-results"]);
  const chosenNames = [];
  const chosenHeaders = [];
  for (const name of wanted) {
    if (forbiddenInAms.has(name)) continue;
    const stack = stacks.get(name);
    if (stack && stack.length) {
      chosenNames.push(name);
      chosenHeaders.push(stack.pop());
    }
  }
  if (!chosenNames.length) throw new Error("ARC: no signable headers present for ARC-Message-Signature.");

  const amsPrefix =
    `ARC-Message-Signature: i=${i}; a=${imported.algo}; c=relaxed/relaxed; ` +
    `d=${domain}; s=${selector}; t=${t}; bh=${bh}; h=${chosenNames.join(":")}; b=`;
  let amsInput = "";
  for (const h of chosenHeaders) amsInput += canonicalizeHeaderRelaxed(h.unfolded);
  amsInput += canonicalizeHeaderRelaxed(amsPrefix).replace(/\r\n$/, "");

  const amsData = latin1ToBytes(amsInput);
  const amsPayload = imported.algo === "ed25519-sha256"
    ? new Uint8Array(await crypto.subtle.digest("SHA-256", amsData))
    : amsData;
  const amsSig = new Uint8Array(await crypto.subtle.sign(imported.algObj, imported.key, amsPayload));
  const pub = await publicKeyFromPrivate(imported.key, imported.importObj);
  if (!(await crypto.subtle.verify(imported.algObj, pub, amsSig, amsPayload))) {
    throw new Error("ARC-Message-Signature failed local self-verification.");
  }
  const amsHeader = `${amsPrefix}${foldBase64(bytesToB64(amsSig), 68)}`;

  // 2. Compute ARC-Seal (always relaxed header canonicalization, no trailing CRLF on AS_i)
  const asPrefix = `ARC-Seal: i=${i}; a=${imported.algo}; t=${t}; cv=${cv}; d=${domain}; s=${selector}; b=`;
  let asInput = "";
  for (let k = 1; k < i; k++) {
    if (state.aars.has(k)) asInput += canonicalizeHeaderRelaxed(state.aars.get(k).unfolded);
    if (state.amss.has(k)) asInput += canonicalizeHeaderRelaxed(state.amss.get(k).header.unfolded);
    if (state.seals.has(k)) asInput += canonicalizeHeaderRelaxed(state.seals.get(k).header.unfolded);
  }
  asInput += canonicalizeHeaderRelaxed(aarHeader);
  asInput += canonicalizeHeaderRelaxed(amsHeader.replace(/\r\n(?=[ \t])/g, ""));
  asInput += canonicalizeHeaderRelaxed(asPrefix).replace(/\r\n$/, "");

  const asData = latin1ToBytes(asInput);
  const asPayload = imported.algo === "ed25519-sha256"
    ? new Uint8Array(await crypto.subtle.digest("SHA-256", asData))
    : asData;
  const asSig = new Uint8Array(await crypto.subtle.sign(imported.algObj, imported.key, asPayload));
  if (!(await crypto.subtle.verify(imported.algObj, pub, asSig, asPayload))) {
    throw new Error("ARC-Seal failed local self-verification.");
  }
  const asHeader = `${asPrefix}${foldBase64(bytesToB64(asSig), 68)}`;

  // Prepend in RFC 8617 top-down order: AS, AMS, AAR
  const prefixBytes = latin1ToBytes(`${asHeader}\r\n${amsHeader}\r\n${aarHeader}\r\n`);
  return concatBytes(prefixBytes, rawBytes);
}
