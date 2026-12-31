// IETF DKIM2 (draft-ietf-dkim-dkim2-spec-12, Dec 2026) signer, reverse-diff recipe engine, and verifier.
// Pure ES module (zero XPCOM / DOM imports).

import {
  bytesToB64, b64ToBytes, bytesToLatin1, latin1ToBytes,
  concatBytes, importDkimKey, publicKeyFromPrivate, parseLogicalHeaders,
} from "./dkim.js";

// Draft-12 §4: header fields excluded from Message-Instance header hashing
const DKIM2_IGNORED_HEADERS = new Set([
  "received", "return-path", "dkim-signature", "authentication-results",
  "arc-authentication-results", "arc-message-signature", "arc-seal",
  "message-instance", "dkim2-signature", "delivered-to", "x-original-to",
  "received-spf", "bcc",
]);

function shouldIgnoreDkim2Header(name) {
  const n = name.toLowerCase();
  return DKIM2_IGNORED_HEADERS.has(n) || n.startsWith("x-");
}

// Body canonicalization: treat as octets, strip trailing empty lines, ensure single trailing CRLF.
export function canonicalizeDkim2Body(bodyBytes) {
  const raw = bodyBytes instanceof Uint8Array ? bytesToLatin1(bodyBytes) : String(bodyBytes || "");
  if (!raw) return latin1ToBytes("\r\n");
  let end = raw.length;
  while (end > 0) {
    if (end >= 2 && raw[end - 2] === "\r" && raw[end - 1] === "\n") {
      end -= 2;
    } else if (raw[end - 1] === "\n") {
      end -= 1;
    } else {
      break;
    }
  }
  const stripped = raw.slice(0, end);
  return latin1ToBytes(stripped + "\r\n");
}

// Header canonicalization for Message-Instance header hash:
// lowercase name, unfold, collapse WSP to SP, trim trailing WSP and WSP around colon,
// sort ascending by lowercased header name octet order, duplicates bottom-up.
export function canonicalizeDkim2Headers(hdrStr) {
  const logical = parseLogicalHeaders(hdrStr);
  const byName = new Map();
  for (const h of logical) {
    if (shouldIgnoreDkim2Header(h.name)) continue;
    const idx = h.unfolded.indexOf(":");
    const val = h.unfolded.slice(idx + 1).replace(/[ \t]+/g, " ").replace(/^ /, "").replace(/ $/, "");
    const canon = `${h.name}:${val}\r\n`;
    if (!byName.has(h.name)) byName.set(h.name, []);
    byName.get(h.name).push(canon);
  }
  const sortedNames = [...byName.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  let out = "";
  for (const name of sortedNames) {
    const list = byName.get(name);
    for (let i = list.length - 1; i >= 0; i--) out += list[i];
  }
  return out;
}

function canonHeaderNoWsp(rawLine) {
  const unfolded = rawLine.replace(/\r?\n(?=[ \t])/g, "");
  const idx = unfolded.indexOf(":");
  if (idx < 0) return unfolded.replace(/[ \t]+/g, "").toLowerCase() + "\r\n";
  const name = unfolded.slice(0, idx).toLowerCase().replace(/[ \t]+/g, "");
  const val = unfolded.slice(idx + 1).replace(/[ \t]+/g, "");
  return `${name}:${val}\r\n`;
}

function parseTagList(value) {
  const tags = {};
  for (const part of String(value || "").split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim().toLowerCase();
    const v = part.slice(eq + 1).trim();
    tags[k] = v;
  }
  return tags;
}

function splitMsg(rawBytes) {
  const str = bytesToLatin1(rawBytes).replace(/\r\n|\r|\n/g, "\r\n");
  const idx = str.indexOf("\r\n\r\n");
  return {
    str,
    hdrStr: idx >= 0 ? str.slice(0, idx) : str,
    bodyStr: idx >= 0 ? str.slice(idx + 4) : "",
    hasSep: idx >= 0,
  };
}

export async function computeDkim2Hashes(rawBytes, hashAlgo = "sha256") {
  const norm = hashAlgo.toLowerCase() === "sha512" ? "sha512" : "sha256";
  const webAlgo = norm === "sha512" ? "SHA-512" : "SHA-256";
  const { hdrStr, bodyStr } = splitMsg(rawBytes);
  const ch = latin1ToBytes(canonicalizeDkim2Headers(hdrStr));
  const cb = canonicalizeDkim2Body(latin1ToBytes(bodyStr));
  const hh = bytesToB64(new Uint8Array(await crypto.subtle.digest(webAlgo, ch)));
  const bh = bytesToB64(new Uint8Array(await crypto.subtle.digest(webAlgo, cb)));
  return { hashAlgo: norm, headerHash: hh, bodyHash: bh, tagValue: `${norm}:${hh}:${bh}` };
}

// --- Reverse-diff JSON recipe engine (reconstructs prev from curr) ---

function computeLineRecipe(prevLines, currLines) {
  // Simple prefix/suffix diff generating copy ("c") and delete/emit ("d") ops
  let prefix = 0;
  while (prefix < prevLines.length && prefix < currLines.length && prevLines[prefix] === currLines[prefix]) {
    prefix++;
  }
  let prevEnd = prevLines.length;
  let currEnd = currLines.length;
  while (prevEnd > prefix && currEnd > prefix && prevLines[prevEnd - 1] === currLines[currEnd - 1]) {
    prevEnd--;
    currEnd--;
  }
  const ops = [];
  if (prefix > 0) ops.push({ c: [0, prefix] });
  if (prevEnd > prefix) ops.push({ d: prevLines.slice(prefix, prevEnd) });
  const suffixLen = prevLines.length - prevEnd;
  if (suffixLen > 0) ops.push({ c: [currEnd, currLines.length] });
  return ops;
}

function applyLineRecipe(currLines, ops) {
  const out = [];
  for (const op of ops || []) {
    if (Array.isArray(op.c)) {
      const [start, end] = op.c;
      for (let i = start; i < end; i++) out.push(currLines[i]);
    } else if (Array.isArray(op.d)) {
      for (const line of op.d) out.push(line);
    } else if (Array.isArray(op.u)) {
      for (const b64 of op.u) out.push(bytesToLatin1(b64ToBytes(b64)));
    }
  }
  return out;
}

export function generateReverseRecipe(prevRawStr, currRawStr) {
  const pNorm = prevRawStr.replace(/\r\n|\r|\n/g, "\r\n");
  const cNorm = currRawStr.replace(/\r\n|\r|\n/g, "\r\n");
  const pIdx = pNorm.indexOf("\r\n\r\n");
  const cIdx = cNorm.indexOf("\r\n\r\n");
  const pHdr = pIdx >= 0 ? pNorm.slice(0, pIdx) : pNorm;
  const cHdr = cIdx >= 0 ? cNorm.slice(0, cIdx) : cNorm;
  const pBody = pIdx >= 0 ? pNorm.slice(pIdx + 4) : "";
  const cBody = cIdx >= 0 ? cNorm.slice(cIdx + 4) : "";

  const pHdrLines = pHdr ? pHdr.split("\r\n") : [];
  const cHdrLines = cHdr ? cHdr.split("\r\n") : [];
  const pBodyLines = pBody ? pBody.split("\r\n") : [];
  const cBodyLines = cBody ? cBody.split("\r\n") : [];

  const recipe = {};
  if (pHdr !== cHdr) recipe.h = computeLineRecipe(pHdrLines, cHdrLines);
  if (pBody !== cBody) recipe.b = computeLineRecipe(pBodyLines, cBodyLines);
  return recipe;
}

export function applyReverseRecipe(currRawStr, recipe) {
  const cNorm = currRawStr.replace(/\r\n|\r|\n/g, "\r\n");
  const cIdx = cNorm.indexOf("\r\n\r\n");
  const cHdr = cIdx >= 0 ? cNorm.slice(0, cIdx) : cNorm;
  const cBody = cIdx >= 0 ? cNorm.slice(cIdx + 4) : "";
  const hdrOut = recipe.h ? applyLineRecipe(cHdr ? cHdr.split("\r\n") : [], recipe.h).join("\r\n") : cHdr;
  const bodyOut = recipe.b ? applyLineRecipe(cBody ? cBody.split("\r\n") : [], recipe.b).join("\r\n") : cBody;
  return `${hdrOut}\r\n\r\n${bodyOut}`;
}

function encodeAngleAddr(addr) {
  const s = String(addr || "").trim();
  if (!s || s === "<>") return bytesToB64(new TextEncoder().encode("<>"));
  const inner = (s.match(/<([^<>]+)>\s*$/)?.[1] || s).trim();
  return bytesToB64(new TextEncoder().encode(`<${inner}>`));
}

/**
 * Signs a message with IETF DKIM2 draft-12 Message-Instance + DKIM2-Signature.
 * Supports `previousRawBytes` to emit a reverse-diff recipe `r=` when a hop mutates the message.
 */
export async function signDkim2MessageBytes(rawBytes, opts) {
  const domain = String(opts?.domain || "").trim().toLowerCase();
  const selector = String(opts?.selector || "").trim();
  const pem = String(opts?.privateKey || "").trim();
  if (!domain || !selector || !pem) {
    throw new Error("DKIM2 signing requires domain (d=), selector (s=), and PEM private key.");
  }
  const imported = await importDkimKey(pem, opts.algorithm || "");
  const { hdrStr, bodyStr } = splitMsg(rawBytes);
  const existingHeaders = parseLogicalHeaders(hdrStr);

  const miList = [];
  const sigList = [];
  for (const h of existingHeaders) {
    if (h.name === "message-instance") {
      const tags = parseTagList(h.unfolded.slice(h.unfolded.indexOf(":") + 1));
      miList.push({ m: Number(tags.m) || 0, raw: h.raw, tags });
    } else if (h.name === "dkim2-signature") {
      const tags = parseTagList(h.unfolded.slice(h.unfolded.indexOf(":") + 1));
      sigList.push({ i: Number(tags.i) || 0, raw: h.raw, tags });
    }
  }
  miList.sort((a, b) => a.m - b.m);
  sigList.sort((a, b) => a.i - b.i);

  const nextM = miList.length ? miList[miList.length - 1].m + 1 : 1;
  const nextI = sigList.length ? sigList[sigList.length - 1].i + 1 : 1;
  const hashes = await computeDkim2Hashes(rawBytes, opts.hashAlgo || "sha256");

  // Optional reverse recipe if modifying a previous instance
  let rTag = "";
  if (opts.previousRawBytes) {
    const prevStr = splitMsg(opts.previousRawBytes).str;
    const currStr = splitMsg(rawBytes).str;
    const recipe = generateReverseRecipe(prevStr, currStr);
    if (recipe.h || recipe.b) {
      rTag = `; r=${bytesToB64(new TextEncoder().encode(JSON.stringify(recipe)))}`;
    }
  }
  const newMiHeader = `Message-Instance: m=${nextM}; h=${hashes.tagValue}${rTag}`;

  const t = opts.timestamp !== undefined ? Math.floor(Number(opts.timestamp)) : Math.floor(Date.now() / 1000);
  const sigTags = [`i=${nextI}`, `m=${nextM}`, `t=${t}`, `d=${domain}`];
  if (opts.nextDomain) {
    sigTags.push(`nd=${String(opts.nextDomain).trim().toLowerCase()}`);
  } else {
    const mf = encodeAngleAddr(opts.mailFrom || "");
    const rtArr = Array.isArray(opts.rcptTo) ? opts.rcptTo : (opts.rcptTo ? [opts.rcptTo] : ["<>"]);
    const rt = rtArr.map(encodeAngleAddr).join(",");
    sigTags.push(`mf=${mf}`, `rt=${rt}`);
  }
  if (opts.nonce) {
    const safeNonce = String(opts.nonce).replace(/[^!-:<->~]/g, "").slice(0, 64);
    if (safeNonce) sigTags.push(`n=${safeNonce}`);
  }
  if (Array.isArray(opts.flags) && opts.flags.length) {
    sigTags.push(`f=${opts.flags.join(",")}`);
  }

  const sPrefix = `${selector}:${imported.algo}:`;
  const incompleteSig = `DKIM2-Signature: ${sigTags.join("; ")}; s=${sPrefix}`;

  // Canonicalized signing input: MI ascending m=, DKIM2-Signature ascending i=, incomplete current sig
  let signingInput = "";
  for (const mi of miList) signingInput += canonHeaderNoWsp(mi.raw);
  signingInput += canonHeaderNoWsp(newMiHeader);
  for (const sg of sigList) signingInput += canonHeaderNoWsp(sg.raw);
  signingInput += canonHeaderNoWsp(incompleteSig);

  const dataBytes = latin1ToBytes(signingInput);
  let payload = dataBytes;
  if (imported.algo === "ed25519-sha256") {
    payload = new Uint8Array(await crypto.subtle.digest("SHA-256", dataBytes));
  }
  const sigBytes = new Uint8Array(await crypto.subtle.sign(imported.algObj, imported.key, payload));
  const pub = await publicKeyFromPrivate(imported.key, imported.importObj);
  if (!(await crypto.subtle.verify(imported.algObj, pub, sigBytes, payload))) {
    throw new Error("DKIM2: local self-verification failed.");
  }

  const fullSig = `${incompleteSig}${bytesToB64(sigBytes)}`;
  const prefix = `${fullSig}\r\n${newMiHeader}\r\n`;
  return concatBytes(latin1ToBytes(prefix), latin1ToBytes(`${hdrStr}\r\n\r\n${bodyStr}`));
}

/**
 * Verifies the DKIM2 chain on a message given a `resolveTxt(name)` callback.
 */
export async function verifyDkim2Chain(rawBytes, { resolveTxt } = {}) {
  const { hdrStr } = splitMsg(rawBytes);
  const headers = parseLogicalHeaders(hdrStr);
  const miList = [];
  const sigList = [];
  for (const h of headers) {
    if (h.name === "message-instance") {
      const tags = parseTagList(h.unfolded.slice(h.unfolded.indexOf(":") + 1));
      miList.push({ m: Number(tags.m) || 0, raw: h.raw, tags });
    } else if (h.name === "dkim2-signature") {
      const tags = parseTagList(h.unfolded.slice(h.unfolded.indexOf(":") + 1));
      sigList.push({ i: Number(tags.i) || 0, raw: h.raw, tags });
    }
  }
  if (!sigList.length) return { status: "none", detail: "No DKIM2-Signature headers present.", hops: [] };
  miList.sort((a, b) => a.m - b.m);
  sigList.sort((a, b) => a.i - b.i);

  // Check gapless i= sequence
  for (let idx = 0; idx < sigList.length; idx++) {
    if (sigList[idx].i !== idx + 1) {
      return { status: "fail", detail: `Gap or duplicate in DKIM2 i= sequence at index ${idx} (got ${sigList[idx].i}).`, hops: [] };
    }
  }

  // Verify highest Message-Instance hashes match current message
  const latestMi = miList[miList.length - 1];
  if (!latestMi?.tags.h) {
    return { status: "fail", detail: "Missing Message-Instance h= hash.", hops: [] };
  }
  const [hashName, expectedHh, expectedBh] = latestMi.tags.h.split("|")[0].split(",")[0].split(":");
  const actual = await computeDkim2Hashes(rawBytes, hashName || "sha256");
  const hashOk = actual.headerHash === expectedHh && actual.bodyHash === expectedBh;
  if (!hashOk) {
    return { status: "fail", detail: "Latest Message-Instance header/body hash mismatch.", hops: [] };
  }

  const hops = [];
  for (let idx = 0; idx < sigList.length; idx++) {
    const sg = sigList[idx];
    const sParts = String(sg.tags.s || "").split(":");
    if (sParts.length < 3) {
      hops.push({ i: sg.i, d: sg.tags.d, status: "fail", detail: "Malformed s= tag" });
      continue;
    }
    const [selector, algo, sigB64] = sParts;
    const qname = `${selector}._domainkey.${sg.tags.d}`;
    if (!resolveTxt) {
      hops.push({ i: sg.i, d: sg.tags.d, selector, status: "permerror", detail: "No DNS resolver supplied." });
      continue;
    }
    const txts = await resolveTxt(qname);
    const rec = (txts || []).find(t => /^v=DKIM1\b/i.test(t) || /\bp=/i.test(t));
    const pVal = rec?.match(/\bp=([^;\s]*)/i)?.[1] || "";
    if (!pVal) {
      hops.push({ i: sg.i, d: sg.tags.d, selector, status: "fail", detail: `Missing/revoked public key at ${qname}` });
      continue;
    }

    // Reconstruct canonical signing input up to sg.m and sg.i
    let input = "";
    for (const mi of miList) if (mi.m <= Number(sg.tags.m)) input += canonHeaderNoWsp(mi.raw);
    for (let j = 0; j < idx; j++) input += canonHeaderNoWsp(sigList[j].raw);
    const blankedRaw = sg.raw.replace(/(;\s*s\s*=\s*[^:;\r\n]+:[^:;\r\n]+:)[^;\r\n]*/i, "$1");
    input += canonHeaderNoWsp(blankedRaw);

    let dataBytes = latin1ToBytes(input);
    const sigBytes = b64ToBytes(sigB64);
    let ok = false;
    try {
      const keyBytes = b64ToBytes(pVal);
      if (algo === "ed25519-sha256") {
        const pub = await crypto.subtle.importKey("raw", keyBytes, { name: "Ed25519" }, false, ["verify"]);
        const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", dataBytes));
        ok = await crypto.subtle.verify({ name: "Ed25519" }, pub, sigBytes, digest);
      } else {
        const pub = await crypto.subtle.importKey("spki", keyBytes, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
        ok = await crypto.subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, pub, sigBytes, dataBytes);
      }
    } catch (e) {
      hops.push({ i: sg.i, d: sg.tags.d, selector, algo, status: "fail", detail: e.message });
      continue;
    }
    hops.push({ i: sg.i, d: sg.tags.d, selector, algo, status: ok ? "pass" : "fail", detail: ok ? "Signature valid" : "Signature mismatch" });
  }

  const allPass = hops.length > 0 && hops.every(h => h.status === "pass");
  return { status: allPass ? "pass" : "fail", detail: allPass ? `All ${hops.length} DKIM2 hop(s) verified.` : "One or more DKIM2 hops failed verification.", hops };
}
