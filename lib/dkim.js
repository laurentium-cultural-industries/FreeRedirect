// Hardened RFC 6376 / RFC 8463 DKIM signer, key generator, and self-verifier.
// Pure ES module (zero XPCOM / DOM imports; works identically in Node 22+ and Thunderbird).

export const DKIM_DEFAULT_HEADERS =
  "from:to:cc:subject:date:message-id:reply-to:mime-version:content-type";

const DEFAULT_HEADER_LIST = DKIM_DEFAULT_HEADERS.split(":");

// --- Byte & Base64 helpers ---

export function bytesToB64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < arr.length; i += 24576) {
    bin += String.fromCharCode(...arr.subarray(i, i + 24576));
  }
  return btoa(bin);
}

export function b64ToBytes(b64) {
  const clean = String(b64 || "").replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function b64UrlToBytes(str) {
  const pad = "===".slice((str.length + 3) % 4);
  return b64ToBytes(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
}

export function concatBytes(...parts) {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function latin1ToBytes(str) {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
  return out;
}

export function bytesToLatin1(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = "";
  for (let i = 0; i < arr.length; i += 24576) {
    const sub = arr.subarray(i, i + 24576);
    for (let j = 0; j < sub.length; j++) out += String.fromCharCode(sub[j]);
  }
  return out;
}

export function foldBase64(b64, lineWidth = 68) {
  const clean = String(b64 || "").replace(/\s+/g, "");
  const lines = [];
  for (let i = 0; i < clean.length; i += lineWidth) {
    lines.push(clean.slice(i, i + lineWidth));
  }
  return lines.join("\r\n\t");
}

function derLen(n) {
  if (n < 128) return [n];
  const bytes = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>= 8;
  }
  return [0x80 | bytes.length, ...bytes];
}

function derWrap(tag, content) {
  const body = content instanceof Uint8Array ? content : new Uint8Array(content);
  return concatBytes(new Uint8Array([tag, ...derLen(body.length)]), body);
}

function bytesToPem(bytes, label) {
  const b64 = bytesToB64(bytes);
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) lines.push(b64.slice(i, i + 64));
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----`;
}

// Wrap a PKCS#1 RSAPrivateKey DER into a PKCS#8 PrivateKeyInfo DER so WebCrypto can import it.
export function pkcs1ToPkcs8(pkcs1Der) {
  const version = new Uint8Array([0x02, 0x01, 0x00]); // INTEGER 0
  // SEQUENCE { OID 1.2.840.113549.1.1.1 (rsaEncryption), NULL }
  const algId = new Uint8Array([
    0x30, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    0x05, 0x00,
  ]);
  const privOctet = derWrap(0x04, pkcs1Der);
  return derWrap(0x30, concatBytes(version, algId, privOctet));
}

function readDerTlv(bytes, offset) {
  if (offset >= bytes.length) return null;
  const tag = bytes[offset];
  let lenByte = bytes[offset + 1];
  if (lenByte === undefined) return null;
  let len = 0;
  let headerLen = 2;
  if (lenByte < 0x80) {
    len = lenByte;
  } else {
    const n = lenByte & 0x7f;
    if (n === 0 || n > 4 || offset + 2 + n > bytes.length) return null;
    for (let i = 0; i < n; i++) len = (len << 8) | bytes[offset + 2 + i];
    headerLen = 2 + n;
  }
  const valueStart = offset + headerLen;
  const valueEnd = valueStart + len;
  if (valueEnd > bytes.length) return null;
  return { tag, start: offset, valueStart, valueEnd, end: valueEnd };
}

// Guard against Gecko Bug 2100611 (X25519 OID 1.3.101.110 mis-imported as Ed25519 1.3.101.112).
export function inspectPkcs8Oid(derBytes) {
  const bytes = derBytes instanceof Uint8Array ? derBytes : new Uint8Array(derBytes);
  const seq = readDerTlv(bytes, 0);
  if (!seq || seq.tag !== 0x30) return { kind: "unknown", oidHex: "" };
  const ver = readDerTlv(bytes, seq.valueStart);
  if (!ver || ver.tag !== 0x02) return { kind: "unknown", oidHex: "" };
  const algSeq = readDerTlv(bytes, ver.end);
  if (!algSeq || algSeq.tag !== 0x30) return { kind: "unknown", oidHex: "" };
  const oidTlv = readDerTlv(bytes, algSeq.valueStart);
  if (!oidTlv || oidTlv.tag !== 0x06) return { kind: "unknown", oidHex: "" };
  const oidBytes = bytes.subarray(oidTlv.valueStart, oidTlv.valueEnd);
  const oidHex = [...oidBytes].map(b => b.toString(16).padStart(2, "0")).join("");

  if (oidHex === "2b6570") return { kind: "ed25519", oid: "1.3.101.112", oidHex };
  if (oidHex === "2b656e") return { kind: "x25519", oid: "1.3.101.110", oidHex };
  if (oidHex === "2a864886f70d010101") return { kind: "rsa", oid: "1.2.840.113549.1.1.1", oidHex };
  if (oidHex === "2b6571") return { kind: "ed448", oid: "1.3.101.113", oidHex };
  return { kind: "other", oidHex };
}

let _ed25519SupportCache = null;
export async function detectEd25519Support() {
  if (_ed25519SupportCache !== null) return _ed25519SupportCache;
  try {
    const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
    const oidInfo = inspectPkcs8Oid(pkcs8);
    if (oidInfo.kind !== "ed25519") {
      _ed25519SupportCache = false;
      return false;
    }
    const reimported = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
    const msg = new Uint8Array([1, 2, 3]);
    const sig = await crypto.subtle.sign({ name: "Ed25519" }, reimported, msg);
    const ok = await crypto.subtle.verify({ name: "Ed25519" }, kp.publicKey, sig, msg);
    _ed25519SupportCache = !!ok;
  } catch {
    _ed25519SupportCache = false;
  }
  return _ed25519SupportCache;
}

export function parsePemPrivateKey(pem) {
  const trimmed = String(pem || "").trim();
  const match = trimmed.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]+?)-----END \1-----/);
  if (!match) {
    throw new Error("DKIM private key must be in PEM format (-----BEGIN PRIVATE KEY----- or -----BEGIN RSA PRIVATE KEY-----).");
  }
  const label = match[1].trim();
  const der = b64ToBytes(match[2]);
  if (label === "RSA PRIVATE KEY") {
    return { pkcs8: pkcs1ToPkcs8(der), detectedAlgo: "rsa-sha256", oidInfo: { kind: "rsa", oid: "1.2.840.113549.1.1.1" } };
  }
  if (label === "PRIVATE KEY") {
    const oidInfo = inspectPkcs8Oid(der);
    if (oidInfo.kind === "x25519") {
      throw new Error("Key is X25519 (OID 1.3.101.110, key agreement), NOT Ed25519 (OID 1.3.101.112). Refusing import (Gecko Bug 2100611 guard).");
    }
    const detectedAlgo = oidInfo.kind === "ed25519" ? "ed25519-sha256" : (oidInfo.kind === "rsa" ? "rsa-sha256" : null);
    return { pkcs8: der, detectedAlgo, oidInfo };
  }
  throw new Error(`Unsupported PEM key type: ${label}. Export as PKCS#8 (PRIVATE KEY) or PKCS#1 (RSA PRIVATE KEY).`);
}

export async function importDkimKey(pem, algo = "") {
  const { pkcs8, detectedAlgo, oidInfo } = parsePemPrivateKey(pem);
  const requested = String(algo || "").trim().toLowerCase();
  const effectiveAlgo = requested || detectedAlgo || "rsa-sha256";
  const wantsEd = effectiveAlgo === "ed25519-sha256" || effectiveAlgo === "ed25519";

  if (wantsEd) {
    if (oidInfo.kind === "rsa") {
      throw new Error("Algorithm is set to ed25519-sha256, but provided PEM key is an RSA key.");
    }
    if (oidInfo.kind !== "ed25519" && oidInfo.kind !== "unknown") {
      throw new Error(`Expected Ed25519 PKCS#8 key (OID 1.3.101.112), got ${oidInfo.kind} (${oidInfo.oidHex}).`);
    }
    const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
    return {
      key,
      algo: "ed25519-sha256",
      dkimAlgo: "ed25519-sha256",
      algObj: { name: "Ed25519" },
      importObj: { name: "Ed25519" },
    };
  }

  if (oidInfo.kind === "ed25519") {
    throw new Error("Algorithm is set to rsa-sha256, but provided PEM key is an Ed25519 key.");
  }
  const importObj = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
  const key = await crypto.subtle.importKey("pkcs8", pkcs8, importObj, true, ["sign"]);
  return {
    key,
    algo: "rsa-sha256",
    dkimAlgo: "rsa-sha256",
    algObj: { name: "RSASSA-PKCS1-v1_5" },
    importObj,
  };
}

export function formatBindSplitTxt(recordValue, maxChunk = 250) {
  if (recordValue.length <= maxChunk) return `"${recordValue}"`;
  const chunks = [];
  for (let i = 0; i < recordValue.length; i += maxChunk) {
    chunks.push(`"${recordValue.slice(i, i + maxChunk)}"`);
  }
  return `(\n  ${chunks.join("\n  ")}\n)`;
}

export async function publicKeyFromPrivate(key, importObj) {
  const jwk = await crypto.subtle.exportKey("jwk", key);
  let pub;
  if (jwk.kty === "RSA") {
    pub = { kty: "RSA", n: jwk.n, e: jwk.e, ext: true, key_ops: ["verify"] };
  } else if (jwk.kty === "OKP") {
    pub = { kty: "OKP", crv: jwk.crv, x: jwk.x, ext: true, key_ops: ["verify"] };
  } else {
    throw new Error("Unsupported JWK key type: " + jwk.kty);
  }
  return crypto.subtle.importKey("jwk", pub, importObj, true, ["verify"]);
}

export async function exportPublicKeyInfo(pem, algo = "") {
  const imported = await importDkimKey(pem, algo);
  const jwk = await crypto.subtle.exportKey("jwk", imported.key);
  if (imported.algo === "ed25519-sha256") {
    const rawPub = b64UrlToBytes(jwk.x);
    const pB64 = bytesToB64(rawPub);
    const dnsRecord = `v=DKIM1; k=ed25519; p=${pB64}`;
    return {
      algorithm: "ed25519-sha256",
      k: "ed25519",
      bits: 256,
      publicKeyB64: pB64,
      dnsRecord,
      bindSplitRecord: formatBindSplitTxt(dnsRecord),
    };
  }
  const pubKey = await publicKeyFromPrivate(imported.key, imported.importObj);
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pubKey));
  const pB64 = bytesToB64(spki);
  const modBytes = b64UrlToBytes(jwk.n);
  const dnsRecord = `v=DKIM1; k=rsa; p=${pB64}`;
  return {
    algorithm: "rsa-sha256",
    k: "rsa",
    bits: modBytes.length * 8,
    publicKeyB64: pB64,
    dnsRecord,
    bindSplitRecord: formatBindSplitTxt(dnsRecord),
  };
}

export async function generateDkimKeyPair({ algorithm = "rsa-2048" } = {}) {
  const norm = String(algorithm || "rsa-2048").toLowerCase();
  if (norm === "ed25519" || norm === "ed25519-sha256") {
    const supported = await detectEd25519Support();
    if (!supported) throw new Error("Ed25519 WebCrypto is not supported in this runtime (requires Thunderbird 129+).");
    const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
    const privateKeyPem = bytesToPem(pkcs8, "PRIVATE KEY");
    const pubInfo = await exportPublicKeyInfo(privateKeyPem, "ed25519-sha256");
    return { privateKeyPem, ...pubInfo };
  }
  const bits = norm === "rsa-4096" ? 4096 : 2048;
  const kp = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: bits,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"]
  );
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  const privateKeyPem = bytesToPem(pkcs8, "PRIVATE KEY");
  const pubInfo = await exportPublicKeyInfo(privateKeyPem, "rsa-sha256");
  return { privateKeyPem, ...pubInfo };
}

// --- RFC 6376 §3.4 Canonicalization ---

export function canonicalizeHeaderRelaxed(unfolded) {
  const idx = unfolded.indexOf(":");
  if (idx < 0) return unfolded.trim().toLowerCase() + "\r\n";
  const name = unfolded.slice(0, idx).replace(/[ \t]+$/, "").toLowerCase();
  const value = unfolded.slice(idx + 1)
    .replace(/\r?\n(?=[ \t])/g, "")
    .replace(/[ \t]+/g, " ")
    .replace(/^ /, "")
    .replace(/ $/, "");
  return `${name}:${value}\r\n`;
}

export function canonicalizeHeader(rawLine, mode = "relaxed") {
  if (mode === "simple") {
    return `${rawLine}\r\n`;
  }
  return canonicalizeHeaderRelaxed(rawLine.replace(/\r\n(?=[ \t])/g, ""));
}

export function canonicalizeBody(body, mode = "relaxed") {
  if (!body) return mode === "simple" ? "\r\n" : "";
  const lines = body.split("\r\n");
  // Drop trailing element produced by splitting on final CRLF
  const trimmed = lines[lines.length - 1] === "" ? lines.slice(0, -1) : lines;
  const out = mode === "relaxed"
    ? trimmed.map(l => l.replace(/[ \t]+/g, " ").replace(/[ \t]+$/, ""))
    : [...trimmed];
  while (out.length && out[out.length - 1] === "") out.pop();
  if (!out.length) return mode === "simple" ? "\r\n" : "";
  return out.join("\r\n") + "\r\n";
}

export function parseLogicalHeaders(hdrText) {
  if (!hdrText) return [];
  const out = [];
  const phys = hdrText.split(/\r\n(?![ \t])/);
  for (const p of phys) {
    if (!p) continue;
    const idx = p.indexOf(":");
    if (idx <= 0) continue;
    out.push({
      raw: p,
      name: p.slice(0, idx).replace(/[ \t]+$/, "").toLowerCase(),
      unfolded: p.replace(/\r\n(?=[ \t])/g, ""),
    });
  }
  return out;
}

// RFC 6376 §2.11 dkim-quoted-printable for z= tag
function encodeDkimQP(str) {
  let out = "";
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    if (ch > 0x20 && ch <= 0x7e && ch !== 0x3d && ch !== 0x3b && ch !== 0x7c) {
      out += str[i];
    } else {
      out += "=" + ch.toString(16).toUpperCase().padStart(2, "0");
    }
  }
  return out;
}

async function signBytesWithKey(imported, dataBytes) {
  let payload = dataBytes;
  if (imported.algo === "ed25519-sha256") {
    // RFC 8463: Ed25519 signs the SHA-256 digest of the canonicalized signing input
    payload = new Uint8Array(await crypto.subtle.digest("SHA-256", dataBytes));
  }
  const sigBuf = await crypto.subtle.sign(imported.algObj, imported.key, payload);
  return { sigBytes: new Uint8Array(sigBuf), payload };
}

async function selfVerify(imported, sigBytes, dataBytes) {
  try {
    const pub = await publicKeyFromPrivate(imported.key, imported.importObj);
    let payload = dataBytes;
    if (imported.algo === "ed25519-sha256") {
      payload = new Uint8Array(await crypto.subtle.digest("SHA-256", dataBytes));
    }
    return await crypto.subtle.verify(imported.algObj, pub, sigBytes, payload);
  } catch {
    return false;
  }
}

export async function testDkimKey(pem, algo = "") {
  const imported = await importDkimKey(pem, algo);
  const probe = new Uint8Array([1, 2, 3, 4]);
  const { sigBytes } = await signBytesWithKey(imported, probe);
  const verified = await selfVerify(imported, sigBytes, probe);
  if (!verified) throw new Error("Key failed local sign/verify self-test.");
  const pubInfo = await exportPublicKeyInfo(pem, imported.algo);
  return {
    ok: true,
    verified: true,
    algorithm: imported.algo,
    k: pubInfo.k || (imported.algo.startsWith("ed25519") ? "ed25519" : "rsa"),
    bits: pubInfo.bits,
    signatureBytes: sigBytes.byteLength,
    publicKeyB64: pubInfo.publicKeyB64,
    dnsRecord: pubInfo.dnsRecord,
    bindSplitRecord: pubInfo.bindSplitRecord,
  };
}

function foldHeaderTagList(prefix, maxLen = 76) {
  const parts = prefix.split("; ");
  const lines = [];
  let cur = parts[0];
  for (let i = 1; i < parts.length; i++) {
    const seg = "; " + parts[i];
    if (cur.length + seg.length > maxLen && cur.length > 0) {
      lines.push(cur + ";");
      cur = "\t" + parts[i];
    } else {
      cur += seg;
    }
  }
  lines.push(cur);
  return lines.join("\r\n");
}

async function signSingleProfile(rawBytes, config) {
  const domain = String(config?.domain || "").trim().toLowerCase();
  const selector = String(config?.selector || "").trim();
  const pem = String(config?.privateKey || "").trim();
  if (!domain || !selector || !pem) {
    throw new Error("DKIM signing requires domain (d=), selector (s=), and PEM private key.");
  }
  const imported = await importDkimKey(pem, config.algorithm || "");
  const canon = String(config.canon || "relaxed/relaxed").toLowerCase();
  const [hc, bc] = canon.split("/");
  if ((hc !== "relaxed" && hc !== "simple") || (bc !== "relaxed" && bc !== "simple")) {
    throw new Error(`Invalid DKIM canonicalization: ${canon}`);
  }

  // Exact 1:1 byte-preserving Latin-1 string (preserves UTF-8 & 8-bit octets byte-for-byte)
  const rawStr = bytesToLatin1(rawBytes).replace(/\r\n|\r|\n/g, "\r\n");
  const sepIdx = rawStr.indexOf("\r\n\r\n");
  const hdrBlock = sepIdx >= 0 ? rawStr.slice(0, sepIdx) : rawStr;
  const bodyBlock = sepIdx >= 0 ? rawStr.slice(sepIdx + 4) : "";

  // Optional body length tag l=
  let bodyForHash = canonicalizeBody(bodyBlock, bc);
  let lTagVal = null;
  if (config.bodyLength !== undefined && config.bodyLength !== null && config.bodyLength !== "") {
    const n = Number(config.bodyLength);
    if (Number.isInteger(n) && n >= 0) {
      bodyForHash = bodyForHash.slice(0, n);
      lTagVal = n;
    }
  }
  const bh = bytesToB64(new Uint8Array(await crypto.subtle.digest("SHA-256", latin1ToBytes(bodyForHash))));

  const headers = parseLogicalHeaders(hdrBlock);
  // Build stack per header name (bottom-most instance popped first — preserves oversigning e.g. from:from)
  const stacks = new Map();
  for (const h of headers) {
    if (!stacks.has(h.name)) stacks.set(h.name, []);
    stacks.get(h.name).push(h);
  }

  const wantedRaw = Array.isArray(config.headers)
    ? config.headers.map(h => String(h).trim().toLowerCase()).filter(Boolean)
    : String(config.headers || DKIM_DEFAULT_HEADERS)
        .toLowerCase()
        .split(/[^a-z0-9_-]+/)
        .filter(Boolean);

  const excludeSet = new Set(
    (config.excludeHeaders || []).map(h => String(h).trim().toLowerCase()).filter(Boolean)
  );
  excludeSet.add("dkim-signature");

  const chosenNames = [];
  const chosenHeaders = [];
  let hasFrom = false;
  for (const name of wantedRaw) {
    if (excludeSet.has(name)) continue;
    const stack = stacks.get(name);
    if (stack && stack.length > 0) {
      chosenNames.push(name);
      chosenHeaders.push(stack.pop());
      if (name === "from") hasFrom = true;
    } else if (config.oversign !== false && wantedRaw.filter(x => x === name).length > 1) {
      // RFC 6376 §5.4.2: extra occurrence beyond present headers is recorded in h= with empty contribution
      chosenNames.push(name);
      chosenHeaders.push(null);
    }
  }

  // Handle explicit oversign list if provided
  if (Array.isArray(config.oversignHeaders)) {
    for (const rawName of config.oversignHeaders) {
      const name = String(rawName).trim().toLowerCase();
      if (!name || excludeSet.has(name)) continue;
      chosenNames.push(name);
      chosenHeaders.push(null);
    }
  }

  if (!hasFrom) {
    const fromStack = stacks.get("from");
    if (fromStack && fromStack.length > 0) {
      chosenNames.unshift("from");
      chosenHeaders.unshift(fromStack.pop());
      hasFrom = true;
    } else if (!config.expertAllowNoFrom) {
      throw new Error("DKIM: message has no From header to sign (enable Expert Mode override only for drafting/verifier testing).");
    }
  }

  const tags = [
    "v=1",
    `a=${imported.algo}`,
    `c=${canon}`,
    `d=${domain}`,
    `s=${selector}`,
  ];
  if (config.auid) tags.push(`i=${String(config.auid).trim()}`);
  if (config.timestamp === undefined || config.timestamp === "auto") {
    tags.push(`t=${Math.floor(Date.now() / 1000)}`);
  } else if (config.timestamp !== null && config.timestamp !== false && config.timestamp !== "") {
    tags.push(`t=${Math.floor(Number(config.timestamp))}`);
  }
  if (config.expireSec !== undefined && config.expireSec !== null && config.expireSec !== "" && Number(config.expireSec) > 0) {
    const baseT = (typeof config.timestamp === "number") ? Math.floor(config.timestamp) : Math.floor(Date.now() / 1000);
    tags.push(`x=${baseT + Math.floor(Number(config.expireSec))}`);
  }
  if (lTagVal !== null) tags.push(`l=${lTagVal}`);
  tags.push(`bh=${bh}`);
  tags.push(`h=${chosenNames.join(":")}`);
  if (config.copyHeaders) {
    const zEntries = chosenHeaders
      .filter(Boolean)
      .slice(0, 6)
      .map(h => encodeDkimQP(h.unfolded.slice(0, 80)));
    if (zEntries.length) tags.push(`z=${zEntries.join("|")}`);
  }
  tags.push("b=");

  const foldedNoB = foldHeaderTagList(`DKIM-Signature: ${tags.join("; ")}`, 76);

  let signingInput = "";
  for (const h of chosenHeaders) {
    if (!h) continue; // oversigned absent occurrence contributes 0 bytes
    signingInput += hc === "relaxed" ? canonicalizeHeaderRelaxed(h.unfolded) : `${h.raw}\r\n`;
  }
  // RFC 6376 §3.7: DKIM-Signature header itself is hashed WITHOUT trailing CRLF.
  signingInput += hc === "relaxed"
    ? canonicalizeHeaderRelaxed(foldedNoB.replace(/\r\n(?=[ \t])/g, "")).replace(/\r\n$/, "")
    : foldedNoB;

  const dataBytes = latin1ToBytes(signingInput);
  const { sigBytes } = await signBytesWithKey(imported, dataBytes);
  if (!(await selfVerify(imported, sigBytes, dataBytes))) {
    throw new Error("DKIM: signature failed local self-verification.");
  }

  const bFolded = foldBase64(bytesToB64(sigBytes), 68);
  const fullHeader = `${foldedNoB}\r\n\t${bFolded}`;
  return {
    header: fullHeader,
    algorithm: imported.algo,
    domain,
    selector,
    canon,
    bh,
    signedHeaders: chosenNames,
    hasFrom,
    warning: !hasFrom ? "Signed without From header (RFC 6376 §5.4 non-compliant; Expert override active)." : "",
  };
}

/**
 * Signs an RFC 5322 message (Uint8Array wire bytes) with one DKIM config or an array of configs (dual-signing).
 * Returns Uint8Array with DKIM-Signature header(s) prepended (preserving backwards compatibility with 3.5.0).
 */
export async function signMessageBytes(rawBytes, configOrArray) {
  const res = await signMessageBytesDetailed(rawBytes, configOrArray);
  return res.bytes;
}

export async function signMessageBytesDetailed(rawBytes, configOrArray) {
  const configs = Array.isArray(configOrArray) ? configOrArray : [configOrArray];
  const active = configs.filter(c => c && (c.enabled !== false));
  if (!active.length) return { bytes: rawBytes, signatures: [], warnings: [] };

  const headersToPrepend = [];
  const signatures = [];
  const warnings = [];
  for (const cfg of active) {
    const r = await signSingleProfile(rawBytes, cfg);
    headersToPrepend.push(r.header);
    signatures.push(r);
    if (r.warning) warnings.push(r.warning);
  }
  const hasEd = signatures.some(s => s.algorithm === "ed25519-sha256");
  const hasRsa = signatures.some(s => s.algorithm === "rsa-sha256");
  if (hasEd && !hasRsa) {
    warnings.push("Ed25519-only DKIM: Gmail and Microsoft 365 may not verify standalone Ed25519 signatures; pair with an RSA-2048 selector (dual-signing).");
  }

  const prefixBytes = latin1ToBytes(headersToPrepend.join("\r\n") + "\r\n");
  return { bytes: concatBytes(prefixBytes, rawBytes), signatures, warnings };
}
