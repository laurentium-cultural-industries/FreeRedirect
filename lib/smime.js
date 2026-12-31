// Pure WebCrypto + ASN.1 DER S/MIME CMS SignedData (RFC 5652 / RFC 8551) detached signer
// and X.509 certificate parser with SAN-mismatch warning (never blocks).
// Zero external dependencies; pure ES module.

import { bytesToB64, b64ToBytes, concatBytes, importDkimKey, foldBase64 } from "./dkim.js";

// --- Minimal DER encoder/decoder ---

function derLen(n) {
  if (n < 128) return new Uint8Array([n]);
  const tmp = [];
  let v = n;
  while (v > 0) { tmp.unshift(v & 0xff); v >>= 8; }
  return new Uint8Array([0x80 | tmp.length, ...tmp]);
}

function derTlv(tag, ...parts) {
  const body = concatBytes(...parts.map(p => (p instanceof Uint8Array ? p : new Uint8Array(p))));
  return concatBytes(new Uint8Array([tag]), derLen(body.length), body);
}

const derSeq = (...p) => derTlv(0x30, ...p);
const derSet = (...p) => derTlv(0x31, ...p);
const derInt = (bytes) => derTlv(0x02, bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes));
const derOctet = (bytes) => derTlv(0x04, bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes));
const derNull = () => new Uint8Array([0x05, 0x00]);
const derExplicit = (n, ...p) => derTlv(0xa0 | n, ...p);

function derOid(dotStr) {
  const nums = dotStr.split(".").map(Number);
  const out = [nums[0] * 40 + nums[1]];
  for (let i = 2; i < nums.length; i++) {
    let v = nums[i];
    if (v === 0) { out.push(0); continue; }
    const enc = [];
    while (v > 0) { enc.unshift(v & 0x7f); v >>= 7; }
    for (let j = 0; j < enc.length - 1; j++) enc[j] |= 0x80;
    out.push(...enc);
  }
  return derTlv(0x06, out);
}

function derUtcTime(date = new Date()) {
  const p = (n) => String(n).padStart(2, "0");
  const yy = String(date.getUTCFullYear()).slice(-2);
  const s = `${yy}${p(date.getUTCMonth() + 1)}${p(date.getUTCDate())}${p(date.getUTCHours())}${p(date.getUTCMinutes())}${p(date.getUTCSeconds())}Z`;
  return derTlv(0x17, new TextEncoder().encode(s));
}

function readTlv(bytes, offset = 0) {
  if (offset >= bytes.length) return null;
  const tag = bytes[offset];
  let lenByte = bytes[offset + 1];
  if (lenByte === undefined) return null;
  let len = 0;
  let hdr = 2;
  if (lenByte < 0x80) {
    len = lenByte;
  } else {
    const n = lenByte & 0x7f;
    if (n === 0 || n > 4 || offset + 2 + n > bytes.length) return null;
    for (let i = 0; i < n; i++) len = (len << 8) | bytes[offset + 2 + i];
    hdr = 2 + n;
  }
  const valueStart = offset + hdr;
  const valueEnd = valueStart + len;
  if (valueEnd > bytes.length) return null;
  return {
    tag,
    start: offset,
    valueStart,
    valueEnd,
    end: valueEnd,
    raw: bytes.subarray(offset, valueEnd),
    value: bytes.subarray(valueStart, valueEnd),
  };
}

function readChildren(bytes, tlv) {
  const out = [];
  let pos = tlv.valueStart;
  while (pos < tlv.valueEnd) {
    const c = readTlv(bytes, pos);
    if (!c) break;
    out.push(c);
    pos = c.end;
  }
  return out;
}

function decodeOid(oidBytes) {
  if (!oidBytes.length) return "";
  const out = [Math.floor(oidBytes[0] / 40), oidBytes[0] % 40];
  let val = 0;
  for (let i = 1; i < oidBytes.length; i++) {
    val = (val << 7) | (oidBytes[i] & 0x7f);
    if ((oidBytes[i] & 0x80) === 0) {
      out.push(val);
      val = 0;
    }
  }
  return out.join(".");
}

function pemToCertDer(pem) {
  const m = String(pem || "").match(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/);
  if (!m) throw new Error("Expected PEM X.509 certificate (-----BEGIN CERTIFICATE-----).");
  return b64ToBytes(m[1]);
}

function extractRdnStrings(bytes, nameTlv) {
  const dec = new TextDecoder("utf-8", { fatal: false });
  const parts = [];
  let email = "";
  for (const rdn of readChildren(bytes, nameTlv)) {
    for (const atv of readChildren(bytes, rdn)) {
      const pair = readChildren(bytes, atv);
      if (pair.length >= 2) {
        const oid = decodeOid(pair[0].value);
        const val = dec.decode(pair[1].value);
        if (oid === "1.2.840.113549.1.9.1") email = val;
        parts.push(`${oid}=${val}`);
      }
    }
  }
  return { text: parts.join(", "), email };
}

/**
 * Parse an X.509 PEM certificate enough for CMS IssuerAndSerialNumber + SAN inspection.
 */
export function parseX509CertPem(certPem) {
  const der = pemToCertDer(certPem);
  const cert = readTlv(der, 0);
  if (!cert || cert.tag !== 0x30) throw new Error("Invalid X.509 DER structure.");
  const certChildren = readChildren(der, cert);
  const tbs = certChildren[0];
  const tbsChildren = readChildren(der, tbs);
  let idx = 0;
  if (tbsChildren[0]?.tag === 0xa0) idx = 1; // optional version [0]
  const serialTlv = tbsChildren[idx];
  const issuerTlv = tbsChildren[idx + 2];
  const validityTlv = tbsChildren[idx + 3];
  const subjectTlv = tbsChildren[idx + 4];
  const issuerInfo = issuerTlv ? extractRdnStrings(der, issuerTlv) : { text: "", email: "" };
  const subjectInfo = subjectTlv ? extractRdnStrings(der, subjectTlv) : { text: "", email: "" };

  // Extract SAN rfc822Name (tag 0x81) from extensions [3] (0xa3)
  const sanEmails = [];
  const extWrapper = tbsChildren.find(c => c.tag === 0xa3);
  if (extWrapper) {
    const extSeq = readChildren(der, extWrapper)[0];
    if (extSeq) {
      for (const ext of readChildren(der, extSeq)) {
        const ec = readChildren(der, ext);
        if (ec.length >= 2 && decodeOid(ec[0].value) === "2.5.29.17") {
          const oct = ec[ec.length - 1];
          const gnSeq = readTlv(der, oct.valueStart);
          if (gnSeq) {
            const dec = new TextDecoder();
            for (const gn of readChildren(der, gnSeq)) {
              if (gn.tag === 0x81) sanEmails.push(dec.decode(gn.value).toLowerCase());
            }
          }
        }
      }
    }
  }
  const allEmails = [...new Set([...sanEmails, ...(subjectInfo.email ? [subjectInfo.email.toLowerCase()] : [])])];
  const serialHex = [...serialTlv.value].map(b => b.toString(16).padStart(2, "0")).join(":").toUpperCase();
  const validParts = validityTlv ? readChildren(der, validityTlv).map(c => new TextDecoder().decode(c.value)) : [];
  return {
    der,
    serialRaw: serialTlv.raw,
    serialHex,
    issuerRaw: issuerTlv.raw,
    issuer: issuerInfo.text,
    subject: subjectInfo.text,
    sanEmails: allEmails,
    notBefore: validParts[0] || "",
    notAfter: validParts[1] || "",
  };
}

export function checkSmimeSanMismatch(certInfo, fromAddr) {
  const s = String(fromAddr || "").trim();
  const box = (s.match(/<([^<>]+)>\s*$/)?.[1] || s).trim().toLowerCase();
  if (!box) return { matched: false, warning: "No From address provided to check against certificate SAN." };
  const matched = (certInfo.sanEmails || []).includes(box);
  return {
    matched,
    certEmails: certInfo.sanEmails || [],
    warning: matched
      ? ""
      : `S/MIME certificate SAN mismatch: From <${box}> is not in cert emails (${(certInfo.sanEmails || []).join(", ") || "none"}). Proceeding under Expert freedom policy.`,
  };
}

// Compare DER byte arrays lexicographically (RFC 5652 §5.4 / X.690 §11.6 SET OF sorting)
function compareBytes(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

const OID_DATA = "1.2.840.113549.1.7.1";
const OID_SIGNED_DATA = "1.2.840.113549.1.7.2";
const OID_SHA256 = "2.16.840.1.101.3.4.2.1";
const OID_RSA = "1.2.840.113549.1.1.1";
const OID_CONTENT_TYPE = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";
const OID_SIGNING_TIME = "1.2.840.113549.1.9.5";

/**
 * Creates a detached RFC 5652 CMS SignedData wrapped as RFC 8551 S/MIME `multipart/signed`.
 * Preserves arbitrary top-level headers untouched.
 */
export async function signSmimeDetached(rawBytes, { certPem, privateKeyPem, extraCertsPem = [], fromAddr = "", signingTime = new Date() }) {
  const certInfo = parseX509CertPem(certPem);
  const sanCheck = fromAddr ? checkSmimeSanMismatch(certInfo, fromAddr) : { matched: true, warning: "" };
  const imported = await importDkimKey(privateKeyPem, "rsa-sha256");
  const extraDers = (extraCertsPem || []).filter(Boolean).map(pemToCertDer);

  // Split top-level headers from MIME entity to sign
  const rawStr = new TextDecoder("iso-8859-1").decode(rawBytes).replace(/\r\n|\r|\n/g, "\r\n");
  const sepIdx = rawStr.indexOf("\r\n\r\n");
  const topHeadersRaw = sepIdx >= 0 ? rawStr.slice(0, sepIdx) : rawStr;
  const origBody = sepIdx >= 0 ? rawStr.slice(sepIdx + 4) : "";

  const lines = topHeadersRaw ? topHeadersRaw.split(/\r\n(?![ \t])/) : [];
  const outerHeaders = [];
  const entityHeaders = [];
  for (const l of lines) {
    if (/^(content-type|content-transfer-encoding|content-disposition|content-description|content-id):/i.test(l)) {
      entityHeaders.push(l);
    } else if (!/^mime-version:/i.test(l)) {
      outerHeaders.push(l);
    }
  }
  if (!entityHeaders.some(l => /^content-type:/i.test(l))) {
    entityHeaders.push('Content-Type: text/plain; charset="UTF-8"');
  }
  const signedEntityStr = `${entityHeaders.join("\r\n")}\r\n\r\n${origBody}`;
  const signedEntityBytes = new Uint8Array(signedEntityStr.length);
  for (let i = 0; i < signedEntityStr.length; i++) signedEntityBytes[i] = signedEntityStr.charCodeAt(i) & 0xff;

  // SHA-256 digest of detached content
  const mdBytes = new Uint8Array(await crypto.subtle.digest("SHA-256", signedEntityBytes));

  // Build signedAttrs and DER-sort lexicographically per RFC 5652 §5.4 / X.690 §11.6
  const attrContentType = derSeq(derOid(OID_CONTENT_TYPE), derSet(derOid(OID_DATA)));
  const attrSigningTime = derSeq(derOid(OID_SIGNING_TIME), derSet(derUtcTime(signingTime)));
  const attrMsgDigest = derSeq(derOid(OID_MESSAGE_DIGEST), derSet(derOctet(mdBytes)));
  const sortedAttrs = [attrContentType, attrSigningTime, attrMsgDigest].sort(compareBytes);

  // Sign over UNIVERSAL SET (0x31) encoding of sorted signedAttrs
  const attrsForSign = derSet(...sortedAttrs);
  const sigBuf = await crypto.subtle.sign(imported.algObj, imported.key, attrsForSign);
  const sigBytes = new Uint8Array(sigBuf);

  // Inside SignerInfo, signedAttrs MUST be tagged [0] IMPLICIT (0xA0)
  const attrsImplicit0 = derTlv(0xa0, ...sortedAttrs);
  const sha256AlgId = derSeq(derOid(OID_SHA256), derNull());
  const rsaAlgId = derSeq(derOid(OID_RSA), derNull());
  const issuerAndSerial = derSeq(certInfo.issuerRaw, certInfo.serialRaw);

  const signerInfo = derSeq(
    derInt([1]),
    issuerAndSerial,
    sha256AlgId,
    attrsImplicit0,
    rsaAlgId,
    derOctet(sigBytes)
  );

  const certificatesImplicit0 = derTlv(0xa0, certInfo.der, ...extraDers);
  const signedData = derSeq(
    derInt([1]),                     // version = 1
    derSet(sha256AlgId),             // digestAlgorithms
    derSeq(derOid(OID_DATA)),        // encapContentInfo (detached: no eContent)
    certificatesImplicit0,           // certificates [0] IMPLICIT
    derSet(signerInfo)               // signerInfos
  );
  const contentInfo = derSeq(derOid(OID_SIGNED_DATA), derExplicit(0, signedData));

  const p7sB64 = foldBase64(bytesToB64(contentInfo), 76).replace(/\r\n\t/g, "\r\n");
  const boundary = `fr-smime-${crypto.randomUUID().replaceAll("-", "")}`;
  outerHeaders.push("MIME-Version: 1.0");
  outerHeaders.push(
    `Content-Type: multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="${boundary}"`
  );

  const rawText =
    `${outerHeaders.join("\r\n")}\r\n\r\n` +
    `This is a cryptographically signed message in MIME format.\r\n\r\n` +
    `--${boundary}\r\n` +
    `${signedEntityStr}\r\n` +
    `--${boundary}\r\n` +
    `Content-Type: application/pkcs7-signature; name="smime.p7s"\r\n` +
    `Content-Transfer-Encoding: base64\r\n` +
    `Content-Disposition: attachment; filename="smime.p7s"\r\n\r\n` +
    `${p7sB64}\r\n` +
    `--${boundary}--\r\n`;

  const outBytes = new Uint8Array(rawText.length);
  for (let i = 0; i < rawText.length; i++) outBytes[i] = rawText.charCodeAt(i) & 0xff;
  return { bytes: outBytes, rawText, cmsDer: contentInfo, sanCheck, certInfo };
}

export function parseSmimePart(rawBytes) {
  const str = new TextDecoder("iso-8859-1").decode(rawBytes);
  const hasPkcs7 = /application\/(?:x-)?pkcs7-signature/i.test(str) || /application\/(?:x-)?pkcs7-mime/i.test(str);
  return { isSmime: hasPkcs7, micalg: str.match(/micalg\s*=\s*["']?([^"';\s]+)/i)?.[1] || "" };
}
