// Surgical MIME AST, RFC 5322 composer, header/body scrubber, binary folder, thread stitcher,
// mbox parser/exporter, and hex inspector.
// Pure ES module (zero XPCOM / DOM imports).

import { shouldStripHeaderLine } from "./strip_rules.js";

const UTF8_ENC = new TextEncoder();
const UTF8_DEC = new TextDecoder("utf-8");
const LATIN1_DEC = new TextDecoder("iso-8859-1");

// --- Line ending & header utilities ---

export function normalizeCRLF(str) {
  return String(str || "").replace(/\r\n|\r|\n/g, "\r\n");
}

export function splitHeaderBody(raw) {
  const s = String(raw || "");
  const m = s.match(/\r?\n\r?\n/);
  if (!m) return { header: s, sep: "", body: "", headerEnd: s.length, bodyStart: s.length };
  return {
    header: s.slice(0, m.index),
    sep: m[0],
    body: s.slice(m.index + m[0].length),
    headerEnd: m.index,
    bodyStart: m.index + m[0].length,
  };
}

export function parseHeadersList(hdrBlock) {
  if (!hdrBlock) return [];
  const lines = hdrBlock.split(/\r?\n(?![ \t])/);
  const out = [];
  for (const rawLine of lines) {
    if (!rawLine) continue;
    const colon = rawLine.indexOf(":");
    if (colon <= 0) continue;
    const name = rawLine.slice(0, colon).trim();
    const value = rawLine.slice(colon + 1).replace(/\r?\n[ \t]+/g, " ").trim();
    out.push({ name, value, raw: rawLine });
  }
  return out;
}

const DOW = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/**
 * Locale-independent RFC 5322 §3.3 Date formatter (fixes 3.5.0's `de-DE` locale hack).
 * `tzOffsetMinutes`: positive east of UTC (e.g. -300 for -0500, +60 for +0100).
 */
export function formatRfc5322Date(date = new Date(), tzOffsetMinutes = null) {
  const d = date instanceof Date ? date : new Date(date);
  const offEast = tzOffsetMinutes === null ? -d.getTimezoneOffset() : Number(tzOffsetMinutes);
  const shifted = new Date(d.getTime() + offEast * 60000);
  const p = (n) => String(n).padStart(2, "0");
  const sign = offEast >= 0 ? "+" : "-";
  const absOff = Math.abs(Math.round(offEast));
  const tz = `${sign}${p(Math.floor(absOff / 60))}${p(absOff % 60)}`;
  return `${DOW[shifted.getUTCDay()]}, ${p(shifted.getUTCDate())} ${MON[shifted.getUTCMonth()]} ${shifted.getUTCFullYear()} ${p(shifted.getUTCHours())}:${p(shifted.getUTCMinutes())}:${p(shifted.getUTCSeconds())} ${tz}`;
}

/**
 * RFC 5322 quoted-string & EAI-aware comma-separated mailbox list splitter.
 * Correctly handles `"Doe, Jane" <jane@example.org>, bob@example.org`.
 */
export function parseMailboxList(str) {
  const s = String(str || "");
  const out = [];
  let cur = "";
  let inQuotes = false;
  let escape = false;
  let angleDepth = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (escape) { cur += ch; escape = false; continue; }
    if (ch === "\\" && inQuotes) { cur += ch; escape = true; continue; }
    if (ch === '"') { inQuotes = !inQuotes; cur += ch; continue; }
    if (!inQuotes) {
      if (ch === "<") angleDepth++;
      else if (ch === ">" && angleDepth > 0) angleDepth--;
      else if (ch === "," && angleDepth === 0) {
        const trimmed = cur.trim();
        if (trimmed) out.push(trimmed);
        cur = "";
        continue;
      }
    }
    cur += ch;
  }
  const last = cur.trim();
  if (last) out.push(last);
  return out;
}

export function encodeRfc2047(str) {
  const s = String(str || "");
  if (/^[\x20-\x7e]*$/.test(s)) return s;
  const bytes = UTF8_ENC.encode(s);
  const chunks = [];
  // Keep encoded words <= 75 chars: "=?UTF-8?B?" (10) + b64 (<=60) + "?=" (2) = 72
  let i = 0;
  while (i < bytes.length) {
    let end = Math.min(i + 45, bytes.length);
    // Avoid splitting UTF-8 multi-byte sequences
    while (end > i && end < bytes.length && (bytes[end] & 0xc0) === 0x80) end--;
    let bin = "";
    for (let j = i; j < end; j++) bin += String.fromCharCode(bytes[j]);
    chunks.push(`=?UTF-8?B?${btoa(bin)}?=`);
    i = end;
  }
  return chunks.join(" ");
}

export function decodeRfc2047(str) {
  return String(str || "").replace(/=\?([^?]+)\?([BQ])\?([^?]*)\?=/gi, (full, charset, enc, data) => {
    try {
      let bytes;
      if (enc.toUpperCase() === "B") {
        const bin = atob(data.replace(/\s+/g, ""));
        bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      } else {
        const s = data.replace(/_/g, " ");
        const out = [];
        for (let i = 0; i < s.length; i++) {
          if (s[i] === "=" && /^[0-9a-fA-F]{2}$/.test(s.slice(i + 1, i + 3))) {
            out.push(parseInt(s.slice(i + 1, i + 3), 16));
            i += 2;
          } else {
            out.push(s.charCodeAt(i) & 0xff);
          }
        }
        bytes = new Uint8Array(out);
      }
      return new TextDecoder(charset.toLowerCase()).decode(bytes);
    } catch {
      return full;
    }
  });
}

// --- Codec helpers ---

export function decodeBase64ToBytes(b64) {
  const clean = String(b64 || "").replace(/[^A-Za-z0-9+/=]/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function encodeBytesToBase64Lines(bytes, lineLen = 76) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const lines = [];
  const step = Math.floor((lineLen * 3) / 4) || 57;
  for (let p = 0; p < arr.length; p += step) {
    let bin = "";
    const sub = arr.subarray(p, p + step);
    for (let i = 0; i < sub.length; i++) bin += String.fromCharCode(sub[i]);
    lines.push(btoa(bin));
  }
  return lines.join("\r\n") + "\r\n";
}

export function decodeQuotedPrintableToBytes(qpText) {
  const unfolded = String(qpText || "").replace(/=\r?\n/g, "");
  const out = [];
  for (let i = 0; i < unfolded.length; i++) {
    if (unfolded[i] === "=" && i + 2 < unfolded.length && /^[0-9A-Fa-f]{2}$/.test(unfolded.slice(i + 1, i + 3))) {
      out.push(parseInt(unfolded.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      out.push(unfolded.charCodeAt(i) & 0xff);
    }
  }
  return new Uint8Array(out);
}

export function encodeBytesToQuotedPrintable(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = "";
  let lineLen = 0;
  for (let i = 0; i < arr.length; i++) {
    const b = arr[i];
    if (b === 13 && arr[i + 1] === 10) {
      out += "\r\n";
      lineLen = 0;
      i++;
      continue;
    }
    if (b === 10) {
      out += "\r\n";
      lineLen = 0;
      continue;
    }
    const isNextEol = arr[i + 1] === 13 || arr[i + 1] === 10 || i + 1 === arr.length;
    const printable = (b >= 33 && b <= 126 && b !== 61) || ((b === 32 || b === 9) && !isNextEol);
    const tok = printable ? String.fromCharCode(b) : "=" + b.toString(16).toUpperCase().padStart(2, "0");
    if (lineLen + tok.length > 75) {
      out += "=\r\n";
      lineLen = 0;
    }
    out += tok;
    lineLen += tok.length;
  }
  return out;
}

function getHeaderParam(headerVal, paramName) {
  const re = new RegExp(`(?:^|;)\\s*${paramName}\\s*=\\s*(?:"([^"]*)"|([^;\\s]+))`, "i");
  const m = String(headerVal || "").match(re);
  return m ? (m[1] !== undefined ? m[1] : m[2]) : "";
}

function decodeRfc2231Filename(headerVal) {
  const ext = String(headerVal || "").match(/(?:file)?name\*\s*=\s*([^;\r\n]+)/i);
  if (ext) {
    const parts = ext[1].trim().replace(/^"|"$/g, "").split("'");
    if (parts.length >= 3) {
      try { return decodeURIComponent(parts.slice(2).join("'")); } catch {}
    }
  }
  const simple = getHeaderParam(headerVal, "filename") || getHeaderParam(headerVal, "name");
  return simple ? decodeRfc2047(simple) : "";
}

function encodeStringWithCharset(str, charset = "utf-8") {
  const cs = String(charset || "utf-8").toLowerCase();
  if (cs === "iso-8859-1" || cs === "latin1" || cs === "us-ascii" || cs === "ascii") {
    const out = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
    return out;
  }
  return UTF8_ENC.encode(str);
}

export function decodePartText(bodyStr, transferEncoding = "7bit", charset = "utf-8") {
  const cte = String(transferEncoding || "7bit").toLowerCase().trim();
  const cs = String(charset || "utf-8").toLowerCase().trim();
  const decodeBytes = (bytes) => {
    if (cs === "utf-8" || cs === "utf8") return UTF8_DEC.decode(bytes);
    if (cs === "iso-8859-1" || cs === "latin1") return LATIN1_DEC.decode(bytes);
    try { return new TextDecoder(cs).decode(bytes); }
    catch {
      try { return UTF8_DEC.decode(bytes); }
      catch { return LATIN1_DEC.decode(bytes); }
    }
  };
  if (cte === "base64") return decodeBytes(decodeBase64ToBytes(bodyStr));
  if (cte === "quoted-printable") return decodeBytes(decodeQuotedPrintableToBytes(bodyStr));
  return bodyStr;
}

export function encodePartText(text, transferEncoding = "7bit", charset = "utf-8") {
  const cte = String(transferEncoding || "7bit").toLowerCase().trim();
  const norm = normalizeCRLF(text || "");
  if (cte === "base64") return encodeBytesToBase64Lines(encodeStringWithCharset(norm, charset));
  if (cte === "quoted-printable") return encodeBytesToQuotedPrintable(encodeStringWithCharset(norm, charset));
  return norm;
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function isEditableTextType(ct) {
  return /^(?:text\/.+|application\/(?:json|xml|javascript|pgp-signature|pgp-keys|x-yaml)|message\/delivery-status)$/i.test(ct);
}

// --- MIME AST Parser ---

export function parseMimeTree(raw, baseOffset = 0, path = "1", opts = {}) {
  const { header, body, headerEnd, bodyStart } = splitHeaderBody(raw);
  const headers = parseHeadersList(header);
  const getH = (n) => headers.find(h => h.name.toLowerCase() === n)?.value || "";
  const ctFull = getH("content-type") || "text/plain; charset=utf-8";
  const hasExplicitContentType = !!headers.find(h => h.name.toLowerCase() === "content-type");
  const contentType = ctFull.split(";")[0].trim().toLowerCase() || "text/plain";
  const charset = getHeaderParam(ctFull, "charset") || "utf-8";
  const boundary = getHeaderParam(ctFull, "boundary");
  const transferEncoding = (getH("content-transfer-encoding") || "7bit").trim().toLowerCase();
  const disposition = getH("content-disposition") || "";
  const filename = decodeRfc2231Filename(disposition) || decodeRfc2231Filename(ctFull);
  const contentId = getH("content-id") || "";

  const node = {
    path,
    contentType,
    hasExplicitContentType,
    charset,
    boundary,
    transferEncoding,
    disposition: disposition.split(";")[0].trim().toLowerCase(),
    filename,
    contentId,
    start: baseOffset,
    end: baseOffset + raw.length,
    headerStart: baseOffset,
    headerEnd: baseOffset + headerEnd,
    bodyStart: baseOffset + bodyStart,
    bodyEnd: baseOffset + raw.length,
    size: body.length,
    headers,
    isText: isEditableTextType(contentType),
    isMultipart: contentType.startsWith("multipart/") && !!boundary,
    isEmbeddedMessage: contentType === "message/rfc822",
    children: [],
  };

  if (node.isMultipart) {
    const markerRe = new RegExp(`(?:^|\r?\n)--${escapeRegExp(boundary)}(--)?[ \t]*(?=\r?\n|$)`, "g");
    const matches = [];
    let m;
    while ((m = markerRe.exec(body)) !== null) {
      const prefixEol = m[0].startsWith("\r\n") ? 2 : m[0].startsWith("\n") ? 1 : 0;
      const lineStart = m.index + prefixEol;
      let nextStart = m.index + m[0].length;
      if (body.startsWith("\r\n", nextStart)) nextStart += 2;
      else if (body.startsWith("\n", nextStart)) nextStart += 1;
      matches.push({
        boundaryStart: m.index,
        lineStart,
        afterLine: nextStart,
        isClose: !!m[1],
      });
      if (m[1]) break;
    }

    let childIdx = 1;
    for (let i = 0; i < matches.length - 1; i++) {
      if (matches[i].isClose) break;
      const pStart = matches[i].afterLine;
      const pEnd = matches[i + 1].boundaryStart;
      if (pEnd >= pStart) {
        const subRaw = body.slice(pStart, pEnd);
        node.children.push(parseMimeTree(subRaw, baseOffset + bodyStart + pStart, `${path}.${childIdx++}`, opts));
      }
    }
  } else if (node.isEmbeddedMessage && opts.expandEmbedded) {
    // Only recurse into message/rfc822 attachments when explicitly requested!
    node.children.push(parseMimeTree(body, baseOffset + bodyStart, `${path}.1`, opts));
  }

  return node;
}

export function flattenMimeTree(node, out = []) {
  out.push(node);
  for (const child of node.children || []) flattenMimeTree(child, out);
  return out;
}

function updateCharsetHeader(headerBlock, newCharset = "UTF-8", fallbackType = "text/plain") {
  if (/^content-type:/im.test(headerBlock)) {
    if (/charset\s*=/i.test(headerBlock)) {
      return headerBlock.replace(/(charset\s*=\s*)(?:"[^"]*"|[^;\s\r\n]+)/i, `$1"${newCharset}"`);
    }
    return headerBlock.replace(/^(content-type:[^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*)/im, `$1; charset="${newCharset}"`);
  }
  // Auto-inject Content-Type on headerless ASCII parts when upgrading to UTF-8
  return (headerBlock ? headerBlock + "\r\n" : "") + `Content-Type: ${fallbackType}; charset="${newCharset}"`;
}

function setHeaderInBlock(headerBlock, name, value) {
  const re = new RegExp(`^${escapeRegExp(name)}:[^\\r\\n]*(?:\\r?\\n[ \\t]+[^\\r\\n]*)*`, "im");
  if (value === null || value === "") {
    return headerBlock.split(/\r?\n(?![ \t])/).filter(l => !new RegExp(`^${escapeRegExp(name)}:`, "i").test(l)).join("\r\n");
  }
  const newLine = `${name}: ${value}`;
  if (re.test(headerBlock)) return headerBlock.replace(re, newLine);
  return headerBlock ? `${headerBlock}\r\n${newLine}` : newLine;
}

function maxLineLength(str) {
  let max = 0;
  for (const l of String(str || "").split(/\r?\n/)) if (l.length > max) max = l.length;
  return max;
}

/**
 * Surgically replaces ONLY the selected leaf text part inside raw RFC 5322 source.
 * Supports explicit `opts.cte` (`auto|7bit|8bit|quoted-printable|base64`) and `opts.charset`.
 */
export function replaceMimePartText(rawText, partPath, newText, opts = {}) {
  const tree = parseMimeTree(rawText);
  const part = flattenMimeTree(tree).find(p => p.path === partPath);
  if (!part) throw new Error(`MIME part ${partPath} not found.`);
  if (part.isMultipart) throw new Error("Select a leaf MIME part to edit.");

  let headerBlock = rawText.slice(part.headerStart, part.headerEnd);
  const sep = rawText.slice(part.headerEnd, part.bodyStart) || "\r\n\r\n";
  const normText = normalizeCRLF(newText);
  const hasNonAscii = /[^\x00-\x7f]/.test(normText);
  const over998 = maxLineLength(normText) > 998;
  const reqCte = String(opts.cte || "auto").toLowerCase();
  const reqCharset = opts.charset ? String(opts.charset) : (hasNonAscii && part.charset.toLowerCase() === "us-ascii" ? "UTF-8" : part.charset || "UTF-8");

  let targetCte = part.transferEncoding || "7bit";
  if (reqCte !== "auto") {
    targetCte = reqCte;
  } else if ((hasNonAscii || over998) && (targetCte === "7bit" || targetCte === "8bit")) {
    targetCte = "quoted-printable";
  }

  if (opts.charset || hasNonAscii || !part.hasExplicitContentType) {
    if (opts.charset || (hasNonAscii && (!part.hasExplicitContentType || /us-ascii/i.test(part.charset)))) {
      headerBlock = updateCharsetHeader(headerBlock, reqCharset, part.contentType || "text/plain");
    }
  }
  if (targetCte !== part.transferEncoding || reqCte !== "auto") {
    headerBlock = setHeaderInBlock(headerBlock, "Content-Transfer-Encoding", targetCte);
  }
  if (!/^mime-version:/im.test(headerBlock) && part.path === "1") {
    headerBlock = setHeaderInBlock(headerBlock, "MIME-Version", "1.0");
  }

  const encoded = encodePartText(normText, targetCte, reqCharset);
  return rawText.slice(0, part.headerStart) + headerBlock + sep + encoded + rawText.slice(part.bodyEnd);
}

/**
 * Surgically replaces a binary/attachment part while preserving Content-ID and sibling parts byte-for-byte.
 */
export function replaceMimePartBinary(rawText, partPath, bytes, filename, contentType) {
  const tree = parseMimeTree(rawText);
  const part = flattenMimeTree(tree).find(p => p.path === partPath);
  if (!part) throw new Error(`MIME part ${partPath} not found.`);
  if (part.isMultipart) throw new Error("Select a leaf MIME part to replace.");

  const safeType = /^[\w.+-]+\/[\w.+-]+$/.test(contentType || "") ? contentType : (part.contentType || "application/octet-stream");
  const safeName = (filename || part.filename || "attachment").replace(/[\r\n"]/g, "");
  const encodedName = encodeURIComponent(safeName).replace(/['()*]/g, c => "%" + c.charCodeAt(0).toString(16));

  const hdr = rawText.slice(part.headerStart, part.headerEnd);
  const sep = rawText.slice(part.headerEnd, part.bodyStart) || "\r\n\r\n";
  const lines = hdr.split(/\r?\n(?![ \t])/).filter(l =>
    !/^(content-type|content-transfer-encoding|content-disposition):/i.test(l)
  );
  const dispType = part.disposition === "inline" ? "inline" : "attachment";
  lines.push(`Content-Type: ${safeType}; name="${safeName}"`);
  lines.push(`Content-Disposition: ${dispType};\r\n filename="${safeName}";\r\n filename*=utf-8''${encodedName}`);
  lines.push("Content-Transfer-Encoding: base64");

  const encodedBody = encodeBytesToBase64Lines(bytes);
  return rawText.slice(0, part.headerStart) + lines.join("\r\n") + sep + encodedBody + rawText.slice(part.bodyEnd);
}

/**
 * Update arbitrary headers on a specific MIME part (`{ "Content-Disposition": "inline; filename=\"x.png\"", "Content-ID": "<img1>" }`).
 */
export function updateMimePartHeaders(rawText, partPath, updates = {}) {
  const tree = parseMimeTree(rawText);
  const part = flattenMimeTree(tree).find(p => p.path === partPath);
  if (!part) throw new Error(`MIME part ${partPath} not found.`);
  let hdr = rawText.slice(part.headerStart, part.headerEnd);
  for (const [k, v] of Object.entries(updates)) {
    if (/[\r\n\0]/.test(k) || (typeof v === "string" && /[\r\n\0]/.test(v))) {
      throw new Error(`Invalid newline/NUL in MIME part header "${k}".`);
    }
    hdr = setHeaderInBlock(hdr, k, v);
  }
  return rawText.slice(0, part.headerStart) + hdr + rawText.slice(part.headerEnd);
}

/**
 * Add a new part (text or binary attachment/inline) to a message, automatically wrapping
 * a single-part message into `multipart/mixed` or `multipart/related`.
 */
export function addMimePart(rawText, spec = {}) {
  const norm = normalizeCRLF(rawText);
  const container = spec.containerType === "multipart/related" ? "multipart/related" : "multipart/mixed";
  const prefix = (spec.boundaryPrefix || "fr-mix").replace(/[^a-zA-Z0-9_-]/g, "");
  const disp = spec.disposition === "inline" ? "inline" : "attachment";
  const name = String(spec.filename || "part.bin").replace(/[\r\n"]/g, "");
  const encName = encodeURIComponent(name).replace(/['()*]/g, c => "%" + c.charCodeAt(0).toString(16));
  const ct = /^[\w.+-]+\/[\w.+-]+$/.test(spec.contentType || "") ? spec.contentType : "application/octet-stream";

  let newPartStr = "";
  const pHeaders = [];
  if (spec.bytes) {
    pHeaders.push(`Content-Type: ${ct}; name="${name}"`);
    pHeaders.push(`Content-Disposition: ${disp};\r\n filename="${name}";\r\n filename*=utf-8''${encName}`);
    if (spec.contentId) pHeaders.push(`Content-ID: <${spec.contentId.replace(/[<>]/g, "")}>`);
    pHeaders.push("Content-Transfer-Encoding: base64");
    newPartStr = `${pHeaders.join("\r\n")}\r\n\r\n${encodeBytesToBase64Lines(spec.bytes)}`;
  } else {
    const cs = spec.charset || "UTF-8";
    const cte = spec.cte || "quoted-printable";
    pHeaders.push(`Content-Type: ${spec.contentType || "text/plain"}; charset="${cs}"`);
    if (spec.disposition) pHeaders.push(`Content-Disposition: ${disp}`);
    if (spec.contentId) pHeaders.push(`Content-ID: <${spec.contentId.replace(/[<>]/g, "")}>`);
    pHeaders.push(`Content-Transfer-Encoding: ${cte}`);
    newPartStr = `${pHeaders.join("\r\n")}\r\n\r\n${encodePartText(spec.text || "", cte, cs)}`;
  }
  if (!newPartStr.endsWith("\r\n")) newPartStr += "\r\n";

  const tree = parseMimeTree(norm);
  if (tree.isMultipart && (tree.contentType === container || !spec.containerType)) {
    const closeMarker = `--${tree.boundary}--`;
    const closeIdx = norm.lastIndexOf(closeMarker);
    if (closeIdx < 0) throw new Error("Could not locate closing MIME boundary.");
    const before = norm.slice(0, closeIdx).replace(/\r\n$/, "");
    const after = norm.slice(closeIdx);
    return `${before}\r\n--${tree.boundary}\r\n${newPartStr}${after}`;
  }

  // Wrap existing single-part message in multipart/mixed (or related)
  const { header, body } = splitHeaderBody(norm);
  const boundary = `${prefix}-${crypto.randomUUID().replaceAll("-", "").slice(0, 16)}`;
  const outerLines = [];
  const innerLines = [];
  for (const l of (header ? header.split(/\r\n(?![ \t])/) : [])) {
    if (/^(content-type|content-transfer-encoding|content-disposition|content-id):/i.test(l)) innerLines.push(l);
    else if (!/^mime-version:/i.test(l)) outerLines.push(l);
  }
  if (!innerLines.some(l => /^content-type:/i.test(l))) {
    innerLines.push('Content-Type: text/plain; charset="UTF-8"');
  }
  outerLines.push("MIME-Version: 1.0");
  outerLines.push(`Content-Type: ${container}; boundary="${boundary}"`);
  const innerBody = body.endsWith("\r\n") ? body : body + "\r\n";
  return `${outerLines.join("\r\n")}\r\n\r\n--${boundary}\r\n${innerLines.join("\r\n")}\r\n\r\n${innerBody}--${boundary}\r\n${newPartStr}--${boundary}--\r\n`;
}

/**
 * Deletes a child MIME part from its parent multipart container.
 */
export function deleteMimePart(rawText, partPath) {
  if (partPath === "1") throw new Error("Cannot delete the root message.");
  const norm = normalizeCRLF(rawText);
  const tree = parseMimeTree(norm);
  const parentPath = partPath.slice(0, partPath.lastIndexOf("."));
  const all = flattenMimeTree(tree);
  const parent = all.find(p => p.path === parentPath);
  const target = all.find(p => p.path === partPath);
  if (!parent || !target || !parent.isMultipart) throw new Error(`MIME part ${partPath} cannot be deleted.`);

  const remaining = parent.children.filter(c => c.path !== partPath);
  const b = parent.boundary;
  let newBody = "";
  for (const c of remaining) {
    newBody += `--${b}\r\n${norm.slice(c.start, c.end).replace(/\r\n$/, "")}\r\n`;
  }
  newBody += `--${b}--\r\n`;
  return norm.slice(0, parent.bodyStart) + newBody + norm.slice(parent.bodyEnd);
}

/**
 * Build a complete MIME body supporting `structure`:
 *  - auto | plain-only | html-only | multipart/alternative | multipart/related
 * Supports inline `cid:` images, optional AMP HTML (`text/x-amp-html`), optional iCalendar (`text/calendar`),
 * per-part CTE & charset, and custom boundary prefix.
 */
export function buildMultipartMessage({
  plainText = "",
  htmlText = "",
  ampHtml = "",
  calendarIcs = "",
  calendarMethod = "REQUEST",
  inlineImages = [],
  attachments = [],
  structure = "auto",
  cte = "quoted-printable",
  charset = "UTF-8",
  boundaryPrefix = "fr",
} = {}) {
  const uid = crypto.randomUUID().replaceAll("-", "").slice(0, 14);
  const pref = String(boundaryPrefix || "fr").replace(/[^a-zA-Z0-9_-]/g, "");
  const effectiveCte = (cte === "auto" ? "quoted-printable" : cte).toLowerCase();

  const renderTextPart = (type, value, extraCT = "") => {
    const body = encodePartText(value, effectiveCte, charset);
    return `Content-Type: ${type}; charset="${charset}"${extraCT}\r\nContent-Transfer-Encoding: ${effectiveCte}\r\n\r\n${body}${body.endsWith("\r\n") ? "" : "\r\n"}`;
  };

  const renderBinPart = (item, defaultDisp = "attachment") => {
    const disp = item.disposition || defaultDisp;
    const type = /^[\w.+-]+\/[\w.+-]+$/.test(item.type || "") ? item.type : "application/octet-stream";
    const name = String(item.name || "file").replace(/[\r\n"]/g, "");
    const enc = encodeURIComponent(name).replace(/['()*]/g, c => "%" + c.charCodeAt(0).toString(16));
    const lines = [
      `Content-Type: ${type}; name="${name}"`,
      `Content-Disposition: ${disp};\r\n filename="${name}";\r\n filename*=utf-8''${enc}`,
    ];
    if (item.contentId) lines.push(`Content-ID: <${String(item.contentId).replace(/[<>]/g, "")}>`);
    lines.push("Content-Transfer-Encoding: base64");
    return `${lines.join("\r\n")}\r\n\r\n${encodeBytesToBase64Lines(item.bytes)}`;
  };

  const hasAlt = !!(ampHtml || calendarIcs || (plainText && htmlText));
  const hasInline = inlineImages.length > 0;
  const hasAtt = attachments.length > 0;

  let corePart;
  if (structure === "plain-only" && !hasInline && !hasAtt) {
    return {
      bodyHeader: `MIME-Version: 1.0\r\nContent-Type: text/plain; charset="${charset}"\r\nContent-Transfer-Encoding: ${effectiveCte}\r\n`,
      bodyData: encodePartText(plainText, effectiveCte, charset),
    };
  }
  if (structure === "html-only" && !hasInline && !hasAtt) {
    return {
      bodyHeader: `MIME-Version: 1.0\r\nContent-Type: text/html; charset="${charset}"\r\nContent-Transfer-Encoding: ${effectiveCte}\r\n`,
      bodyData: encodePartText(htmlText, effectiveCte, charset),
    };
  }

  if (structure === "plain-only") {
    corePart = renderTextPart("text/plain", plainText);
  } else if (structure === "html-only") {
    corePart = renderTextPart("text/html", htmlText);
  } else if (hasAlt || structure === "multipart/alternative") {
    const bAlt = `${pref}-alt-${uid}`;
    const parts = [];
    if (plainText || !htmlText) parts.push(renderTextPart("text/plain", plainText));
    if (ampHtml) parts.push(renderTextPart("text/x-amp-html", ampHtml));
    if (htmlText) parts.push(renderTextPart("text/html", htmlText));
    if (calendarIcs) parts.push(renderTextPart("text/calendar", calendarIcs, `; method=${calendarMethod}`));
    corePart = `Content-Type: multipart/alternative; boundary="${bAlt}"\r\n\r\n` +
      parts.map(p => `--${bAlt}\r\n${p}`).join("") + `--${bAlt}--\r\n`;
  } else if (htmlText) {
    corePart = renderTextPart("text/html", htmlText);
  } else {
    corePart = renderTextPart("text/plain", plainText);
  }

  if (hasInline || structure === "multipart/related") {
    const bRel = `${pref}-rel-${uid}`;
    const relParts = [corePart, ...inlineImages.map(img => renderBinPart(img, "inline"))];
    corePart = `Content-Type: multipart/related; boundary="${bRel}"\r\n\r\n` +
      relParts.map(p => `--${bRel}\r\n${p}`).join("") + `--${bRel}--\r\n`;
  }

  if (hasAtt) {
    const bMix = `${pref}-mix-${uid}`;
    const mixParts = [corePart, ...attachments.map(a => renderBinPart(a, "attachment"))];
    return {
      bodyHeader: `MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="${bMix}"\r\n`,
      bodyData: mixParts.map(p => `--${bMix}\r\n${p}`).join("") + `--${bMix}--\r\n`,
    };
  }

  const sep = corePart.indexOf("\r\n\r\n");
  return {
    bodyHeader: `MIME-Version: 1.0\r\n${corePart.slice(0, sep)}\r\n`,
    bodyData: corePart.slice(sep + 4),
  };
}

// --- >128 KB Binary Part Folding for Raw Editor ---

async function sha256Short(str) {
  const bytes = UTF8_ENC.encode(str);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return [...digest.subarray(0, 6)].map(b => b.toString(16).padStart(2, "0")).join("");
}

export async function foldBinaryPartsForEditor(rawText, thresholdBytes = 131072) {
  const tree = parseMimeTree(rawText);
  const leaves = flattenMimeTree(tree)
    .filter(p => !p.isMultipart && !p.isText && p.size >= thresholdBytes)
    .sort((a, b) => b.bodyStart - a.bodyStart);

  let folded = rawText;
  const tokenMap = {};
  for (const leaf of leaves) {
    const orig = folded.slice(leaf.bodyStart, leaf.bodyEnd);
    const hash = await sha256Short(orig);
    const mb = (orig.length / 1048576).toFixed(2);
    const token = `[[FR-PART:${leaf.path}:${mb}MB:${hash}]]`;
    tokenMap[token] = orig;
    folded = folded.slice(0, leaf.bodyStart) + token + "\r\n" + folded.slice(leaf.bodyEnd);
  }
  return { text: folded, tokenMap, foldedCount: Object.keys(tokenMap).length };
}

export function unfoldBinaryPartsFromEditor(text, tokenMap = {}) {
  let out = String(text || "");
  for (const [token, orig] of Object.entries(tokenMap)) {
    if (out.includes(token + "\r\n")) out = out.replace(token + "\r\n", orig);
    else if (out.includes(token + "\n")) out = out.replace(token + "\n", orig);
    else if (out.includes(token)) out = out.replace(token, orig);
  }
  return out;
}

// --- Threading, List-*, and MBOX helpers ---

export function buildThreadHeaders({ inReplyTo = "", parentReferences = "", subject = "", addRe = false } = {}) {
  const cleanId = (s) => {
    const t = String(s || "").trim();
    if (!t) return "";
    return t.startsWith("<") && t.endsWith(">") ? t : `<${t.replace(/[<>]/g, "")}>`;
  };
  const irt = cleanId(inReplyTo);
  const prevRefs = String(parentReferences || "").match(/<[^<>\s]+>/g) || [];
  const dedup = [];
  for (const r of [...prevRefs, ...(irt ? [irt] : [])]) {
    if (!dedup.includes(r)) dedup.push(r);
  }
  const headers = [];
  if (irt) headers.push(`In-Reply-To: ${irt}`);
  if (dedup.length) headers.push(`References: ${dedup.join(" ")}`);
  const nextSubject = addRe && subject && !/^re:/i.test(subject.trim()) ? `Re: ${subject}` : subject;
  return { inReplyTo: irt, references: dedup.join(" "), subject: nextSubject, headers };
}

export function buildListHeaders({ listUnsubscribe = "", listUnsubscribePost = false, listId = "" } = {}) {
  const lines = [];
  if (listId) lines.push(`List-ID: ${String(listId).trim()}`);
  if (listUnsubscribe) {
    lines.push(`List-Unsubscribe: ${String(listUnsubscribe).trim()}`);
    if (listUnsubscribePost) lines.push("List-Unsubscribe-Post: List-Unsubscribe=One-Click");
  }
  return lines;
}

export function parseMbox(input) {
  const str = typeof input === "string" ? input : LATIN1_DEC.decode(input);
  const norm = str.replace(/\r\n|\r/g, "\n");
  const chunks = norm.split(/^From [^\n]*\n/m).filter(c => c.trim().length > 0);
  return chunks.map(c => c.replace(/^>(\s*>*)From /gm, "$1From ").replace(/\n/g, "\r\n"));
}

export function exportMbox(rawMessages = []) {
  const now = new Date().toUTCString().replace(",", "");
  return rawMessages.map(m => {
    const body = String(m || "").replace(/\r\n/g, "\n").replace(/^(>*From )/gm, ">$1");
    return `From MAILER-DAEMON ${now}\n${body.endsWith("\n") ? body : body + "\n"}\n`;
  }).join("");
}

export function formatHexDump(bytes, maxBytes = 2048) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const len = Math.min(arr.length, maxBytes);
  const lines = [];
  for (let i = 0; i < len; i += 16) {
    const hex = [];
    let ascii = "";
    for (let j = 0; j < 16; j++) {
      if (i + j < len) {
        const b = arr[i + j];
        hex.push(b.toString(16).padStart(2, "0"));
        ascii += b >= 32 && b <= 126 ? String.fromCharCode(b) : ".";
      } else {
        hex.push("  ");
      }
      if (j === 7) hex.push("");
    }
    lines.push(`${i.toString(16).padStart(8, "0")}  ${hex.join(" ")}  |${ascii}|`);
  }
  if (arr.length > maxBytes) lines.push(`... (${arr.length - maxBytes} more bytes truncated)`);
  return lines.join("\n");
}

// --- Privacy & Header Scrubber (powered by shared lib/strip_rules.js) ---

const TRACKING_PARAMS = new Set([
  "fbclid", "gclid", "dclid", "msclkid", "yclid", "mc_cid", "mc_eid",
  "igsh", "igshid", "_hsenc", "_hsmi", "mkt_tok", "vero_id", "vero_conv",
  "oly_enc_id", "oly_anon_id", "s_cid", "wickedid", "twclid", "ttclid", "si",
  "gbraid", "wbraid", "srsltid", "sc_cid", "sc_lid", "sc_uid",
  "rb_clickid", "s_kwcid", "ef_id", "epik", "spm", "ref_src", "ref_url",
]);

function stripTrackingParamsFromUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    let changed = false;
    for (const key of [...u.searchParams.keys()]) {
      const k = key.toLowerCase();
      if (k.startsWith("utm_") || TRACKING_PARAMS.has(k)) {
        u.searchParams.delete(key);
        changed = true;
      }
    }
    return changed ? u.toString() : urlStr;
  } catch {
    return urlStr;
  }
}

function scrubUrlText(text) {
  return text.replace(/https?:\/\/[^\s"'<>()]+/gi, (m) => {
    const trailing = m.match(/[.,;:!?]+$/)?.[0] || "";
    const core = trailing ? m.slice(0, -trailing.length) : m;
    return stripTrackingParamsFromUrl(core) + trailing;
  });
}

function scrubHtmlPixels(html) {
  return html.replace(/<img\b[^>]*>/gi, (tag) => {
    const wAttr = tag.match(/\bwidth\s*=\s*["']?(\d+)(?:px)?["']?/i);
    const hAttr = tag.match(/\bheight\s*=\s*["']?(\d+)(?:px)?["']?/i);
    const wStyle = tag.match(/width\s*:\s*(\d+(?:\.\d+)?)px/i);
    const hStyle = tag.match(/height\s*:\s*(\d+(?:\.\d+)?)px/i);
    const w = wAttr ? Number(wAttr[1]) : (wStyle ? Number(wStyle[1]) : null);
    const h = hAttr ? Number(hAttr[1]) : (hStyle ? Number(hStyle[1]) : null);
    const hidden = /display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:[^.\d]|$)/i.test(tag);
    const tiny = (w !== null && w <= 2 && (h === null || h <= 2)) || (h !== null && h <= 2 && (w === null || w <= 2));
    return (hidden || tiny) ? "" : tag;
  });
}

export function mapTextLeaves(rawText, transformFn) {
  const tree = parseMimeTree(rawText);
  const leaves = flattenMimeTree(tree)
    .filter(p => !p.isMultipart && (p.contentType === "text/plain" || p.contentType === "text/html"))
    .sort((a, b) => b.headerStart - a.headerStart);

  let out = rawText;
  for (const leaf of leaves) {
    const rawBody = out.slice(leaf.bodyStart, leaf.bodyEnd);
    const decoded = decodePartText(rawBody, leaf.transferEncoding, leaf.charset);
    const updated = transformFn(decoded, leaf.contentType);
    if (updated !== decoded) {
      out = replaceMimePartText(out, leaf.path, updated);
    }
  }
  return out;
}

export function generateMessageId(domain) {
  const cleanDomain = String(domain || "localhost").trim().replace(/^@/, "").replace(/[^a-zA-Z0-9.-]/g, "") || "localhost";
  const rand = crypto.randomUUID().replaceAll("-", "");
  return `<${rand}.${Date.now()}@${cleanDomain}>`;
}

export function scrubMessage(rawText, opts = {}) {
  let out = normalizeCRLF(rawText);
  const { header, sep, body } = splitHeaderBody(out);
  let lines = header ? header.split(/\r\n(?![ \t])/) : [];
  let headerChanged = false;

  // Use shared canonical strip rules when any header-strip option is explicitly passed
  const useSharedRules = opts.useStripRules === true
    || opts.stripReceived
    || opts.stripClient
    || opts.stripTbInternal !== undefined
    || opts.stripMbox !== undefined
    || opts.keepTransport !== undefined;

  if (useSharedRules) {
    const ruleOpts = {
      // Preserve 3.5.0 scrubMessage default: don't strip transport/tbInternal unless caller opted in
      stripTbInternal: opts.stripTbInternal ?? false,
      stripMbox: opts.stripMbox ?? false,
      stripBcc: opts.stripBcc ?? false,
      emitResentBcc: opts.emitResentBcc ?? true,
      keepTransport: opts.keepTransport ?? true,
      stripReceived: !!opts.stripReceived,
      stripClient: !!opts.stripClient,
      regenMessageId: !!opts.regenMessageId,
    };
    const next = lines.filter(l => !shouldStripHeaderLine(l, ruleOpts));
    if (next.length !== lines.length) { lines = next; headerChanged = true; }
  }

  if (opts.regenMessageId) {
    let domain = String(opts.messageIdDomain || "").trim();
    if (!domain) {
      const fromLine = lines.find(l => /^from:/i.test(l)) || "";
      const m = fromLine.match(/@([a-zA-Z0-9.-]+)/);
      domain = m ? m[1] : "example.org";
    }
    const newId = `Message-ID: ${generateMessageId(domain)}`;
    const idx = lines.findIndex(l => /^message-id:/i.test(l));
    if (idx >= 0) lines[idx] = newId;
    else lines.push(newId);
    headerChanged = true;
  }

  if (headerChanged) {
    out = lines.join("\r\n") + sep + body;
  }

  if (opts.stripPixels || opts.stripUtm) {
    out = mapTextLeaves(out, (text, ct) => {
      let next = text;
      if (opts.stripPixels && ct === "text/html") next = scrubHtmlPixels(next);
      if (opts.stripUtm) next = scrubUrlText(next);
      return next;
    });
  }

  return out;
}

// --- Template Tokens & Find/Replace ---

export function parseFindReplaceRules(rulesText) {
  const rules = [];
  for (const rawLine of String(rulesText || "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const sep = line.indexOf("=>");
    if (sep < 0) continue;
    const findStr = line.slice(0, sep).trim();
    const replaceStr = line.slice(sep + 2).trimStart();
    if (!findStr) continue;
    const reMatch = findStr.match(/^\/(.+)\/([gimsuy]*)$/);
    if (reMatch) {
      const flags = reMatch[2].includes("g") ? reMatch[2] : reMatch[2] + "g";
      rules.push({ regex: new RegExp(reMatch[1], flags), replacement: replaceStr });
    } else {
      rules.push({ literal: findStr, replacement: replaceStr });
    }
  }
  return rules;
}

export function applyTextTransforms(str, ctx = {}, rules = []) {
  let out = String(str || "");
  if (ctx && Object.keys(ctx).length) {
    out = out.replace(/\{\{\s*([a-z0-9_]+)\s*\}\}/gi, (m, key) => {
      const k = key.toLowerCase();
      return Object.prototype.hasOwnProperty.call(ctx, k) ? String(ctx[k] ?? "") : m;
    });
  }
  for (const r of rules) {
    if (r.regex) out = out.replace(r.regex, r.replacement);
    else if (r.literal) out = out.replaceAll(r.literal, r.replacement);
  }
  return out;
}

export function applyMessageTransforms(rawText, ctx = {}, rules = [], scope = "both") {
  const hasCtx = ctx && Object.keys(ctx).length > 0;
  const hasRules = Array.isArray(rules) && rules.length > 0;
  if (!hasCtx && !hasRules) return rawText;

  let out = normalizeCRLF(rawText);
  if (scope === "both" || scope === "headers") {
    const { header, sep, body } = splitHeaderBody(out);
    const lines = header ? header.split(/\r\n(?![ \t])/) : [];
    const transformed = lines.map(line => {
      const idx = line.indexOf(":");
      if (idx <= 0) return line;
      const name = line.slice(0, idx);
      if (/^(content-type|content-transfer-encoding|mime-version|dkim-signature|dkim2-signature|message-instance|arc-seal|arc-message-signature|arc-authentication-results)$/i.test(name.trim())) {
        return line;
      }
      const val = line.slice(idx + 1);
      const nextVal = applyTextTransforms(val, ctx, rules).replace(/[\r\n\0]+/g, " ");
      return name + ":" + nextVal;
    });
    out = transformed.join("\r\n") + sep + body;
  }

  if (scope === "both" || scope === "body") {
    out = mapTextLeaves(out, (text) => applyTextTransforms(text, ctx, rules));
  }
  return out;
}

export function parseRecipientParts(addr) {
  const s = String(addr || "").trim();
  const m = s.match(/^(.*?)\s*<([^<>]+)>\s*$/);
  if (m) {
    const name = m[1].trim().replace(/^"(.*)"$/, "$1");
    return { recipient: s, recipient_name: name || m[2].trim(), recipient_email: m[2].trim() };
  }
  return { recipient: s, recipient_name: s, recipient_email: s };
}
