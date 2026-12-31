// Lossless binary metadata scrubber for JPEG, PNG, WebP, and Office (DOCX/XLSX/PPTX) ZIP containers.
// Zero external dependencies; pure ES module.

import { parseMimeTree, flattenMimeTree, decodeBase64ToBytes, replaceMimePartBinary } from "./mime_tools.js";

// --- CRC-32 (IEEE 802.3, used by PNG chunks and ZIP entries) ---

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let j = 0; j < 8; j++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  CRC_TABLE[i] = c >>> 0;
}

export function crc32(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let c = 0xffffffff;
  for (let i = 0; i < arr.length; i++) c = CRC_TABLE[(c ^ arr[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function concatU8(chunks) {
  const total = chunks.reduce((a, c) => a + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}

function readU16BE(b, o) { return (b[o] << 8) | b[o + 1]; }
function readU32BE(b, o) { return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; }
function readU16LE(b, o) { return b[o] | (b[o + 1] << 8); }
function readU32LE(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }
function writeU32BE(b, o, v) { b[o] = (v >>> 24) & 255; b[o + 1] = (v >>> 16) & 255; b[o + 2] = (v >>> 8) & 255; b[o + 3] = v & 255; }
function writeU32LE(b, o, v) { b[o] = v & 255; b[o + 1] = (v >>> 8) & 255; b[o + 2] = (v >>> 16) & 255; b[o + 3] = (v >>> 24) & 255; }
function writeU16LE(b, o, v) { b[o] = v & 255; b[o + 1] = (v >>> 8) & 255; }

function readAscii(b, o, n) {
  let s = "";
  for (let i = 0; i < n; i++) s += String.fromCharCode(b[o + i]);
  return s;
}

function extractJpegOrientation(exifSegment) {
  // exifSegment starts with "Exif\0\0" followed by TIFF header ("II" or "MM")
  if (exifSegment.length < 14 || readAscii(exifSegment, 0, 6) !== "Exif\0\0") return 0;
  const tiff = exifSegment.subarray(6);
  const le = tiff[0] === 0x49 && tiff[1] === 0x49;
  const u16 = (o) => le ? readU16LE(tiff, o) : readU16BE(tiff, o);
  const u32 = (o) => le ? readU32LE(tiff, o) : readU32BE(tiff, o);
  if (u16(2) !== 42) return 0;
  const ifd0 = u32(4);
  if (ifd0 + 2 > tiff.length) return 0;
  const count = u16(ifd0);
  for (let i = 0; i < count; i++) {
    const e = ifd0 + 2 + i * 12;
    if (e + 12 > tiff.length) break;
    if (u16(e) === 0x0112) { // Orientation tag
      const val = u16(e + 8);
      return val >= 1 && val <= 8 ? val : 0;
    }
  }
  return 0;
}

function buildMinimalOrientationApp1(orientation) {
  // Minimal 30-byte APP1 (marker + length + "Exif\0\0" + 22-byte big-endian TIFF with 1 Orientation IFD entry)
  const buf = new Uint8Array([
    0xff, 0xe1, 0x00, 0x1e,                         // APP1, length 30 (2 + 6 + 22)
    0x45, 0x78, 0x69, 0x66, 0x00, 0x00,             // "Exif\0\0"
    0x4d, 0x4d, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x08, // TIFF MM, magic 42, IFD0 @ 8
    0x00, 0x01,                                     // 1 directory entry
    0x01, 0x12, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, // Orientation (0x0112), SHORT, count 1
    0x00, orientation & 0xff, 0x00, 0x00,           // value + pad
    0x00, 0x00, 0x00, 0x00,                         // next IFD = 0
  ]);
  // Fix exact length field: 2 (len bytes) + 6 (Exif\0\0) + 26 (TIFF) = 34 (0x0022)
  buf[2] = 0x00; buf[3] = 0x22;
  return buf;
}

/**
 * Losslessly strip JPEG metadata (EXIF, XMP, IPTC, COM, thumbnails, trailing post-EOI data)
 * while preserving APP0 (JFIF), APP2 (ICC_PROFILE\0), and APP14 (Adobe).
 * Properly handles SOS `FF 00` byte-stuffing and `FF D0`-`FF D7` restart markers.
 */
export function stripJpegMetadata(bytes, { keepOrientation = false } = {}) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (b.length < 4 || b[0] !== 0xff || b[1] !== 0xd8) {
    return { bytes: b, stripped: [], preserved: [], orientation: 0, modified: false };
  }
  const out = [b.subarray(0, 2)]; // SOI
  const stripped = [];
  const preserved = [];
  let orientation = 0;
  let pos = 2;

  while (pos < b.length) {
    if (b[pos] !== 0xff) break;
    while (pos < b.length && b[pos] === 0xff) pos++; // skip fill bytes
    if (pos >= b.length) break;
    const marker = b[pos++];

    if (marker === 0xd9) { // EOI
      out.push(new Uint8Array([0xff, 0xd9]));
      if (pos < b.length) stripped.push(`post-EOI (${b.length - pos} B)`);
      break;
    }
    if (marker === 0xda) { // SOS: copy header + entropy-coded data safely until real EOI
      const sosStart = pos - 2;
      const segLen = readU16BE(b, pos);
      let scanPos = pos + segLen;
      while (scanPos < b.length - 1) {
        if (b[scanPos] === 0xff) {
          const next = b[scanPos + 1];
          if (next === 0x00 || (next >= 0xd0 && next <= 0xd7)) {
            scanPos += 2; // byte-stuffed 0xFF or RSTn restart marker
            continue;
          }
          if (next === 0xff) { scanPos++; continue; }
          if (next === 0xd9) { // EOI reached
            out.push(b.subarray(sosStart, scanPos + 2));
            if (scanPos + 2 < b.length) stripped.push(`post-EOI (${b.length - (scanPos + 2)} B)`);
            return {
              bytes: concatU8(out),
              stripped,
              preserved,
              orientation,
              modified: stripped.length > 0,
            };
          }
          // Other marker inside multi-scan progressive JPEG: keep scanning
          scanPos += 2;
          continue;
        }
        scanPos++;
      }
      out.push(b.subarray(sosStart));
      break;
    }

    if (marker >= 0xd0 && marker <= 0xd8) {
      out.push(new Uint8Array([0xff, marker]));
      continue;
    }
    if (pos + 2 > b.length) break;
    const segLen = readU16BE(b, pos);
    const segStart = pos - 2;
    const segEnd = pos + segLen;
    if (segEnd > b.length) break;
    const payload = b.subarray(pos + 2, segEnd);

    const isApp = marker >= 0xe0 && marker <= 0xef;
    const isCom = marker === 0xfe;

    if (marker === 0xe0) { // APP0 (JFIF)
      out.push(b.subarray(segStart, segEnd));
      preserved.push("APP0 (JFIF)");
    } else if (marker === 0xe2 && payload.length >= 12 && readAscii(payload, 0, 12) === "ICC_PROFILE\0") {
      out.push(b.subarray(segStart, segEnd));
      preserved.push("APP2 (ICC_PROFILE)");
    } else if (marker === 0xee) { // APP14 (Adobe)
      out.push(b.subarray(segStart, segEnd));
      preserved.push("APP14 (Adobe)");
    } else if (isApp || isCom) {
      if (marker === 0xe1 && keepOrientation && !orientation) {
        const o = extractJpegOrientation(payload);
        if (o >= 1 && o <= 8) {
          orientation = o;
          out.push(buildMinimalOrientationApp1(o));
          preserved.push(`APP1 (Orientation=${o})`);
        }
      }
      stripped.push(isCom ? "COM" : `APP${marker - 0xe0}`);
    } else {
      out.push(b.subarray(segStart, segEnd));
    }
    pos = segEnd;
  }

  return { bytes: concatU8(out), stripped, preserved, orientation, modified: stripped.length > 0 };
}

/**
 * Losslessly strip PNG metadata chunks (`eXIf`, `tEXt`, `zTXt`, `iTXt`, `tIME`)
 * while preserving color-profile chunks (`iCCP`, `sRGB`, `gAMA`, `cHRM`).
 */
const PNG_STRIP_CHUNKS = new Set(["eXIf", "tEXt", "zTXt", "iTXt", "tIME"]);
const PNG_COLOR_CHUNKS = new Set(["iCCP", "sRGB", "gAMA", "cHRM"]);

export function stripPngMetadata(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (b.length < 16 || !sig.every((v, i) => b[i] === v)) {
    return { bytes: b, stripped: [], preserved: [], modified: false };
  }
  const out = [b.subarray(0, 8)];
  const stripped = [];
  const preserved = [];
  let pos = 8;

  while (pos + 12 <= b.length) {
    const len = readU32BE(b, pos);
    const type = readAscii(b, pos + 4, 4);
    const end = pos + 12 + len;
    if (end > b.length) break;
    if (PNG_STRIP_CHUNKS.has(type)) {
      stripped.push(type);
    } else {
      if (PNG_COLOR_CHUNKS.has(type)) preserved.push(type);
      out.push(b.subarray(pos, end));
    }
    pos = end;
    if (type === "IEND") break;
  }
  return { bytes: concatU8(out), stripped, preserved, modified: stripped.length > 0 };
}

/**
 * Losslessly strip WebP `EXIF` and `XMP ` chunks with strict 2-byte RIFF even padding,
 * updating total RIFF size and clearing VP8X metadata flags.
 */
export function stripWebpMetadata(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (b.length < 16 || readAscii(b, 0, 4) !== "RIFF" || readAscii(b, 8, 4) !== "WEBP") {
    return { bytes: b, stripped: [], preserved: [], modified: false };
  }
  const chunks = [];
  const stripped = [];
  const preserved = [];
  let pos = 12;

  while (pos + 8 <= b.length) {
    const id = readAscii(b, pos, 4);
    const size = readU32LE(b, pos + 4);
    const paddedSize = size + (size & 1);
    const end = pos + 8 + paddedSize;
    if (pos + 8 + size > b.length) break;

    if (id === "EXIF" || id === "XMP ") {
      stripped.push(id.trim());
    } else {
      const chunk = new Uint8Array(b.subarray(pos, Math.min(end, b.length)));
      if (id === "VP8X" && chunk.length >= 12) {
        // Clear EXIF (bit 3 = 0x08) and XMP (bit 2 = 0x04) flags in VP8X flags byte at offset 8
        chunk[8] &= ~(0x08 | 0x04);
      }
      if (id === "ICCP") preserved.push("ICCP");
      // Ensure even padding byte if odd
      if (size & 1 && chunk.length === 8 + size) {
        chunks.push(concatU8([chunk, new Uint8Array([0])]));
      } else {
        chunks.push(chunk);
      }
    }
    pos = end;
  }

  const body = concatU8(chunks);
  const hdr = new Uint8Array(12);
  hdr.set(new TextEncoder().encode("RIFF"), 0);
  writeU32LE(hdr, 4, 4 + body.length);
  hdr.set(new TextEncoder().encode("WEBP"), 8);
  return { bytes: concatU8([hdr, body]), stripped, preserved, modified: stripped.length > 0 };
}

/**
 * Strip `docProps/core.xml`, `docProps/app.xml`, and `docProps/custom.xml` in DOCX/XLSX/PPTX.
 * Untouched ZIP entries are copied byte-for-byte; sanitized docProps entries are rewritten as
 * universal STORED (uncompressed) ZIP entries with valid CRC-32.
 */
const OFFICE_BLANK_CORE = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title></dc:title><dc:creator></dc:creator></cp:coreProperties>`;
const OFFICE_BLANK_APP = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"></Properties>`;

export function stripOfficeMetadata(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  // Find End of Central Directory (0x06054b50)
  let eocd = -1;
  for (let i = b.length - 22; i >= Math.max(0, b.length - 65558); i--) {
    if (readU32LE(b, i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) return { bytes: b, stripped: [], modified: false };
  const totalEntries = readU16LE(b, eocd + 10);
  const cdOffset = readU32LE(b, eocd + 16);

  const localParts = [];
  const cdParts = [];
  const stripped = [];
  let cursor = cdOffset;
  let newOffset = 0;
  let keptCount = 0;
  const dec = new TextDecoder("utf-8");
  const enc = new TextEncoder();

  for (let i = 0; i < totalEntries; i++) {
    if (cursor + 46 > b.length || readU32LE(b, cursor) !== 0x02014b50) break;
    const method = readU16LE(b, cursor + 10);
    const flags = readU16LE(b, cursor + 8);
    const crcOrig = readU32LE(b, cursor + 16);
    const compSize = readU32LE(b, cursor + 20);
    const uncompSize = readU32LE(b, cursor + 24);
    const fnLen = readU16LE(b, cursor + 28);
    const exLen = readU16LE(b, cursor + 30);
    const cmtLen = readU16LE(b, cursor + 32);
    const lfhOffset = readU32LE(b, cursor + 42);
    const nameBytes = b.subarray(cursor + 46, cursor + 46 + fnLen);
    const name = dec.decode(nameBytes);
    const cdOrig = b.subarray(cursor, cursor + 46 + fnLen + exLen + cmtLen);
    cursor += 46 + fnLen + exLen + cmtLen;

    const lower = name.toLowerCase();
    if (lower === "docprops/custom.xml") {
      stripped.push(name);
      continue; // omit custom properties completely
    }

    let isSanitized = false;
    let payloadBytes = null;
    if (lower === "docprops/core.xml") {
      payloadBytes = enc.encode(OFFICE_BLANK_CORE);
      isSanitized = true;
      stripped.push(name);
    } else if (lower === "docprops/app.xml") {
      payloadBytes = enc.encode(OFFICE_BLANK_APP);
      isSanitized = true;
      stripped.push(name);
    }

    if (isSanitized && payloadBytes) {
      const c = crc32(payloadBytes);
      const lfh = new Uint8Array(30 + nameBytes.length);
      writeU32LE(lfh, 0, 0x04034b50);
      writeU16LE(lfh, 4, 20); // version needed
      writeU16LE(lfh, 6, 0x0800); // UTF-8
      writeU16LE(lfh, 8, 0); // STORED
      writeU32LE(lfh, 14, c);
      writeU32LE(lfh, 18, payloadBytes.length);
      writeU32LE(lfh, 22, payloadBytes.length);
      writeU16LE(lfh, 26, nameBytes.length);
      lfh.set(nameBytes, 30);

      const cd = new Uint8Array(46 + nameBytes.length);
      writeU32LE(cd, 0, 0x02014b50);
      writeU16LE(cd, 4, 20);
      writeU16LE(cd, 6, 20);
      writeU16LE(cd, 8, 0x0800);
      writeU16LE(cd, 10, 0); // STORED
      writeU32LE(cd, 16, c);
      writeU32LE(cd, 20, payloadBytes.length);
      writeU32LE(cd, 24, payloadBytes.length);
      writeU16LE(cd, 28, nameBytes.length);
      writeU32LE(cd, 42, newOffset);
      cd.set(nameBytes, 46);

      localParts.push(lfh, payloadBytes);
      cdParts.push(cd);
      newOffset += lfh.length + payloadBytes.length;
    } else {
      // Copy original local entry byte-for-byte (preserving compressed stream & CRC!)
      const lfhFnLen = readU16LE(b, lfhOffset + 26);
      const lfhExLen = readU16LE(b, lfhOffset + 28);
      const entryEnd = lfhOffset + 30 + lfhFnLen + lfhExLen + compSize + ((flags & 0x08) ? 16 : 0);
      const rawEntry = b.subarray(lfhOffset, Math.min(entryEnd, cdOffset));
      const newCd = new Uint8Array(cdOrig);
      writeU32LE(newCd, 42, newOffset);
      localParts.push(rawEntry);
      cdParts.push(newCd);
      newOffset += rawEntry.length;
      void method; void crcOrig; void uncompSize;
    }
    keptCount++;
  }

  if (!stripped.length) return { bytes: b, stripped: [], modified: false };
  const cdAll = concatU8(cdParts);
  const newEocd = new Uint8Array(22);
  writeU32LE(newEocd, 0, 0x06054b50);
  writeU16LE(newEocd, 8, keptCount);
  writeU16LE(newEocd, 10, keptCount);
  writeU32LE(newEocd, 12, cdAll.length);
  writeU32LE(newEocd, 16, newOffset);
  return { bytes: concatU8([...localParts, cdAll, newEocd]), stripped, modified: true };
}

export function stripAttachmentMetadata(bytes, mimeType = "", filename = "", opts = {}) {
  const ct = String(mimeType || "").toLowerCase();
  const fn = String(filename || "").toLowerCase();
  if (ct === "image/jpeg" || ct === "image/jpg" || /\.jpe?g$/i.test(fn)) return stripJpegMetadata(bytes, opts);
  if (ct === "image/png" || /\.png$/i.test(fn)) return stripPngMetadata(bytes);
  if (ct === "image/webp" || /\.webp$/i.test(fn)) return stripWebpMetadata(bytes);
  if (/\.(docx|xlsx|pptx)$/i.test(fn) || /openxmlformats/i.test(ct)) return stripOfficeMetadata(bytes);
  return { bytes, stripped: [], preserved: [], modified: false };
}

export function scrubMessageAttachments(rawText, opts = {}) {
  const tree = parseMimeTree(rawText);
  const leaves = flattenMimeTree(tree)
    .filter(p => !p.isMultipart && !p.isText && p.transferEncoding === "base64")
    .sort((a, b) => b.headerStart - a.headerStart);

  let out = rawText;
  const report = [];
  for (const leaf of leaves) {
    const rawBody = out.slice(leaf.bodyStart, leaf.bodyEnd);
    const bytes = decodeBase64ToBytes(rawBody);
    const res = stripAttachmentMetadata(bytes, leaf.contentType, leaf.filename, opts);
    if (res.modified) {
      out = replaceMimePartBinary(out, leaf.path, res.bytes, leaf.filename, leaf.contentType);
      report.push({ path: leaf.path, filename: leaf.filename, stripped: res.stripped, preserved: res.preserved || [] });
    }
  }
  return { rawText: out, report };
}
