// Pure-JS STORE ZIP writer with CRC-32 and UTF-8 filename flag (bit 11).
// Zero external dependencies; validated against `unzip -t`.

import { crc32 } from "./exif_strip.js";

function w16le(b, o, v) { b[o] = v & 255; b[o + 1] = (v >>> 8) & 255; }
function w32le(b, o, v) { b[o] = v & 255; b[o + 1] = (v >>> 8) & 255; b[o + 2] = (v >>> 16) & 255; b[o + 3] = (v >>> 24) & 255; }

function dosDateTime(date = new Date()) {
  const d = date instanceof Date ? date : new Date(date);
  const year = Math.max(1980, d.getFullYear()) - 1980;
  const dosDate = (year << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
  const dosTime = (d.getHours() << 11) | (d.getMinutes() << 5) | Math.floor(d.getSeconds() / 2);
  return { dosDate, dosTime };
}

/**
 * `entries`: Array<{ name: string, data: Uint8Array | string, date?: Date }>
 * Returns a Uint8Array containing a valid uncompressed (STORED) ZIP archive.
 */
export function createZip(entries = []) {
  const enc = new TextEncoder();
  const localParts = [];
  const cdParts = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBytes = enc.encode(String(entry.name || "file.bin").replace(/^\/+/, ""));
    const data = entry.data instanceof Uint8Array ? entry.data : enc.encode(String(entry.data ?? ""));
    const crc = crc32(data);
    const { dosDate, dosTime } = dosDateTime(entry.date);

    const lfh = new Uint8Array(30 + nameBytes.length);
    w32le(lfh, 0, 0x04034b50); // local file header sig
    w16le(lfh, 4, 20);         // version needed 2.0
    w16le(lfh, 6, 0x0800);     // UTF-8 flag
    w16le(lfh, 8, 0);          // compression = STORED
    w16le(lfh, 10, dosTime);
    w16le(lfh, 12, dosDate);
    w32le(lfh, 14, crc);
    w32le(lfh, 18, data.length);
    w32le(lfh, 22, data.length);
    w16le(lfh, 26, nameBytes.length);
    w16le(lfh, 28, 0);
    lfh.set(nameBytes, 30);

    const cd = new Uint8Array(46 + nameBytes.length);
    w32le(cd, 0, 0x02014b50);  // central dir header sig
    w16le(cd, 4, 20);          // version made by
    w16le(cd, 6, 20);          // version needed
    w16le(cd, 8, 0x0800);      // UTF-8 flag
    w16le(cd, 10, 0);          // STORED
    w16le(cd, 12, dosTime);
    w16le(cd, 14, dosDate);
    w32le(cd, 16, crc);
    w32le(cd, 20, data.length);
    w32le(cd, 24, data.length);
    w16le(cd, 28, nameBytes.length);
    w32le(cd, 42, offset);
    cd.set(nameBytes, 46);

    localParts.push(lfh, data);
    cdParts.push(cd);
    offset += lfh.length + data.length;
  }

  const cdSize = cdParts.reduce((a, p) => a + p.length, 0);
  const eocd = new Uint8Array(22);
  w32le(eocd, 0, 0x06054b50);
  w16le(eocd, 4, 0);
  w16le(eocd, 6, 0);
  w16le(eocd, 8, entries.length);
  w16le(eocd, 10, entries.length);
  w32le(eocd, 12, cdSize);
  w32le(eocd, 16, offset);
  w16le(eocd, 20, 0);

  const total = offset + cdSize + 22;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of [...localParts, ...cdParts, eocd]) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}
