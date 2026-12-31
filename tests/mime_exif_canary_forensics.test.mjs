import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  parseMimeTree, flattenMimeTree, addMimePart, deleteMimePart, updateMimePartHeaders,
  buildMultipartMessage, foldBinaryPartsForEditor, unfoldBinaryPartsFromEditor,
  buildThreadHeaders, parseMbox, exportMbox, parseMailboxList, formatRfc5322Date, formatHexDump,
} from "../lib/mime_tools.js";
import { compileMarkdownEmail } from "../lib/markdown.js";
import { buildIcsInvite, parseIcsSummary } from "../lib/calendar.js";
import { stripJpegMetadata, stripPngMetadata, stripWebpMetadata, stripOfficeMetadata, crc32 } from "../lib/exif_strip.js";
import { unwrapTrackingUrl, scanCanariesAndSpoofing, scrubCanaries } from "../lib/canary_scrub.js";
import { analyzeMessageForensics } from "../lib/forensics.js";
import { createZip } from "../lib/zip_writer.js";

function u16be(n) { return [(n >> 8) & 0xff, n & 0xff]; }
function u32be(n) { return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]; }
function u32le(n) { return [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]; }

test("MIME CRUD: nested multipart, message/rfc822 non-recursion, binary folding, thread, mbox, quoted-comma", async () => {
  const built = buildMultipartMessage({
    plainText: "Hello",
    htmlText: "<p>Hello <img src='cid:logo'></p>",
    ampHtml: "<!doctype html><html amp4email></html>",
    calendarIcs: buildIcsInvite({ summary: "Sync", start: new Date("2026-12-31T12:00:00Z"), end: new Date("2026-12-31T13:00:00Z"), organizer: "a@example.org" }),
    inlineImages: [{ name: "logo.png", type: "image/png", contentId: "logo", bytes: new Uint8Array([1, 2, 3, 4]) }],
    attachments: [{ name: "big.bin", type: "application/octet-stream", bytes: new Uint8Array(150000).fill(0x42) }],
  });
  let raw = `From: a@example.org\r\nSubject: Nested\r\n${built.bodyHeader}\r\n${built.bodyData}`;
  const tree = parseMimeTree(raw);
  const leaves = flattenMimeTree(tree).filter(p => !p.isMultipart);
  assert.ok(leaves.length >= 5);

  // Add & delete part
  raw = addMimePart(raw, { text: "Extra note", contentType: "text/plain", charset: "UTF-8" });
  const leaves2 = flattenMimeTree(parseMimeTree(raw)).filter(p => !p.isMultipart);
  assert.equal(leaves2.length, leaves.length + 1);
  const lastPath = leaves2[leaves2.length - 1].path;
  raw = updateMimePartHeaders(raw, lastPath, { "Content-Disposition": "inline" });
  raw = deleteMimePart(raw, lastPath);
  assert.equal(flattenMimeTree(parseMimeTree(raw)).filter(p => !p.isMultipart).length, leaves.length);

  // >128KB binary folding round-trip
  const folded = await foldBinaryPartsForEditor(raw, 131072);
  assert.ok(folded.text.includes("[[FR-PART:"));
  assert.equal(unfoldBinaryPartsFromEditor(folded.text, folded.tokenMap), raw);

  // message/rfc822 non-recursion
  const rfc822Msg =
    "From: a@example.org\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n" +
    "--b1\r\nContent-Type: message/rfc822\r\n\r\nFrom: inner@example.org\r\nSubject: Inner\r\n\r\nInside\r\n--b1--\r\n";
  const rfcLeaves = flattenMimeTree(parseMimeTree(rfc822Msg)).filter(p => !p.isMultipart);
  assert.equal(rfcLeaves.length, 1);
  assert.equal(rfcLeaves[0].contentType, "message/rfc822");

  // Thread stitching, mbox, quoted-comma, date, hex
  const thr = buildThreadHeaders({ inReplyTo: "<p2@x>", parentReferences: "<p1@x>", subject: "Plan", addRe: true });
  assert.equal(thr.references, "<p1@x> <p2@x>");
  assert.equal(thr.subject, "Re: Plan");

  const mbox = exportMbox(["From: a@x\r\nSubject: 1\r\n\r\nOne\r\n", "From: b@x\r\nSubject: 2\r\n\r\nTwo\r\n"]);
  assert.equal(parseMbox(mbox).length, 2);

  const mbx = parseMailboxList('"Doe, Jane" <jane@example.org>, bob@example.org');
  assert.equal(mbx.length, 2);
  assert.ok(formatRfc5322Date(new Date("2026-12-31T12:00:00Z"), 0).includes("31 Dec 2026"));
  assert.ok(formatHexDump(new Uint8Array([0x41, 0x42, 0x00]), 16).includes("41 42 00"));
});

test("Markdown & iCalendar builders", () => {
  const md = compileMarkdownEmail("# Title\n\nHello **bold** and `code`.", "editorial");
  assert.ok(/<h1\b[^>]*>Title<\/h1>/.test(md.html));
  assert.ok(md.html.includes("<strong>bold</strong>"));
  const ics = buildIcsInvite({ summary: "Launch", location: "Room 42", start: new Date("2026-12-31T15:00:00Z"), end: new Date("2026-12-31T16:00:00Z"), organizer: "a@example.org" });
  const parsed = parseIcsSummary(ics);
  assert.equal(parsed.summary, "Launch");
  assert.equal(parsed.location, "Room 42");
});

test("EXIF/Office Scrubber: JPEG APP2 ICC + SOS FF 00 + orientation, PNG iCCP, WebP RIFF/VP8X, DOCX STORED unzip -t", () => {
  // Synthetic JPEG: SOI + APP1(Exif w/ orientation=6) + APP2(ICC_PROFILE) + COM + SOS(with FF 00 & RST0) + EOI + trailing
  const exifData = new Uint8Array([
    0x45, 0x78, 0x69, 0x66, 0x00, 0x00, // Exif\0\0
    0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00, // II* offset 8
    0x01, 0x00, // 1 entry
    0x12, 0x01, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, // Orientation = 6
    0x00, 0x00, 0x00, 0x00,
  ]);
  const iccData = new TextEncoder().encode("ICC_PROFILE\0\x01\x01DATA");
  const comData = new TextEncoder().encode("Secret camera note");
  const jpeg = new Uint8Array([
    0xff, 0xd8,
    0xff, 0xe1, ...u16be(exifData.length + 2), ...exifData,
    0xff, 0xe2, ...u16be(iccData.length + 2), ...iccData,
    0xff, 0xfe, ...u16be(comData.length + 2), ...comData,
    0xff, 0xda, 0x00, 0x03, 0x01,
    0x11, 0xff, 0x00, 0x22, 0xff, 0xd0, 0x33,
    0xff, 0xd9, 0xde, 0xad, 0xbe, 0xef,
  ]);
  const jr = stripJpegMetadata(jpeg, { keepOrientation: true });
  assert.ok(jr.modified);
  assert.ok(jr.preserved.some(x => x.includes("APP2") || x.includes("ICC")));
  assert.ok(jr.stripped.some(x => x.includes("COM")));
  assert.equal(jr.orientation, 6);
  // Trailing bytes after EOI must be stripped
  assert.equal(jr.bytes[jr.bytes.length - 2], 0xff);
  assert.equal(jr.bytes[jr.bytes.length - 1], 0xd9);

  // Synthetic PNG: sig + IHDR + iCCP + tEXt + IEND
  const pngChunk = (type, data) => {
    const t = new TextEncoder().encode(type);
    const body = new Uint8Array(4 + data.length);
    body.set(t, 0); body.set(data, 4);
    return [...u32be(data.length), ...body, ...u32be(crc32(body))];
  };
  const png = new Uint8Array([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    ...pngChunk("IHDR", new Uint8Array(13)),
    ...pngChunk("iCCP", new Uint8Array([1, 2, 3])),
    ...pngChunk("tEXt", new TextEncoder().encode("Author\0Secret")),
    ...pngChunk("IEND", new Uint8Array(0)),
  ]);
  const pr = stripPngMetadata(png);
  assert.ok(pr.modified);
  assert.ok(pr.stripped.includes("tEXt"));
  assert.ok(pr.preserved.includes("iCCP"));

  // Synthetic WebP: RIFF + WEBP + VP8X (EXIF+XMP bits set) + EXIF (odd len padded) + VP8 + XMP
  const vp8xPayload = new Uint8Array([0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // bit 3 (0x08)=EXIF, bit 2 (0x04)=XMP
  const webpChunk = (cc, payload) => {
    const pad = payload.length % 2 === 1 ? [0] : [];
    return [...new TextEncoder().encode(cc), ...u32le(payload.length), ...payload, ...pad];
  };
  const webpBody = [
    ...new TextEncoder().encode("WEBP"),
    ...webpChunk("VP8X", vp8xPayload),
    ...webpChunk("EXIF", new Uint8Array([1, 2, 3])), // odd length 3!
    ...webpChunk("VP8 ", new Uint8Array([9, 8, 7, 6])),
  ];
  const webp = new Uint8Array([...new TextEncoder().encode("RIFF"), ...u32le(webpBody.length), ...webpBody]);
  const wr = stripWebpMetadata(webp);
  assert.ok(wr.modified);
  assert.ok(wr.stripped.includes("EXIF"));
  assert.equal(wr.bytes[20] & 0x0c, 0, "VP8X EXIF/XMP flags must be cleared");

  // Synthetic DOCX zip + unzip -t verification
  const docx = createZip([
    { name: "[Content_Types].xml", data: "<Types/>" },
    { name: "word/document.xml", data: "<w:document>Hello</w:document>" },
    { name: "docProps/core.xml", data: "<cp:coreProperties><dc:creator>Secret</dc:creator></cp:coreProperties>" },
  ]);
  const dr = stripOfficeMetadata(docx);
  assert.ok(dr.modified);
  assert.ok(dr.stripped.includes("docProps/core.xml"));
  const tmpZip = path.join(os.tmpdir(), `fr-docx-${Date.now()}.docx`);
  fs.writeFileSync(tmpZip, dr.bytes);
  try {
    execFileSync("unzip", ["-t", tmpZip], { stdio: "pipe" });
  } finally {
    fs.unlinkSync(tmpZip);
  }
});

test("Canary/Tracking Scrubber & Received Hop Forensics", () => {
  const sl = unwrapTrackingUrl("https://na01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.org%2Fdoc%3Futm_source%3Dmail%26id%3D42&data=abc", true);
  assert.equal(sl.unwrapped, true);
  assert.equal(sl.url, "https://example.org/doc?id=42");

  const pp = unwrapTrackingUrl("https://urldefense.com/v3/__https://example.org/ok__;!!abc!", false);
  assert.equal(pp.unwrapped, true);
  assert.equal(pp.url, "https://example.org/ok");

  const hostile =
    "From: аdmin@example.org\r\n" + // Cyrillic 'а' homoglyph!
    "Content-Type: text/html; charset=\"UTF-8\"\r\n\r\n" +
    "Hi\u200B\u202E<span style=\"font-size:0px\">canary</span><!-- track --><style>@import url(https://t.x/p);</style>";
  const scan = scanCanariesAndSpoofing(hostile);
  assert.ok(scan.zeroWidthCount >= 1);
  assert.ok(scan.bidiOverrideCount >= 1);
  assert.ok(scan.hiddenSpanCount >= 1);
  assert.ok(scan.htmlCommentCount >= 1);
  assert.ok(scan.cssBeaconCount >= 1);

  const scrubbed = scrubCanaries(hostile, {
    stripZeroWidth: true, stripBidi: true, stripHiddenSpans: true, stripHtmlComments: true, stripCssBeacons: true,
  });
  assert.ok(!scrubbed.rawText.includes("\u200B"));
  assert.ok(!scrubbed.rawText.includes("canary"));

  const msg =
    "Received: from mx2.example.org (198.51.100.2) by imap.example.org with ESMTPS (TLSv1.3); Thu, 31 Dec 2026 12:00:05 +0000\r\n" +
    "Received: from mail.sender.test (203.0.113.9) by mx2.example.org with ESMTPS; Thu, 31 Dec 2026 12:00:00 +0000\r\n" +
    "Authentication-Results: mx2.example.org; dkim=pass; spf=pass; dmarc=pass\r\n" +
    "From: a@sender.test\r\n\r\nHi\r\n";
  const f = analyzeMessageForensics(new TextEncoder().encode(msg));
  assert.equal(f.hopCount, 2);
  assert.equal(f.totalTransitMs, 5000);
});
