// Complete Printer, Appliance, Scanner (eSCL), Fax, Legacy Codec & Microsoft Exchange/M365 Module.
// Covers:
//  - RFC 8010 / RFC 8011 IPP/IPPS full lifecycle (Get-Printer-Attributes, Validate-Job, Create-Job, Send-Document, Print-Job, Get-Jobs, Get-Job-Attributes, Cancel-Job)
//  - Raw TCP JetDirect / AppSocket (9100) + full PJL control/queries/HOLD PIN + pure-JS PCL5, PostScript, and Zebra ZPL II label generators
//  - RFC 1179 LPR/LPD (515) job submission, queue query, and job removal
//  - Driverless eSCL / AirScan network scanner client (capabilities XML, scan settings XML, ScanJobs/NextDocument)
//  - Email-to-Print (11 vendor presets) & Email-to-Fax (14 presets, RFC 3192/3965), ITU-T T.37 Internet Fax, fax DSN parser & HylaFAX job builder
//  - Legacy / retro mail & appliance codecs: UUencode/UUdecode, RFC 934/1153 digest burst/pack, mboxrd, 7-bit ASCII transliterator
//  - Microsoft Exchange / M365 Relay presets (Dec 2026 verified), headers & winmail.dat (TNEF) unpacker
// Pure ES module (zero XPCOM / DOM imports).

import {
  parseMimeTree, flattenMimeTree, decodeBase64ToBytes,
  encodeBytesToBase64Lines, splitHeaderBody, normalizeCRLF,
} from "./mime_tools.js";

function concatU8(chunks) {
  const total = chunks.reduce((a, c) => a + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: false });
const latin1Dec = new TextDecoder("iso-8859-1");

function u16be(v) { return new Uint8Array([(v >>> 8) & 255, v & 255]); }
function u32be(v) { return new Uint8Array([(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]); }
function r16be(b, o) { return (b[o] << 8) | b[o + 1]; }
function r32be(b, o) { return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; }
function r32le(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }

// ============================================================
// 1. RFC 8010 / RFC 8011 IPP / IPPS Full Lifecycle Client
// ============================================================

export const IPP_OP = Object.freeze({
  PRINT_JOB: 0x0002,
  VALIDATE_JOB: 0x0004,
  CREATE_JOB: 0x0005,
  SEND_DOCUMENT: 0x0006,
  CANCEL_JOB: 0x0008,
  GET_JOB_ATTRIBUTES: 0x0009,
  GET_JOBS: 0x000a,
  GET_PRINTER_ATTRIBUTES: 0x000b,
  HOLD_JOB: 0x000c,
  RELEASE_JOB: 0x000d,
  RESTART_JOB: 0x000e,
  PAUSE_PRINTER: 0x0010,
  RESUME_PRINTER: 0x0011,
  PURGE_JOBS: 0x0012,
});

export const IPP_TAG = Object.freeze({
  OPERATION_ATTRIBUTES: 0x01,
  JOB_ATTRIBUTES: 0x02,
  END_OF_ATTRIBUTES: 0x03,
  PRINTER_ATTRIBUTES: 0x04,
  UNSUPPORTED_ATTRIBUTES: 0x05,
  INTEGER: 0x21,
  BOOLEAN: 0x22,
  ENUM: 0x23,
  TEXT: 0x41,
  NAME: 0x42,
  KEYWORD: 0x44,
  URI: 0x45,
  CHARSET: 0x47,
  NATURAL_LANGUAGE: 0x48,
  MIME_MEDIA_TYPE: 0x49,
});

function ippAttr(tag, name, value) {
  const nBytes = enc.encode(name);
  let vBytes;
  if (tag === IPP_TAG.INTEGER || tag === IPP_TAG.ENUM) {
    vBytes = u32be(Number(value) || 0);
  } else if (tag === IPP_TAG.BOOLEAN) {
    vBytes = new Uint8Array([value ? 1 : 0]);
  } else {
    vBytes = enc.encode(String(value));
  }
  return concatU8([new Uint8Array([tag]), u16be(nBytes.length), nBytes, u16be(vBytes.length), vBytes]);
}

export function ippUriToHttpUrl(printerUri) {
  const s = String(printerUri || "").trim();
  if (s.startsWith("ipps://")) return "https://" + s.slice(7);
  if (s.startsWith("ipp://")) return "http://" + s.slice(6);
  return s;
}

export function encodeIppRequest({
  version = [1, 1],
  opId = IPP_OP.PRINT_JOB,
  requestId = 1,
  printerUri = "ipp://localhost:631/ipp/print",
  userName = "freeredirect",
  jobName = "FreeRedirect Print Job",
  jobId = null,
  lastDocument = undefined,
  whichJobs = "",
  myJobs = undefined,
  documentFormat = "application/pdf",
  copies = 0,
  sides = "",
  media = "",
  orientation = 0,
  printQuality = 0,
  colorMode = "",
  finishings = null,
  mediaSource = "",
  outputBin = "",
  jobPriority = 0,
  requestedAttributes = [],
  documentBytes = null,
} = {}) {
  const parts = [
    new Uint8Array([version[0] & 0xff, version[1] & 0xff]),
    u16be(opId),
    u32be(requestId),
    new Uint8Array([IPP_TAG.OPERATION_ATTRIBUTES]),
    ippAttr(IPP_TAG.CHARSET, "attributes-charset", "utf-8"),
    ippAttr(IPP_TAG.NATURAL_LANGUAGE, "attributes-natural-language", "en-us"),
    ippAttr(IPP_TAG.URI, "printer-uri", printerUri),
  ];

  if (jobId !== null && jobId !== undefined && Number(jobId) > 0) {
    parts.push(ippAttr(IPP_TAG.INTEGER, "job-id", Number(jobId)));
  }
  if (userName) parts.push(ippAttr(IPP_TAG.NAME, "requesting-user-name", userName));
  if (opId === IPP_OP.PRINT_JOB || opId === IPP_OP.VALIDATE_JOB || opId === IPP_OP.CREATE_JOB) {
    if (jobName) parts.push(ippAttr(IPP_TAG.NAME, "job-name", jobName));
  }
  if (opId === IPP_OP.PRINT_JOB || opId === IPP_OP.VALIDATE_JOB || opId === IPP_OP.SEND_DOCUMENT) {
    if (documentFormat) parts.push(ippAttr(IPP_TAG.MIME_MEDIA_TYPE, "document-format", documentFormat));
  }
  if (opId === IPP_OP.SEND_DOCUMENT && lastDocument !== undefined) {
    parts.push(ippAttr(IPP_TAG.BOOLEAN, "last-document", !!lastDocument));
  }
  if (opId === IPP_OP.GET_JOBS) {
    if (whichJobs) parts.push(ippAttr(IPP_TAG.KEYWORD, "which-jobs", whichJobs));
    if (myJobs !== undefined) parts.push(ippAttr(IPP_TAG.BOOLEAN, "my-jobs", !!myJobs));
  }
  if (requestedAttributes.length) {
    parts.push(ippAttr(IPP_TAG.KEYWORD, "requested-attributes", requestedAttributes[0]));
    for (let i = 1; i < requestedAttributes.length; i++) {
      parts.push(ippAttr(IPP_TAG.KEYWORD, "", requestedAttributes[i]));
    }
  }

  // Job attributes group (0x02)
  const jobAttrs = [];
  if (copies && Number(copies) > 0) jobAttrs.push(ippAttr(IPP_TAG.INTEGER, "copies", Number(copies)));
  if (sides) jobAttrs.push(ippAttr(IPP_TAG.KEYWORD, "sides", sides));
  if (media) jobAttrs.push(ippAttr(IPP_TAG.KEYWORD, "media", media));
  if (orientation) jobAttrs.push(ippAttr(IPP_TAG.ENUM, "orientation-requested", Number(orientation)));
  if (printQuality) jobAttrs.push(ippAttr(IPP_TAG.ENUM, "print-quality", Number(printQuality)));
  if (colorMode) jobAttrs.push(ippAttr(IPP_TAG.KEYWORD, "print-color-mode", colorMode));
  if (mediaSource) jobAttrs.push(ippAttr(IPP_TAG.KEYWORD, "media-source", mediaSource));
  if (outputBin) jobAttrs.push(ippAttr(IPP_TAG.KEYWORD, "output-bin", outputBin));
  if (jobPriority && Number(jobPriority) > 0) jobAttrs.push(ippAttr(IPP_TAG.INTEGER, "job-priority", Number(jobPriority)));
  if (finishings !== null && finishings !== undefined) {
    const finList = Array.isArray(finishings) ? finishings : [finishings];
    if (finList.length) {
      jobAttrs.push(ippAttr(IPP_TAG.ENUM, "finishings", Number(finList[0])));
      for (let i = 1; i < finList.length; i++) {
        jobAttrs.push(ippAttr(IPP_TAG.ENUM, "", Number(finList[i])));
      }
    }
  }
  if (jobAttrs.length) {
    parts.push(new Uint8Array([IPP_TAG.JOB_ATTRIBUTES]), ...jobAttrs);
  }

  parts.push(new Uint8Array([IPP_TAG.END_OF_ATTRIBUTES]));
  if (documentBytes) {
    parts.push(documentBytes instanceof Uint8Array ? documentBytes : new Uint8Array(documentBytes));
  }
  return concatU8(parts);
}

export function decodeIppResponse(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (b.length < 9) throw new Error("IPP response too short.");
  const version = `${b[0]}.${b[1]}`;
  const statusCode = r16be(b, 2);
  const requestId = r32be(b, 4);
  const groups = { operation: {}, job: {}, jobs: [], printer: {}, unsupported: {} };
  let curGroup = null;
  let curTag = 0;
  let lastName = "";
  let pos = 8;

  while (pos < b.length) {
    const tag = b[pos++];
    if (tag === IPP_TAG.END_OF_ATTRIBUTES) break;
    if (tag <= 0x0f) {
      curTag = tag;
      if (tag === 0x01) curGroup = groups.operation;
      else if (tag === 0x02) {
        const jobObj = {};
        groups.jobs.push(jobObj);
        curGroup = jobObj;
      } else if (tag === 0x04) curGroup = groups.printer;
      else curGroup = groups.unsupported;
      lastName = "";
      continue;
    }
    if (pos + 2 > b.length) break;
    const nameLen = r16be(b, pos); pos += 2;
    const name = nameLen > 0 ? dec.decode(b.subarray(pos, pos + nameLen)) : lastName;
    pos += nameLen;
    if (pos + 2 > b.length) break;
    const valLen = r16be(b, pos); pos += 2;
    const rawVal = b.subarray(pos, pos + valLen);
    pos += valLen;

    let value;
    if ((tag === IPP_TAG.INTEGER || tag === IPP_TAG.ENUM) && rawVal.length === 4) {
      value = r32be(rawVal, 0);
    } else if (tag === IPP_TAG.BOOLEAN && rawVal.length === 1) {
      value = rawVal[0] !== 0;
    } else if (tag >= 0x40 && tag <= 0x5f) {
      value = dec.decode(rawVal);
    } else {
      value = [...rawVal];
    }

    if (curGroup && name) {
      if (Object.prototype.hasOwnProperty.call(curGroup, name)) {
        curGroup[name] = Array.isArray(curGroup[name]) ? [...curGroup[name], value] : [curGroup[name], value];
      } else {
        curGroup[name] = value;
      }
      if (curTag === 0x02 && groups.jobs.length === 1) groups.job[name] = curGroup[name];
    }
    lastName = name;
  }
  if (groups.jobs.length > 0 && Object.keys(groups.job).length === 0) {
    groups.job = groups.jobs[0];
  }

  return {
    version,
    statusCode,
    statusHex: "0x" + statusCode.toString(16).padStart(4, "0"),
    ok: statusCode >= 0x0000 && statusCode <= 0x00ff,
    requestId,
    attributes: groups,
    statusMessage: groups.operation["status-message"] || "",
    jobId: groups.job["job-id"] ?? null,
    jobState: groups.job["job-state"] ?? null,
  };
}

async function sendIppRequest(printerUri, payload, label, fetchImpl = globalThis.fetch) {
  const res = await fetchImpl(ippUriToHttpUrl(printerUri), {
    method: "POST",
    headers: { "Content-Type": "application/ipp" },
    body: payload,
  });
  if (!res.ok) throw new Error(`${label} HTTP ${res.status}: ${res.statusText}`);
  return decodeIppResponse(new Uint8Array(await res.arrayBuffer()));
}

export async function ippGetPrinterAttributes({ printerUri, userName = "freeredirect", requestedAttributes = ["printer-name", "printer-state", "printer-state-reasons", "document-format-supported", "media-supported", "sides-supported", "operations-supported"] }, fetchImpl = globalThis.fetch) {
  return sendIppRequest(printerUri, encodeIppRequest({ opId: IPP_OP.GET_PRINTER_ATTRIBUTES, printerUri, userName, requestedAttributes }), "IPP", fetchImpl);
}

export async function ippValidateJob({ printerUri, documentFormat = "application/pdf", jobName = "Validate", userName = "freeredirect", copies = 1, sides = "", media = "", orientation = 0, printQuality = 0, colorMode = "", finishings = null, mediaSource = "", outputBin = "" }, fetchImpl = globalThis.fetch) {
  return sendIppRequest(printerUri, encodeIppRequest({ opId: IPP_OP.VALIDATE_JOB, printerUri, userName, jobName, documentFormat, copies, sides, media, orientation, printQuality, colorMode, finishings, mediaSource, outputBin }), "IPP Validate-Job", fetchImpl);
}

export async function ippCreateJob({ printerUri, jobName = "FreeRedirect Job", userName = "freeredirect", copies = 1, sides = "", media = "", orientation = 0, printQuality = 0, colorMode = "", finishings = null, mediaSource = "", outputBin = "", jobPriority = 0 }, fetchImpl = globalThis.fetch) {
  return sendIppRequest(printerUri, encodeIppRequest({ opId: IPP_OP.CREATE_JOB, printerUri, userName, jobName, copies, sides, media, orientation, printQuality, colorMode, finishings, mediaSource, outputBin, jobPriority }), "IPP Create-Job", fetchImpl);
}

export async function ippSendDocument({ printerUri, jobId, documentBytes, documentFormat = "application/pdf", lastDocument = true, userName = "freeredirect" }, fetchImpl = globalThis.fetch) {
  return sendIppRequest(printerUri, encodeIppRequest({ opId: IPP_OP.SEND_DOCUMENT, printerUri, jobId, userName, documentFormat, lastDocument, documentBytes }), "IPP Send-Document", fetchImpl);
}

export async function ippGetJobs({ printerUri, userName = "freeredirect", whichJobs = "not-completed", myJobs = false, requestedAttributes = ["job-id", "job-name", "job-state", "job-originating-user-name"] }, fetchImpl = globalThis.fetch) {
  return sendIppRequest(printerUri, encodeIppRequest({ opId: IPP_OP.GET_JOBS, printerUri, userName, whichJobs, myJobs, requestedAttributes }), "IPP Get-Jobs", fetchImpl);
}

export async function ippGetJobAttributes({ printerUri, jobId, userName = "freeredirect", requestedAttributes = ["job-id", "job-name", "job-state", "job-state-reasons", "job-impressions-completed"] }, fetchImpl = globalThis.fetch) {
  return sendIppRequest(printerUri, encodeIppRequest({ opId: IPP_OP.GET_JOB_ATTRIBUTES, printerUri, jobId, userName, requestedAttributes }), "IPP Get-Job-Attributes", fetchImpl);
}

export async function ippCancelJob({ printerUri, jobId, userName = "freeredirect" }, fetchImpl = globalThis.fetch) {
  return sendIppRequest(printerUri, encodeIppRequest({ opId: IPP_OP.CANCEL_JOB, printerUri, jobId, userName }), "IPP Cancel-Job", fetchImpl);
}

export async function ippPrintJob({ printerUri, documentBytes, documentFormat = "application/pdf", jobName = "FreeRedirect Print", userName = "freeredirect", copies = 1, sides = "", media = "", orientation = 0, printQuality = 0, colorMode = "", finishings = null, mediaSource = "", outputBin = "", jobPriority = 0 }, fetchImpl = globalThis.fetch) {
  return sendIppRequest(printerUri, encodeIppRequest({ opId: IPP_OP.PRINT_JOB, printerUri, userName, jobName, documentFormat, copies, sides, media, orientation, printQuality, colorMode, finishings, mediaSource, outputBin, jobPriority, documentBytes }), "IPP Print-Job", fetchImpl);
}

// ============================================================
// 2. Raw TCP JetDirect/AppSocket (9100), PJL, PCL5, PostScript, ZPL & LPR (515)
// ============================================================

export function buildJetDirectPayload(bytes, {
  addFormFeed = false,
  pjlWrap = false,
  jobName = "FreeRedirect",
  copies = 0,
  duplex = "",       // "ON" | "OFF"
  binding = "",      // "LONGEDGE" | "SHORTEDGE"
  paper = "",        // "LETTER" | "A4" | "LEGAL"
  tray = "",         // "TRAY1" | "TRAY2" | "TRAY3" | "MANUAL"
  resolution = 0,    // 300 | 600 | 1200
  economode = undefined,
  staple = "",       // "NONE" | "ONE" | "TWO" | "TOPLEFT"
  language = "AUTO", // "AUTO" | "PCL" | "PCLXL" | "POSTSCRIPT" | "PDF"
  displayMessage = "",
  jobPin = "",       // Secure pull-print PIN (HOLD=ON, HOLDTYPE=PRIVATE, HOLDKEY="...")
} = {}) {
  const doc = bytes instanceof Uint8Array ? bytes : enc.encode(String(bytes || ""));
  const safe = (v) => String(v || "").replace(/[\r\n"]/g, "");
  const safeName = safe(jobName || "FreeRedirect");
  const parts = [];
  if (pjlWrap) {
    const pjl = [`\x1b%-12345X@PJL JOB NAME="${safeName}"`];
    if (displayMessage) pjl.push(`@PJL RDYMSG DISPLAY="${safe(displayMessage)}"`);
    if (copies && Number(copies) > 0) pjl.push(`@PJL SET COPIES=${Math.floor(Number(copies))}`);
    if (duplex) pjl.push(`@PJL SET DUPLEX=${safe(duplex).toUpperCase()}`);
    if (binding) pjl.push(`@PJL SET BINDING=${safe(binding).toUpperCase()}`);
    if (paper) pjl.push(`@PJL SET PAPER=${safe(paper).toUpperCase()}`);
    if (tray) pjl.push(`@PJL SET MEDIASOURCE=${safe(tray).toUpperCase()}`);
    if (resolution && Number(resolution) > 0) pjl.push(`@PJL SET RESOLUTION=${Math.floor(Number(resolution))}`);
    if (economode !== undefined) pjl.push(`@PJL SET ECONOMODE=${economode ? "ON" : "OFF"}`);
    if (staple) pjl.push(`@PJL SET STAPLE=${safe(staple).toUpperCase()}`);
    if (jobPin) {
      pjl.push("@PJL SET HOLD=ON");
      pjl.push("@PJL SET HOLDTYPE=PRIVATE");
      pjl.push(`@PJL SET HOLDKEY="${safe(jobPin)}"`);
    }
    pjl.push(`@PJL ENTER LANGUAGE = ${safe(language || "AUTO").toUpperCase()}`);
    parts.push(enc.encode(pjl.join("\r\n") + "\r\n"));
  }
  parts.push(doc);
  if (addFormFeed) parts.push(new Uint8Array([0x0c]));
  if (pjlWrap) {
    parts.push(enc.encode(`\x1b%-12345X@PJL EOJ NAME="${safeName}"\r\n\x1b%-12345X`));
  }
  return concatU8(parts);
}

/**
 * Build a bidirectional PJL appliance query (port 9100).
 * Supports: "INFO ID", "INFO STATUS", "INFO PAGECOUNT", "INFO CONFIG", "INFO VARIABLES", "USTATUS DEVICE=ON".
 */
export function buildPjlQuery(kind = "INFO ID") {
  const clean = String(kind || "INFO ID").replace(/[\r\n]+/g, " ").trim().toUpperCase();
  const stmt = clean.startsWith("USTATUS") ? `@PJL ${clean}` : `@PJL ${clean}`;
  return enc.encode(`\x1b%-12345X${stmt}\r\n\x1b%-12345X`);
}

/**
 * Parse a raw PJL response returned from TCP port 9100 into structured status fields.
 */
export function parsePjlResponse(rawText) {
  const text = rawText instanceof Uint8Array ? latin1Dec.decode(rawText) : String(rawText || "");
  const lines = text.replace(/\x0c/g, "").split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  const fields = {};
  let header = "";
  const body = [];
  for (const l of lines) {
    if (l.startsWith("@PJL")) { header = l; continue; }
    const kv = l.match(/^([A-Z0-9_]+)\s*=\s*(.*)$/i);
    if (kv) {
      fields[kv[1].toUpperCase()] = kv[2].replace(/^"|"$/g, "");
    } else {
      body.push(l);
    }
  }
  const pages = fields.PAGECOUNT ?? fields.PAGES ?? (body.find(x => /^\d+$/.test(x)) || null);
  return {
    header,
    fields,
    body,
    raw: text,
    code: fields.CODE ? Number(fields.CODE) : null,
    display: fields.DISPLAY || "",
    online: fields.ONLINE ? fields.ONLINE.toUpperCase() === "TRUE" : null,
    pages: pages !== null ? Number(pages) : null,
  };
}

/**
 * Generate a clean HP PCL5 byte stream from plain text (pure JS, zero external deps).
 */
export function buildPlainTextToPcl(text, {
  duplex = "off",     // "off" | "long" | "short"
  landscape = false,
  cpi = 10,
  lpi = 6,
  formFeed = true,
} = {}) {
  const chunks = ["\x1bE", "\x1b&k2G"]; // Reset + CR=CR, LF=CR+LF, FF=CR+FF
  chunks.push(landscape ? "\x1b&l1O" : "\x1b&l0O");
  if (duplex === "long") chunks.push("\x1b&l1S");
  else if (duplex === "short") chunks.push("\x1b&l2S");
  else chunks.push("\x1b&l0S");
  if (lpi) chunks.push(`\x1b&l${Number(lpi)}D`);
  if (cpi) chunks.push(`\x1b(s${Number(cpi)}H`);
  chunks.push(String(text || "").replace(/\r\n|\r|\n/g, "\r\n"));
  if (formFeed) chunks.push("\x0c");
  chunks.push("\x1bE");
  return enc.encode(chunks.join(""));
}

/**
 * Generate a valid multi-page %!PS-Adobe-3.0 PostScript document from plain text.
 */
export function buildPlainTextToPostScript(text, {
  title = "FreeRedirect Document",
  fontSize = 10,
  duplex = false,
  pageWidth = 612,
  pageHeight = 792,
  margin = 48,
} = {}) {
  const lineHeight = Math.round(fontSize * 1.25 * 100) / 100;
  const usableWidth = pageWidth - margin * 2;
  const usableHeight = pageHeight - margin * 2;
  const maxCols = Math.max(20, Math.floor(usableWidth / (fontSize * 0.6)));
  const maxLinesPerPage = Math.max(10, Math.floor(usableHeight / lineHeight));

  const escPs = (s) => s.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
  const wrapped = [];
  for (const rawLine of String(text || "").replace(/\r\n|\r/g, "\n").split("\n")) {
    if (!rawLine.length) { wrapped.push(""); continue; }
    for (let i = 0; i < rawLine.length; i += maxCols) {
      wrapped.push(rawLine.slice(i, i + maxCols));
    }
  }
  const pages = [];
  for (let i = 0; i < wrapped.length; i += maxLinesPerPage) {
    pages.push(wrapped.slice(i, i + maxLinesPerPage));
  }
  if (!pages.length) pages.push([""]);

  const out = [
    "%!PS-Adobe-3.0",
    `%%Title: (${escPs(String(title))})`,
    "%%Creator: FreeRedirect 5.0",
    `%%Pages: ${pages.length}`,
    `%%BoundingBox: 0 0 ${pageWidth} ${pageHeight}`,
    "%%EndComments",
    "%%BeginProlog",
    duplex ? "<< /Duplex true /Tumble false >> setpagedevice" : "",
    `/Courier findfont ${fontSize} scalefont setfont`,
    "%%EndProlog",
  ].filter(Boolean);

  pages.forEach((lines, idx) => {
    out.push(`%%Page: ${idx + 1} ${idx + 1}`);
    let y = pageHeight - margin - fontSize;
    for (const ln of lines) {
      out.push(`${margin} ${y.toFixed(2)} moveto (${escPs(ln)}) show`);
      y -= lineHeight;
    }
    out.push("showpage");
  });
  out.push("%%EOF");
  return enc.encode(out.join("\n") + "\n");
}

/**
 * Generate a Zebra ZPL II thermal/shipping/mailroom label payload for TCP port 9100.
 */
export function buildZplLabelPayload({
  title = "",
  lines = [],
  qrData = "",
  barcode = "",
  widthDots = 812,
  heightDots = 1218,
  copies = 1,
} = {}) {
  const clean = (s) => String(s || "").replace(/[\^~]/g, " ").replace(/\r?\n/g, " ");
  const out = ["^XA", `^PW${Math.floor(Number(widthDots) || 812)}`, `^LL${Math.floor(Number(heightDots) || 1218)}`];
  let y = 40;
  if (title) {
    out.push(`^FO40,${y}^A0N,48,48^FD${clean(title)}^FS`);
    y += 70;
    out.push(`^FO40,${y}^GB${Math.max(100, widthDots - 80)},3,3^FS`);
    y += 24;
  }
  for (const line of (Array.isArray(lines) ? lines : [String(lines)])) {
    out.push(`^FO40,${y}^A0N,30,30^FD${clean(line)}^FS`);
    y += 42;
  }
  if (barcode) {
    y += 16;
    out.push(`^FO40,${y}^BY2,3,80^BCN,80,Y,N,N^FD${clean(barcode)}^FS`);
    y += 120;
  }
  if (qrData) {
    y += 12;
    out.push(`^FO40,${y}^BQN,2,6^FDLA,${clean(qrData)}^FS`);
  }
  out.push(`^PQ${Math.max(1, Math.floor(Number(copies) || 1))}`);
  out.push("^XZ");
  return enc.encode(out.join("\n") + "\n");
}

/**
 * Generates RFC 1179 LPD/LPR command sequence frames for port 515 submission.
 */
export function buildLprJobFrames({
  queue = "lp",
  host = "localhost",
  user = "freeredirect",
  jobName = "FreeRedirect",
  jobNum = 1,
  filterMode = "f", // f=formatted, l=literal/raw, o=PostScript, p=pr
  copies = 1,
  bannerClass = "",
  bannerName = "",
  indent = 0,
  width = 0,
  mailWhenDone = false,
  dataBytes,
}) {
  const data = dataBytes instanceof Uint8Array ? dataBytes : enc.encode(String(dataBytes || ""));
  const numStr = String(jobNum % 1000).padStart(3, "0");
  const safeHost = String(host || "localhost").replace(/\s+/g, "").slice(0, 31);
  const safeUser = String(user || "freeredirect").replace(/\s+/g, "").slice(0, 31);
  const safeJob = String(jobName || "FreeRedirect").replace(/[\r\n]+/g, " ").slice(0, 99);
  const cfName = `cfA${numStr}${safeHost}`;
  const dfName = `dfA${numStr}${safeHost}`;
  const fChar = /^[flop]$/.test(String(filterMode || "f")) ? String(filterMode) : "f";

  const ctrlLines = [`H${safeHost}`, `P${safeUser}`, `J${safeJob}`];
  if (bannerClass) ctrlLines.push(`C${String(bannerClass).slice(0, 31)}`);
  if (bannerName) ctrlLines.push(`L${String(bannerName).slice(0, 31)}`);
  if (indent > 0) ctrlLines.push(`I${Math.floor(indent)}`);
  if (width > 0) ctrlLines.push(`W${Math.floor(width)}`);
  if (mailWhenDone) ctrlLines.push(`M${safeUser}`);
  const copyCount = Math.max(1, Math.floor(Number(copies) || 1));
  for (let i = 0; i < copyCount; i++) ctrlLines.push(`${fChar}${dfName}`);
  ctrlLines.push(`U${dfName}`, `N${safeJob}`);

  const controlFile = enc.encode(ctrlLines.join("\n") + "\n");
  return {
    queue,
    cfName,
    dfName,
    frames: [
      enc.encode(`\x02${queue}\n`),                           // Receive a printer job
      enc.encode(`\x02${controlFile.length} ${cfName}\n`),    // Receive control file header
      concatU8([controlFile, new Uint8Array([0])]),           // Control file + NUL
      enc.encode(`\x03${data.length} ${dfName}\n`),           // Receive data file header
      concatU8([data, new Uint8Array([0])]),                  // Data file + NUL
    ],
  };
}

export function buildLprQueueQuery(queue = "lp", longFormat = true) {
  return enc.encode(`${longFormat ? "\x04" : "\x03"}${queue}\n`);
}

export function buildLprRemoveJob(queue = "lp", user = "freeredirect", jobIds = []) {
  const list = Array.isArray(jobIds) ? jobIds.join(" ") : String(jobIds || "");
  return enc.encode(`\x05${queue} ${user}${list ? " " + list : ""}\n`);
}

// ============================================================
// 3. Driverless Network Scanner (eSCL / AirScan — Pure HTTPS/HTTP)
// ============================================================

function matchXmlTags(xml, tag) {
  const re = new RegExp(`<(?:[a-zA-Z0-9_-]+:)?${tag}[^>]*>([^<]*)</(?:[a-zA-Z0-9_-]+:)?${tag}>`, "gi");
  const out = [];
  let m;
  while ((m = re.exec(String(xml || ""))) !== null) {
    const val = m[1].trim();
    if (val) out.push(val);
  }
  return out;
}

export function parseEsclScannerCapabilities(xml) {
  const s = String(xml || "");
  const unique = (arr) => [...new Set(arr)];
  const xRes = matchXmlTags(s, "XResolution").map(Number).filter(Number.isFinite);
  const yRes = matchXmlTags(s, "YResolution").map(Number).filter(Number.isFinite);
  return {
    version: matchXmlTags(s, "Version")[0] || "",
    makeAndModel: matchXmlTags(s, "MakeAndModel")[0] || "",
    serialNumber: matchXmlTags(s, "SerialNumber")[0] || "",
    documentFormats: unique(matchXmlTags(s, "DocumentFormat")),
    colorModes: unique(matchXmlTags(s, "ColorMode")),
    hasPlaten: /<(?:[a-zA-Z0-9_-]+:)?Platen\b/i.test(s),
    hasAdf: /<(?:[a-zA-Z0-9_-]+:)?Adf\b/i.test(s),
    hasAdfDuplex: /<(?:[a-zA-Z0-9_-]+:)?AdfDuplexInputCaps\b/i.test(s),
    maxXResolution: xRes.length ? Math.max(...xRes) : 0,
    maxYResolution: yRes.length ? Math.max(...yRes) : 0,
    resolutions: unique([...xRes, ...yRes]).sort((a, b) => a - b),
  };
}

export function buildEsclScanSettingsXml({
  source = "Platen", // "Platen" | "Feeder"
  duplex = false,
  dpi = 300,
  colorMode = "RGB24", // "RGB24" | "Grayscale8" | "BlackAndWhite1"
  format = "application/pdf",
  width = 2550,
  height = 3300,
} = {}) {
  const esc = (v) => String(v || "").replace(/[<>&"]/g, (c) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", "\"": "&quot;" }[c]));
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<scan:ScanSettings xmlns:pwg="http://www.pwg.org/schemas/2010/12/sm" xmlns:scan="http://schemas.hp.com/imaging/escl/2011/05/03">',
    "  <pwg:Version>2.6</pwg:Version>",
    "  <pwg:ScanRegions>",
    "    <pwg:ScanRegion>",
    "      <pwg:ContentRegionUnits>escl:ThreeHundredthsOfInches</pwg:ContentRegionUnits>",
    "      <pwg:XOffset>0</pwg:XOffset>",
    "      <pwg:YOffset>0</pwg:YOffset>",
    `      <pwg:Width>${Math.floor(Number(width) || 2550)}</pwg:Width>`,
    `      <pwg:Height>${Math.floor(Number(height) || 3300)}</pwg:Height>`,
    "    </pwg:ScanRegion>",
    "  </pwg:ScanRegions>",
    `  <pwg:InputSource>${esc(source)}</pwg:InputSource>`,
    `  <scan:Duplex>${duplex ? "true" : "false"}</scan:Duplex>`,
    `  <scan:ColorMode>${esc(colorMode)}</scan:ColorMode>`,
    `  <pwg:DocumentFormat>${esc(format)}</pwg:DocumentFormat>`,
    `  <scan:XResolution>${Math.floor(Number(dpi) || 300)}</scan:XResolution>`,
    `  <scan:YResolution>${Math.floor(Number(dpi) || 300)}</scan:YResolution>`,
    "</scan:ScanSettings>",
  ].join("\n");
}

export async function esclGetCapabilities(baseUrl, fetchImpl = globalThis.fetch) {
  const base = String(baseUrl || "").replace(/\/$/, "");
  const res = await fetchImpl(`${base}/eSCL/ScannerCapabilities`, { method: "GET" });
  if (!res.ok) throw new Error(`eSCL ScannerCapabilities HTTP ${res.status}: ${res.statusText}`);
  const xml = await res.text();
  return { ok: true, ...parseEsclScannerCapabilities(xml), xml };
}

export async function esclScanDocument(baseUrl, opts = {}, fetchImpl = globalThis.fetch) {
  const base = String(baseUrl || "").replace(/\/$/, "");
  const xml = buildEsclScanSettingsXml(opts);
  const createRes = await fetchImpl(`${base}/eSCL/ScanJobs`, {
    method: "POST",
    headers: { "Content-Type": "text/xml" },
    body: xml,
  });
  if (createRes.status !== 201 && !createRes.ok) {
    throw new Error(`eSCL ScanJobs HTTP ${createRes.status}: ${await createRes.text()}`);
  }
  const loc = createRes.headers?.get?.("location") || "";
  if (!loc) throw new Error("eSCL ScanJobs response missing Location header.");
  const jobUrl = /^https?:\/\//i.test(loc) ? loc : `${base}${loc.startsWith("/") ? "" : "/"}${loc}`;
  const docRes = await fetchImpl(`${jobUrl.replace(/\/$/, "")}/NextDocument`, { method: "GET" });
  if (!docRes.ok) throw new Error(`eSCL NextDocument HTTP ${docRes.status}: ${docRes.statusText}`);
  const bytes = new Uint8Array(await docRes.arrayBuffer());
  return {
    ok: true,
    jobUrl,
    contentType: docRes.headers?.get?.("content-type") || opts.format || "application/pdf",
    bytes,
  };
}

// ============================================================
// 4. Email-to-Print Vendor Presets (11) & Formatter
// ============================================================

export const PRINTER_GATEWAY_PRESETS = Object.freeze([
  { id: "hp-eprint", label: "HP ePrint", domain: "hpeprint.com", formats: "PDF, JPEG, PNG, TXT, DOC/DOCX, PPT/PPTX, XLS/XLSX", note: "Send clean attachments; body prints as extra page unless suppressed." },
  { id: "epson-connect", label: "Epson Connect", domain: "print.epsonconnect.com", formats: "PDF, JPEG, PNG, DOC/DOCX, XLS/XLSX, PPT/PPTX", note: "Subject becomes job label; attachments print automatically." },
  { id: "brother-print", label: "Brother Print-to-Cloud", domain: "brother.com", formats: "PDF, JPEG, TIFF", note: "Flattened multipart/mixed base64 recommended." },
  { id: "canon-print", label: "Canon PIXMA / uniFLOW", domain: "canon-print.local", formats: "PDF, JPEG, TIFF, TXT", note: "Use ASCII filenames and base64 CTE." },
  { id: "xerox-print", label: "Xerox Workplace / MFP", domain: "xerox.local", formats: "PDF, PS, PCL, TIFF, JPEG", note: "Clean RFC 2045 multipart/mixed with no inline HTML." },
  { id: "ricoh-print", label: "Ricoh SmartSDK / Streamline NX", domain: "ricoh.local", formats: "PDF, PCL, PS, TIFF, JPEG", note: "Use flat multipart/mixed base64 with ASCII filenames." },
  { id: "konica-print", label: "Konica Minolta bizhub / Dispatcher", domain: "konicaminolta.local", formats: "PDF, XPS, TIFF, JPEG", note: "Clean ASCII attachments; suppress HTML body if printing PDF only." },
  { id: "kyocera-print", label: "Kyocera ECOSYS / TASKalfa", domain: "kyocera.local", formats: "PDF, TIFF, JPEG, TXT", note: "Supports direct port 9100 PJL and SMTP email-to-print." },
  { id: "lexmark-print", label: "Lexmark Cloud Print / MFP", domain: "lexmark.local", formats: "PDF, PS, PCL, TIFF, TXT", note: "Pair with PJL HOLD PIN for secure release." },
  { id: "sharp-print", label: "Sharpdesk / Synappx MFP", domain: "sharp.local", formats: "PDF, TIFF, JPEG, TXT", note: "Use base64 CTE and flat MIME structure." },
  { id: "ms-universal-print", label: "Microsoft Universal Print / Email Bridge", domain: "print.microsoft.com", formats: "PDF, XPS, OXPS", note: "Pair with M365 Graph sendMail or HVE relay." },
]);

function asciiSafeName(name, fallback = "document.bin") {
  const clean = String(name || fallback).replace(/[^\x20-\x7e]/g, "_").replace(/["\\/:*?<>|\r\n]/g, "_").trim();
  return clean || fallback;
}

/**
 * Flatten nested MIME messages into a strict flat `multipart/mixed` with 76-col base64
 * ASCII-named attachments that picky printers & MFP gateways always accept.
 */
export function formatMessageForPrintGateway(rawBytes, { suppressBody = false, subject = "", to = "", from = "" } = {}) {
  const rawStr = typeof rawBytes === "string" ? rawBytes : latin1Dec.decode(rawBytes);
  const norm = normalizeCRLF(rawStr);
  const { header } = splitHeaderBody(norm);
  const tree = parseMimeTree(norm);
  const leaves = flattenMimeTree(tree).filter(p => !p.isMultipart);

  const getH = (n) => header.split(/\r\n(?![ \t])/).find(l => new RegExp(`^${n}:`, "i").test(l))?.replace(/^[^:]+:\s*/, "").trim() || "";
  const outHeaders = [
    `From: ${from || getH("from") || "sender@localhost"}`,
    `To: ${to || getH("to") || "printer@localhost"}`,
    `Subject: ${subject || getH("subject") || "Print Job"}`,
    `Date: ${getH("date") || new Date().toUTCString()}`,
    "MIME-Version: 1.0",
  ];
  const boundary = `fr-print-${crypto.randomUUID().replaceAll("-", "").slice(0, 14)}`;
  outHeaders.push(`Content-Type: multipart/mixed; boundary="${boundary}"`);

  const parts = [];
  for (const leaf of leaves) {
    const isAtt = leaf.disposition === "attachment" || !!leaf.filename || !leaf.isText;
    if (!isAtt && suppressBody) continue;
    const rawBody = norm.slice(leaf.bodyStart, leaf.bodyEnd);
    const bytes = leaf.transferEncoding === "base64"
      ? decodeBase64ToBytes(rawBody)
      : enc.encode(rawBody);
    const fname = asciiSafeName(leaf.filename || (leaf.contentType === "text/html" ? "body.html" : "body.txt"));
    const disp = isAtt ? `attachment; filename="${fname}"` : "inline";
    parts.push(
      `--${boundary}\r\n` +
      `Content-Type: ${leaf.contentType}; name="${fname}"\r\n` +
      `Content-Disposition: ${disp}\r\n` +
      `Content-Transfer-Encoding: base64\r\n\r\n` +
      encodeBytesToBase64Lines(bytes)
    );
  }
  return enc.encode(`${outHeaders.join("\r\n")}\r\n\r\n${parts.join("")}--${boundary}--\r\n`);
}

// ============================================================
// 5. Email-to-Fax (14 Presets, RFC 2305/3965/3192), T.37, Fax DSN & HylaFAX
// ============================================================

export const FAX_GATEWAY_PRESETS = Object.freeze([
  { id: "rfc3192", label: "RFC 3192 Standard (FAX=+E164@gw)", template: "FAX=+{{digits}}@{{domain}}" },
  { id: "efax", label: "eFax", domain: "efaxsend.com", template: "{{digits}}@efaxsend.com" },
  { id: "srfax", label: "SRFax", domain: "srfax.com", template: "{{digits}}@srfax.com" },
  { id: "faxplus", label: "Fax.Plus", domain: "fax.plus", template: "+{{digits}}@fax.plus" },
  { id: "ringcentral", label: "RingCentral Fax", domain: "rcfax.com", template: "{{digits}}@rcfax.com" },
  { id: "interfax", label: "InterFAX", domain: "fax.tc", template: "{{digits}}@fax.tc" },
  { id: "documo", label: "mFax / Documo", domain: "mfax.io", template: "{{digits}}@mfax.io" },
  { id: "etherfax", label: "etherFAX", domain: "fax.etherfax.net", template: "{{digits}}@fax.etherfax.net" },
  { id: "rightfax", label: "OpenText RightFax", domain: "rightfax.local", template: "{{digits}}@rightfax.local", headers: "rightfax" },
  { id: "gfi-faxmaker", label: "GFI FaxMaker", domain: "faxmaker.local", template: "{{digits}}@faxmaker.local", headers: "gfi" },
  { id: "hylafax", label: "HylaFAX", domain: "hylafax.local", template: "{{digits}}@hylafax.local", headers: "hylafax" },
  { id: "asterisk-spandsp", label: "Asterisk / FreeSWITCH Spandsp", domain: "pbx.local", template: "fax+{{digits}}@{{domain}}", headers: "hylafax" },
  { id: "t38-ata", label: "Cisco / Grandstream T.38 ATA", domain: "ata.local", template: "FAX=+{{digits}}@{{domain}}" },
  { id: "ms-fax", label: "Microsoft Exchange / UM Fax", domain: "fax.local", template: "IMCEAFACTS-{{digits}}@{{domain}}" },
]);

export function normalizeFaxE164(phone, defaultCountryCode = "1") {
  const raw = String(phone || "").trim();
  const hasPlus = raw.startsWith("+");
  const digits = raw.replace(/\D/g, "");
  if (!digits) return "";
  if (hasPlus) return `+${digits}`;
  if (digits.length === 10 && defaultCountryCode) return `+${defaultCountryCode}${digits}`;
  return `+${digits}`;
}

export function formatFaxAddress(phone, presetId = "rfc3192", customDomain = "") {
  const preset = FAX_GATEWAY_PRESETS.find(p => p.id === presetId) || FAX_GATEWAY_PRESETS[0];
  const e164 = normalizeFaxE164(phone);
  const digits = e164.replace(/\D/g, "");
  const domain = String(customDomain || preset.domain || "fax.local").trim();
  return preset.template
    .replace("{{digits}}", digits)
    .replace("{{e164}}", e164)
    .replace("{{domain}}", domain);
}

export function buildFaxCoverSheet({
  toName = "",
  faxNumber = "",
  fromName = "",
  fromFax = "",
  date = new Date().toISOString().slice(0, 10),
  pages = "",
  subject = "",
  comments = "",
  urgent = false,
  confidential = false,
} = {}) {
  const flags = [];
  if (urgent) flags.push("URGENT");
  if (confidential) flags.push("CONFIDENTIAL");
  const lines = [
    "============================================================",
    `                 FACSIMILE TRANSMITTAL${flags.length ? " [" + flags.join(" / ") + "]" : ""}`,
    "============================================================",
    `TO:       ${toName || "(Recipient)"}`,
    `FAX:      ${faxNumber || ""}`,
    `FROM:     ${fromName || ""}`,
    `FROM FAX: ${fromFax || ""}`,
    `DATE:     ${date}`,
    `PAGES:    ${pages || "1 + attachments"}`,
    `SUBJECT:  ${subject || ""}`,
    "------------------------------------------------------------",
    comments || "",
    "============================================================",
  ];
  return lines.join("\r\n") + "\r\n";
}

export function formatMessageForFaxGateway(rawBytes, {
  presetId = "rfc3192",
  faxNumber = "",
  coverSheet = null,
  resolution = "fine",
  confirmEmail = "",
  customDomain = "",
} = {}) {
  const out = formatMessageForPrintGateway(rawBytes, {
    suppressBody: !!coverSheet,
    to: faxNumber ? formatFaxAddress(faxNumber, presetId, customDomain) : "",
  });
  const str = latin1Dec.decode(out);
  const { header, sep, body } = splitHeaderBody(str);
  const extra = [];
  const preset = FAX_GATEWAY_PRESETS.find(p => p.id === presetId);
  if (confirmEmail) extra.push(`Disposition-Notification-To: ${confirmEmail}`);
  if (preset?.headers === "rightfax") {
    extra.push(`X-Fax-Resolution: ${resolution}`);
    if (faxNumber) extra.push(`X-Fax-Number: ${normalizeFaxE164(faxNumber)}`);
  } else if (preset?.headers === "gfi") {
    extra.push(`X-GFI-Fax-Resolution: ${resolution}`);
  } else if (preset?.headers === "hylafax") {
    extra.push(`X-HylaFAX-Resolution: ${resolution}`);
  } else {
    extra.push(`X-Fax-Resolution: ${resolution}`);
  }

  let finalBody = body;
  if (coverSheet) {
    const bMatch = header.match(/boundary="([^"]+)"/i);
    if (bMatch) {
      const b = bMatch[1];
      const coverText = typeof coverSheet === "string" ? coverSheet : buildFaxCoverSheet(coverSheet);
      finalBody =
        `--${b}\r\n` +
        `Content-Type: text/plain; charset="us-ascii"\r\n` +
        `Content-Disposition: inline; filename="cover.txt"\r\n` +
        `Content-Transfer-Encoding: base64\r\n\r\n` +
        encodeBytesToBase64Lines(enc.encode(coverText)) +
        finalBody;
    }
  }
  return enc.encode(`${header}${extra.length ? "\r\n" + extra.join("\r\n") : ""}${sep}${finalBody}`);
}

/**
 * ITU-T T.37 Full-Mode / RFC 3965 / RFC 2305 Internet Fax formatter.
 */
export function formatMessageForT37Fax(rawBytes, {
  faxNumber = "",
  customDomain = "ifx.local",
  confirmEmail = "",
  resolution = "fine",
  profile = "S", // S=simple, F=full (TIFF-FX)
  coverSheet = null,
} = {}) {
  const base = formatMessageForFaxGateway(rawBytes, {
    presetId: "rfc3192",
    faxNumber,
    customDomain,
    coverSheet,
    resolution,
    confirmEmail,
  });
  const str = latin1Dec.decode(base);
  const { header, sep, body } = splitHeaderBody(str);
  const t37Headers = [
    `X-Fax-Mode: T.37-${profile.toUpperCase() === "F" ? "Full" : "Simple"}`,
    "Accept-Features: (&(image-file-structure=TIFF-minimal)(MRC-mode=0)(color=Binary)(dpi=[200,204])(dpi-xyratio=[204/98,204/196]))",
  ];
  if (confirmEmail) {
    t37Headers.push("Disposition-Notification-Options: signed-receipt-protocol=optional,pkcs7-signature");
  }
  return enc.encode(`${header}\r\n${t37Headers.join("\r\n")}${sep}${body}`);
}

/**
 * Parse RFC 3464 / RFC 3798 fax gateway delivery or failure status DSN messages.
 */
export function parseFaxStatusDsn(rawEmail) {
  const norm = normalizeCRLF(typeof rawEmail === "string" ? rawEmail : latin1Dec.decode(rawEmail));
  const action = norm.match(/^Action:\s*(\S+)/mi)?.[1]?.toLowerCase() || "";
  const statusCode = norm.match(/^Status:\s*([0-9.]+)/mi)?.[1] || "";
  const remoteFax = (norm.match(/^Final-Recipient:\s*(?:rfc822|fax);\s*(.+)$/mi)?.[1]
    || norm.match(/^X-Fax-Number:\s*(.+)$/mi)?.[1] || "").trim();
  const pagesRaw = norm.match(/(?:Pages(?:\s+Sent)?|X-Fax-Pages):\s*(\d+)/mi)?.[1] || "";
  const diagnostic = norm.match(/^Diagnostic-Code:\s*(.+)$/mi)?.[1]?.trim() || "";
  const ok = action === "delivered" || action === "dispatched" || statusCode.startsWith("2.");
  return {
    ok,
    action: action || (ok ? "delivered" : "unknown"),
    statusCode,
    remoteFax,
    pages: pagesRaw ? Number(pagesRaw) : null,
    diagnostic,
  };
}

/**
 * Build HylaFAX native FTP/HFax protocol submission commands (JNEW / JPARM / JSUBM).
 */
export function buildHylafaxJobCommands({
  dialString = "",
  notifyAddr = "",
  vres = 196,         // 98=standard, 196=fine
  pageWidth = 215,    // mm (Letter=215, A4=210)
  pageLength = 279,   // mm (Letter=279, A4=297)
  document = "docq/doc1.pdf",
  tagline = "",
  maxDials = 12,
  maxTries = 3,
} = {}) {
  const clean = (s) => String(s || "").replace(/[\r\n"]/g, "");
  const cmds = [
    "JNEW",
    `JPARM DIALSTRING "${clean(dialString)}"`,
    `JPARM VRES ${Math.floor(Number(vres) || 196)}`,
    `JPARM PAGEWIDTH ${Math.floor(Number(pageWidth) || 215)}`,
    `JPARM PAGELENGTH ${Math.floor(Number(pageLength) || 279)}`,
    `JPARM MAXDIALS ${Math.floor(Number(maxDials) || 12)}`,
    `JPARM MAXTRIES ${Math.floor(Number(maxTries) || 3)}`,
    `JPARM DOCUMENT "${clean(document)}"`,
  ];
  if (notifyAddr) {
    cmds.push(`JPARM NOTIFYADDR "${clean(notifyAddr)}"`);
    cmds.push('JPARM NOTIFY "when done+requeued"');
  }
  if (tagline) cmds.push(`JPARM TAGLINE "${clean(tagline)}"`);
  cmds.push("JSUBM");
  return cmds;
}

// ============================================================
// 6. Legacy / Retro Mail & Appliance Codecs
// ============================================================

/**
 * Classic Unix UUencode (POSIX/BSD) for legacy mailers, Usenet, VMS & mainframe gateways.
 */
export function uuencode(bytes, filename = "file.bin", mode = "644") {
  const data = bytes instanceof Uint8Array ? bytes : enc.encode(String(bytes || ""));
  const encChar = (v) => String.fromCharCode(((v & 0x3f) === 0 ? 0x60 : (v & 0x3f) + 0x20));
  const lines = [`begin ${String(mode).replace(/[^0-7]/g, "") || "644"} ${asciiSafeName(filename)}`];
  for (let i = 0; i < data.length; i += 45) {
    const chunk = data.subarray(i, Math.min(i + 45, data.length));
    let line = encChar(chunk.length);
    for (let j = 0; j < chunk.length; j += 3) {
      const b0 = chunk[j];
      const b1 = j + 1 < chunk.length ? chunk[j + 1] : 0;
      const b2 = j + 2 < chunk.length ? chunk[j + 2] : 0;
      line += encChar(b0 >> 2)
        + encChar(((b0 & 0x03) << 4) | (b1 >> 4))
        + encChar(((b1 & 0x0f) << 2) | (b2 >> 6))
        + encChar(b2 & 0x3f);
    }
    lines.push(line);
  }
  lines.push("`", "end");
  return lines.join("\r\n") + "\r\n";
}

export function uudecode(text) {
  const lines = String(text || "").replace(/\r\n|\r/g, "\n").split("\n");
  const startIdx = lines.findIndex(l => /^begin\s+[0-7]{3,4}\s+\S+/i.test(l));
  if (startIdx < 0) return { ok: false, error: "Missing UUencode 'begin <mode> <filename>' line.", filename: "", mode: "", bytes: new Uint8Array(0) };
  const m = lines[startIdx].match(/^begin\s+([0-7]{3,4})\s+(.+)$/i);
  const mode = m[1];
  const filename = m[2].trim();
  const decChar = (ch) => ((ch.charCodeAt(0) - 0x20) & 0x3f);
  const out = [];
  for (let i = startIdx + 1; i < lines.length; i++) {
    const l = lines[i];
    if (l === "end") break;
    if (!l || l === "`") continue;
    const len = decChar(l[0]);
    if (len === 0) continue;
    let produced = 0;
    for (let j = 1; j < l.length && produced < len; j += 4) {
      const c0 = decChar(l[j] || " ");
      const c1 = decChar(l[j + 1] || " ");
      const c2 = decChar(l[j + 2] || " ");
      const c3 = decChar(l[j + 3] || " ");
      if (produced < len) { out.push((c0 << 2) | (c1 >> 4)); produced++; }
      if (produced < len) { out.push(((c1 & 0x0f) << 4) | (c2 >> 2)); produced++; }
      if (produced < len) { out.push(((c2 & 0x03) << 6) | c3); produced++; }
    }
  }
  return { ok: true, mode, filename, bytes: new Uint8Array(out) };
}

/**
 * Burst classic RFC 934 / RFC 1153 mailing-list digests (handles `- ` encapsulation unstuffing).
 */
export function burstRfc934Digest(rawText) {
  const norm = normalizeCRLF(String(rawText || ""));
  const parts = norm.split(/\r\n-{3,}(?:[^\r\n]*)?\r\n/);
  const preamble = parts[0] || "";
  const messages = parts.slice(1)
    .map(p => p.replace(/^- (-)/gm, "$1").trim())
    .filter(p => p && !/^End of\b/i.test(p));
  return { preamble: preamble.trim(), count: messages.length, messages };
}

export function packRfc934Digest(messages = [], { title = "Digest", separator = "------------------------------" } = {}) {
  const header = `${title}\r\n\r\n`;
  const stuffed = messages.map(m =>
    normalizeCRLF(String(m || "")).trim().replace(/^(-)/gm, "- $1")
  );
  return `${header}${separator}\r\n${stuffed.join(`\r\n\r\n${separator}\r\n`)}\r\n\r\n${separator}\r\nEnd of ${title}\r\n`;
}

/**
 * Parse mboxrd archives, properly un-escaping `>+From ` lines per the mboxrd specification.
 */
export function parseMboxrd(input) {
  const norm = normalizeCRLF(String(input || ""));
  const chunks = norm.split(/(?:^|\r\n)From [^\r\n]*\r\n/);
  return chunks
    .map(c => c.replace(/^>(>*From )/gm, "$1").trim())
    .filter(Boolean);
}

const ASCII_TRANSLIT_MAP = {
  "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
  "\u2013": "-", "\u2014": "--", "\u2026": "...", "\u00a0": " ",
  "\u00b7": "*", "\u2022": "*", "\u00d7": "x", "\u00f7": "/",
  "\u2192": "->", "\u2190": "<-", "\u2194": "<->", "\u00a9": "(c)",
  "\u00ae": "(R)", "\u2122": "(TM)", "\u20ac": "EUR", "\u00a3": "GBP",
  "\u00a5": "JPY", "\u00df": "ss", "\u00e6": "ae", "\u00c6": "AE",
  "\u0153": "oe", "\u0152": "OE",
};

/**
 * Transliterate Unicode text to pure 7-bit ASCII and word-wrap for legacy SMTP/telex/fax/mainframe gateways.
 */
export function transliterateToAscii7Bit(text, { wrapCols = 72 } = {}) {
  let out = String(text || "");
  for (const [k, v] of Object.entries(ASCII_TRANSLIT_MAP)) out = out.replaceAll(k, v);
  out = out.normalize("NFKD").replace(/[\u0300-\u036f]/g, "").replace(/[^\x09\x0a\x0d\x20-\x7e]/g, "?");
  if (!wrapCols || wrapCols <= 0) return out;
  const wrappedLines = [];
  for (const line of out.replace(/\r\n|\r/g, "\n").split("\n")) {
    if (line.length <= wrapCols) { wrappedLines.push(line); continue; }
    let rest = line;
    while (rest.length > wrapCols) {
      let cut = rest.lastIndexOf(" ", wrapCols);
      if (cut <= 0) cut = wrapCols;
      wrappedLines.push(rest.slice(0, cut).trimEnd());
      rest = rest.slice(cut).trimStart();
    }
    if (rest) wrappedLines.push(rest);
  }
  return wrappedLines.join("\r\n");
}

// ============================================================
// 7. Microsoft Exchange / M365 Presets, Headers & winmail.dat (TNEF)
// ============================================================

export const MICROSOFT_RELAY_PRESETS = Object.freeze([
  {
    id: "m365-hve",
    label: "Microsoft 365 High Volume Email (HVE — GA Mar 2026, Basic Auth to Sep 2028)",
    host: "smtp.hve.mx.microsoft",
    legacyHost: "smtp-hve.office365.com",
    port: 587,
    socketType: 2, // STARTTLS
    authMethod: "AUTO",
    note: "Official printer/scanner/LOB relay (GA Mar 31, 2026); accepts Basic Auth until Sep 2028 for internal recipients.",
  },
  {
    id: "m365-direct-send",
    label: "Exchange Online Direct Send (Tenant MX, Port 25, No Auth)",
    host: "<tenant>.mail.protection.outlook.com",
    port: 25,
    socketType: 2, // STARTTLS
    authMethod: "NONE",
    note: "Internal recipients only. Requires static IP in SPF; unaffected by Jan 2027 SMTP AUTH Basic Auth disablement.",
  },
  {
    id: "m365-oauth2",
    label: "Exchange Online SMTP AUTH (XOAUTH2 — Required Post Jan 2027)",
    host: "smtp.office365.com",
    port: 587,
    socketType: 2,
    authMethod: "XOAUTH2",
    note: "Basic Auth disabled by default starting late Jan 2027 (final removal H2 2027; 50-mailbox exemption ends Mar 31, 2027). Use OAuth2 token (scope: https://outlook.office365.com/.default).",
  },
  {
    id: "exchange-onprem",
    label: "Exchange On-Premises / IIS SMTP Relay",
    host: "exchange.local",
    port: 25,
    socketType: 2,
    authMethod: "NONE",
    note: "Direct LAN submission to on-prem Receive Connector.",
  },
]);

export function buildMicrosoftHeaders({
  importance = "",     // low | normal | high
  priority = "",       // urgent | normal | non-urgent
  sensitivity = "",    // Personal | Private | Company-Confidential
  threadTopic = "",
  threadIndex = "",
  readReceiptTo = "",
  returnReceiptTo = "",
  autoSubmitted = "",  // no | auto-generated | auto-replied
} = {}) {
  const lines = [];
  if (importance) {
    lines.push(`Importance: ${importance}`);
    const xPri = importance === "high" ? "1 (Highest)" : importance === "low" ? "5 (Lowest)" : "3 (Normal)";
    lines.push(`X-Priority: ${xPri}`);
  }
  if (priority) lines.push(`Priority: ${priority}`);
  if (sensitivity) lines.push(`Sensitivity: ${sensitivity}`);
  if (threadTopic) lines.push(`Thread-Topic: ${threadTopic}`);
  if (threadIndex) lines.push(`Thread-Index: ${threadIndex}`);
  if (readReceiptTo) lines.push(`Disposition-Notification-To: ${readReceiptTo}`);
  if (returnReceiptTo) lines.push(`Return-Receipt-To: ${returnReceiptTo}`);
  if (autoSubmitted) lines.push(`Auto-Submitted: ${autoSubmitted}`);
  return lines;
}

/**
 * Parses Microsoft `application/ms-tnef` (`winmail.dat`) binary files into standard attachments
 * and message metadata (magic signature 0x223E9F78 little-endian).
 */
export function parseTnefWinmailDat(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (b.length < 6 || r32le(b, 0) !== 0x223e9f78) {
    return { ok: false, error: "Not a valid TNEF (winmail.dat) stream (missing 0x223E9F78 signature).", attachments: [] };
  }
  let pos = 6; // skip 4-byte signature + 2-byte legacy key
  let subject = "";
  let messageClass = "";
  const attachments = [];
  let curAtt = null;

  while (pos + 9 <= b.length) {
    const level = b[pos]; // 0x01 = message, 0x02 = attachment
    const attrId = r32le(b, pos + 1);
    const length = r32le(b, pos + 5);
    pos += 9;
    if (pos + length + 2 > b.length) break;
    const data = b.subarray(pos, pos + length);
    pos += length + 2; // skip 2-byte checksum

    const idLow = attrId & 0xffff;
    if (level === 0x01) {
      if (idLow === 0x8004) subject = dec.decode(data).replace(/\0+$/, "");
      else if (idLow === 0x8008) messageClass = dec.decode(data).replace(/\0+$/, "");
    } else if (level === 0x02) {
      if (idLow === 0x9002) { // attAttachRendData — starts new attachment
        if (curAtt && curAtt.bytes) attachments.push(curAtt);
        curAtt = { filename: "attachment.bin", bytes: null };
      } else if (idLow === 0x8010) { // attAttachTitle
        if (!curAtt) curAtt = { filename: "attachment.bin", bytes: null };
        curAtt.filename = dec.decode(data).replace(/\0+$/, "") || "attachment.bin";
      } else if (idLow === 0x800f) { // attAttachData
        if (!curAtt) curAtt = { filename: "attachment.bin", bytes: null };
        curAtt.bytes = new Uint8Array(data);
      }
    }
  }
  if (curAtt && curAtt.bytes) attachments.push(curAtt);
  return { ok: true, subject, messageClass, attachments };
}
