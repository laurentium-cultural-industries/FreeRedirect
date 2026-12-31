// Complete Printer, Fax, MFP Scan-to-Email & Microsoft Exchange/M365 Interoperability Module.
// Covers:
//  - RFC 8010 / RFC 8011 IPP/IPPS binary encoder, decoder, Print-Job & Get-Printer-Attributes client
//  - Raw TCP JetDirect / AppSocket (port 9100) + PJL wrapper & LPR/LPD (RFC 1179, port 515) builders
//  - Email-to-Print vendor gateway presets & strict MIME flattener
//  - Email-to-Fax (RFC 2305 / 3965 / 3192 / 3966) presets, E.164 normalizer, cover sheet & formatter
//  - Microsoft Exchange / M365 Relay presets (HVE, Direct Send, OAuth2, On-Prem), headers & winmail.dat (TNEF) unpacker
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

function u16be(v) { return new Uint8Array([(v >>> 8) & 255, v & 255]); }
function u32be(v) { return new Uint8Array([(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]); }
function r16be(b, o) { return (b[o] << 8) | b[o + 1]; }
function r32be(b, o) { return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; }
function r16le(b, o) { return b[o] | (b[o + 1] << 8); }
function r32le(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }

// ============================================================
// 1. RFC 8010 / RFC 8011 IPP / IPPS Binary Client
// ============================================================

export const IPP_OP = Object.freeze({
  PRINT_JOB: 0x0002,
  VALIDATE_JOB: 0x0004,
  GET_JOBS: 0x000a,
  GET_PRINTER_ATTRIBUTES: 0x000b,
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
  documentFormat = "application/pdf",
  copies = 0,
  sides = "",
  media = "",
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

  if (userName) parts.push(ippAttr(IPP_TAG.NAME, "requesting-user-name", userName));
  if (opId === IPP_OP.PRINT_JOB || opId === IPP_OP.VALIDATE_JOB) {
    if (jobName) parts.push(ippAttr(IPP_TAG.NAME, "job-name", jobName));
    if (documentFormat) parts.push(ippAttr(IPP_TAG.MIME_MEDIA_TYPE, "document-format", documentFormat));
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
  const groups = { operation: {}, job: {}, printer: {}, unsupported: {} };
  let curGroup = null;
  let lastName = "";
  let pos = 8;

  while (pos < b.length) {
    const tag = b[pos++];
    if (tag === IPP_TAG.END_OF_ATTRIBUTES) break;
    if (tag <= 0x0f) {
      curGroup = tag === 0x01 ? groups.operation : tag === 0x02 ? groups.job : tag === 0x04 ? groups.printer : groups.unsupported;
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
    }
    lastName = name;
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

export async function ippGetPrinterAttributes({ printerUri, userName = "freeredirect", requestedAttributes = ["printer-name", "printer-state", "printer-state-reasons", "document-format-supported", "media-supported", "sides-supported"] }, fetchImpl = globalThis.fetch) {
  const payload = encodeIppRequest({
    opId: IPP_OP.GET_PRINTER_ATTRIBUTES,
    printerUri,
    userName,
    requestedAttributes,
  });
  const res = await fetchImpl(ippUriToHttpUrl(printerUri), {
    method: "POST",
    headers: { "Content-Type": "application/ipp" },
    body: payload,
  });
  if (!res.ok) throw new Error(`IPP HTTP ${res.status}: ${res.statusText}`);
  return decodeIppResponse(new Uint8Array(await res.arrayBuffer()));
}

export async function ippPrintJob({ printerUri, documentBytes, documentFormat = "application/pdf", jobName = "FreeRedirect Print", userName = "freeredirect", copies = 1, sides = "", media = "" }, fetchImpl = globalThis.fetch) {
  const payload = encodeIppRequest({
    opId: IPP_OP.PRINT_JOB,
    printerUri,
    userName,
    jobName,
    documentFormat,
    copies,
    sides,
    media,
    documentBytes,
  });
  const res = await fetchImpl(ippUriToHttpUrl(printerUri), {
    method: "POST",
    headers: { "Content-Type": "application/ipp" },
    body: payload,
  });
  if (!res.ok) throw new Error(`IPP Print-Job HTTP ${res.status}: ${res.statusText}`);
  return decodeIppResponse(new Uint8Array(await res.arrayBuffer()));
}

// ============================================================
// 2. Raw TCP JetDirect/AppSocket (9100) & LPR/LPD (RFC 1179, 515)
// ============================================================

export function buildJetDirectPayload(bytes, { addFormFeed = false, pjlWrap = false, jobName = "FreeRedirect" } = {}) {
  const doc = bytes instanceof Uint8Array ? bytes : enc.encode(String(bytes || ""));
  const safeName = String(jobName || "FreeRedirect").replace(/[\r\n"]/g, "");
  const parts = [];
  if (pjlWrap) {
    parts.push(enc.encode(`\x1b%-12345X@PJL JOB NAME="${safeName}"\r\n@PJL ENTER LANGUAGE = AUTO\r\n`));
  }
  parts.push(doc);
  if (addFormFeed) parts.push(new Uint8Array([0x0c]));
  if (pjlWrap) {
    parts.push(enc.encode(`\x1b%-12345X@PJL EOJ NAME="${safeName}"\r\n\x1b%-12345X`));
  }
  return concatU8(parts);
}

/**
 * Generates RFC 1179 LPD/LPR command sequence frames for port 515 submission.
 */
export function buildLprJobFrames({ queue = "lp", host = "localhost", user = "freeredirect", jobName = "FreeRedirect", jobNum = 1, dataBytes }) {
  const data = dataBytes instanceof Uint8Array ? dataBytes : enc.encode(String(dataBytes || ""));
  const numStr = String(jobNum % 1000).padStart(3, "0");
  const safeHost = String(host || "localhost").replace(/\s+/g, "").slice(0, 31);
  const safeUser = String(user || "freeredirect").replace(/\s+/g, "").slice(0, 31);
  const safeJob = String(jobName || "FreeRedirect").replace(/[\r\n]+/g, " ").slice(0, 99);
  const cfName = `cfA${numStr}${safeHost}`;
  const dfName = `dfA${numStr}${safeHost}`;
  const controlFile = enc.encode(
    `H${safeHost}\nP${safeUser}\nJ${safeJob}\nf${dfName}\nU${dfName}\nN${safeJob}\n`
  );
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

// ============================================================
// 3. Email-to-Print Vendor Presets & Formatter
// ============================================================

export const PRINTER_GATEWAY_PRESETS = Object.freeze([
  { id: "hp-eprint", label: "HP ePrint", domain: "hpeprint.com", formats: "PDF, JPEG, PNG, TXT, DOC/DOCX, PPT/PPTX, XLS/XLSX", note: "Send clean attachments; body prints as extra page unless suppressed." },
  { id: "epson-connect", label: "Epson Connect", domain: "print.epsonconnect.com", formats: "PDF, JPEG, PNG, DOC/DOCX, XLS/XLSX, PPT/PPTX", note: "Subject becomes job label; attachments print automatically." },
  { id: "brother-print", label: "Brother Print-to-Cloud", domain: "brother.com", formats: "PDF, JPEG, TIFF", note: "Flattened multipart/mixed base64 recommended." },
  { id: "canon-print", label: "Canon PIXMA / uniFLOW", domain: "canon-print.local", formats: "PDF, JPEG, TIFF, TXT", note: "Use ASCII filenames and base64 CTE." },
  { id: "xerox-print", label: "Xerox Workplace / MFP", domain: "xerox.local", formats: "PDF, PS, PCL, TIFF, JPEG", note: "Clean RFC 2045 multipart/mixed with no inline HTML." },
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
  const rawStr = typeof rawBytes === "string" ? rawBytes : new TextDecoder("iso-8859-1").decode(rawBytes);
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
// 4. Email-to-Fax (RFC 2305 / 3965 / 3192 / 3966) & Cover Sheet
// ============================================================

export const FAX_GATEWAY_PRESETS = Object.freeze([
  { id: "rfc3192", label: "RFC 3192 Standard (FAX=+E164@gw)", template: "FAX=+{{digits}}@{{domain}}" },
  { id: "efax", label: "eFax", domain: "efaxsend.com", template: "{{digits}}@efaxsend.com" },
  { id: "srfax", label: "SRFax", domain: "srfax.com", template: "{{digits}}@srfax.com" },
  { id: "faxplus", label: "Fax.Plus", domain: "fax.plus", template: "+{{digits}}@fax.plus" },
  { id: "ringcentral", label: "RingCentral Fax", domain: "rcfax.com", template: "{{digits}}@rcfax.com" },
  { id: "rightfax", label: "OpenText RightFax", domain: "rightfax.local", template: "{{digits}}@rightfax.local", headers: "rightfax" },
  { id: "gfi-faxmaker", label: "GFI FaxMaker", domain: "faxmaker.local", template: "{{digits}}@faxmaker.local", headers: "gfi" },
  { id: "hylafax", label: "HylaFAX", domain: "hylafax.local", template: "{{digits}}@hylafax.local", headers: "hylafax" },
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
  const str = new TextDecoder("iso-8859-1").decode(out);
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

// ============================================================
// 5. Microsoft Exchange / M365 Presets, Headers & winmail.dat (TNEF)
// ============================================================

export const MICROSOFT_RELAY_PRESETS = Object.freeze([
  {
    id: "m365-hve",
    label: "Microsoft 365 High Volume Email (HVE — Internal, Basic Auth to Sep 2028)",
    host: "smtp.hve.mx.microsoft",
    legacyHost: "smtp-hve.office365.com",
    port: 587,
    socketType: 2, // STARTTLS
    authMethod: "AUTO",
    note: "Official printer/scanner/LOB relay replacing deprecated smtp-hve.office365.com.",
  },
  {
    id: "m365-direct-send",
    label: "Exchange Online Direct Send (Tenant MX, Port 25, No Auth)",
    host: "<tenant>.mail.protection.outlook.com",
    port: 25,
    socketType: 2, // STARTTLS
    authMethod: "NONE",
    note: "Internal recipients only. Requires static IP in SPF; Microsoft may restrict Direct Send unless enabled.",
  },
  {
    id: "m365-oauth2",
    label: "Exchange Online SMTP AUTH (XOAUTH2)",
    host: "smtp.office365.com",
    port: 587,
    socketType: 2,
    authMethod: "XOAUTH2",
    note: "Requires OAuth2 bearer token (scope: https://outlook.office365.com/.default).",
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
