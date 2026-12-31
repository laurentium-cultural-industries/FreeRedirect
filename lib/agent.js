// Pure-ESM Agentic Tool Registry & Multi-Step BYO-LLM ReAct Loop for FreeRedirect 5.0.
// Zero runtime dependencies, zero hardcoded endpoints, zero telemetry, human-in-the-loop staging.

import {
  normalizeCRLF, splitHeaderBody, parseHeadersList, formatRfc5322Date,
  encodeRfc2047, parseMimeTree, flattenMimeTree, buildMultipartMessage,
  buildThreadHeaders, buildListHeaders, generateMessageId, scrubMessage,
  parseFindReplaceRules, applyMessageTransforms,
} from "./mime_tools.js";
import { compileMarkdownEmail } from "./markdown.js";
import { buildIcsInvite } from "./calendar.js";
import { scrubCanaries, scanCanariesAndSpoofing } from "./canary_scrub.js";
import { scrubMessageAttachments } from "./exif_strip.js";
import { generateDkimKeyPair, signMessageBytesDetailed, latin1ToBytes, bytesToLatin1 } from "./dkim.js";
import { lintMessage } from "./lint.js";
import { analyzeMessageForensics } from "./forensics.js";
import { extractDeliverabilityVerdicts } from "./report.js";
import {
  adjustSpfRecord, lintSpfRecord, evaluateSpf, buildDmarcRecord, lintDmarcRecord,
  simulateDmarc, parseDmarcRuaXml, auditDkimTxtRecord, planDkimRotation,
  buildDkimTxtRecord, buildMtaStsBundle, buildTlsRptRecord, buildBimiRecord,
  buildDaneTlsaFromCertPem, exportDnsRecords,
} from "./dns_studio.js";
import {
  formatMessageForPrintGateway, formatFaxAddress, formatMessageForFaxGateway,
  buildJetDirectPayload, buildLprJobFrames, buildMicrosoftHeaders,
} from "./printer_fax.js";
import { parseMergeInput, buildMergeRowContext } from "./merge.js";

function strToWireBytes(str) {
  const s = String(str || "");
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) > 0xff) return new TextEncoder().encode(s);
  }
  return latin1ToBytes(s);
}

/**
 * Canonical JSON-Schema tool definitions exposed to MCP, OpenAI-compatible, Anthropic, and REPL agents.
 */
export const AGENT_TOOLS = Object.freeze([
  {
    name: "craft_email",
    description: "Compose a complete RFC 5322 email from scratch (plain, HTML, or Markdown) with arbitrary headers, threading, Microsoft Exchange headers, and optional iCalendar invite.",
    parameters: {
      type: "object",
      properties: {
        from: { type: "string", description: "From header (e.g. 'Name <user@example.org>')" },
        to: { type: "string", description: "To header (comma-separated mailboxes)" },
        cc: { type: "string", description: "Optional Cc header" },
        subject: { type: "string", description: "Subject line" },
        date: { type: "string", description: "Optional RFC 5322 Date header (defaults to now)" },
        replyTo: { type: "string", description: "Optional Reply-To header" },
        messageId: { type: "string", description: "Optional explicit Message-ID" },
        messageIdDomain: { type: "string", description: "Optional domain for generated Message-ID" },
        body: { type: "string", description: "Message body text, HTML, or Markdown" },
        format: { type: "string", enum: ["plain", "html", "markdown"], default: "plain" },
        mdTheme: { type: "string", enum: ["clean", "editorial", "terminal", "minimal"], default: "clean" },
        inReplyTo: { type: "string", description: "Optional In-Reply-To Message-ID" },
        references: { type: "string", description: "Optional References header" },
        listUnsubscribe: { type: "string", description: "Optional RFC 8058 List-Unsubscribe URI" },
        listUnsubscribePost: { type: "boolean", description: "Emit List-Unsubscribe-Post: One-Click" },
        msImportance: { type: "string", enum: ["", "high", "normal", "low"] },
        msSensitivity: { type: "string", enum: ["", "Personal", "Private", "Company-Confidential"] },
        extraHeaders: { type: "object", description: "Additional custom header name -> value map" },
        ics: { type: "object", description: "Optional iCalendar invite { summary, location, start, end, organizer }" },
      },
      required: ["from", "subject", "body"],
    },
  },
  {
    name: "edit_headers",
    description: "Surgically replace, append, or remove headers in an existing raw RFC 5322 email without mutating the body bytes.",
    parameters: {
      type: "object",
      properties: {
        rawEmail: { type: "string", description: "Raw RFC 5322 email text" },
        set: { type: "object", description: "Headers to replace (name -> value)" },
        append: { type: "object", description: "Headers to append without removing existing ones (name -> value)" },
        remove: { type: "array", items: { type: "string" }, description: "Header names (case-insensitive) to strip" },
        stripResent: { type: "boolean", description: "Remove all Resent-* headers" },
      },
      required: ["rawEmail"],
    },
  },
  {
    name: "scrub_email",
    description: "Scrub trace/transport/client headers, tracking pixels, UTM parameters, SafeLinks/Proofpoint/Yahoo tracking wrappers, zero-width/canary watermarks, and ICC-safe JPEG/PNG/WebP/Office EXIF metadata.",
    parameters: {
      type: "object",
      properties: {
        rawEmail: { type: "string", description: "Raw RFC 5322 email text" },
        stripReceived: { type: "boolean", default: true },
        keepTransport: { type: "boolean", default: false },
        stripClient: { type: "boolean", default: true },
        stripPixels: { type: "boolean", default: false },
        stripUtm: { type: "boolean", default: true },
        unwrapLinks: { type: "boolean", default: true },
        stripCanaries: { type: "boolean", default: true },
        stripExif: { type: "boolean", default: true },
        keepExifOrientation: { type: "boolean", default: false },
        regenMessageId: { type: "boolean", default: false },
        messageIdDomain: { type: "string", default: "" },
      },
      required: ["rawEmail"],
    },
  },
  {
    name: "lint_email",
    description: "Run FreeRedirect's pre-send RFC 5322 / 6376 / 9989 header and wire linter with optional Expert Mode override.",
    parameters: {
      type: "object",
      properties: {
        rawEmail: { type: "string", description: "Raw RFC 5322 email text" },
        expertMode: { type: "boolean", default: false },
        dkimEnabled: { type: "boolean", default: false },
        transportMode: { type: "string", default: "smtp" },
      },
      required: ["rawEmail"],
    },
  },
  {
    name: "inspect_forensics",
    description: "Inspect an email's MIME leaf structure, Received hop waterfall & clock skew, canary/watermark/homoglyph findings, and Authentication-Results verdicts.",
    parameters: {
      type: "object",
      properties: {
        rawEmail: { type: "string", description: "Raw RFC 5322 email text" },
      },
      required: ["rawEmail"],
    },
  },
  {
    name: "keygen_dkim",
    description: "Generate a local RSA-2048, RSA-4096, or Ed25519 DKIM keypair with PKCS#8 PEM private key and BIND-split DNS TXT record.",
    parameters: {
      type: "object",
      properties: {
        algorithm: { type: "string", enum: ["rsa-2048", "rsa-4096", "ed25519"], default: "rsa-2048" },
      },
    },
  },
  {
    name: "sign_dkim",
    description: "Cryptographically DKIM-sign a raw RFC 5322 message (single or dual RSA+Ed25519 profiles) and self-verify the generated signature.",
    parameters: {
      type: "object",
      properties: {
        rawEmail: { type: "string", description: "Raw RFC 5322 email text" },
        domain: { type: "string", description: "Signing domain (d=)" },
        selector: { type: "string", description: "DKIM selector (s=)" },
        privateKey: { type: "string", description: "PKCS#8 or PKCS#1 PEM private key" },
        algorithm: { type: "string", enum: ["rsa-sha256", "ed25519-sha256"], default: "rsa-sha256" },
        canon: { type: "string", default: "relaxed/relaxed" },
        headers: { type: "string", description: "Optional colon-separated h= header list" },
        expertAllowNoFrom: { type: "boolean", default: false },
      },
      required: ["rawEmail", "domain", "selector", "privateKey"],
    },
  },
  {
    name: "dns_studio",
    description: "Offline & deterministic DNS Studio operations: SPF adjust/lint/evaluate, DMARCbis (RFC 9989) build/lint/simulate/parse RUA XML, DKIM audit/rotation/revoke, MTA-STS/TLS-RPT/BIMI/DANE TLSA builders, and BIND/JSON/Terraform/Markdown zone export.",
    parameters: {
      type: "object",
      properties: {
        op: {
          type: "string",
          enum: [
            "spf_adjust", "spf_lint", "spf_evaluate",
            "dmarc_build", "dmarc_lint", "dmarc_simulate", "dmarc_parse_rua",
            "dkim_audit", "dkim_rotation_plan", "dkim_revoke",
            "companion_bundle", "zone_export",
          ],
        },
        params: { type: "object", description: "Operation-specific arguments" },
      },
      required: ["op"],
    },
  },
  {
    name: "format_print_fax",
    description: "Format a raw email for Email-to-Print, Email-to-Fax (RFC 3192/3965 + optional cover sheet), JetDirect 9100 PJL payload, or LPR 515 frames.",
    parameters: {
      type: "object",
      properties: {
        mode: { type: "string", enum: ["email-print", "email-fax", "jetdirect", "lpr"] },
        rawEmail: { type: "string", description: "Raw RFC 5322 email text" },
        subject: { type: "string" },
        faxNumber: { type: "string" },
        presetId: { type: "string", default: "rfc3192" },
        customDomain: { type: "string", default: "" },
        coverToName: { type: "string", default: "" },
        host: { type: "string", default: "printer.local" },
        queue: { type: "string", default: "lp" },
      },
      required: ["mode", "rawEmail"],
    },
  },
  {
    name: "dry_run_merge",
    description: "Parse RFC 4180 CSV or JSON mail-merge rows and render preview messages against a raw email template with zero network I/O.",
    parameters: {
      type: "object",
      properties: {
        templateEmail: { type: "string", description: "Raw RFC 5322 template containing {{tokens}}" },
        mergeData: { type: "string", description: "CSV text or JSON array string" },
        findReplaceRules: { type: "string", default: "" },
        limit: { type: "number", default: 5, description: "Max rendered preview samples to return" },
      },
      required: ["templateEmail", "mergeData"],
    },
  },
  {
    name: "plan_stealth_redirect",
    description: "Prepare a clean, trace-free redirect of an existing raw email: strips Resent-*, trace, and transport headers, replaces To/Date/body, regenerates Message-ID, runs pre-send lint, and returns the exact outgoing wire email.",
    parameters: {
      type: "object",
      properties: {
        rawEmail: { type: "string", description: "Original raw RFC 5322 email" },
        to: { type: "string", description: "New To header address" },
        date: { type: "string", description: "New RFC 5322 Date header (defaults to now)" },
        subject: { type: "string", description: "Optional replacement Subject" },
        newBodyText: { type: "string", description: "Optional new plain-text body" },
        messageIdDomain: { type: "string", description: "Domain for regenerated Message-ID" },
        removeHeaders: { type: "array", items: { type: "string" }, description: "Additional provider headers to strip" },
        expertMode: { type: "boolean", default: false },
      },
      required: ["rawEmail"],
    },
  },
]);

/**
 * Export AGENT_TOOLS in OpenAI, Anthropic, or MCP schema format.
 */
export function exportToolSchemas(format = "openai") {
  const f = String(format || "openai").toLowerCase();
  if (f === "mcp") {
    return AGENT_TOOLS.map(t => ({
      name: t.name,
      description: t.description,
      inputSchema: t.parameters,
    }));
  }
  if (f === "anthropic") {
    return AGENT_TOOLS.map(t => ({
      name: t.name,
      description: t.description,
      input_schema: t.parameters,
    }));
  }
  // OpenAI-compatible (Ollama, vLLM, LM Studio, OpenAI, OpenRouter)
  return AGENT_TOOLS.map(t => ({
    type: "function",
    function: {
      name: t.name,
      description: t.description,
      parameters: t.parameters,
    },
  }));
}

function applyHeaderMapOps(rawEmail, { set = {}, append = {}, remove = [], stripResent = false } = {}) {
  const norm = normalizeCRLF(rawEmail || "");
  const { header, sep, body } = splitHeaderBody(norm);
  let lines = header ? header.split(/\r\n(?![ \t])/).filter(Boolean) : [];
  const removeSet = new Set((remove || []).map(x => String(x).trim().toLowerCase()));
  for (const k of Object.keys(set || {})) removeSet.add(k.trim().toLowerCase());

  lines = lines.filter(l => {
    const c = l.indexOf(":");
    if (c <= 0) return true;
    const name = l.slice(0, c).trim().toLowerCase();
    if (stripResent && name.startsWith("resent-")) return false;
    return !removeSet.has(name);
  });

  for (const [k, v] of Object.entries(set || {})) {
    if (v !== undefined && v !== null && String(v) !== "") {
      lines.push(`${k}: ${encodeRfc2047(String(v))}`);
    }
  }
  for (const [k, v] of Object.entries(append || {})) {
    if (v !== undefined && v !== null && String(v) !== "") {
      lines.push(`${k}: ${encodeRfc2047(String(v))}`);
    }
  }
  return `${lines.join("\r\n")}${sep || "\r\n\r\n"}${body}`;
}

/**
 * Execute a named FreeRedirect agent tool purely in-memory.
 */
export async function executeAgentTool(name, args = {}, context = {}) {
  const a = args && typeof args === "object" ? args : {};
  const rawFallback = a.rawEmail ?? context.currentRawEmail ?? "";

  switch (name) {
    case "craft_email": {
      const from = String(a.from || "").trim();
      const subject = String(a.subject || "").trim();
      if (!from) throw new Error("craft_email requires `from`.");
      const fmt = String(a.format || "plain").toLowerCase();
      let plainText = "";
      let htmlText = "";
      if (fmt === "markdown") {
        plainText = String(a.body || "");
        htmlText = compileMarkdownEmail(plainText, a.mdTheme || "clean").html;
      } else if (fmt === "html") {
        htmlText = String(a.body || "");
        plainText = htmlText.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
      } else {
        plainText = String(a.body || "");
      }
      const calendarIcs = a.ics?.summary ? buildIcsInvite({
        summary: a.ics.summary,
        location: a.ics.location || "",
        start: a.ics.start ? new Date(a.ics.start) : new Date(),
        end: a.ics.end ? new Date(a.ics.end) : new Date(Date.now() + 3600000),
        organizer: a.ics.organizer || from,
      }) : "";
      const built = buildMultipartMessage({ plainText, htmlText, calendarIcs });
      const fromDom = (from.match(/@([^>\s]+)/)?.[1] || "localhost").toLowerCase();
      const hdrs = [
        `From: ${encodeRfc2047(from)}`,
        ...(a.to ? [`To: ${encodeRfc2047(String(a.to))}`] : []),
        ...(a.cc ? [`Cc: ${encodeRfc2047(String(a.cc))}`] : []),
        `Subject: ${encodeRfc2047(subject)}`,
        `Date: ${a.date ? String(a.date).trim() : formatRfc5322Date(new Date())}`,
        `Message-ID: ${a.messageId ? String(a.messageId).trim() : generateMessageId(a.messageIdDomain || fromDom)}`,
        ...(a.replyTo ? [`Reply-To: ${encodeRfc2047(String(a.replyTo))}`] : []),
        ...buildThreadHeaders({ inReplyTo: a.inReplyTo, parentReferences: a.references }).headers,
        ...buildListHeaders({ listUnsubscribe: a.listUnsubscribe, listUnsubscribePost: !!a.listUnsubscribePost }),
        ...buildMicrosoftHeaders({ importance: a.msImportance || "", sensitivity: a.msSensitivity || "" }),
      ];
      if (a.extraHeaders && typeof a.extraHeaders === "object") {
        for (const [k, v] of Object.entries(a.extraHeaders)) {
          hdrs.push(`${k}: ${encodeRfc2047(String(v))}`);
        }
      }
      const rawEmail = `${hdrs.join("\r\n")}\r\n${built.bodyHeader}\r\n${built.bodyData}`;
      const lint = lintMessage(rawEmail, { expertMode: false });
      return { ok: true, rawEmail, bytes: strToWireBytes(rawEmail).length, lint };
    }

    case "edit_headers": {
      if (!rawFallback) throw new Error("edit_headers requires `rawEmail`.");
      const rawEmail = applyHeaderMapOps(rawFallback, a);
      const lint = lintMessage(rawEmail, { expertMode: false });
      return { ok: true, rawEmail, bytes: strToWireBytes(rawEmail).length, lint };
    }

    case "scrub_email": {
      if (!rawFallback) throw new Error("scrub_email requires `rawEmail`.");
      let rawEmail = scrubMessage(normalizeCRLF(rawFallback), {
        useStripRules: true,
        stripTbInternal: true,
        stripMbox: true,
        keepTransport: !!a.keepTransport,
        stripReceived: a.stripReceived !== false,
        stripClient: a.stripClient !== false,
        stripPixels: !!a.stripPixels,
        stripUtm: a.stripUtm !== false,
        regenMessageId: !!a.regenMessageId,
        messageIdDomain: a.messageIdDomain || "",
      });
      let canaryReport = null;
      if (a.unwrapLinks !== false || a.stripCanaries !== false) {
        const c = scrubCanaries(rawEmail, {
          unwrapLinks: a.unwrapLinks !== false,
          stripUtm: a.stripUtm !== false,
          stripZeroWidth: a.stripCanaries !== false,
          stripSoftHyphens: a.stripCanaries !== false,
          stripUnicodeTags: a.stripCanaries !== false,
          stripBidi: a.stripCanaries !== false,
          stripHtmlComments: a.stripCanaries !== false,
          stripHiddenSpans: a.stripCanaries !== false,
          stripCssBeacons: a.stripCanaries !== false,
        });
        rawEmail = c.rawText;
        canaryReport = c.stats || c;
      }
      let exifReport = null;
      if (a.stripExif !== false) {
        const ex = scrubMessageAttachments(rawEmail, { keepOrientation: !!a.keepExifOrientation });
        rawEmail = ex.rawText || rawEmail;
        exifReport = ex.report || [];
      }
      return {
        ok: true,
        rawEmail,
        bytes: strToWireBytes(rawEmail).length,
        linksUnwrapped: canaryReport?.linksUnwrapped ?? 0,
        exifCleanedParts: Array.isArray(exifReport) ? exifReport.length : 0,
      };
    }

    case "lint_email": {
      if (!rawFallback) throw new Error("lint_email requires `rawEmail`.");
      const lint = lintMessage(rawFallback, {
        expertMode: !!a.expertMode,
        dkimEnabled: !!a.dkimEnabled,
        transportMode: a.transportMode || "smtp",
      });
      return { ok: true, ...lint };
    }

    case "inspect_forensics": {
      if (!rawFallback) throw new Error("inspect_forensics requires `rawEmail`.");
      const norm = normalizeCRLF(rawFallback);
      const leaves = flattenMimeTree(parseMimeTree(norm))
        .filter(p => !p.isMultipart)
        .map(p => ({ path: p.path, contentType: p.contentType, cte: p.transferEncoding, size: p.size, filename: p.filename || "" }));
      const forensics = analyzeMessageForensics(norm);
      const canaries = scanCanariesAndSpoofing(norm);
      const verdicts = extractDeliverabilityVerdicts(norm);
      const headers = parseHeadersList(splitHeaderBody(norm).header).map(h => ({ name: h.name, value: h.value }));
      return { ok: true, headerCount: headers.length, mimeLeaves: leaves, forensics, canaries, verdicts };
    }

    case "keygen_dkim": {
      const kp = await generateDkimKeyPair({ algorithm: a.algorithm || "rsa-2048" });
      return { ok: true, ...kp };
    }

    case "sign_dkim": {
      if (!rawFallback) throw new Error("sign_dkim requires `rawEmail`.");
      const wireBytes = strToWireBytes(normalizeCRLF(rawFallback));
      const signed = await signMessageBytesDetailed(wireBytes, [{
        enabled: true,
        domain: a.domain,
        selector: a.selector,
        privateKey: a.privateKey,
        algorithm: a.algorithm || "rsa-sha256",
        canon: a.canon || "relaxed/relaxed",
        headers: a.headers || "",
        expertAllowNoFrom: !!a.expertAllowNoFrom,
      }]);
      return {
        ok: true,
        rawEmail: bytesToLatin1(signed.bytes),
        bytes: signed.bytes.length,
        warnings: signed.warnings || [],
      };
    }

    case "dns_studio": {
      const p = a.params || {};
      switch (a.op) {
        case "spf_adjust": {
          const record = adjustSpfRecord(p.record || "v=spf1 ~all", p);
          return { ok: true, record, lint: lintSpfRecord(record) };
        }
        case "spf_lint":
          return { ok: true, ...lintSpfRecord(p.record || "") };
        case "spf_evaluate":
          return { ok: true, ...(await evaluateSpf({ ip: p.ip, domain: p.domain, mailFrom: p.mailFrom || "", draftRecord: p.draftRecord || "" })) };
        case "dmarc_build": {
          const record = buildDmarcRecord(p);
          return { ok: true, record, lint: lintDmarcRecord(record) };
        }
        case "dmarc_lint":
          return { ok: true, ...lintDmarcRecord(p.record || "") };
        case "dmarc_simulate":
          return { ok: true, ...(await simulateDmarc(p)) };
        case "dmarc_parse_rua":
          return { ok: true, ...(await parseDmarcRuaXml(p.xml || "")) };
        case "dkim_audit":
          return { ok: true, ...auditDkimTxtRecord(p.record || "", p) };
        case "dkim_rotation_plan":
          return { ok: true, ...(await planDkimRotation(p)) };
        case "dkim_revoke":
          return { ok: true, ...buildDkimTxtRecord({ revoke: true }) };
        case "companion_bundle": {
          const out = {};
          if (p.domain) out.mtaSts = buildMtaStsBundle({ domain: p.domain, mode: p.mode || "testing", mxPatterns: p.mxPatterns || `*.${p.domain}` });
          if (p.domain && p.tlsRptRua) out.tlsRpt = buildTlsRptRecord({ domain: p.domain, rua: p.tlsRptRua });
          if (p.domain && p.bimiLogo) out.bimi = buildBimiRecord({ domain: p.domain, logoUrl: p.bimiLogo, vmcUrl: p.bimiVmc || "" });
          if (p.certPem && p.host) out.daneTlsa = await buildDaneTlsaFromCertPem(p.certPem, { host: p.host, port: p.port || 25 });
          return { ok: true, ...out };
        }
        case "zone_export":
          return { ok: true, text: exportDnsRecords(p.records || [], p.format || "bind") };
        default:
          throw new Error(`Unknown dns_studio op: ${a.op}`);
      }
    }

    case "format_print_fax": {
      if (!rawFallback) throw new Error("format_print_fax requires `rawEmail`.");
      const bytes = strToWireBytes(normalizeCRLF(rawFallback));
      if (a.mode === "email-print") {
        const out = formatMessageForPrintGateway(bytes, { subject: a.subject || "Print Job" });
        return { ok: true, rawEmail: bytesToLatin1(out), bytes: out.length };
      }
      if (a.mode === "email-fax") {
        if (!a.faxNumber) throw new Error("email-fax requires `faxNumber`.");
        const faxAddress = formatFaxAddress(a.faxNumber, a.presetId || "rfc3192", a.customDomain || "");
        const out = formatMessageForFaxGateway(bytes, {
          presetId: a.presetId || "rfc3192",
          faxNumber: a.faxNumber,
          customDomain: a.customDomain || "",
          coverSheet: a.coverToName ? { toName: a.coverToName, faxNumber: a.faxNumber, subject: a.subject || "Fax" } : null,
        });
        return { ok: true, faxAddress, rawEmail: bytesToLatin1(out), bytes: out.length };
      }
      if (a.mode === "jetdirect") {
        const out = buildJetDirectPayload(bytes, { addFormFeed: true, pjlWrap: true, jobName: a.subject || "FreeRedirect" });
        return { ok: true, bytes: out.length, previewHead: bytesToLatin1(out.subarray(0, 120)) };
      }
      if (a.mode === "lpr") {
        const job = buildLprJobFrames({ queue: a.queue || "lp", host: a.host || "printer.local", jobName: a.subject || "FreeRedirect", dataBytes: bytes });
        return { ok: true, dfName: job.dfName, cfName: job.cfName, frameCount: job.frames.length, totalBytes: job.frames.reduce((s, f) => s + f.length, 0) };
      }
      throw new Error(`Unsupported format_print_fax mode: ${a.mode}`);
    }

    case "dry_run_merge": {
      const parsed = parseMergeInput(a.mergeData || "");
      const rules = parseFindReplaceRules(a.findReplaceRules || "");
      const limit = Math.min(Math.max(1, Number(a.limit) || 5), 50);
      const previews = parsed.rows.slice(0, limit).map((row, idx) => {
        const ctx = buildMergeRowContext(row, { recipient_email: row.email || row.to || "" });
        const rendered = applyMessageTransforms(normalizeCRLF(a.templateEmail || ""), ctx, rules, "both");
        return { index: idx, row, bytes: strToWireBytes(rendered).length, rendered };
      });
      return { ok: true, format: parsed.format, headers: parsed.headers, totalRows: parsed.rows.length, previews };
    }

    case "plan_stealth_redirect": {
      if (!rawFallback) throw new Error("plan_stealth_redirect requires `rawEmail`.");
      let working = scrubMessage(normalizeCRLF(rawFallback), {
        useStripRules: true,
        stripTbInternal: true,
        stripMbox: true,
        keepTransport: false,
        stripReceived: true,
        stripClient: true,
        regenMessageId: !!a.messageIdDomain,
        messageIdDomain: a.messageIdDomain || "",
      });
      const set = {};
      if (a.to) set.To = a.to;
      if (a.date) set.Date = a.date;
      if (a.subject) set.Subject = a.subject;
      working = applyHeaderMapOps(working, {
        set,
        remove: a.removeHeaders || [],
        stripResent: true,
      });
      if (typeof a.newBodyText === "string") {
        const { header } = splitHeaderBody(working);
        const keepHdrs = header.split(/\r\n(?![ \t])/).filter(l => l && !/^(?:content-type|content-transfer-encoding|mime-version):/i.test(l));
        const built = buildMultipartMessage({ plainText: a.newBodyText });
        working = `${keepHdrs.join("\r\n")}\r\n${built.bodyHeader}\r\n${built.bodyData}`;
      }
      const lint = lintMessage(working, { expertMode: !!a.expertMode });
      return { ok: true, rawEmail: working, bytes: strToWireBytes(working).length, lint };
    }

    default:
      throw new Error(`Unknown agent tool: ${name}`);
  }
}

const DEFAULT_SYSTEM_PROMPT =
  "You are FreeRedirect 5.0's local sovereign email engineering agent. " +
  "Use the provided tools to inspect, scrub, edit, lint, craft, DKIM-sign, format for print/fax, or engineer DNS/SPF/DMARCbis/DKIM records. " +
  "Never claim a transformation happened unless you executed the tool. " +
  "All modifications are staged in memory for human review before any network transmission.";

/**
 * Multi-step BYO-LLM tool-calling ReAct loop (supports OpenAI-compatible/Ollama & Anthropic endpoints).
 * Zero hardcoded remote URLs: caller MUST pass `endpoint` and `model`.
 */
export async function runAgentLoop({
  goal,
  messageRaw = "",
  endpoint,
  model,
  apiKey = "",
  provider = "openai",
  maxSteps = 6,
  fetchImpl = globalThis.fetch,
  toolContext = {},
  onStep = null,
} = {}) {
  if (!goal || !String(goal).trim()) throw new Error("Agent requires a non-empty goal.");
  if (!endpoint || !String(endpoint).trim()) throw new Error("Agent requires a user-supplied LLM endpoint URL (e.g. local Ollama http://127.0.0.1:11434/v1/chat/completions).");
  if (!model || !String(model).trim()) throw new Error("Agent requires a model name.");
  if (typeof fetchImpl !== "function") throw new Error("fetch() unavailable in this runtime.");

  const prov = String(provider || "openai").toLowerCase();
  let currentRaw = String(messageRaw || "");
  let mutated = false;
  const steps = [];
  let toolCallsCount = 0;

  const userIntro = currentRaw
    ? `Goal: ${goal}\n\nActive raw RFC 5322 email (${currentRaw.length} chars) is loaded in context (you may omit rawEmail to operate on it, or inspect it first with inspect_forensics / lint_email).`
    : `Goal: ${goal}\n\nNo active message loaded; use craft_email or dns_studio as appropriate.`;

  if (prov === "anthropic") {
    const messages = [{ role: "user", content: userIntro }];
    const tools = exportToolSchemas("anthropic");
    for (let step = 1; step <= maxSteps; step++) {
      const headers = { "Content-Type": "application/json", "anthropic-version": "2023-06-01" };
      if (apiKey) headers["x-api-key"] = apiKey;
      const res = await fetchImpl(endpoint, {
        method: "POST",
        headers,
        body: JSON.stringify({ model, max_tokens: 2048, system: DEFAULT_SYSTEM_PROMPT, tools, messages }),
      });
      if (!res.ok) throw new Error(`Agent LLM HTTP ${res.status}: ${await res.text()}`);
      const data = await res.json();
      const blocks = Array.isArray(data.content) ? data.content : [];
      messages.push({ role: "assistant", content: blocks });
      const toolUses = blocks.filter(b => b.type === "tool_use");
      if (!toolUses.length) {
        const text = blocks.filter(b => b.type === "text").map(b => b.text).join("\n").trim();
        return { ok: true, finalAnswer: text, steps, mutatedRawText: mutated ? currentRaw : null, changed: mutated, toolCallsCount };
      }
      const toolResults = [];
      for (const tu of toolUses) {
        toolCallsCount++;
        let result;
        try {
          result = await executeAgentTool(tu.name, tu.input || {}, { ...toolContext, currentRawEmail: currentRaw });
          if (result && typeof result.rawEmail === "string") {
            currentRaw = result.rawEmail;
            mutated = true;
          }
        } catch (err) {
          result = { ok: false, error: err.message || String(err) };
        }
        const summary = { step, tool: tu.name, args: tu.input || {}, ok: !!result.ok, summary: result.error || `bytes=${result.bytes ?? "n/a"}` };
        steps.push(summary);
        onStep?.(summary);
        toolResults.push({ type: "tool_result", tool_use_id: tu.id, content: JSON.stringify(result) });
      }
      messages.push({ role: "user", content: toolResults });
    }
    return { ok: true, finalAnswer: "Reached maxSteps limit; staged draft ready for review.", steps, mutatedRawText: mutated ? currentRaw : null, changed: mutated, toolCallsCount };
  }

  // OpenAI-compatible (Ollama, LM Studio, vLLM, llama.cpp, OpenAI, OpenRouter)
  const messages = [
    { role: "system", content: DEFAULT_SYSTEM_PROMPT },
    { role: "user", content: userIntro },
  ];
  const tools = exportToolSchemas("openai");

  for (let step = 1; step <= maxSteps; step++) {
    const headers = { "Content-Type": "application/json" };
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
    const res = await fetchImpl(endpoint, {
      method: "POST",
      headers,
      body: JSON.stringify({ model, messages, tools, tool_choice: "auto" }),
    });
    if (!res.ok) throw new Error(`Agent LLM HTTP ${res.status}: ${await res.text()}`);
    const data = await res.json();
    const msg = data.choices?.[0]?.message || {};
    messages.push(msg);

    const calls = Array.isArray(msg.tool_calls) ? msg.tool_calls : [];
    if (!calls.length) {
      return {
        ok: true,
        finalAnswer: String(msg.content || "").trim(),
        steps,
        mutatedRawText: mutated ? currentRaw : null,
        changed: mutated,
        toolCallsCount,
      };
    }

    for (const tc of calls) {
      toolCallsCount++;
      const fnName = tc.function?.name || "";
      let parsedArgs = {};
      try {
        parsedArgs = typeof tc.function?.arguments === "string"
          ? JSON.parse(tc.function.arguments || "{}")
          : (tc.function?.arguments || {});
      } catch (e) {
        parsedArgs = {};
      }
      let result;
      try {
        result = await executeAgentTool(fnName, parsedArgs, { ...toolContext, currentRawEmail: currentRaw });
        if (result && typeof result.rawEmail === "string") {
          currentRaw = result.rawEmail;
          mutated = true;
        }
      } catch (err) {
        result = { ok: false, error: err.message || String(err) };
      }
      const summary = { step, tool: fnName, args: parsedArgs, ok: !!result.ok, summary: result.error || `bytes=${result.bytes ?? "n/a"}` };
      steps.push(summary);
      onStep?.(summary);
      messages.push({
        role: "tool",
        tool_call_id: tc.id || `call_${step}_${toolCallsCount}`,
        name: fnName,
        content: JSON.stringify(result),
      });
    }
  }

  return {
    ok: true,
    finalAnswer: "Reached maxSteps limit; staged draft ready for review.",
    steps,
    mutatedRawText: mutated ? currentRaw : null,
    changed: mutated,
    toolCallsCount,
  };
}
