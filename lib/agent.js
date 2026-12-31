// Pure-ESM Agentic Tool Registry & Multi-Step BYO-LLM ReAct Loop for FreeRedirect 5.0.
// Zero runtime dependencies, zero hardcoded endpoints, zero telemetry, human-in-the-loop staging.

import {
  normalizeCRLF, splitHeaderBody, parseHeadersList, formatRfc5322Date,
  encodeRfc2047, parseMimeTree, flattenMimeTree, buildMultipartMessage,
  buildThreadHeaders, buildListHeaders, generateMessageId, scrubMessage,
  parseFindReplaceRules, applyMessageTransforms, decodeBase64ToBytes,
  encodeBytesToBase64Lines, replaceMimePartText, replaceMimePartBinary,
  updateMimePartHeaders, addMimePart, deleteMimePart, foldBinaryPartsForEditor,
  unfoldBinaryPartsFromEditor, parseMbox, exportMbox, formatHexDump,
} from "./mime_tools.js";
import { compileMarkdownEmail } from "./markdown.js";
import { buildIcsInvite } from "./calendar.js";
import { scrubCanaries, scanCanariesAndSpoofing } from "./canary_scrub.js";
import { scrubMessageAttachments } from "./exif_strip.js";
import { generateDkimKeyPair, signMessageBytesDetailed, latin1ToBytes, bytesToLatin1, bytesToB64, b64ToBytes } from "./dkim.js";
import { verifyDkimSignatures, verifyArcChain } from "./dkim_verify.js";
import { sealMessageBytes } from "./arc.js";
import { signDkim2MessageBytes, verifyDkim2Chain } from "./dkim2.js";
import {
  generatePgpKey, inspectPgpKey, signInlinePgp, signPgpMime,
  encryptPgpMime, verifyPgpMessage, decryptPgpMessage, buildAutocryptHeader,
} from "./pgp.js";
import { parseX509CertPem, signSmimeDetached, parseSmimePart } from "./smime.js";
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
  parseTnefWinmailDat, encodeIppRequest, buildPjlQuery, parsePjlResponse,
  buildPlainTextToPcl, buildPlainTextToPostScript, buildZplLabelPayload,
  buildLprQueueQuery, buildLprRemoveJob, parseEsclScannerCapabilities,
  buildEsclScanSettingsXml, formatMessageForT37Fax, parseFaxStatusDsn,
  buildHylafaxJobCommands, uuencode, uudecode, burstRfc934Digest,
  packRfc934Digest, parseMboxrd, transliterateToAscii7Bit,
} from "./printer_fax.js";
import { parseMergeInput, buildMergeRowContext } from "./merge.js";
import {
  createWorkflowRun, runWorkflow, resumeWorkflow,
  WorkflowFatalError, BUILTIN_WORKFLOW_PRESETS,
} from "./workflow.js";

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
        expertMode: { type: "boolean", default: false, description: "Allow omitting From/Subject and downgrade lint errors to warnings" },
      },
      required: ["body"],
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
        expertMode: { type: "boolean", default: false, description: "Downgrade lint errors to warnings" },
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
    description: "Format emails & payloads for Email-to-Print (11 presets), Email-to-Fax (14 presets, RFC 3192/3965), ITU-T T.37 Internet Fax, HylaFAX commands, Fax DSN parsing, IPP/IPPS encoding, JetDirect 9100 PJL/query, PCL5, PostScript, Zebra ZPL II labels, LPR 515 frames, or eSCL/AirScan scanner XML.",
    parameters: {
      type: "object",
      properties: {
        mode: {
          type: "string",
          enum: [
            "email-print", "email-fax", "t37-fax", "hylafax", "fax-dsn-parse",
            "jetdirect", "pjl-query", "pcl5", "postscript", "zpl-label",
            "lpr", "lpr-query", "lpr-remove", "ipp-encode",
            "escl-settings", "escl-parse-caps",
          ],
        },
        rawEmail: { type: "string", description: "Raw RFC 5322 email or plain text payload" },
        xml: { type: "string", description: "ScannerCapabilities XML (for escl-parse-caps)" },
        subject: { type: "string" },
        faxNumber: { type: "string" },
        presetId: { type: "string", default: "rfc3192" },
        customDomain: { type: "string", default: "" },
        coverToName: { type: "string", default: "" },
        confirmEmail: { type: "string", default: "" },
        profile: { type: "string", default: "F" },
        host: { type: "string", default: "printer.local" },
        queue: { type: "string", default: "lp" },
        query: { type: "string", default: "INFO STATUS" },
        copies: { type: "number", default: 1 },
        duplex: { type: "string", default: "" },
        jobPin: { type: "string", default: "" },
        title: { type: "string", default: "" },
        lines: { type: "array", items: { type: "string" } },
        qrData: { type: "string", default: "" },
        barcode: { type: "string", default: "" },
        printerUri: { type: "string", default: "ipp://localhost:631/ipp/print" },
        dpi: { type: "number", default: 300 },
        colorMode: { type: "string", default: "RGB24" },
        source: { type: "string", default: "Platen" },
      },
      required: ["mode"],
    },
  },
  {
    name: "dry_run_merge",
    description: "Parse RFC 4180 CSV or JSON mail-merge rows and render preview messages against a raw email template with zero network I/O. Set limit=0 to render all rows.",
    parameters: {
      type: "object",
      properties: {
        templateEmail: { type: "string", description: "Raw RFC 5322 template containing {{tokens}}" },
        mergeData: { type: "string", description: "CSV text or JSON array string" },
        findReplaceRules: { type: "string", default: "" },
        limit: { type: "number", default: 20, description: "Max rendered preview samples to return (0 = all rows)" },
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
  {
    name: "surgical_mime",
    description: "Full surgical MIME AST CRUD, binary part folding/unfolding, mbox parsing/export, and hex dumps without lossy re-encoding.",
    parameters: {
      type: "object",
      properties: {
        op: {
          type: "string",
          enum: [
            "list", "replace_text", "replace_binary", "update_headers",
            "add_part", "delete_part", "fold_binary", "unfold_binary",
            "parse_mbox", "export_mbox", "hex_dump",
          ],
        },
        rawEmail: { type: "string", description: "Raw RFC 5322 message (or mbox text for parse_mbox)" },
        partPath: { type: "string", description: "MIME part path (e.g. '0', '1', '0.1')" },
        text: { type: "string", description: "Replacement or new part text" },
        base64: { type: "string", description: "Binary part bytes encoded as base64" },
        contentType: { type: "string", description: "MIME Content-Type (e.g. text/plain, application/pdf)" },
        filename: { type: "string", description: "Attachment filename" },
        headers: { type: "object", description: "Part header updates map" },
        disposition: { type: "string", enum: ["attachment", "inline"] },
        contentId: { type: "string", description: "Optional Content-ID for inline cid: parts" },
        containerType: { type: "string", enum: ["multipart/mixed", "multipart/related"] },
        tokenMap: { type: "object", description: "Binary token map returned by fold_binary for unfold_binary" },
        thresholdBytes: { type: "number", default: 131072 },
        messages: { type: "array", items: { type: "string" }, description: "Raw RFC 5322 messages array for export_mbox" },
        maxBytes: { type: "number", default: 2048 },
      },
      required: ["op"],
    },
  },
  {
    name: "crypto_auth",
    description: "Offline DKIM verification, RFC 8617 ARC sealing/verification, and DKIM2 (draft-ietf-dkim-dkim2-spec-12) signing/chain verification using caller-supplied DNS TXT maps.",
    parameters: {
      type: "object",
      properties: {
        op: { type: "string", enum: ["verify_dkim", "seal_arc", "verify_arc", "sign_dkim2", "verify_dkim2"] },
        rawEmail: { type: "string", description: "Raw RFC 5322 message" },
        previousRawEmail: { type: "string", description: "Optional previous message state for DKIM2 reverse-diff recipe" },
        dnsTxtRecords: { type: "object", description: "Map of DNS hostname (e.g. s1._domainkey.example.org) -> TXT record string" },
        domain: { type: "string" },
        selector: { type: "string" },
        privateKey: { type: "string" },
        algorithm: { type: "string" },
        authservId: { type: "string" },
        customArResults: { type: "string" },
        expertAllowSyntheticAr: { type: "boolean", default: false },
        instance: { type: "number" },
        mailFrom: { type: "string" },
        rcptTo: { type: "string" },
      },
      required: ["op", "rawEmail"],
    },
  },
  {
    name: "pgp_smime",
    description: "OpenPGP v6 (RFC 9580, openpgp@6.4.0) and S/MIME CMS (RFC 5652/8551) keygen, inspect, sign, encrypt, verify, decrypt, and Autocrypt builder.",
    parameters: {
      type: "object",
      properties: {
        op: {
          type: "string",
          enum: [
            "pgp_keygen", "pgp_inspect", "pgp_sign_inline", "pgp_sign_mime",
            "pgp_encrypt_mime", "pgp_verify", "pgp_decrypt", "pgp_autocrypt",
            "smime_inspect_cert", "smime_sign_detached", "smime_parse",
          ],
        },
        rawEmail: { type: "string" },
        text: { type: "string" },
        name: { type: "string" },
        email: { type: "string" },
        passphrase: { type: "string" },
        v6Keys: { type: "boolean", default: false },
        privateKeyArmored: { type: "string" },
        publicKeyArmored: { type: "string" },
        recipientPublicKeysArmored: { type: "array", items: { type: "string" } },
        detachedSigArmored: { type: "string" },
        preferEncrypt: { type: "string", default: "nopreference" },
        certPem: { type: "string" },
        privateKeyPem: { type: "string" },
        fromAddress: { type: "string" },
      },
      required: ["op"],
    },
  },
  {
    name: "unpack_tnef",
    description: "Decode Microsoft winmail.dat (TNEF 0x223E9F78) from raw base64 or automatically locate and extract it from a raw RFC 5322 email.",
    parameters: {
      type: "object",
      properties: {
        tnefBase64: { type: "string", description: "Base64-encoded winmail.dat bytes" },
        rawEmail: { type: "string", description: "Raw RFC 5322 email containing a winmail.dat / ms-tnef part" },
      },
    },
  },
  {
    name: "run_workflow",
    description: "Execute or resume a durable, checkpointed multi-step FreeRedirect workflow with automatic retries, exponential backoff, and optional human-in-the-loop pause/approval gates.",
    parameters: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["run", "resume", "list_presets"], default: "run" },
        preset: { type: "string", description: "Built-in preset name (e.g. stealth-redirect-and-sign, forensic-scrub-and-lint, dns-full-domain-audit, print-or-fax-package)" },
        steps: { type: "array", items: { type: "object" }, description: "Custom step definitions [{ id, tool, args, maxRetries?, pauseBefore?, pauseAfter? }]" },
        initialRawEmail: { type: "string", description: "Initial raw RFC 5322 email loaded into workflow state" },
        params: { type: "object", description: "Preset parameters object" },
        checkpoint: { type: "object", description: "Saved workflow checkpoint object (for action='resume')" },
        approval: { type: "boolean", default: true, description: "Approve or reject suspended workflow step" },
        approveStepId: { type: "string" },
        patchState: { type: "object" },
        maxStepRetries: { type: "number", default: 2 },
      },
    },
  },
  {
    name: "legacy_codec",
    description: "Legacy & retro mail/appliance codecs: Unix UUencode/UUdecode, RFC 934/1153 mailing-list digest bursting & packing, mboxrd archive parsing, and Unicode-to-7-bit-ASCII transliteration/wrapping.",
    parameters: {
      type: "object",
      properties: {
        op: { type: "string", enum: ["uuencode", "uudecode", "burst_digest", "pack_digest", "parse_mboxrd", "ascii_7bit"] },
        text: { type: "string", description: "Text payload (UUencoded text, digest, mboxrd, or Unicode body)" },
        base64: { type: "string", description: "Binary bytes encoded as base64 (for uuencode)" },
        filename: { type: "string", default: "file.bin" },
        mode: { type: "string", default: "644" },
        messages: { type: "array", items: { type: "string" }, description: "Messages array for pack_digest" },
        title: { type: "string", default: "Digest" },
        wrapCols: { type: "number", default: 72 },
      },
      required: ["op"],
    },
  },
]);

/**
 * Export AGENT_TOOLS in OpenAI, Anthropic, Gemini, or MCP schema format.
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
  if (f === "gemini") {
    return {
      functionDeclarations: AGENT_TOOLS.map(t => ({
        name: t.name,
        description: t.description,
        parameters: t.parameters,
      })),
    };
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
      const expertMode = !!a.expertMode;
      if (!from && !expertMode) throw new Error("craft_email requires `from` (or set expertMode: true).");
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
        organizer: a.ics.organizer || from || "operator@localhost",
      }) : "";
      const built = buildMultipartMessage({ plainText, htmlText, calendarIcs });
      const fromDom = (from.match(/@([^>\s]+)/)?.[1] || "localhost").toLowerCase();
      const hdrs = [
        ...(from ? [`From: ${encodeRfc2047(from)}`] : []),
        ...(a.to ? [`To: ${encodeRfc2047(String(a.to))}`] : []),
        ...(a.cc ? [`Cc: ${encodeRfc2047(String(a.cc))}`] : []),
        ...(subject ? [`Subject: ${encodeRfc2047(subject)}`] : []),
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
      const lint = lintMessage(rawEmail, { expertMode });
      return { ok: true, rawEmail, bytes: strToWireBytes(rawEmail).length, lint };
    }

    case "edit_headers": {
      if (!rawFallback) throw new Error("edit_headers requires `rawEmail`.");
      const rawEmail = applyHeaderMapOps(rawFallback, a);
      const lint = lintMessage(rawEmail, { expertMode: !!a.expertMode });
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
      const mode = String(a.mode || "").toLowerCase();
      if (mode === "pjl-query") {
        const out = buildPjlQuery(a.query || "INFO STATUS");
        return { ok: true, bytes: out.length, payloadBase64: bytesToB64(out), preview: bytesToLatin1(out), sampleParsed: parsePjlResponse(a.rawEmail || "") };
      }
      if (mode === "escl-settings") {
        const xml = buildEsclScanSettingsXml({ source: a.source || "Platen", duplex: !!a.duplex, dpi: a.dpi || 300, colorMode: a.colorMode || "RGB24" });
        return { ok: true, xml, bytes: strToWireBytes(xml).length };
      }
      if (mode === "escl-parse-caps") {
        return { ok: true, ...parseEsclScannerCapabilities(a.xml || rawFallback) };
      }
      if (mode === "fax-dsn-parse") {
        return { ok: true, ...parseFaxStatusDsn(rawFallback || a.text || "") };
      }
      if (mode === "hylafax") {
        if (!a.faxNumber) throw new Error("hylafax requires `faxNumber`.");
        return { ok: true, commands: buildHylafaxJobCommands({ dialString: a.faxNumber, notifyAddr: a.confirmEmail || "", vres: a.dpi || 196 }) };
      }
      if (mode === "zpl-label") {
        const out = buildZplLabelPayload({ title: a.title || a.subject || "", lines: a.lines || (rawFallback ? rawFallback.split(/\r?\n/) : []), qrData: a.qrData || "", barcode: a.barcode || "", copies: a.copies || 1 });
        return { ok: true, bytes: out.length, zpl: bytesToLatin1(out), payloadBase64: bytesToB64(out) };
      }
      if (mode === "lpr-query") {
        const out = buildLprQueueQuery(a.queue || "lp", true);
        return { ok: true, bytes: out.length, payloadBase64: bytesToB64(out) };
      }
      if (mode === "lpr-remove") {
        const out = buildLprRemoveJob(a.queue || "lp", "freeredirect", a.lines || []);
        return { ok: true, bytes: out.length, payloadBase64: bytesToB64(out) };
      }
      if (!rawFallback) throw new Error(`format_print_fax (${mode}) requires \`rawEmail\`.`);
      const bytes = strToWireBytes(normalizeCRLF(rawFallback));
      if (mode === "email-print") {
        const out = formatMessageForPrintGateway(bytes, { subject: a.subject || "Print Job" });
        return { ok: true, rawEmail: bytesToLatin1(out), bytes: out.length };
      }
      if (mode === "email-fax") {
        if (!a.faxNumber) throw new Error("email-fax requires `faxNumber`.");
        const faxAddress = formatFaxAddress(a.faxNumber, a.presetId || "rfc3192", a.customDomain || "");
        const out = formatMessageForFaxGateway(bytes, {
          presetId: a.presetId || "rfc3192",
          faxNumber: a.faxNumber,
          customDomain: a.customDomain || "",
          confirmEmail: a.confirmEmail || "",
          coverSheet: a.coverToName ? { toName: a.coverToName, faxNumber: a.faxNumber, subject: a.subject || "Fax" } : null,
        });
        return { ok: true, faxAddress, rawEmail: bytesToLatin1(out), bytes: out.length };
      }
      if (mode === "t37-fax") {
        if (!a.faxNumber) throw new Error("t37-fax requires `faxNumber`.");
        const out = formatMessageForT37Fax(bytes, {
          faxNumber: a.faxNumber,
          customDomain: a.customDomain || "ifx.local",
          confirmEmail: a.confirmEmail || "",
          profile: a.profile || "F",
          coverSheet: a.coverToName ? { toName: a.coverToName, faxNumber: a.faxNumber, subject: a.subject || "T.37 Fax" } : null,
        });
        return { ok: true, rawEmail: bytesToLatin1(out), bytes: out.length };
      }
      if (mode === "pcl5") {
        const out = buildPlainTextToPcl(rawFallback, { duplex: a.duplex || "off" });
        return { ok: true, bytes: out.length, payloadBase64: bytesToB64(out) };
      }
      if (mode === "postscript") {
        const out = buildPlainTextToPostScript(rawFallback, { title: a.title || a.subject || "FreeRedirect", duplex: !!a.duplex });
        return { ok: true, bytes: out.length, postscript: bytesToLatin1(out), payloadBase64: bytesToB64(out) };
      }
      if (mode === "ipp-encode") {
        const out = encodeIppRequest({ printerUri: a.printerUri || "ipp://localhost:631/ipp/print", jobName: a.subject || "FreeRedirect", copies: a.copies || 1, documentBytes: bytes });
        return { ok: true, bytes: out.length, payloadBase64: bytesToB64(out) };
      }
      if (mode === "jetdirect") {
        const out = buildJetDirectPayload(bytes, {
          addFormFeed: true,
          pjlWrap: true,
          jobName: a.subject || "FreeRedirect",
          copies: a.copies || 0,
          duplex: a.duplex || "",
          jobPin: a.jobPin || "",
        });
        return { ok: true, bytes: out.length, previewHead: bytesToLatin1(out.subarray(0, 180)), payloadBase64: bytesToB64(out) };
      }
      if (mode === "lpr") {
        const job = buildLprJobFrames({ queue: a.queue || "lp", host: a.host || "printer.local", jobName: a.subject || "FreeRedirect", copies: a.copies || 1, dataBytes: bytes });
        return { ok: true, dfName: job.dfName, cfName: job.cfName, frameCount: job.frames.length, totalBytes: job.frames.reduce((s, f) => s + f.length, 0) };
      }
      throw new Error(`Unsupported format_print_fax mode: ${a.mode}`);
    }

    case "dry_run_merge": {
      const parsed = parseMergeInput(a.mergeData || "");
      const rules = parseFindReplaceRules(a.findReplaceRules || "");
      const rawLimit = a.limit === undefined ? 20 : Number(a.limit);
      const limit = rawLimit <= 0 ? parsed.rows.length : Math.min(rawLimit, parsed.rows.length);
      const previews = parsed.rows.slice(0, limit).map((row, idx) => {
        const ctx = buildMergeRowContext(row, { recipient_email: row.email || row.to || "" });
        const rendered = applyMessageTransforms(normalizeCRLF(a.templateEmail || ""), ctx, rules, "both");
        return { index: idx, row, bytes: strToWireBytes(rendered).length, rendered };
      });
      return { ok: true, format: parsed.format, headers: parsed.headers, totalRows: parsed.rows.length, returnedRows: previews.length, previews };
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

    case "surgical_mime": {
      const op = String(a.op || "").toLowerCase();
      if (op === "parse_mbox") {
        const msgs = parseMbox(rawFallback);
        return { ok: true, count: msgs.length, messages: msgs };
      }
      if (op === "export_mbox") {
        const mbox = exportMbox(Array.isArray(a.messages) ? a.messages : (rawFallback ? [rawFallback] : []));
        return { ok: true, mbox, bytes: strToWireBytes(mbox).length };
      }
      if (!rawFallback) throw new Error(`surgical_mime (${op}) requires \`rawEmail\`.`);
      const norm = normalizeCRLF(rawFallback);
      switch (op) {
        case "list": {
          const leaves = flattenMimeTree(parseMimeTree(norm)).map(p => ({
            path: p.path,
            isMultipart: !!p.isMultipart,
            contentType: p.contentType,
            cte: p.transferEncoding || "",
            size: p.size || 0,
            filename: p.filename || "",
          }));
          return { ok: true, partCount: leaves.length, parts: leaves };
        }
        case "replace_text": {
          const rawEmail = replaceMimePartText(norm, a.partPath ?? "1", String(a.text ?? ""), {
            contentType: a.contentType,
          });
          return { ok: true, rawEmail, bytes: strToWireBytes(rawEmail).length };
        }
        case "replace_binary": {
          const bytes = decodeBase64ToBytes(String(a.base64 || ""));
          const rawEmail = replaceMimePartBinary(norm, a.partPath ?? "1.2", bytes, a.filename || "part.bin", a.contentType || "application/octet-stream");
          return { ok: true, rawEmail, bytes: strToWireBytes(rawEmail).length };
        }
        case "update_headers": {
          const rawEmail = updateMimePartHeaders(norm, a.partPath ?? "1", a.headers || {});
          return { ok: true, rawEmail, bytes: strToWireBytes(rawEmail).length };
        }
        case "add_part": {
          const spec = {
            ...(a.containerType ? { containerType: a.containerType } : {}),
            ...(a.disposition ? { disposition: a.disposition } : {}),
            ...(a.filename ? { filename: a.filename } : {}),
            ...(a.contentType ? { contentType: a.contentType } : {}),
            ...(a.contentId ? { contentId: a.contentId } : {}),
            ...(a.base64 ? { bytes: decodeBase64ToBytes(String(a.base64)) } : { text: String(a.text ?? "") }),
          };
          const rawEmail = addMimePart(norm, spec);
          return { ok: true, rawEmail, bytes: strToWireBytes(rawEmail).length };
        }
        case "delete_part": {
          const rawEmail = deleteMimePart(norm, a.partPath ?? "1.2");
          return { ok: true, rawEmail, bytes: strToWireBytes(rawEmail).length };
        }
        case "fold_binary": {
          const folded = await foldBinaryPartsForEditor(norm, Number(a.thresholdBytes) || 131072);
          return { ok: true, ...folded };
        }
        case "unfold_binary": {
          const rawEmail = unfoldBinaryPartsFromEditor(norm, a.tokenMap || {});
          return { ok: true, rawEmail, bytes: strToWireBytes(rawEmail).length };
        }
        case "hex_dump": {
          const bytes = a.base64 ? decodeBase64ToBytes(String(a.base64)) : strToWireBytes(norm);
          return { ok: true, totalBytes: bytes.length, hex: formatHexDump(bytes, Number(a.maxBytes) || 2048) };
        }
        default:
          throw new Error(`Unknown surgical_mime op: ${op}`);
      }
    }

    case "crypto_auth": {
      if (!rawFallback) throw new Error("crypto_auth requires `rawEmail`.");
      const op = String(a.op || "").toLowerCase();
      const rawBytes = strToWireBytes(normalizeCRLF(rawFallback));
      const dnsMap = new Map(
        Object.entries(a.dnsTxtRecords || {}).map(([k, v]) => [k.toLowerCase().replace(/\.$/, ""), Array.isArray(v) ? v : [String(v)]]),
      );
      const resolveTxt = async (host) => dnsMap.get(String(host || "").toLowerCase().replace(/\.$/, "")) || [];
      switch (op) {
        case "verify_dkim": {
          const res = await verifyDkimSignatures(rawBytes, resolveTxt);
          return { ok: true, ...res };
        }
        case "seal_arc": {
          const sealed = await sealMessageBytes(rawBytes, {
            domain: a.domain,
            selector: a.selector,
            privateKey: a.privateKey,
            algorithm: a.algorithm || "",
            authservId: a.authservId || a.domain,
            customArResults: a.customArResults,
            expertAllowSyntheticAr: !!a.expertAllowSyntheticAr,
          });
          const outBytes = sealed instanceof Uint8Array ? sealed : sealed.bytes;
          return { ok: true, rawEmail: bytesToLatin1(outBytes), bytes: outBytes.length };
        }
        case "verify_arc": {
          const result = await verifyArcChain(rawBytes, resolveTxt);
          return { ok: true, ...result };
        }
        case "sign_dkim2": {
          const opts = {
            domain: a.domain,
            selector: a.selector,
            privateKey: a.privateKey,
            algorithm: a.algorithm || "",
            mailFrom: a.mailFrom || "",
            rcptTo: a.rcptTo || "",
            ...(a.previousRawEmail ? { previousRawBytes: strToWireBytes(normalizeCRLF(a.previousRawEmail)) } : {}),
          };
          const res = await signDkim2MessageBytes(rawBytes, opts);
          const outBytes = res instanceof Uint8Array ? res : res.bytes;
          return { ok: true, rawEmail: bytesToLatin1(outBytes), bytes: outBytes.length, instance: res.m ?? res.instance ?? null };
        }
        case "verify_dkim2": {
          const result = await verifyDkim2Chain(rawBytes, { resolveTxt });
          return { ok: true, ...result };
        }
        default:
          throw new Error(`Unknown crypto_auth op: ${op}`);
      }
    }

    case "pgp_smime": {
      const op = String(a.op || "").toLowerCase();
      const privArmored = a.privateKeyArmored || a.privateKey || "";
      const pubArmored = a.publicKeyArmored || a.publicKey || "";
      switch (op) {
        case "pgp_keygen": {
          const kp = await generatePgpKey({
            name: a.name || "Operator",
            email: a.email || "user@example.org",
            passphrase: a.passphrase || "",
            v6Keys: !!a.v6Keys,
          });
          return {
            ok: true,
            ...kp,
            privateKeyArmored: kp.privateKey,
            publicKeyArmored: kp.publicKey,
          };
        }
        case "pgp_inspect": {
          const info = await inspectPgpKey(String(pubArmored || privArmored));
          return { ok: true, ...info };
        }
        case "pgp_sign_inline": {
          const res = await signInlinePgp(String(a.text ?? rawFallback), {
            privateKeyArmored: privArmored,
            passphrase: a.passphrase || "",
            fromAddr: a.fromAddress || "",
          });
          return { ok: true, ...res };
        }
        case "pgp_sign_mime": {
          const res = await signPgpMime(normalizeCRLF(rawFallback), {
            privateKeyArmored: privArmored,
            passphrase: a.passphrase || "",
            fromAddr: a.fromAddress || "",
          });
          const out = res.rawText || res.signed || res.armored || "";
          return { ok: true, ...res, ...(out ? { rawEmail: out, bytes: strToWireBytes(out).length } : {}) };
        }
        case "pgp_encrypt_mime": {
          const res = await encryptPgpMime(normalizeCRLF(rawFallback), {
            recipientPublicKeysArmored: a.recipientPublicKeysArmored || (pubArmored ? [pubArmored] : []),
            signingPrivateKeyArmored: privArmored,
            signingPassphrase: a.passphrase || "",
            fromAddr: a.fromAddress || "",
          });
          const out = res.rawText || res.encrypted || res.armored || "";
          return { ok: true, ...res, ...(out ? { rawEmail: out, bytes: strToWireBytes(out).length } : {}) };
        }
        case "pgp_verify": {
          const res = await verifyPgpMessage(String(a.text ?? rawFallback), pubArmored, a.detachedSigArmored || "");
          return { ok: true, ...res };
        }
        case "pgp_decrypt": {
          const res = await decryptPgpMessage(String(a.text ?? rawFallback), privArmored, a.passphrase || "");
          return { ok: true, ...res };
        }
        case "pgp_autocrypt": {
          const header = await buildAutocryptHeader({
            addr: a.email || a.fromAddress || "user@example.org",
            publicKeyArmored: pubArmored,
            preferEncrypt: a.preferEncrypt || "nopreference",
          });
          return { ok: true, header };
        }
        case "smime_inspect_cert": {
          return { ok: true, ...parseX509CertPem(String(a.certPem || "")) };
        }
        case "smime_sign_detached": {
          const rawBytes = strToWireBytes(normalizeCRLF(rawFallback));
          const res = await signSmimeDetached(rawBytes, {
            certPem: a.certPem,
            privateKeyPem: a.privateKeyPem,
            fromAddr: a.fromAddress || "",
          });
          const outBytes = res instanceof Uint8Array ? res : res.bytes;
          return { ok: true, rawEmail: bytesToLatin1(outBytes), bytes: outBytes.length, ...(res.sanCheck ? { sanCheck: res.sanCheck } : {}) };
        }
        case "smime_parse": {
          return { ok: true, ...parseSmimePart(strToWireBytes(normalizeCRLF(rawFallback))) };
        }
        default:
          throw new Error(`Unknown pgp_smime op: ${op}`);
      }
    }

    case "unpack_tnef": {
      let tnefBytes = null;
      if (a.tnefBase64) {
        tnefBytes = decodeBase64ToBytes(String(a.tnefBase64));
      } else if (rawFallback) {
        const norm = normalizeCRLF(rawFallback);
        const leaves = flattenMimeTree(parseMimeTree(norm));
        const tnefPart = leaves.find(p =>
          /ms-tnef/i.test(p.contentType || "") || /winmail\.dat/i.test(p.filename || "")
        );
        if (!tnefPart) throw new Error("No ms-tnef / winmail.dat attachment found in rawEmail.");
        const bodySlice = norm.slice(tnefPart.bodyStart, tnefPart.bodyEnd);
        tnefBytes = /base64/i.test(tnefPart.transferEncoding || "")
          ? decodeBase64ToBytes(bodySlice)
          : latin1ToBytes(bodySlice);
      } else {
        throw new Error("unpack_tnef requires `tnefBase64` or `rawEmail`.");
      }
      const parsed = parseTnefWinmailDat(tnefBytes);
      if (!parsed.ok) return { ok: false, error: parsed.error, attachments: [] };
      return {
        ok: true,
        subject: parsed.subject || "",
        messageClass: parsed.messageClass || "",
        attachments: (parsed.attachments || []).map(att => ({
          filename: att.filename || att.name || "attachment.bin",
          size: att.bytes?.length ?? att.data?.length ?? 0,
          base64: bytesToB64(att.bytes || att.data || new Uint8Array(0)),
        })),
      };
    }

    case "run_workflow": {
      const action = String(a.action || "run").toLowerCase();
      if (action === "list_presets") {
        return {
          ok: true,
          presets: Object.values(BUILTIN_WORKFLOW_PRESETS).map(p => ({
            name: p.name,
            description: p.description,
          })),
        };
      }
      const executeStep = async (step, state) => {
        if (!step.tool || step.tool === "run_workflow") {
          throw new WorkflowFatalError(`Invalid workflow step tool: "${step.tool}"`);
        }
        return executeAgentTool(step.tool, step.args || {}, {
          ...context,
          currentRawEmail: state.rawEmail || "",
        });
      };
      let checkpoint;
      if (action === "resume") {
        if (!a.checkpoint || typeof a.checkpoint !== "object") {
          throw new Error("run_workflow resume requires `checkpoint`.");
        }
        checkpoint = await resumeWorkflow(a.checkpoint, {
          approval: a.approval !== false,
          approveStepId: a.approveStepId || "",
          patchState: a.patchState || null,
          maxStepRetries: a.maxStepRetries !== undefined ? Number(a.maxStepRetries) : 2,
          executeStep,
        });
      } else {
        let steps = a.steps;
        let wfName = "custom";
        if (a.preset) {
          const preset = BUILTIN_WORKFLOW_PRESETS[a.preset];
          if (!preset) throw new Error(`Unknown workflow preset: ${a.preset}`);
          wfName = preset.name;
          steps = preset.buildSteps(a.params || {});
        }
        if (!Array.isArray(steps) || !steps.length) {
          throw new Error("run_workflow requires a valid `preset` or non-empty `steps` array.");
        }
        const initialRaw = a.initialRawEmail ?? rawFallback ?? "";
        const run = createWorkflowRun({
          name: wfName,
          steps,
          initialState: { rawEmail: initialRaw },
        });
        checkpoint = await runWorkflow(run, executeStep, {
          maxStepRetries: a.maxStepRetries !== undefined ? Number(a.maxStepRetries) : 2,
        });
      }
      return {
        ok: checkpoint.status !== "failed",
        status: checkpoint.status,
        runId: checkpoint.runId,
        stepsRun: checkpoint.history.length,
        finalRawEmail: checkpoint.state?.rawEmail ?? "",
        rawEmail: checkpoint.state?.rawEmail || undefined,
        bytes: checkpoint.state?.rawEmail ? strToWireBytes(checkpoint.state.rawEmail).length : 0,
        suspendReason: checkpoint.suspendReason,
        error: checkpoint.error,
        checkpoint,
      };
    }

    case "legacy_codec": {
      const op = String(a.op || "").toLowerCase();
      switch (op) {
        case "uuencode": {
          const bytes = a.base64 ? decodeBase64ToBytes(String(a.base64)) : strToWireBytes(String(a.text ?? rawFallback));
          const encoded = uuencode(bytes, a.filename || "file.bin", a.mode || "644");
          return { ok: true, encoded, bytes: bytes.length };
        }
        case "uudecode": {
          const res = uudecode(String(a.text ?? rawFallback));
          if (!res.ok) return { ok: false, error: res.error };
          return { ok: true, filename: res.filename, mode: res.mode, size: res.bytes.length, base64: bytesToB64(res.bytes) };
        }
        case "burst_digest": {
          return { ok: true, ...burstRfc934Digest(String(a.text ?? rawFallback)) };
        }
        case "pack_digest": {
          const digest = packRfc934Digest(Array.isArray(a.messages) ? a.messages : [String(a.text ?? rawFallback)], { title: a.title || "Digest" });
          return { ok: true, digest, bytes: strToWireBytes(digest).length };
        }
        case "parse_mboxrd": {
          const messages = parseMboxrd(String(a.text ?? rawFallback));
          return { ok: true, count: messages.length, messages };
        }
        case "ascii_7bit": {
          const text = transliterateToAscii7Bit(String(a.text ?? rawFallback), { wrapCols: a.wrapCols !== undefined ? Number(a.wrapCols) : 72 });
          return { ok: true, text, bytes: text.length };
        }
        default:
          throw new Error(`Unknown legacy_codec op: ${op}`);
      }
    }

    default:
      throw new Error(`Unknown agent tool: ${name}`);
  }
}

const DEFAULT_SYSTEM_PROMPT =
  "You are FreeRedirect 5.0's local sovereign email engineering agent. " +
  "Use the provided tools to inspect, scrub, edit, surgically transform MIME, lint, craft, verify/sign DKIM/DKIM2/ARC/OpenPGP/S-MIME, unpack TNEF, run durable workflows, format for print/fax, or engineer DNS/SPF/DMARCbis/DKIM records. " +
  "Never claim a transformation happened unless you executed the tool. " +
  "All modifications are staged in memory for human review before any network transmission.";

function filterToolSchemas(all, allowedTools) {
  if (!Array.isArray(allowedTools) || !allowedTools.length) return all;
  const allow = new Set(allowedTools);
  if (all && all.functionDeclarations) {
    return { functionDeclarations: all.functionDeclarations.filter(t => allow.has(t.name)) };
  }
  return all.filter(t => allow.has(t.name || t.function?.name));
}

/**
 * Multi-step BYO-LLM tool-calling ReAct loop (supports OpenAI-compatible/Ollama, Anthropic, & Google Gemini endpoints).
 * Zero hardcoded remote URLs: caller MUST pass `endpoint` and `model`.
 */
export async function runAgentLoop({
  goal,
  messageRaw = "",
  endpoint,
  model,
  apiKey = "",
  provider = "openai",
  maxSteps = 12,
  maxTokens = 4096,
  temperature = undefined,
  systemPrompt = DEFAULT_SYSTEM_PROMPT,
  extraHeaders = {},
  allowedTools = null,
  fetchImpl = globalThis.fetch,
  toolContext = {},
  onStep = null,
} = {}) {
  if (!goal || !String(goal).trim()) throw new Error("Agent requires a non-empty goal.");
  if (!endpoint || !String(endpoint).trim()) throw new Error("Agent requires a user-supplied LLM endpoint URL (e.g. local Ollama http://127.0.0.1:11434/v1/chat/completions).");
  if (!model || !String(model).trim()) throw new Error("Agent requires a model name.");
  if (typeof fetchImpl !== "function") throw new Error("fetch() unavailable in this runtime.");

  const prov = String(provider || "openai").toLowerCase();
  const parsedMaxSteps = Number(maxSteps);
  const effectiveMaxSteps = parsedMaxSteps === 0 ? 100 : (Number.isFinite(parsedMaxSteps) && parsedMaxSteps > 0 ? Math.floor(parsedMaxSteps) : 12);
  let currentRaw = String(messageRaw || "");
  let mutated = false;
  const steps = [];
  let toolCallsCount = 0;

  const userIntro = currentRaw
    ? `Goal: ${goal}\n\nActive raw RFC 5322 email (${currentRaw.length} chars) is loaded in context (you may omit rawEmail to operate on it, or inspect it first with inspect_forensics / lint_email).`
    : `Goal: ${goal}\n\nNo active message loaded; use craft_email, dns_studio, or run_workflow as appropriate.`;

  const runTool = async (step, name, args) => {
    toolCallsCount++;
    let result;
    try {
      result = await executeAgentTool(name, args || {}, { ...toolContext, currentRawEmail: currentRaw });
      if (result && typeof result.rawEmail === "string") {
        currentRaw = result.rawEmail;
        mutated = true;
      }
    } catch (err) {
      result = { ok: false, error: err.message || String(err) };
    }
    const summary = { step, tool: name, args: args || {}, ok: !!result.ok, summary: result.error || `bytes=${result.bytes ?? "n/a"}` };
    steps.push(summary);
    onStep?.(summary);
    return result;
  };

  if (prov === "gemini") {
    const contents = [{ role: "user", parts: [{ text: userIntro }] }];
    const tools = [filterToolSchemas(exportToolSchemas("gemini"), allowedTools)];
    for (let step = 1; step <= effectiveMaxSteps; step++) {
      const headers = { "Content-Type": "application/json", ...extraHeaders };
      if (apiKey) headers["x-goog-api-key"] = apiKey;
      const bodyObj = {
        systemInstruction: { parts: [{ text: systemPrompt }] },
        contents,
        tools,
        generationConfig: {
          maxOutputTokens: maxTokens,
          ...(temperature !== undefined ? { temperature } : {}),
        },
      };
      const res = await fetchImpl(endpoint, { method: "POST", headers, body: JSON.stringify(bodyObj) });
      if (!res.ok) throw new Error(`Agent LLM HTTP ${res.status}: ${await res.text()}`);
      const data = await res.json();
      const parts = data.candidates?.[0]?.content?.parts || [];
      contents.push({ role: "model", parts });
      const fnCalls = parts.filter(p => p.functionCall);
      if (!fnCalls.length) {
        const text = parts.filter(p => typeof p.text === "string").map(p => p.text).join("\n").trim();
        return { ok: true, finalAnswer: text, steps, mutatedRawText: mutated ? currentRaw : null, changed: mutated, toolCallsCount };
      }
      const responseParts = [];
      for (const p of fnCalls) {
        const fc = p.functionCall;
        const result = await runTool(step, fc.name, fc.args || {});
        responseParts.push({
          functionResponse: {
            name: fc.name,
            response: result,
          },
        });
      }
      contents.push({ role: "user", parts: responseParts });
    }
    return { ok: true, finalAnswer: "Reached maxSteps limit; staged draft ready for review.", steps, mutatedRawText: mutated ? currentRaw : null, changed: mutated, toolCallsCount };
  }

  if (prov === "anthropic") {
    const messages = [{ role: "user", content: userIntro }];
    const tools = filterToolSchemas(exportToolSchemas("anthropic"), allowedTools);
    for (let step = 1; step <= effectiveMaxSteps; step++) {
      const headers = { "Content-Type": "application/json", "anthropic-version": "2023-06-01", ...extraHeaders };
      if (apiKey) headers["x-api-key"] = apiKey;
      const bodyObj = {
        model,
        max_tokens: maxTokens,
        ...(temperature !== undefined ? { temperature } : {}),
        system: systemPrompt,
        tools,
        messages,
      };
      const res = await fetchImpl(endpoint, { method: "POST", headers, body: JSON.stringify(bodyObj) });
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
        const result = await runTool(step, tu.name, tu.input || {});
        toolResults.push({ type: "tool_result", tool_use_id: tu.id, content: JSON.stringify(result) });
      }
      messages.push({ role: "user", content: toolResults });
    }
    return { ok: true, finalAnswer: "Reached maxSteps limit; staged draft ready for review.", steps, mutatedRawText: mutated ? currentRaw : null, changed: mutated, toolCallsCount };
  }

  // OpenAI-compatible (Ollama, LM Studio, vLLM, llama.cpp, OpenAI, OpenRouter)
  const messages = [
    { role: "system", content: systemPrompt },
    { role: "user", content: userIntro },
  ];
  const tools = filterToolSchemas(exportToolSchemas("openai"), allowedTools);

  for (let step = 1; step <= effectiveMaxSteps; step++) {
    const headers = { "Content-Type": "application/json", ...extraHeaders };
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
    const bodyObj = {
      model,
      messages,
      tools,
      tool_choice: "auto",
      ...(temperature !== undefined ? { temperature } : {}),
    };
    const res = await fetchImpl(endpoint, { method: "POST", headers, body: JSON.stringify(bodyObj) });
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
      const fnName = tc.function?.name || "";
      let parsedArgs = {};
      try {
        parsedArgs = typeof tc.function?.arguments === "string"
          ? JSON.parse(tc.function.arguments || "{}")
          : (tc.function?.arguments || {});
      } catch (e) {
        parsedArgs = {};
      }
      const result = await runTool(step, fnName, parsedArgs);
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
