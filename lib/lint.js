// Pre-send RFC 5322 / 6376 / 9989 / Transport header & wire linter.
// Warnings-not-walls: in `expertMode: true`, ALL errors downgrade to dismissible warnings.
// Pure ES module (zero XPCOM / DOM imports).

const DAYS = { sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6 };
const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };

/**
 * Strictly validate an RFC 5322 §3.3 Date value including calendar validity & timezone range.
 */
export function validateRfc5322Date(dateStr) {
  const s = String(dateStr || "").trim();
  if (!s) return { valid: false, reason: "Empty Date value." };
  const m = s.match(/^(?:([A-Za-z]{3}),\s+)?(\d{1,2})\s+([A-Za-z]{3})\s+(\d{2,4})\s+(\d{2}):(\d{2})(?::(\d{2}))?\s+([+-]\d{4}|UTC|GMT|UT|EST|EDT|CST|CDT|MST|MDT|PST|PDT)(?:\s+\([^)]*\))?$/);
  if (!m) return { valid: false, reason: `Malformed RFC 5322 Date grammar: "${s}"` };

  const [, dowStr, dayStr, monStr, yearStr, hhStr, mmStr, ssStr, tz] = m;
  const mon = MONTHS[monStr.toLowerCase()];
  if (mon === undefined) return { valid: false, reason: `Invalid month "${monStr}".` };
  let year = Number(yearStr);
  if (yearStr.length === 2) year += year < 50 ? 2000 : 1900;
  if (year < 1900 || year > 2200) return { valid: false, reason: `Suspicious year ${year} (check for clock/server date bug).` };
  const day = Number(dayStr);
  const hh = Number(hhStr);
  const mm = Number(mmStr);
  const ss = ssStr ? Number(ssStr) : 0;
  if (hh > 23 || mm > 59 || ss > 60) return { valid: false, reason: `Invalid time ${hhStr}:${mmStr}:${ssStr || "00"}.` };
  const maxDay = new Date(Date.UTC(year, mon + 1, 0)).getUTCDate();
  if (day < 1 || day > maxDay) return { valid: false, reason: `Invalid calendar day ${day} for ${monStr} ${year} (max ${maxDay}).` };
  if (/^[+-]\d{4}$/.test(tz)) {
    const tzh = Number(tz.slice(1, 3));
    const tzm = Number(tz.slice(3, 5));
    if (tzh > 23 || tzm > 59) return { valid: false, reason: `Invalid timezone offset "${tz}".` };
  }
  let dowMismatch = false;
  if (dowStr) {
    const actualDow = new Date(Date.UTC(year, mon, day)).getUTCDay();
    const expectedDow = DAYS[dowStr.toLowerCase()];
    if (expectedDow === undefined || expectedDow !== actualDow) dowMismatch = true;
  }
  const parsed = new Date(s);
  return {
    valid: true,
    dowMismatch,
    date: Number.isNaN(parsed.getTime()) ? null : parsed,
    reason: dowMismatch ? `Day-of-week "${dowStr}" does not match calendar date ${day} ${monStr} ${year}.` : "",
  };
}

/**
 * Lint a complete built RFC 5322 message (`Uint8Array` or string).
 * Returns `{ ok, canSend, errors, warnings, infos, stats }`.
 * In `expertMode: true`, every item in `errors` is moved to `warnings` with `overridden: true` so `canSend === true`.
 */
export function lintMessage(rawInput, ctx = {}) {
  const expertMode = !!ctx.expertMode;
  const rawStr = typeof rawInput === "string" ? rawInput : new TextDecoder("iso-8859-1").decode(rawInput);
  const errors = [];
  const warnings = [];
  const infos = [];

  const push = (severity, code, message, hint = "") => {
    const item = { severity, code, message, hint };
    if (severity === "error") errors.push(item);
    else if (severity === "warning") warnings.push(item);
    else infos.push(item);
  };

  if (!rawStr.trim()) {
    push("error", "EMPTY_MESSAGE", "Message is empty.", "Add headers and/or body content.");
  }

  // Line-length & line-ending inspection
  const physicalLines = rawStr.split(/\r\n/);
  let maxLineLen = 0;
  let over998 = 0;
  let bareEol = 0;
  for (const l of physicalLines) {
    if (l.length > maxLineLen) maxLineLen = l.length;
    if (l.length > 998) over998++;
    if (/[\r\n]/.test(l)) bareEol++;
  }
  if (bareEol > 0) {
    push("error", "BARE_CR_LF", `${bareEol} line(s) contain bare CR/LF characters (SMTP framing/smuggling hazard).`, "Normalize line endings to CRLF or remove embedded newlines in headers.");
  }
  if (/\0/.test(rawStr)) {
    push("error", "NUL_BYTE", "Message contains NUL (0x00) byte(s).", "Remove NUL bytes from headers or base64-encode binary bodies.");
  }
  if (over998 > 0) {
    push("warning", "LINE_OVER_998", `${over998} line(s) exceed RFC 5322's 998-octet limit (max ${maxLineLen} bytes).`, "Switch part Content-Transfer-Encoding to quoted-printable or base64 before DKIM signing.");
  }

  // Split header block
  const sepIdx = rawStr.indexOf("\r\n\r\n");
  const hdrBlock = sepIdx >= 0 ? rawStr.slice(0, sepIdx) : rawStr;
  const rawHdrLines = hdrBlock ? hdrBlock.split(/\r\n(?![ \t])/) : [];
  const counts = new Map();
  const byName = new Map();

  for (const line of rawHdrLines) {
    if (!line) continue;
    if (/^[ \t]/.test(line)) {
      push("error", "MALFORMED_FOLD", `Orphan continuation line starts with whitespace: "${line.slice(0, 40)}"`, "Ensure continuation lines follow a Header-Name: line.");
      continue;
    }
    const colon = line.indexOf(":");
    if (colon <= 0) {
      push("error", "NO_COLON_HEADER", `Malformed header line without colon: "${line.slice(0, 50)}"`, "Format as Header-Name: value.");
      continue;
    }
    const name = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1);
    if (/[\s\x00-\x1f\x7f]/.test(line.slice(0, colon))) {
      push("error", "BAD_HEADER_NAME", `Invalid character in header name "${line.slice(0, colon)}".`, "RFC 5322 header names allow printable ASCII without spaces/colons.");
    }
    counts.set(name, (counts.get(name) || 0) + 1);
    if (!byName.has(name)) byName.set(name, []);
    byName.get(name).push(val.replace(/\r\n(?=[ \t])/g, "").trim());

    if (/[^\x00-\x7f]/.test(val)) {
      push("warning", "HEADER_8BIT", `Header "${name}" contains raw 8-bit/UTF-8 octets without RFC 2047 encoding.`, "Encode non-ASCII headers with RFC 2047 unless your server negotiates SMTPUTF8.");
    }
  }

  // Required & singleton headers
  if (!byName.has("from")) {
    if (ctx.dkimEnabled) {
      push("error", "DKIM_NO_FROM", "DKIM signing is enabled but message has no From: header (RFC 6376 §5.4).", "Add a From: header or disable DKIM.");
    } else {
      push("warning", "MISSING_FROM", "Message has no From: header (RFC 5322 §3.6).", "Add a From: header unless intentionally testing.");
    }
  }
  if (!byName.has("to") && !byName.has("cc") && !byName.has("resent-to") && !byName.has("resent-cc")) {
    push("warning", "MISSING_TO_CC", "Message has no visible To:/Cc: (or Resent-To:/Resent-Cc:) header.", "Optional for Bcc-only sends or choose undisclosed-recipients:;");
  }
  if (!byName.has("date")) {
    push("warning", "MISSING_DATE", "Message has no Date: header (RFC 5322 §3.6).", "Some relays insert Date: at send time, which breaks DKIM if date was signed.");
  }
  if (!byName.has("message-id")) {
    push("info", "MISSING_MID", "Message has no Message-ID: header.", "Some relays auto-generate one.");
  }

  for (const singleton of ["from", "date", "message-id", "subject", "reply-to"]) {
    if ((counts.get(singleton) || 0) > 1) {
      push("warning", `DUP_${singleton.toUpperCase()}`, `Duplicate "${singleton}" header (${counts.get(singleton)} occurrences).`, "RFC 5322 §3.6 permits at most one instance.");
    }
  }

  // Date & Resent-Date strict validation
  for (const df of ["date", "resent-date"]) {
    for (const val of byName.get(df) || []) {
      const check = validateRfc5322Date(val);
      if (!check.valid) {
        push("error", `BAD_${df.toUpperCase().replace("-", "_")}`, `${df}: ${check.reason}`, "Use format: Thu, 31 Dec 2026 12:00:00 +0000");
      } else if (check.dowMismatch) {
        push("warning", `DOW_${df.toUpperCase().replace("-", "_")}`, `${df}: ${check.reason}`, "Fix the weekday prefix to match the date.");
      } else if (check.date) {
        const ageDays = (Date.now() - check.date.getTime()) / 86400000;
        if (ageDays > 365 * 5 || ageDays < -2) {
          push("warning", `ODD_${df.toUpperCase().replace("-", "_")}`, `${df}: date "${val}" is ${ageDays < 0 ? "in the future" : "more than 5 years old"}.`, "Intentional backdate/repair? Safe to ignore.");
        }
      }
    }
  }

  // Resent-* completeness check (RFC 5322 §3.6)
  const resentPresent = [...byName.keys()].filter(k => k.startsWith("resent-"));
  if (resentPresent.length > 0) {
    const missing = ["resent-date", "resent-from"].filter(k => !byName.has(k));
    if (missing.length) {
      push("warning", "RESENT_INCOMPLETE", `Partial Resent-* block detected; missing: ${missing.join(", ")}.`, "RFC 5322 §3.6 recommends Resent-Date + Resent-From.");
    }
  }

  // DKIM / Transport warnings
  if (ctx.dkimEnabled) {
    const dkimProfiles = Array.isArray(ctx.dkimProfiles) ? ctx.dkimProfiles : [];
    const hasEd = dkimProfiles.some(p => /ed25519/i.test(p.algorithm || "")) || /ed25519/i.test(ctx.dkimAlgo || "");
    const hasRsa = dkimProfiles.some(p => /rsa/i.test(p.algorithm || "")) || /rsa/i.test(ctx.dkimAlgo || "");
    if (hasEd && !hasRsa) {
      push("warning", "ED25519_ALONE", "Ed25519-only DKIM: Gmail and Microsoft 365 may not verify standalone Ed25519.", "Pair with an RSA-2048 selector (dual-signing).");
    }
    if (ctx.transportType === "ses") {
      const hList = String(ctx.dkimHeaders || "").toLowerCase();
      const collisions = ["message-id", "date", "return-path"].filter(h => hList.split(/[^a-z-]+/).includes(h));
      if (collisions.length) {
        push("warning", "SES_DKIM_COLLISION", `Amazon SES modifies ${collisions.join(", ")} in flight, breaking DKIM signatures covering them.`, "Enable SES DKIM header guard or remove those headers from h=.");
      }
    }
    if (ctx.transportType === "mailgun" && ctx.mailgunMetadataBytes > 16384) {
      push("error", "MAILGUN_META_LIMIT", `Mailgun metadata exceeds 16 KB (${ctx.mailgunMetadataBytes} bytes).`, "Trim custom variables.");
    }
  }

  // Unbalanced quotes/angle brackets in address headers
  for (const af of ["from", "to", "cc", "reply-to", "sender"]) {
    for (const val of byName.get(af) || []) {
      const lt = (val.match(/</g) || []).length;
      const gt = (val.match(/>/g) || []).length;
      const q = (val.match(/"/g) || []).length;
      if (lt !== gt || q % 2 !== 0) {
        push("warning", "UNBALANCED_ADDR", `Header "${af}" has unbalanced quotes or angle brackets: "${val.slice(0, 60)}"`, "Check display name quotes and <addr> brackets.");
      }
    }
  }

  // PGP / S-MIME mismatch advisories
  if (ctx.uidWarning) push("warning", "PGP_UID_MISMATCH", ctx.uidWarning, "Expert freedom policy permits sending with any key.");
  if (ctx.sanWarning) push("warning", "SMIME_SAN_MISMATCH", ctx.sanWarning, "Expert freedom policy permits sending with any cert.");

  if (expertMode && errors.length > 0) {
    for (const e of errors) {
      warnings.push({ ...e, severity: "warning", overridden: true, message: `[Expert override] ${e.message}` });
    }
    return {
      ok: true,
      canSend: true,
      expertMode: true,
      errors: [],
      warnings,
      infos,
      stats: { byteLength: rawStr.length, maxLineLen, over998, headerCount: rawHdrLines.length },
    };
  }

  return {
    ok: errors.length === 0,
    canSend: errors.length === 0,
    expertMode: false,
    errors,
    warnings,
    infos,
    stats: { byteLength: rawStr.length, maxLineLen, over998, headerCount: rawHdrLines.length },
  };
}
