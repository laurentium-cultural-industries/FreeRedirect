// Canary, invisible watermark, Unicode Tag/Bidi/homoglyph spoofing, and tracking-link scrubber.
// Pure ES module (zero XPCOM / DOM imports; zero network calls).

import { mapTextLeaves } from "./mime_tools.js";

const ZERO_WIDTH_RE = /[\u200B\u200C\u200D\u2060\uFEFF]/g;
const SOFT_HYPHEN_RE = /\u00AD/g;
const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}]/gu;
const BIDI_OVERRIDE_RE = /[\u202A-\u202E\u2066-\u2069]/g;
const HTML_COMMENT_RE = /<!--[\s\S]*?-->/g;
const HIDDEN_SPAN_RE = /<(?:span|div|p|font)\b[^>]*style\s*=\s*["'][^"']*(?:font-size\s*:\s*0(?:px|pt|em|%)?|display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:[^.\d]|$)|color\s*:\s*transparent|max-height\s*:\s*0|mso-hide\s*:\s*all)[^"']*["'][^>]*>[\s\S]*?<\/(?:span|div|p|font)>/gi;
const CSS_BEACON_RE = /(?:@import\s+url\([^)]*https?:\/\/[^)]+\)\s*;?|url\(\s*["']?https?:\/\/[^"')]+["']?\s*\))/gi;

const TRACKING_PARAMS = new Set([
  "fbclid", "gclid", "dclid", "msclkid", "yclid", "mc_cid", "mc_eid",
  "igsh", "igshid", "_hsenc", "_hsmi", "mkt_tok", "vero_id", "vero_conv",
  "oly_enc_id", "oly_anon_id", "s_cid", "wickedid", "twclid", "ttclid", "si",
  "gbraid", "wbraid", "srsltid", "sc_cid", "sc_lid", "sc_uid", "rb_clickid",
  "s_kwcid", "ef_id", "epik", "spm", "ref_src", "ref_url", "ck_subscriber_id",
]);

function decodeProofpointV3(urlStr) {
  const m = urlStr.match(/__([^;]+)__/);
  if (!m) return null;
  try {
    let s = m[1].replace(/-/g, "%");
    // Proofpoint v3 uses modified base64 suffix for substituted chars — decode URL-encoded form
    s = decodeURIComponent(s);
    if (/^https?:\/\//i.test(s)) return s;
  } catch {}
  return null;
}

/**
 * Deterministic offline unwrapping of Outlook SafeLinks, Proofpoint URL Defense,
 * Mimecast, Yahoo, Google /url?q=, Facebook l.php, and generic ?url=/?redirect= wrappers.
 */
export function unwrapTrackingUrl(urlStr, stripUtm = true) {
  let cur = String(urlStr || "");
  let unwrapped = false;
  let utmStripped = false;

  for (let depth = 0; depth < 3; depth++) {
    let next = null;
    let u;
    try { u = new URL(cur); } catch { break; }
    const host = u.hostname.toLowerCase();

    if (host.endsWith("safelinks.protection.outlook.com")) {
      const target = u.searchParams.get("url") || u.searchParams.get("u");
      if (target) {
        if (/^https?:\/\//i.test(target)) next = target;
        else {
          try { const dec = atob(target); if (/^https?:\/\//i.test(dec)) next = dec; } catch {}
        }
      }
    } else if (host.startsWith("urldefense.proofpoint.com") || host.startsWith("urldefense.com")) {
      const v3 = decodeProofpointV3(cur);
      if (v3) next = v3;
      else {
        const uParam = u.searchParams.get("u");
        if (uParam) {
          const decoded = uParam.replace(/-/g, "%").replace(/_/g, "/");
          try { const dec = decodeURIComponent(decoded); if (/^https?:\/\//i.test(dec)) next = dec; } catch {}
        }
      }
    } else if (host.endsWith("protect-us.mimecast.com") || host.endsWith("protect-eu.mimecast.com")) {
      const t = u.searchParams.get("domain") || u.searchParams.get("url");
      if (t && /^https?:\/\//i.test(t)) next = t;
    } else if (host.includes("r.search.yahoo.com") || host.includes("search.yahoo.com")) {
      const ru = cur.match(/\/RU=([^/]+)\//i);
      if (ru) {
        try { const dec = decodeURIComponent(ru[1]); if (/^https?:\/\//i.test(dec)) next = dec; } catch {}
      }
    } else if ((host.endsWith("google.com") || host.includes(".google.")) && u.pathname === "/url") {
      const q = u.searchParams.get("q") || u.searchParams.get("url");
      if (q && /^https?:\/\//i.test(q)) next = q;
    } else if (host === "l.facebook.com" || host === "lm.facebook.com") {
      const fb = u.searchParams.get("u");
      if (fb && /^https?:\/\//i.test(fb)) next = fb;
    } else {
      for (const p of ["url", "redirect", "redirect_url", "goto", "dest", "target"]) {
        const cand = u.searchParams.get(p);
        if (cand && /^https?:\/\//i.test(cand) && u.pathname.toLowerCase().match(/redirect|click|track|link|out|go|jump/)) {
          next = cand;
          break;
        }
      }
    }

    if (next && next !== cur) {
      cur = next;
      unwrapped = true;
    } else {
      break;
    }
  }

  if (stripUtm) {
    try {
      const u = new URL(cur);
      for (const key of [...u.searchParams.keys()]) {
        const k = key.toLowerCase();
        if (k.startsWith("utm_") || TRACKING_PARAMS.has(k)) {
          u.searchParams.delete(key);
          utmStripped = true;
        }
      }
      if (utmStripped) cur = u.toString();
    } catch {}
  }

  return { url: cur, unwrapped, utmStripped };
}

function detectMixedScript(text) {
  const hits = [];
  const tokens = String(text || "").match(/[\p{L}\p{N}.-]{3,}/gu) || [];
  for (const tok of tokens.slice(0, 500)) {
    const hasLatin = /[A-Za-z]/.test(tok);
    const hasCyrillic = /[\u0400-\u04FF]/.test(tok);
    const hasGreek = /[\u0370-\u03FF]/.test(tok);
    if ((hasLatin && hasCyrillic) || (hasLatin && hasGreek)) {
      hits.push(tok);
    }
  }
  return [...new Set(hits)];
}

/**
 * Scan raw RFC 5322 message text for zero-width watermarks, hidden Unicode Tag instructions,
 * Bidi overrides, Punycode/mixed-script homoglyphs, HTML tracking comments, hidden canary spans,
 * and external CSS beacons.
 */
export function scanCanariesAndSpoofing(rawText) {
  const s = String(rawText || "");
  const punycode = [...new Set(s.match(/\bxn--[a-z0-9-]+/gi) || [])];
  const zeroWidthCount = (s.match(ZERO_WIDTH_RE) || []).length;
  const softHyphenCount = (s.match(SOFT_HYPHEN_RE) || []).length;
  const unicodeTagCount = (s.match(UNICODE_TAG_RE) || []).length;
  const bidiOverrideCount = (s.match(BIDI_OVERRIDE_RE) || []).length;
  const htmlComments = (s.match(HTML_COMMENT_RE) || []).filter(c => !/^<!--\[if\b/i.test(c));
  const hiddenSpans = s.match(HIDDEN_SPAN_RE) || [];
  const cssBeacons = s.match(CSS_BEACON_RE) || [];
  const mixedScripts = detectMixedScript(s);

  return {
    zeroWidthCount,
    softHyphenCount,
    unicodeTagCount,
    bidiOverrideCount,
    htmlCommentCount: htmlComments.length,
    hiddenSpanCount: hiddenSpans.length,
    cssBeaconCount: cssBeacons.length,
    punycode,
    mixedScripts,
    totalFindings: zeroWidthCount + softHyphenCount + unicodeTagCount + bidiOverrideCount + htmlComments.length + hiddenSpans.length + cssBeacons.length + punycode.length + mixedScripts.length,
  };
}

/**
 * Scrub tracking links, UTM params, zero-width watermarks, Unicode tags, Bidi overrides,
 * HTML tracking comments, hidden canary spans, and external CSS beacons across text/HTML leaves.
 */
export function scrubCanaries(rawText, opts = {}) {
  const stats = {
    linksUnwrapped: 0,
    utmStripped: 0,
    zeroWidthRemoved: 0,
    softHyphensRemoved: 0,
    unicodeTagsRemoved: 0,
    bidiRemoved: 0,
    commentsRemoved: 0,
    hiddenSpansRemoved: 0,
    cssBeaconsRemoved: 0,
  };

  const out = mapTextLeaves(rawText, (text, ct) => {
    let next = text;
    if (opts.unwrapLinks || opts.stripUtm) {
      next = next.replace(/https?:\/\/[^\s"'<>()]+/gi, (m) => {
        const trailing = m.match(/[.,;:!?]+$/)?.[0] || "";
        const core = trailing ? m.slice(0, -trailing.length) : m;
        const r = unwrapTrackingUrl(core, !!opts.stripUtm);
        if (r.unwrapped) stats.linksUnwrapped++;
        if (r.utmStripped) stats.utmStripped++;
        return r.url + trailing;
      });
    }
    if (opts.stripZeroWidth) {
      const m = next.match(ZERO_WIDTH_RE);
      if (m) { stats.zeroWidthRemoved += m.length; next = next.replace(ZERO_WIDTH_RE, ""); }
    }
    if (opts.stripSoftHyphens) {
      const m = next.match(SOFT_HYPHEN_RE);
      if (m) { stats.softHyphensRemoved += m.length; next = next.replace(SOFT_HYPHEN_RE, ""); }
    }
    if (opts.stripUnicodeTags) {
      const m = next.match(UNICODE_TAG_RE);
      if (m) { stats.unicodeTagsRemoved += m.length; next = next.replace(UNICODE_TAG_RE, ""); }
    }
    if (opts.stripBidi) {
      const m = next.match(BIDI_OVERRIDE_RE);
      if (m) { stats.bidiRemoved += m.length; next = next.replace(BIDI_OVERRIDE_RE, ""); }
    }
    if (ct === "text/html") {
      if (opts.stripHtmlComments) {
        next = next.replace(HTML_COMMENT_RE, (c) => {
          if (/^<!--\[if\b/i.test(c)) return c;
          stats.commentsRemoved++;
          return "";
        });
      }
      if (opts.stripHiddenSpans) {
        const m = next.match(HIDDEN_SPAN_RE);
        if (m) { stats.hiddenSpansRemoved += m.length; next = next.replace(HIDDEN_SPAN_RE, ""); }
      }
      if (opts.stripCssBeacons) {
        next = next.replace(/<style\b[^>]*>([\s\S]*?)<\/style>/gi, (full, css) => {
          const m = css.match(CSS_BEACON_RE);
          if (!m) return full;
          stats.cssBeaconsRemoved += m.length;
          return full.replace(css, css.replace(CSS_BEACON_RE, "/* beacon removed */"));
        });
      }
    }
    return next;
  });

  return { rawText: out, stats };
}
