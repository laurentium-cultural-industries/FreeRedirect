// Single source of truth for header stripping regexes.
// Imported by both lib/mime_tools.js (WebExtension / Node) and
// smr_implementation.js (via ChromeUtils.importESModule("resource://freeredirect/lib/strip_rules.js")).

export const STRIP_TB_INTERNAL_RE = /^(?:fcc|x-mozilla-status(?:2)?|x-mozilla-draft-info|x-mozilla-newshost|x-mozilla-keys|x-identity-key|x-account-key|x-uidl):/i;
export const STRIP_MBOX_RE = /^(?:content-length|lines|status|x-vm-\S+):|^>*From /i;
export const STRIP_BCC_RE = /^bcc:/i;
export const STRIP_RESENT_BCC_RE = /^resent-bcc:/i;
export const STRIP_TRANSPORT_RE = /^(?:return-path|delivered-to|x-original-to|dkim-signature):/i;
export const STRIP_TRACE_RE = /^(?:received|authentication-results|arc-authentication-results|arc-message-signature|arc-seal|received-spf|dkim2-signature|message-instance):/i;
export const STRIP_CLIENT_RE = /^(?:user-agent|x-mailer|x-originating-ip|x-mimeole|x-enigmail-version|x-php-originating-script|x-google-original-from|x-mail-agent|x-sender):/i;

// Defaults preserve 3.5.x behavior while exposing every single rule as a user toggle.
export const DEFAULT_SCRUB_OPTS = Object.freeze({
  stripTbInternal: true,
  stripMbox: true,
  stripBcc: true,
  emitResentBcc: false,
  keepTransport: false,
  stripReceived: false, // trace headers (Received, Authentication-Results, Received-SPF, ARC-*, DKIM2-*)
  stripClient: false,
  stripPixels: false,
  stripUtm: false,
  unwrapLinks: false,
  stripCanaries: false,
  stripExif: false,
  keepExifOrientation: false,
  regenMessageId: false,
  messageIdDomain: "",
});

/**
 * Determine whether a physical (or unfolded) header line should be stripped under `opts`.
 * Missing booleans fall back to DEFAULT_SCRUB_OPTS so callers can pass partial overrides.
 */
export function shouldStripHeaderLine(line, opts = {}) {
  if (!line) return false;
  const eff = { ...DEFAULT_SCRUB_OPTS, ...opts };
  if (eff.stripTbInternal && STRIP_TB_INTERNAL_RE.test(line)) return true;
  if (eff.stripMbox && STRIP_MBOX_RE.test(line)) return true;
  if (eff.stripBcc && STRIP_BCC_RE.test(line)) return true;
  if (!eff.emitResentBcc && STRIP_RESENT_BCC_RE.test(line)) return true;
  if (!eff.keepTransport && STRIP_TRANSPORT_RE.test(line)) return true;
  if (eff.stripReceived && STRIP_TRACE_RE.test(line)) return true;
  if (eff.stripClient && STRIP_CLIENT_RE.test(line)) return true;
  if (eff.regenMessageId && /^message-id:/i.test(line)) return true;
  return false;
}

/**
 * Utility: extract lowercased header name from a physical header line, or "" if none.
 */
export function headerLineName(line) {
  if (!line) return "";
  const colon = line.indexOf(":");
  if (colon <= 0) return "";
  return line.slice(0, colon).trim().toLowerCase();
}
