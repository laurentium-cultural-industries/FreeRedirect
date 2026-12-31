// Bcc-SMTP self-check Authentication-Results deliverability report parser & summarizer.
// Note: IMAP folder copies bypass inbound SMTP edges and produce no Authentication-Results —
// verdicts MUST come from a real SMTP round-trip.
// Pure ES module.

import { parseAuthenticationResults } from "./forensics.js";

export function extractDeliverabilityVerdicts(rawMessage) {
  const arList = parseAuthenticationResults(rawMessage);
  if (!arList.length) {
    return {
      found: false,
      authservId: "",
      spf: "none",
      dkim: "none",
      dmarc: "none",
      arc: "none",
      detail: "No Authentication-Results header found (ensure message traveled over real inbound SMTP, not IMAP APPEND).",
    };
  }
  // Receiving provider's topmost Authentication-Results header is authoritative for that hop
  const top = arList[0];
  return {
    found: true,
    authservId: top.authservId,
    spf: top.results.spf || "none",
    dkim: top.results.dkim || "none",
    dmarc: top.results.dmarc || "none",
    arc: top.results.arc || "none",
    raw: top.raw,
    allHeaders: arList,
    detail: `spf=${top.results.spf || "none"} · dkim=${top.results.dkim || "none"} · dmarc=${top.results.dmarc || "none"}${top.results.arc ? " · arc=" + top.results.arc : ""} (${top.authservId})`,
  };
}

export function summarizeBatchDeliverability(verdicts = []) {
  const summary = { total: verdicts.length, found: 0, spfPass: 0, dkimPass: 0, dmarcPass: 0 };
  for (const v of verdicts) {
    if (!v?.found) continue;
    summary.found++;
    if (v.spf === "pass") summary.spfPass++;
    if (v.dkim === "pass") summary.dkimPass++;
    if (v.dmarc === "pass") summary.dmarcPass++;
  }
  return summary;
}
