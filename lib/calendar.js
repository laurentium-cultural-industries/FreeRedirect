// RFC 5545 iCalendar (VCALENDAR / VEVENT) invite, cancel, and reply generator + parser.
// Pure ES module.

function pad(n) { return String(n).padStart(2, "0"); }

export function formatIcsUtc(date) {
  const d = date instanceof Date ? date : new Date(date);
  if (Number.isNaN(d.getTime())) throw new Error(`Invalid iCalendar date: ${date}`);
  return `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}T${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
}

function escapeIcsText(s) {
  return String(s || "")
    .replace(/\\/g, "\\\\")
    .replace(/;/g, "\\;")
    .replace(/,/g, "\\,")
    .replace(/\r?\n/g, "\\n");
}

function foldIcsLine(line) {
  // RFC 5545 §3.1: fold lines at 75 octets using CRLF + single SP
  const enc = new TextEncoder();
  if (enc.encode(line).length <= 75) return line;
  const out = [];
  let cur = "";
  for (const ch of line) {
    const next = cur + ch;
    if (enc.encode(next).length > (out.length ? 74 : 75)) {
      out.push(out.length ? " " + cur : cur);
      cur = ch;
    } else {
      cur = next;
    }
  }
  if (cur) out.push(out.length ? " " + cur : cur);
  return out.join("\r\n");
}

function parseMailbox(s) {
  const str = String(s || "").trim();
  const m = str.match(/^(.*?)\s*<([^<>]+)>\s*$/);
  if (m) return { name: m[1].trim().replace(/^"(.*)"$/, "$1"), email: m[2].trim() };
  return { name: "", email: str };
}

export function buildIcsInvite({
  method = "REQUEST",
  uid = `${crypto.randomUUID()}@freeredirect.local`,
  sequence = 0,
  summary = "Meeting",
  description = "",
  location = "",
  start,
  end,
  organizer,
  attendees = [],
  status = "",
} = {}) {
  const m = String(method || "REQUEST").toUpperCase();
  const dtStart = formatIcsUtc(start || Date.now() + 3600000);
  const dtEnd = formatIcsUtc(end || (new Date(start || Date.now() + 3600000).getTime() + 3600000));
  const dtStamp = formatIcsUtc(new Date());
  const effStatus = status || (m === "CANCEL" ? "CANCELLED" : "CONFIRMED");

  const lines = [
    "BEGIN:VCALENDAR",
    "PRODID:-//FreeRedirect//Open Craft 5.0//EN",
    "VERSION:2.0",
    "CALSCALE:GREGORIAN",
    `METHOD:${m}`,
    "BEGIN:VEVENT",
    `UID:${uid}`,
    `SEQUENCE:${Number(sequence) || 0}`,
    `DTSTAMP:${dtStamp}`,
    `DTSTART:${dtStart}`,
    `DTEND:${dtEnd}`,
    `SUMMARY:${escapeIcsText(summary)}`,
    `STATUS:${effStatus}`,
  ];
  if (description) lines.push(`DESCRIPTION:${escapeIcsText(description)}`);
  if (location) lines.push(`LOCATION:${escapeIcsText(location)}`);
  if (organizer) {
    const org = parseMailbox(organizer);
    lines.push(org.name ? `ORGANIZER;CN=${escapeIcsText(org.name)}:mailto:${org.email}` : `ORGANIZER:mailto:${org.email}`);
  }
  for (const att of attendees) {
    const a = parseMailbox(att);
    if (!a.email) continue;
    lines.push(
      a.name
        ? `ATTENDEE;CN=${escapeIcsText(a.name)};RSVP=TRUE:mailto:${a.email}`
        : `ATTENDEE;RSVP=TRUE:mailto:${a.email}`
    );
  }
  lines.push("END:VEVENT", "END:VCALENDAR");
  return lines.map(foldIcsLine).join("\r\n") + "\r\n";
}

export function parseIcsSummary(icsText) {
  const unfolded = String(icsText || "").replace(/\r?\n[ \t]/g, "");
  const get = (k) => unfolded.match(new RegExp(`^${k}(?:;[^:]*)?:(.+)$`, "mi"))?.[1]?.trim() || "";
  const attendees = [...unfolded.matchAll(/^ATTENDEE(?:;[^:]*)?:(?:mailto:)?([^\r\n]+)/gmi)].map(m => m[1].trim());
  return {
    method: get("METHOD"),
    uid: get("UID"),
    summary: get("SUMMARY").replace(/\\n/g, "\n").replace(/\\([,;\\])/g, "$1"),
    location: get("LOCATION").replace(/\\([,;\\])/g, "$1"),
    start: get("DTSTART"),
    end: get("DTEND"),
    status: get("STATUS"),
    organizer: get("ORGANIZER").replace(/^mailto:/i, ""),
    attendees,
  };
}
