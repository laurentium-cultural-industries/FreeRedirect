// Unified error decoder for Thunderbird nsresult, Necko, NSS/TLS,
// raw SMTP 4xx/5xx enhanced status codes, JMAP method errors, and HTTP API errors.

const STATUS_MAP = new Map([
  [0x00000000, ["OK", "Accepted by server"]],
  [0x80004004, ["NS_ERROR_ABORT", "Send aborted or connection terminated by server"]],
  [0x80004005, ["NS_ERROR_FAILURE", "General send failure"]],
  // Mailnews compose / SMTP error codes (comm/mailnews/compose/src/nsComposeStrings.h)
  [0x805530e5, ["NS_ERROR_SENDING_MESSAGE", "SMTP server rejected message content or headers after DATA"]],
  [0x805530ec, ["NS_ERROR_SMTP_SERVER_ERROR", "SMTP server error (4xx temporary failure, rate limit, or policy rejection)"]],
  [0x805530ef, ["NS_ERROR_BUT_DONT_SHOW_ALERT", "Send failed or aborted before completion"]],
  [0x805530f0, ["NS_ERROR_QUEUED_DELIVERY_FAILED", "Queued message delivery failed"]],
  [0x80553118, ["NS_ERROR_SMTP_GREETING", "Invalid or rejected SMTP server greeting"]],
  [0x80553119, ["NS_ERROR_SENDING_USERNAME", "SMTP authentication username rejected"]],
  [0x8055311a, ["NS_ERROR_SENDING_PASSWORD", "SMTP authentication password rejected"]],
  [0x8055311b, ["NS_ERROR_SMTP_AUTH_FAILURE", "SMTP authentication failed (check credentials or auth method)"]],
  [0x8055311c, ["NS_ERROR_SMTP_AUTH_MECH_NOT_SUPPORTED", "Selected SMTP authentication mechanism is not supported by server"]],
  [0x8055311d, ["NS_ERROR_SENDING_DATA_COMMAND", "SMTP DATA command rejected"]],
  [0x8055311e, ["NS_ERROR_SENDING_FROM_COMMAND", "SMTP MAIL FROM sender address rejected (check envelope MAIL FROM or relay permissions)"]],
  [0x8055311f, ["NS_ERROR_SENDING_RCPT_COMMAND", "SMTP RCPT TO recipient rejected (550/553 unknown user or relay denied)"]],
  [0x80553120, ["NS_ERROR_SMTP_SEND_FAILED_UNKNOWN_SERVER", "Unknown SMTP server hostname"]],
  [0x80553121, ["NS_ERROR_SMTP_SEND_FAILED_REFUSED", "SMTP connection refused (check host, port, or firewall)"]],
  [0x80553122, ["NS_ERROR_SMTP_SEND_FAILED_INTERRUPTED", "SMTP connection interrupted mid-transfer"]],
  [0x80553123, ["NS_ERROR_SMTP_SEND_FAILED_TIMEOUT", "SMTP connection timed out (port may be blocked or unreachable)"]],
  [0x80553124, ["NS_ERROR_SMTP_SEND_FAILED_UNKNOWN_REASON", "SMTP send failed for an unspecified reason"]],
  [0x80553125, ["NS_ERROR_SMTP_TEMP_SIZE_EXCEEDED", "Message exceeds temporary server size limit"]],
  [0x80553126, ["NS_ERROR_SMTP_PERM_SIZE_EXCEEDED_1", "Message exceeds server maximum size limit"]],
  [0x80553127, ["NS_ERROR_SMTP_PERM_SIZE_EXCEEDED_2", "Message exceeds server maximum size limit"]],
  [0x80553128, ["NS_ERROR_STARTTLS_FAILED_EHLO_STARTTLS", "STARTTLS negotiation failed (try SSL/TLS on port 465 or verify certificate)"]],
  [0x80553129, ["NS_ERROR_SMTP_PASSWORD_UNDEFINED", "No SMTP password available for authentication"]],
  // Necko network errors
  [0x804b000d, ["NS_ERROR_CONNECTION_REFUSED", "TCP connection refused by host"]],
  [0x804b000e, ["NS_ERROR_NET_TIMEOUT", "Network connection timed out"]],
  [0x804b0014, ["NS_ERROR_NET_RESET", "Connection reset by peer"]],
  [0x804b001e, ["NS_ERROR_UNKNOWN_HOST", "DNS lookup failed for hostname"]],
  [0x804b0047, ["NS_ERROR_NET_INTERRUPT", "Network transfer interrupted"]],
]);

const SMTP_CODE_MAP = new Map([
  [421, ["SMTP_421", "Service not available / too many connections or rate limited (temporary; retry with backoff)"]],
  [450, ["SMTP_450", "Mailbox temporarily unavailable (greylisted or busy; retry later)"]],
  [451, ["SMTP_451", "Local processing error on server (temporary; retry later)"]],
  [452, ["SMTP_452", "Insufficient system storage or recipient limit reached (temporary)"]],
  [500, ["SMTP_500", "Syntax error, command unrecognized"]],
  [501, ["SMTP_501", "Syntax error in parameters or arguments"]],
  [502, ["SMTP_502", "Command not implemented"]],
  [503, ["SMTP_503", "Bad sequence of commands"]],
  [504, ["SMTP_504", "Command parameter not implemented"]],
  [521, ["SMTP_521", "Host does not accept mail (Null MX / RFC 7505)"]],
  [530, ["SMTP_530", "Authentication or STARTTLS required"]],
  [534, ["SMTP_534", "Authentication mechanism too weak (use TLS or app password)"]],
  [535, ["SMTP_535", "Authentication credentials invalid"]],
  [550, ["SMTP_550", "Mailbox unavailable or policy rejection"]],
  [551, ["SMTP_551", "User not local"]],
  [552, ["SMTP_552", "Message exceeds fixed maximum size or storage allocation"]],
  [553, ["SMTP_553", "Mailbox name not allowed / relay denied"]],
  [554, ["SMTP_554", "Transaction failed (policy, spam filter, or content rejection)"]],
  [556, ["SMTP_556", "Recipient domain does not accept mail (Null MX)"]],
]);

const ENHANCED_CODE_MAP = new Map([
  ["5.1.1", "Bad destination mailbox address (user unknown)"],
  ["5.1.2", "Bad destination system address (domain not found)"],
  ["5.1.8", "Bad sender's system address (MAIL FROM domain rejected)"],
  ["5.2.1", "Mailbox disabled, not accepting messages"],
  ["5.2.2", "Mailbox full"],
  ["5.3.4", "Message too big for system"],
  ["5.4.1", "Recipient address rejected: Access denied"],
  ["5.7.1", "Delivery not authorized, message refused (SPF/DKIM/DMARC/relay policy)"],
  ["5.7.26", "Unauthenticated email rejected (missing SPF/DKIM alignment)"],
  ["5.7.27", "SPF check failed on sending IP / MAIL FROM domain"],
  ["5.7.30", "REQUIRETLS cannot be honored along next hop (RFC 8689)"],
  ["5.7.515", "Microsoft 365 rejected unauthenticated/non-compliant bulk sender (check SPF, aligned DKIM, and DMARC)"],
  ["4.2.1", "Recipient mailbox temporarily unavailable"],
  ["4.4.2", "Connection dropped during transmission"],
  ["4.7.0", "Temporary authentication or rate-limit failure"],
  ["4.7.28", "Temporary rate limit exceeded (Gmail/bulk sender throttling)"],
]);

const JMAP_ERROR_MAP = new Map([
  ["forbiddenMailFrom", "JMAP rejected MAIL FROM address (not authorized for this identity/account)"],
  ["forbiddenFrom", "JMAP rejected RFC 5322 From header (not authorized)"],
  ["forbiddenToSend", "JMAP account lacks submission permission"],
  ["forbiddenToSendFrom", "JMAP sender address is not permitted"],
  ["tooManyRecipients", "JMAP submission exceeded maxRecipients limit"],
  ["invalidEmail", "JMAP rejected message format or email address"],
  ["blobNotFound", "JMAP uploaded message blob expired or not found"],
  ["notFound", "JMAP target resource or mailbox not found"],
  ["serverFail", "JMAP server internal failure (temporary)"],
  ["cannotCalculateChanges", "JMAP state token expired"],
  ["overQuota", "JMAP storage quota exceeded"],
  ["rateLimit", "JMAP rate limit hit (temporary; retry with backoff)"],
]);

const HTTP_STATUS_MAP = new Map([
  [400, "Bad request (check API payload or headers)"],
  [401, "Unauthorized (check API key, bearer token, or AWS SigV4 credentials)"],
  [403, "Forbidden (check sender domain verification or API key scope)"],
  [404, "Endpoint not found (check API base URL or path)"],
  [408, "Request timeout (temporary)"],
  [413, "Payload too large for HTTPS API limit"],
  [422, "Unprocessable message (check recipients, From, or MIME structure)"],
  [429, "Rate limit exceeded (temporary; retry with backoff)"],
  [500, "Remote server error (temporary)"],
  [502, "Bad gateway (temporary)"],
  [503, "Service unavailable (temporary)"],
  [504, "Gateway timeout (temporary)"],
]);

export function decodeSmtpResponse(code, message = "") {
  const smtpCode = Number(code) || 0;
  const clean = String(message || "").replace(/\s+/g, " ").trim();
  const enhMatch = clean.match(/\b([245]\.\d{1,3}\.\d{1,3})\b/);
  const enhanced = enhMatch ? enhMatch[1] : "";
  const base = SMTP_CODE_MAP.get(smtpCode);
  let label = base ? base[0] : `SMTP_${smtpCode || "ERR"}`;
  let summary = base ? base[1] : `SMTP server returned ${smtpCode}`;
  if (enhanced && ENHANCED_CODE_MAP.has(enhanced)) {
    summary = ENHANCED_CODE_MAP.get(enhanced);
    label = `${label}_${enhanced.replaceAll(".", "_")}`;
  } else if (smtpCode >= 400 && smtpCode < 500 && !base) {
    summary = `SMTP temporary failure (${smtpCode})`;
  } else if (smtpCode >= 500 && !base) {
    summary = `SMTP permanent failure (${smtpCode})`;
  }
  const detail = clean ? `${summary} — ${clean}` : summary;
  return {
    smtpCode,
    enhanced,
    code: label,
    summary,
    serverMsg: clean,
    detail,
    transient: smtpCode >= 400 && smtpCode < 500,
  };
}

export function decodeHttpStatus(httpStatus, bodyText = "", jmapErrorType = "") {
  const status = Number(httpStatus) || 0;
  const clean = String(bodyText || "").replace(/\s+/g, " ").trim().slice(0, 400);
  if (jmapErrorType && JMAP_ERROR_MAP.has(jmapErrorType)) {
    const summary = JMAP_ERROR_MAP.get(jmapErrorType);
    return {
      httpStatus: status,
      jmapErrorType,
      code: `JMAP_${jmapErrorType}`,
      summary,
      detail: clean ? `${summary} — ${clean}` : summary,
      transient: jmapErrorType === "serverFail" || jmapErrorType === "rateLimit",
    };
  }
  const summary = HTTP_STATUS_MAP.get(status) || `HTTP request failed (${status})`;
  return {
    httpStatus: status,
    code: `HTTP_${status}`,
    summary,
    detail: clean ? `${summary} — ${clean}` : summary,
    transient: status === 408 || status === 429 || (status >= 500 && status <= 504),
  };
}

export function decodeSendStatus(status, serverMsg = "") {
  if (typeof status === "object" && status !== null) {
    if (status.jmapErrorType || status.httpStatus) {
      return decodeHttpStatus(status.httpStatus || 0, status.serverMsg || status.error || "", status.jmapErrorType || "");
    }
    if (status.smtpCode) {
      return decodeSmtpResponse(status.smtpCode, status.serverMsg || "");
    }
    serverMsg = serverMsg || status.serverMsg || "";
    status = status.status;
  }

  const num = Number(status) >>> 0;
  const hex = "0x" + num.toString(16).padStart(8, "0");
  let code = "UNKNOWN";
  let summary = `Send failed (${hex})`;

  if (STATUS_MAP.has(num)) {
    [code, summary] = STATUS_MAP.get(num);
  } else if ((num & 0xffff0000) === 0x805a0000) {
    code = "NSS_TLS_ERROR";
    summary = `TLS/SSL certificate or handshake error (${hex})`;
  } else if ((num & 0xffff0000) === 0x804b0000) {
    code = "NECKO_NET_ERROR";
    summary = `Network error (${hex})`;
  }

  const cleanServer = String(serverMsg || "").replace(/\s+/g, " ").trim();
  const smtpMatch = cleanServer.match(/\b([45]\d\d)\b/);
  let transient = num === 0x805530ec || num === 0x80553122 || num === 0x80553123 || num === 0x804b000e || num === 0x804b0014 || num === 0x804b0047;
  if (smtpMatch) {
    const s = decodeSmtpResponse(Number(smtpMatch[1]), cleanServer);
    if (s.enhanced || num === 0x805530ec || num === 0x805530e5) {
      return { num, hex, ...s };
    }
    transient = s.transient;
  }

  const detail = cleanServer ? `${summary} — ${cleanServer}` : summary;
  return { num, hex, code, summary, serverMsg: cleanServer, detail, transient };
}

export function isTransientSmtpError(res) {
  if (!res) return false;
  if (res.smtpCode >= 400 && res.smtpCode < 500) return true;
  if (res.httpStatus === 408 || res.httpStatus === 429 || (res.httpStatus >= 500 && res.httpStatus <= 504)) return true;
  if (res.jmapErrorType === "serverFail" || res.jmapErrorType === "rateLimit") return true;
  const decoded = decodeSendStatus(res.status ?? res.num ?? 0x80004005, res.serverMsg || res.error || "");
  return !!decoded.transient;
}
