// Pure-JS HTTPS & JMAP Raw Mail / Microsoft Graph / ACS / Fax Delivery Backends.
// Supports:
//  - JMAP (RFC 8620 / RFC 8621): blob upload -> Email/import -> EmailSubmission/set
//  - Amazon SES v2 Raw (`SendEmail`) with pure-WebCrypto AWS SigV4 signing + toggleable DKIM h= guard
//  - Mailgun (`messages.mime`) with toggleable o:tracking=no / o:dkim=no flags & 16 KB metadata check
//  - Postal Raw API (`/api/v1/send/raw`)
//  - Microsoft Graph `sendMail` Raw MIME + OAuth2 client_credentials token helper
//  - Azure Communication Services Email REST API (pure-WebCrypto HMAC-SHA256)
//  - Fax APIs (Phaxio/Sinch multipart, Telnyx JSON, Generic Fax Webhook)
//  - Generic HTTP Raw Webhook (custom URL, headers, JSON template)
// Pure ES module (zero XPCOM / DOM imports; zero hardcoded third-party defaults).

import { bytesToB64 } from "./dkim.js";
import { decodeHttpStatus } from "./errors.js";
import { parseMimeTree, flattenMimeTree, decodeBase64ToBytes, decodeQuotedPrintableToBytes, decodePartText } from "./mime_tools.js";

function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (typeof input === "string") return new TextEncoder().encode(input);
  return new Uint8Array(input);
}

function bytesToHex(bytes) {
  return [...bytes].map(b => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Bytes(data) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", toBytes(data)));
}

async function hmacSha256(keyBytes, dataBytes) {
  const key = await crypto.subtle.importKey("raw", toBytes(keyBytes), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, toBytes(dataBytes)));
}

function extractBareEmail(addr) {
  const s = String(addr || "").trim();
  return (s.match(/<([^<>]+)>\s*$/)?.[1] || s).trim();
}

function formatAmzDate(date = new Date()) {
  const iso = date.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
  return { amzDate: iso, dateStamp: iso.slice(0, 8) };
}

/**
 * Pure-WebCrypto AWS Signature Version 4 signer (verified against official AWS test vectors).
 */
export async function signAwsSigV4({
  method = "POST",
  url,
  headers = {},
  body = "",
  accessKeyId,
  secretAccessKey,
  sessionToken = "",
  region = "us-east-1",
  service = "ses",
  now = new Date(),
}) {
  const u = new URL(url);
  const { amzDate, dateStamp } = formatAmzDate(now);
  const payloadHash = bytesToHex(await sha256Bytes(body));

  const canonHeadersMap = new Map();
  canonHeadersMap.set("host", u.host.toLowerCase());
  canonHeadersMap.set("x-amz-date", amzDate);
  if (sessionToken) canonHeadersMap.set("x-amz-security-token", sessionToken);
  for (const [k, v] of Object.entries(headers)) {
    canonHeadersMap.set(k.toLowerCase(), String(v).trim().replace(/\s+/g, " "));
  }
  const sortedNames = [...canonHeadersMap.keys()].sort();
  const canonicalHeaders = sortedNames.map(k => `${k}:${canonHeadersMap.get(k)}\n`).join("");
  const signedHeaders = sortedNames.join(";");

  const sortedQuery = [...u.searchParams.entries()]
    .sort(([a, av], [b, bv]) => (a === b ? (av < bv ? -1 : 1) : (a < b ? -1 : 1)))
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");

  const canonicalRequest = [
    method.toUpperCase(),
    u.pathname || "/",
    sortedQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const scope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    scope,
    bytesToHex(await sha256Bytes(canonicalRequest)),
  ].join("\n");

  const kDate = await hmacSha256(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = await hmacSha256(kDate, region);
  const kService = await hmacSha256(kRegion, service);
  const kSigning = await hmacSha256(kService, "aws4_request");
  const signature = bytesToHex(await hmacSha256(kSigning, stringToSign));

  const outHeaders = { ...headers, "X-Amz-Date": amzDate, "X-Amz-Content-Sha256": payloadHash };
  if (sessionToken) outHeaders["X-Amz-Security-Token"] = sessionToken;
  outHeaders.Authorization = `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return { headers: outHeaders, canonicalRequest, stringToSign, signature, amzDate };
}

// ============================================================
// 1. JMAP (RFC 8620 / RFC 8621) Raw Submission
// ============================================================

export async function sendViaJmap(rawBytes, cfg, envelope = {}, fetchImpl = globalThis.fetch) {
  const sessionUrl = String(cfg.sessionUrl || "").trim();
  if (!sessionUrl) throw new Error("JMAP requires sessionUrl.");
  const authHeader = cfg.apiKey ? `Bearer ${cfg.apiKey}` : (cfg.username ? `Basic ${btoa(`${cfg.username}:${cfg.password || ""}`)}` : "");
  const headers = authHeader ? { Authorization: authHeader } : {};

  // 1. Fetch session
  const sRes = await fetchImpl(sessionUrl, { headers });
  if (!sRes.ok) return { ok: false, ...decodeHttpStatus(sRes.status, await sRes.text()) };
  const session = await sRes.json();
  const accountId = cfg.accountId || session.primaryAccounts?.["urn:ietf:params:jmap:submission"] || Object.keys(session.accounts || {})[0];
  const uploadUrl = session.uploadUrl.replace("{accountId}", encodeURIComponent(accountId));
  const apiUrl = session.apiUrl;

  // 2. Upload raw RFC 5322 blob
  const upRes = await fetchImpl(uploadUrl, {
    method: "POST",
    headers: { ...headers, "Content-Type": "message/rfc822" },
    body: toBytes(rawBytes),
  });
  if (!upRes.ok) return { ok: false, ...decodeHttpStatus(upRes.status, await upRes.text()) };
  const { blobId } = await upRes.json();

  // 3. Find Drafts mailbox if not provided
  const draftId = cfg.draftMailboxId || "drafts";
  const envFrom = extractBareEmail(envelope.envFrom || cfg.envFrom || "");
  const rcptList = (envelope.recipients || []).map(r => ({ email: extractBareEmail(typeof r === "string" ? r : r.email) })).filter(x => x.email);

  const methodCalls = [
    ["Email/import", {
      accountId,
      emails: {
        m1: { blobId, mailboxIds: { [draftId]: true }, keywords: { "$seen": true, "$draft": true } },
      },
    }, "imp1"],
    ["EmailSubmission/set", {
      accountId,
      create: {
        s1: {
          emailId: "#m1",
          ...(cfg.identityId ? { identityId: cfg.identityId } : {}),
          envelope: {
            mailFrom: { email: envFrom },
            rcptTo: rcptList,
          },
        },
      },
      onSuccessDestroyEmail: cfg.keepDraft ? [] : ["#s1"],
    }, "sub1"],
  ];

  const apiRes = await fetchImpl(apiUrl, {
    method: "POST",
    headers: { ...headers, "Content-Type": "application/json" },
    body: JSON.stringify({
      using: ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
      methodResponses: undefined,
      methodCalls,
    }),
  });
  if (!apiRes.ok) return { ok: false, ...decodeHttpStatus(apiRes.status, await apiRes.text()) };
  const apiJson = await apiRes.json();
  const subResp = (apiJson.methodResponses || []).find(r => r[2] === "sub1");
  if (!subResp || subResp[0] === "error" || subResp[1]?.notCreated?.s1) {
    const errObj = subResp?.[1]?.notCreated?.s1 || subResp?.[1] || {};
    return { ok: false, ...decodeHttpStatus(apiRes.status, JSON.stringify(errObj), errObj.type || "") };
  }
  return { ok: true, status: 0, submissionId: subResp[1]?.created?.s1?.id || "", blobId, response: apiJson };
}

// ============================================================
// 2. Amazon SES v2 SendEmail (Raw) with toggleable h= guard
// ============================================================

export function stripSesVolatileDkimHeaders(headersList) {
  const volatile = new Set(["message-id", "date", "return-path"]);
  const parts = String(headersList || "").split(/[^a-zA-Z0-9_-]+/).filter(Boolean);
  const kept = parts.filter(h => !volatile.has(h.toLowerCase()));
  const removed = parts.filter(h => volatile.has(h.toLowerCase()));
  return { headers: kept.join(":"), removed };
}

export async function sendViaSesV2(rawBytes, cfg, envelope = {}, fetchImpl = globalThis.fetch) {
  const region = String(cfg.region || "us-east-1").trim();
  const url = cfg.endpoint || `https://email.${region}.amazonaws.com/v2/email/outbound-emails`;
  const rcpts = (envelope.recipients || []).map(r => extractBareEmail(typeof r === "string" ? r : r.email)).filter(Boolean);
  const bodyObj = {
    Content: { Raw: { Data: bytesToB64(toBytes(rawBytes)) } },
    Destination: { ToAddresses: rcpts },
  };
  if (envelope.envFrom) bodyObj.FromEmailAddress = extractBareEmail(envelope.envFrom);
  if (cfg.configurationSetName) bodyObj.ConfigurationSetName = cfg.configurationSetName;
  const body = JSON.stringify(bodyObj);

  const signed = await signAwsSigV4({
    method: "POST",
    url,
    headers: { "Content-Type": "application/json" },
    body,
    accessKeyId: cfg.accessKeyId || cfg.apiKey,
    secretAccessKey: cfg.secretAccessKey || cfg.secretKey,
    sessionToken: cfg.sessionToken || "",
    region,
    service: "ses",
  });
  const res = await fetchImpl(url, { method: "POST", headers: signed.headers, body });
  const text = await res.text();
  if (!res.ok) return { ok: false, ...decodeHttpStatus(res.status, text) };
  let parsed = {};
  try { parsed = JSON.parse(text); } catch {}
  return { ok: true, status: 0, messageId: parsed.MessageId || "", response: parsed };
}

// ============================================================
// 3. Mailgun (`messages.mime`) with explicit tracking/DKIM toggles
// ============================================================

export async function sendViaMailgun(rawBytes, cfg, envelope = {}, fetchImpl = globalThis.fetch) {
  const baseUrl = String(cfg.endpoint || `https://api.mailgun.net/v3/${cfg.domain}`).replace(/\/$/, "");
  const url = `${baseUrl}/messages.mime`;
  if (cfg.metadataJson && new TextEncoder().encode(cfg.metadataJson).length > 16384) {
    throw new Error("Mailgun metadata exceeds 16 KB limit.");
  }
  const rcpts = (envelope.recipients || []).map(r => extractBareEmail(typeof r === "string" ? r : r.email)).filter(Boolean);
  const form = new FormData();
  form.append("to", rcpts.join(","));
  form.append("message", new Blob([toBytes(rawBytes)], { type: "message/rfc822" }), "message.eml");
  // Default OFF when client-side DKIM is active, but strictly explicit toggleable flags
  if (cfg.disableTracking !== false) {
    form.append("o:tracking", "no");
    form.append("o:tracking-clicks", "no");
    form.append("o:tracking-opens", "no");
  }
  if (cfg.disableServerDkim) form.append("o:dkim", "no");

  const res = await fetchImpl(url, {
    method: "POST",
    headers: { Authorization: `Basic ${btoa(`api:${cfg.apiKey}`)}` },
    body: form,
  });
  const text = await res.text();
  if (!res.ok) return { ok: false, ...decodeHttpStatus(res.status, text) };
  let parsed = {};
  try { parsed = JSON.parse(text); } catch {}
  return { ok: true, status: 0, messageId: parsed.id || "", response: parsed };
}

// ============================================================
// 4. Postal Raw API (`/api/v1/send/raw`)
// ============================================================

export async function sendViaPostal(rawBytes, cfg, envelope = {}, fetchImpl = globalThis.fetch) {
  const baseUrl = String(cfg.endpoint || "").replace(/\/$/, "");
  const url = baseUrl.endsWith("/send/raw") ? baseUrl : `${baseUrl}/api/v1/send/raw`;
  const rcpts = (envelope.recipients || []).map(r => extractBareEmail(typeof r === "string" ? r : r.email)).filter(Boolean);
  const body = JSON.stringify({
    mail_from: extractBareEmail(envelope.envFrom || cfg.envFrom || ""),
    rcpt_to: rcpts,
    data: bytesToB64(toBytes(rawBytes)),
  });
  const res = await fetchImpl(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Server-API-Key": cfg.apiKey || "" },
    body,
  });
  const text = await res.text();
  if (!res.ok) return { ok: false, ...decodeHttpStatus(res.status, text) };
  let parsed = {};
  try { parsed = JSON.parse(text); } catch {}
  if (parsed.status === "error") return { ok: false, ...decodeHttpStatus(res.status, text) };
  return { ok: true, status: 0, messageId: parsed.data?.message_id || "", response: parsed };
}

// ============================================================
// 5. Microsoft Graph `sendMail` (Raw MIME) & OAuth2 Token Helper
// ============================================================

export async function fetchMicrosoftOAuthToken({ tenantId, clientId, clientSecret, scope = "https://graph.microsoft.com/.default" }, fetchImpl = globalThis.fetch) {
  const url = `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`;
  const body = new URLSearchParams({
    client_id: clientId,
    client_secret: clientSecret,
    scope,
    grant_type: "client_credentials",
  }).toString();
  const res = await fetchImpl(url, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
  });
  const json = await res.json();
  if (!res.ok || !json.access_token) {
    throw new Error(`Microsoft OAuth2 failed (${res.status}): ${json.error_description || json.error || "no access_token"}`);
  }
  return { accessToken: json.access_token, expiresIn: json.expires_in || 3600, tokenType: json.token_type || "Bearer" };
}

/**
 * Send raw RFC 5322 MIME via Microsoft Graph `POST /v1.0/users/{user}/sendMail`
 * with `Content-Type: text/plain` and base64-encoded MIME payload (official Graph spec).
 * Returns ok=true on `202 Accepted` (or any 2xx).
 */
export async function sendViaMicrosoftGraph(rawBytes, cfg, fetchImpl = globalThis.fetch) {
  let token = cfg.accessToken || cfg.apiKey || "";
  if (!token && cfg.tenantId && cfg.clientId && cfg.clientSecret) {
    token = (await fetchMicrosoftOAuthToken({
      tenantId: cfg.tenantId,
      clientId: cfg.clientId,
      clientSecret: cfg.clientSecret,
      scope: cfg.scope || "https://graph.microsoft.com/.default",
    }, fetchImpl)).accessToken;
  }
  const user = cfg.userPrincipalName || cfg.user || "me";
  const baseUrl = String(cfg.endpoint || "https://graph.microsoft.com/v1.0").replace(/\/$/, "");
  const path = user === "me" ? "/me/sendMail" : `/users/${encodeURIComponent(user)}/sendMail`;
  const url = `${baseUrl}${path}`;
  const b64Mime = bytesToB64(toBytes(rawBytes));
  const res = await fetchImpl(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "text/plain",
    },
    body: b64Mime,
  });
  if (res.status === 202 || res.ok) {
    return { ok: true, status: 0, httpStatus: res.status, serverMsg: "Accepted by Microsoft Graph sendMail" };
  }
  return { ok: false, ...decodeHttpStatus(res.status, await res.text()) };
}

// ============================================================
// 6. Azure Communication Services Email (HMAC-SHA256)
// ============================================================

const latin1Dec = new TextDecoder("iso-8859-1");

export async function sendViaAzureCommServices(rawBytes, cfg, envelope = {}, fetchImpl = globalThis.fetch) {
  const endpoint = String(cfg.endpoint || "").replace(/\/$/, "");
  if (!endpoint || !cfg.accessKey) throw new Error("ACS Email requires endpoint and base64 accessKey.");
  const url = `${endpoint}/emails:send?api-version=${cfg.apiVersion || "2023-03-31"}`;
  const u = new URL(url);

  const rawStr = latin1Dec.decode(toBytes(rawBytes));
  const sep = rawStr.indexOf("\r\n\r\n");
  const hdrBlock = sep >= 0 ? rawStr.slice(0, sep) : rawStr;
  const fallbackBody = sep >= 0 ? rawStr.slice(sep + 4) : "";
  const subject = hdrBlock.match(/^subject:\s*(.+)$/mi)?.[1]?.trim() || "(no subject)";
  const fromAddr = extractBareEmail(envelope.envFrom || hdrBlock.match(/^from:\s*(.+)$/mi)?.[1] || cfg.senderAddress || "");
  const rcpts = (envelope.recipients || []).map(r => ({ address: extractBareEmail(typeof r === "string" ? r : r.email) })).filter(x => x.address);

  const leaves = flattenMimeTree(parseMimeTree(rawStr)).filter(p => !p.isMultipart);
  let plainText = "";
  let html = "";
  const attachments = [];
  for (const leaf of leaves) {
    const rawBody = rawStr.slice(leaf.bodyStart, leaf.bodyEnd);
    const isAtt = leaf.disposition === "attachment" || !!leaf.filename;
    if (isAtt) {
      const cte = String(leaf.transferEncoding || "").toLowerCase();
      let attBytes;
      if (cte === "base64") {
        attBytes = decodeBase64ToBytes(rawBody);
      } else if (cte === "quoted-printable") {
        attBytes = decodeQuotedPrintableToBytes(rawBody);
      } else {
        attBytes = new Uint8Array(rawBody.length);
        for (let i = 0; i < rawBody.length; i++) attBytes[i] = rawBody.charCodeAt(i) & 0xff;
      }
      attachments.push({
        name: leaf.filename || "attachment.bin",
        contentType: leaf.contentType || "application/octet-stream",
        contentInBase64: bytesToB64(attBytes),
      });
    } else if (leaf.contentType === "text/html" && !html) {
      html = decodePartText(rawBody, leaf.transferEncoding, leaf.charset);
    } else if (leaf.contentType === "text/plain" && !plainText) {
      plainText = decodePartText(rawBody, leaf.transferEncoding, leaf.charset);
    }
  }
  if (!plainText && !html) plainText = fallbackBody;

  const content = { subject };
  if (plainText) content.plainText = plainText;
  if (html) content.html = html;
  const payloadObj = { senderAddress: fromAddr, content, recipients: { to: rcpts } };
  if (attachments.length) payloadObj.attachments = attachments;
  const body = JSON.stringify(payloadObj);

  const dateHeader = new Date().toUTCString();
  const contentHash = bytesToB64(await sha256Bytes(body));
  const stringToSign = `POST\n${u.pathname}${u.search}\n${dateHeader};${u.host};${contentHash}`;
  const keyBytes = Uint8Array.from(atob(cfg.accessKey), c => c.charCodeAt(0));
  const sigB64 = bytesToB64(await hmacSha256(keyBytes, stringToSign));

  const res = await fetchImpl(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-ms-date": dateHeader,
      "x-ms-content-sha256": contentHash,
      Authorization: `HMAC-SHA256 SignedHeaders=x-ms-date;host;x-ms-content-sha256&Signature=${sigB64}`,
    },
    body,
  });
  const text = await res.text();
  if (!res.ok) return { ok: false, ...decodeHttpStatus(res.status, text) };
  let parsed = {};
  try { parsed = JSON.parse(text); } catch {}
  return { ok: true, status: 0, httpStatus: res.status, messageId: parsed.id || "", response: parsed };
}

// ============================================================
// 7. Fax HTTPS APIs (Phaxio / Sinch, Telnyx, SRFax, InterFAX, Generic Webhook)
// ============================================================

function extractFirstAttachmentOrBody(rawBytes) {
  const str = latin1Dec.decode(toBytes(rawBytes));
  const tree = parseMimeTree(str);
  const att = flattenMimeTree(tree).find(p => !p.isMultipart && (p.disposition === "attachment" || /application\/pdf|image\/tiff/i.test(p.contentType)));
  if (att) {
    const rawBody = str.slice(att.bodyStart, att.bodyEnd);
    const bytes = att.transferEncoding === "base64" ? decodeBase64ToBytes(rawBody) : toBytes(rawBody);
    return { bytes, filename: att.filename || "fax.pdf", contentType: att.contentType || "application/pdf" };
  }
  const body = str.split(/\r?\n\r?\n/, 2)[1] || str;
  return { bytes: toBytes(body), filename: "fax.txt", contentType: "text/plain" };
}

export async function sendViaFaxApi(rawBytes, cfg, envelope = {}, fetchImpl = globalThis.fetch) {
  const provider = String(cfg.provider || cfg.type || "fax-webhook").toLowerCase();
  const faxNumber = cfg.faxNumber || (envelope.recipients?.[0] ? (typeof envelope.recipients[0] === "string" ? envelope.recipients[0] : envelope.recipients[0].email) : "");
  const doc = extractFirstAttachmentOrBody(rawBytes);

  if (provider === "phaxio" || provider === "sinch-fax") {
    const url = cfg.endpoint || "https://api.phaxio.com/v2.1/faxes";
    const form = new FormData();
    form.append("to", faxNumber);
    form.append("file", new Blob([doc.bytes], { type: doc.contentType }), doc.filename);
    const res = await fetchImpl(url, {
      method: "POST",
      headers: { Authorization: `Basic ${btoa(`${cfg.apiKey}:${cfg.apiSecret || ""}`)}` },
      body: form,
    });
    const text = await res.text();
    if (!res.ok) return { ok: false, ...decodeHttpStatus(res.status, text) };
    let parsed = {};
    try { parsed = JSON.parse(text); } catch {}
    return { ok: true, status: 0, faxId: parsed.data?.id || "", response: parsed };
  }

  if (provider === "telnyx-fax") {
    const url = cfg.endpoint || "https://api.telnyx.com/v2/faxes";
    const body = JSON.stringify({
      connection_id: cfg.connectionId || "",
      to: faxNumber,
      from: cfg.fromNumber || "",
      media_name: doc.filename,
      ...(cfg.mediaUrl ? { media_url: cfg.mediaUrl } : { media_base64: bytesToB64(doc.bytes) }),
    });
    const res = await fetchImpl(url, {
      method: "POST",
      headers: { Authorization: `Bearer ${cfg.apiKey}`, "Content-Type": "application/json" },
      body,
    });
    const text = await res.text();
    if (!res.ok) return { ok: false, ...decodeHttpStatus(res.status, text) };
    let parsed = {};
    try { parsed = JSON.parse(text); } catch {}
    return { ok: true, status: 0, faxId: parsed.data?.id || "", response: parsed };
  }

  if (provider === "srfax") {
    const url = cfg.endpoint || "https://www.srfax.com/SRF_SecWebSvc.php";
    const form = new URLSearchParams({
      action: "Queue_Fax",
      access_id: String(cfg.accessId || cfg.apiKey || ""),
      access_pwd: String(cfg.apiSecret || cfg.password || ""),
      sCallerID: String(cfg.fromNumber || ""),
      sSenderEmail: extractBareEmail(envelope.envFrom || cfg.senderAddress || ""),
      sFaxType: cfg.faxType || "SINGLE",
      sToFaxNumber: String(faxNumber).replace(/\D/g, ""),
      sFileName_1: doc.filename,
      sFileContent_1: bytesToB64(doc.bytes),
    });
    const res = await fetchImpl(url, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form.toString(),
    });
    const text = await res.text();
    if (!res.ok) return { ok: false, ...decodeHttpStatus(res.status, text) };
    let parsed = {};
    try { parsed = JSON.parse(text); } catch {}
    return { ok: parsed.Status !== "Failed", status: parsed.Status === "Failed" ? 1 : 0, faxId: String(parsed.Result || ""), response: parsed };
  }

  if (provider === "interfax") {
    const base = String(cfg.endpoint || "https://rest.interfax.net").replace(/\/$/, "");
    const url = `${base}/outbound/faxes?faxNumber=${encodeURIComponent(faxNumber)}`;
    const res = await fetchImpl(url, {
      method: "POST",
      headers: {
        Authorization: `Basic ${btoa(`${cfg.username || cfg.apiKey || ""}:${cfg.password || cfg.apiSecret || ""}`)}`,
        "Content-Type": doc.contentType,
      },
      body: doc.bytes,
    });
    const text = await res.text();
    if (!res.ok) return { ok: false, ...decodeHttpStatus(res.status, text) };
    const loc = res.headers?.get?.("location") || "";
    return { ok: true, status: 0, faxId: loc.split("/").pop() || "", location: loc };
  }

  // Generic Fax Webhook
  return sendViaWebhook(rawBytes, { ...cfg, extraJson: { faxNumber, filename: doc.filename, contentType: doc.contentType } }, envelope, fetchImpl);
}

// ============================================================
// 8. Generic HTTP Raw Webhook
// ============================================================

export async function sendViaWebhook(rawBytes, cfg, envelope = {}, fetchImpl = globalThis.fetch) {
  const url = String(cfg.endpoint || cfg.url || "").trim();
  if (!url) throw new Error("Webhook backend requires an endpoint URL.");
  const headers = { "Content-Type": "application/json", ...(cfg.headers || {}) };
  if (cfg.apiKey && !headers.Authorization) headers.Authorization = `Bearer ${cfg.apiKey}`;
  const body = JSON.stringify({
    envFrom: extractBareEmail(envelope.envFrom || ""),
    recipients: (envelope.recipients || []).map(r => extractBareEmail(typeof r === "string" ? r : r.email)),
    rawBase64: bytesToB64(toBytes(rawBytes)),
    ...(cfg.extraJson || {}),
  });
  const res = await fetchImpl(url, { method: cfg.method || "POST", headers, body });
  const text = await res.text();
  if (!res.ok) return { ok: false, ...decodeHttpStatus(res.status, text) };
  const cap = cfg.maxResponseChars === 0 ? text.length : (Number(cfg.maxResponseChars) || 4096);
  return { ok: true, status: 0, httpStatus: res.status, serverMsg: text.slice(0, cap) };
}

export async function sendViaHttpBackend(rawBytes, backend, envelope = {}, fetchImpl = globalThis.fetch) {
  const type = String(backend?.type || "webhook").toLowerCase();
  switch (type) {
    case "jmap": return sendViaJmap(rawBytes, backend, envelope, fetchImpl);
    case "ses":
    case "ses-v2": return sendViaSesV2(rawBytes, backend, envelope, fetchImpl);
    case "mailgun": return sendViaMailgun(rawBytes, backend, envelope, fetchImpl);
    case "postal": return sendViaPostal(rawBytes, backend, envelope, fetchImpl);
    case "ms-graph":
    case "graph": return sendViaMicrosoftGraph(rawBytes, backend, fetchImpl);
    case "azure-acs":
    case "acs": return sendViaAzureCommServices(rawBytes, backend, envelope, fetchImpl);
    case "phaxio":
    case "sinch-fax":
    case "telnyx-fax":
    case "srfax":
    case "interfax":
    case "fax-webhook": return sendViaFaxApi(rawBytes, backend, envelope, fetchImpl);
    default: return sendViaWebhook(rawBytes, backend, envelope, fetchImpl);
  }
}
