// Pure-JS RFC 5321/2033/3030/3461/4865/6531/6710/8689 SMTP / ESMTP / LMTP client state machine.
// Used directly by smr_implementation.js (via TCPSocket / nsISocketTransportService) AND tested E2E
// against live Node.js TCP servers without Thunderbird!
// Pure ES module (zero XPCOM / DOM imports).

// --- Pure-JS RFC 1321 MD5 + RFC 2104 HMAC-MD5 (for SMTP AUTH CRAM-MD5) ---

const MD5_S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD5_K = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0);

function md5Bytes(input) {
  const bytes = input instanceof Uint8Array ? input : new TextEncoder().encode(String(input));
  const origLen = bytes.length;
  const padLen = ((56 - (origLen + 1) % 64) + 64) % 64;
  const buf = new Uint8Array(origLen + 1 + padLen + 8);
  buf.set(bytes, 0);
  buf[origLen] = 0x80;
  const bitLen = origLen * 8;
  const dv = new DataView(buf.buffer);
  dv.setUint32(buf.length - 8, bitLen >>> 0, true);
  dv.setUint32(buf.length - 4, Math.floor(bitLen / 0x100000000) >>> 0, true);

  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const M = new Uint32Array(16);
  for (let off = 0; off < buf.length; off += 64) {
    for (let j = 0; j < 16; j++) M[j] = dv.getUint32(off + j * 4, true);
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | ((~B) & D); g = i; }
      else if (i < 32) { F = (D & B) | ((~D) & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | (~D)); g = (7 * i) % 16; }
      F = (F + A + MD5_K[i] + M[g]) >>> 0;
      A = D; D = C; C = B;
      B = (B + ((F << MD5_S[i]) | (F >>> (32 - MD5_S[i])))) >>> 0;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  }
  const out = new Uint8Array(16);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, a0, true); odv.setUint32(4, b0, true); odv.setUint32(8, c0, true); odv.setUint32(12, d0, true);
  return out;
}

export function hmacMd5Hex(keyInput, msgInput) {
  const enc = new TextEncoder();
  let key = keyInput instanceof Uint8Array ? keyInput : enc.encode(String(keyInput));
  const msg = msgInput instanceof Uint8Array ? msgInput : enc.encode(String(msgInput));
  if (key.length > 64) key = md5Bytes(key);
  const padded = new Uint8Array(64);
  padded.set(key);
  const ipad = new Uint8Array(64);
  const opad = new Uint8Array(64);
  for (let i = 0; i < 64; i++) { ipad[i] = padded[i] ^ 0x36; opad[i] = padded[i] ^ 0x5c; }
  const inner = new Uint8Array(64 + msg.length);
  inner.set(ipad, 0); inner.set(msg, 64);
  const innerHash = md5Bytes(inner);
  const outer = new Uint8Array(64 + 16);
  outer.set(opad, 0); outer.set(innerHash, 64);
  return [...md5Bytes(outer)].map(b => b.toString(16).padStart(2, "0")).join("");
}

const enc = new TextEncoder();
const latin1Dec = new TextDecoder("iso-8859-1");

// --- Wire framing helpers (never mutate DKIM-hashed bytes!) ---

export function dotStuffMessage(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : enc.encode(String(bytes || ""));
  const len = arr.length;
  // Pass 1: compute exact output byte count (zero intermediate JS array boxing)
  let extraDots = 0;
  let atLineStart = true;
  for (let i = 0; i < len; i++) {
    const b = arr[i];
    if (atLineStart && b === 0x2e) extraDots++;
    atLineStart = (b === 0x0a);
  }
  let termKind = 0; // 0 = ends with CRLF, 1 = ends with bare LF, 2 = missing LF
  if (len === 0 || arr[len - 1] !== 0x0a) termKind = 2;
  else if (len < 2 || arr[len - 2] !== 0x0d) termKind = 1;

  const trailerLen = termKind === 0 ? 3 : (termKind === 1 ? 4 : 5);
  const out = new Uint8Array(len + extraDots + trailerLen);

  // Pass 2: direct byte copy into exact-sized buffer
  let w = 0;
  atLineStart = true;
  for (let i = 0; i < len; i++) {
    const b = arr[i];
    if (atLineStart && b === 0x2e) out[w++] = 0x2e;
    out[w++] = b;
    atLineStart = (b === 0x0a);
  }
  if (termKind === 2) {
    out[w++] = 0x0d; out[w++] = 0x0a;
  } else if (termKind === 1) {
    // Insert CR before final LF
    out[w - 1] = 0x0d;
    out[w++] = 0x0a;
  }
  out[w++] = 0x2e; out[w++] = 0x0d; out[w++] = 0x0a;
  return out;
}

/**
 * Removes `Bcc:` headers from wire bytes WITHOUT altering any other header or body byte.
 */
export function stripBccFromWireBytes(bytes) {
  const str = latin1Dec.decode(bytes);
  const sep = str.indexOf("\r\n\r\n");
  if (sep < 0) return bytes;
  const hdrBlock = str.slice(0, sep);
  const rest = str.slice(sep);
  const kept = hdrBlock.split(/\r\n(?![ \t])/).filter(l => !/^bcc:/i.test(l));
  const out = kept.join("\r\n") + rest;
  const res = new Uint8Array(out.length);
  for (let i = 0; i < out.length; i++) res[i] = out.charCodeAt(i) & 0xff;
  return res;
}

function extractAddrBare(addr) {
  const s = String(addr || "").trim();
  if (!s || s === "<>") return "";
  return (s.match(/<([^<>]+)>\s*$/)?.[1] || s).trim();
}

function toB64Ascii(str) {
  const bytes = enc.encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export class SmtpWireSession {
  /**
   * `adapter` must provide:
   *   - readLine(): Promise<string>
   *   - write(bytes: Uint8Array): Promise<void>
   *   - upgradeToSecure(): Promise<void>
   *   - getTlsInfo?(): object|null
   *   - close(): Promise<void>
   */
  constructor(adapter, { redactAuth = true } = {}) {
    this.adapter = adapter;
    this.redactAuth = redactAuth;
    this.transcript = [];
    this.capabilities = new Map();
    this.banner = "";
    this.secure = false;
  }

  log(dir, text) {
    this.transcript.push({ ts: new Date().toISOString(), dir, text });
  }

  async readReply() {
    const lines = [];
    let code = 0;
    while (true) {
      const line = await this.adapter.readLine();
      this.log("S", line);
      const m = line.match(/^(\d{3})([ -])(.*)$/);
      if (m) {
        code = Number(m[1]);
        lines.push(m[3]);
        if (m[2] === " ") break;
      } else {
        lines.push(line);
        break;
      }
    }
    return { code, lines, text: lines.join(" | "), ok: code >= 200 && code < 400 };
  }

  async sendCmd(cmd, logText = null) {
    this.log("C", logText !== null ? logText : cmd);
    await this.adapter.write(new TextEncoder().encode(cmd + "\r\n"));
    return this.readReply();
  }

  parseCapabilities(reply) {
    this.capabilities.clear();
    for (let i = 1; i < reply.lines.length; i++) {
      const l = reply.lines[i].trim();
      if (!l) continue;
      const sp = l.indexOf(" ");
      if (sp < 0) this.capabilities.set(l.toUpperCase(), "");
      else this.capabilities.set(l.slice(0, sp).toUpperCase(), l.slice(sp + 1).trim());
    }
  }

  async greet(ehloHost = "localhost", protocol = "ESMTP") {
    const p = protocol.toUpperCase();
    const verb = p === "LMTP" ? "LHLO" : (p === "SMTP" ? "HELO" : "EHLO");
    const r = await this.sendCmd(`${verb} ${ehloHost}`);
    if (verb === "EHLO" && r.code >= 500 && r.code < 505) {
      // Fallback to HELO if server doesn't speak EHLO
      return this.sendCmd(`HELO ${ehloHost}`);
    }
    if (r.code >= 200 && r.code < 300) this.parseCapabilities(r);
    return r;
  }

  async startTls(ehloHost = "localhost", protocol = "ESMTP") {
    const r = await this.sendCmd("STARTTLS");
    if (r.code !== 220) throw Object.assign(new Error(`STARTTLS rejected: ${r.code} ${r.text}`), { smtpCode: r.code, serverMsg: r.text });
    await this.adapter.upgradeToSecure();
    this.secure = true;
    const g = await this.greet(ehloHost, protocol);
    if (g.code !== 250) throw Object.assign(new Error(`Post-STARTTLS EHLO failed: ${g.code} ${g.text}`), { smtpCode: g.code, serverMsg: g.text });
    return g;
  }

  async authenticate({ username = "", password = "", method = "AUTO", oauthToken = "", authzid = "" } = {}) {
    const req = String(method || "AUTO").toUpperCase();
    if (req === "NONE") return { skipped: true, method: "NONE" };
    if (req === "ANONYMOUS") {
      const b64 = toB64Ascii(username || "anonymous");
      const r = await this.sendCmd(`AUTH ANONYMOUS ${b64}`);
      if (r.code !== 235) throw Object.assign(new Error(`AUTH ANONYMOUS failed: ${r.code} ${r.text}`), { smtpCode: r.code, serverMsg: r.text });
      return { ok: true, method: "ANONYMOUS" };
    }
    if (!username && !oauthToken) return { skipped: true, method: "NONE" };
    const serverMechs = (this.capabilities.get("AUTH") || "").toUpperCase().split(/\s+/).filter(Boolean);

    let chosen = req;
    if (req === "AUTO") {
      if (oauthToken && serverMechs.includes("OAUTHBEARER")) chosen = "OAUTHBEARER";
      else if (oauthToken && serverMechs.includes("XOAUTH2")) chosen = "XOAUTH2";
      else if (serverMechs.includes("CRAM-MD5")) chosen = "CRAM-MD5";
      else if (serverMechs.includes("PLAIN")) chosen = "PLAIN";
      else if (serverMechs.includes("LOGIN")) chosen = "LOGIN";
      else chosen = "PLAIN";
    }

    if (chosen === "OAUTHBEARER") {
      const gs2 = `n,a=${username},`;
      const payload = `${gs2}\x01auth=Bearer ${oauthToken || password}\x01\x01`;
      const b64 = toB64Ascii(payload);
      const r = await this.sendCmd(`AUTH OAUTHBEARER ${b64}`, this.redactAuth ? "AUTH OAUTHBEARER [REDACTED]" : `AUTH OAUTHBEARER ${b64}`);
      if (r.code !== 235) throw Object.assign(new Error(`AUTH OAUTHBEARER failed: ${r.code} ${r.text}`), { smtpCode: r.code, serverMsg: r.text });
      return { ok: true, method: "OAUTHBEARER" };
    }
    if (chosen === "XOAUTH2") {
      const tokenStr = `user=${username}\x01auth=Bearer ${oauthToken || password}\x01\x01`;
      const b64 = toB64Ascii(tokenStr);
      const r = await this.sendCmd(`AUTH XOAUTH2 ${b64}`, this.redactAuth ? "AUTH XOAUTH2 [REDACTED]" : `AUTH XOAUTH2 ${b64}`);
      if (r.code !== 235) throw Object.assign(new Error(`AUTH XOAUTH2 failed: ${r.code} ${r.text}`), { smtpCode: r.code, serverMsg: r.text });
      return { ok: true, method: "XOAUTH2" };
    }
    if (chosen === "PLAIN") {
      const b64 = toB64Ascii(`${authzid}\0${username}\0${password}`);
      let r = await this.sendCmd(`AUTH PLAIN ${b64}`, this.redactAuth ? "AUTH PLAIN [REDACTED]" : `AUTH PLAIN ${b64}`);
      if (r.code === 334) {
        r = await this.sendCmd(b64, this.redactAuth ? "[PLAIN RESPONSE REDACTED]" : b64);
      } else if (r.code >= 500 && r.code < 505) {
        // Fallback to RFC 4954 two-step AUTH PLAIN for picky legacy relays/appliances
        const r1 = await this.sendCmd("AUTH PLAIN");
        if (r1.code === 334) {
          r = await this.sendCmd(b64, this.redactAuth ? "[PLAIN RESPONSE REDACTED]" : b64);
        }
      }
      if (r.code !== 235) throw Object.assign(new Error(`AUTH PLAIN failed: ${r.code} ${r.text}`), { smtpCode: r.code, serverMsg: r.text });
      return { ok: true, method: "PLAIN" };
    }
    if (chosen === "LOGIN") {
      const r1 = await this.sendCmd("AUTH LOGIN");
      if (r1.code !== 334) throw Object.assign(new Error(`AUTH LOGIN rejected: ${r1.code} ${r1.text}`), { smtpCode: r1.code, serverMsg: r1.text });
      const r2 = await this.sendCmd(toB64Ascii(username), this.redactAuth ? "[USERNAME REDACTED]" : toB64Ascii(username));
      if (r2.code !== 334) throw Object.assign(new Error(`AUTH LOGIN username rejected: ${r2.code} ${r2.text}`), { smtpCode: r2.code, serverMsg: r2.text });
      const r3 = await this.sendCmd(toB64Ascii(password), this.redactAuth ? "[PASSWORD REDACTED]" : toB64Ascii(password));
      if (r3.code !== 235) throw Object.assign(new Error(`AUTH LOGIN password rejected: ${r3.code} ${r3.text}`), { smtpCode: r3.code, serverMsg: r3.text });
      return { ok: true, method: "LOGIN" };
    }
    if (chosen === "CRAM-MD5") {
      const r1 = await this.sendCmd("AUTH CRAM-MD5");
      if (r1.code !== 334) throw Object.assign(new Error(`AUTH CRAM-MD5 rejected: ${r1.code} ${r1.text}`), { smtpCode: r1.code, serverMsg: r1.text });
      const challenge = atob(r1.lines[0].trim());
      const digest = hmacMd5Hex(password, challenge);
      const b64 = toB64Ascii(`${username} ${digest}`);
      const r2 = await this.sendCmd(b64, this.redactAuth ? "[CRAM-MD5 RESPONSE REDACTED]" : b64);
      if (r2.code !== 235) throw Object.assign(new Error(`AUTH CRAM-MD5 failed: ${r2.code} ${r2.text}`), { smtpCode: r2.code, serverMsg: r2.text });
      return { ok: true, method: "CRAM-MD5" };
    }
    throw new Error(`Unsupported SMTP AUTH method: ${chosen}`);
  }
}

/**
 * Execute a full SMTP/ESMTP/LMTP send transaction over any socket adapter.
 */
export async function sendOverAdapter(adapter, opts = {}) {
  const {
    rawBytes,
    envFrom = "",
    recipients = [],
    ehloHost = "localhost",
    protocol = "ESMTP",
    socketType = 2, // 0=none, 2=STARTTLS, 3=SSL/TLS
    username = "",
    password = "",
    oauthToken = "",
    authzid = "",
    authMethod = "AUTO",
    requireTls = false,
    useChunking = false,
    dsn = null, // { notify: "SUCCESS,FAILURE", ret: "HDRS", envid: "..." }
    holdForSec = 0,
    holdUntil = "",
    mtPriority = "",
    keepBccHeader = false,
    heloOnly = false,
    preMailCommands = [],
    skipDotStuffing = false,
    redactAuth = true,
  } = opts;

  const t0 = Date.now();
  const sess = new SmtpWireSession(adapter, { redactAuth });
  if (socketType === 3) sess.secure = true;
  const effProto = heloOnly ? "SMTP" : protocol;

  try {
    const greet = await sess.readReply();
    sess.banner = greet.text;
    if (greet.code !== 220) {
      return { status: 0x80553118, smtpCode: greet.code, serverMsg: greet.text, transcript: sess.transcript, latencyMs: Date.now() - t0 };
    }

    let ehlo = await sess.greet(ehloHost, effProto);
    if (ehlo.code !== 250) {
      return { status: 0x805530ec, smtpCode: ehlo.code, serverMsg: ehlo.text, transcript: sess.transcript, latencyMs: Date.now() - t0 };
    }

    if (socketType === 2) {
      if (sess.capabilities.has("STARTTLS")) {
        await sess.startTls(ehloHost, effProto);
      } else if (requireTls) {
        return { status: 0x80553128, smtpCode: 0, serverMsg: "Server does not advertise STARTTLS (required).", transcript: sess.transcript, latencyMs: Date.now() - t0 };
      }
    }

    if (username || oauthToken || String(authMethod).toUpperCase() === "ANONYMOUS") {
      await sess.authenticate({ username, password, oauthToken, authzid, method: authMethod });
    }

    for (const cmd of (Array.isArray(preMailCommands) ? preMailCommands : [])) {
      if (cmd && String(cmd).trim()) {
        await sess.sendCmd(String(cmd).trim());
      }
    }

    // Build MAIL FROM parameters
    const rawArr = rawBytes instanceof Uint8Array ? rawBytes : enc.encode(rawBytes);
    const wirePayload = keepBccHeader ? rawArr : stripBccFromWireBytes(rawArr);
    const bareFrom = extractAddrBare(envFrom);
    let mailCmd = `MAIL FROM:<${bareFrom}>`;

    const hasNonAsciiAddr = [bareFrom, ...recipients.map(r => extractAddrBare(typeof r === "string" ? r : r.email))].some(s => /[^\x00-\x7f]/.test(s));
    if (hasNonAsciiAddr && sess.capabilities.has("SMTPUTF8")) mailCmd += " SMTPUTF8";

    let has8BitBody = false;
    for (let i = 0; i < wirePayload.length; i++) if (wirePayload[i] > 127) { has8BitBody = true; break; }
    if (has8BitBody && sess.capabilities.has("8BITMIME")) mailCmd += " BODY=8BITMIME";

    if (requireTls && sess.capabilities.has("REQUIRETLS")) mailCmd += " REQUIRETLS";
    if (dsn && sess.capabilities.has("DSN")) {
      if (dsn.ret) mailCmd += ` RET=${dsn.ret}`;
      if (dsn.envid) mailCmd += ` ENVID=${String(dsn.envid).replace(/\s+/g, "")}`;
    }
    if (holdForSec > 0 && sess.capabilities.has("FUTURERELEASE")) mailCmd += ` HOLDFOR=${Math.floor(holdForSec)}`;
    else if (holdUntil && sess.capabilities.has("FUTURERELEASE")) mailCmd += ` HOLDUNTIL=${holdUntil}`;
    if (mtPriority && sess.capabilities.has("MT-PRIORITY")) mailCmd += ` MT-PRIORITY=${mtPriority}`;

    const mfReply = await sess.sendCmd(mailCmd);
    if (!mfReply.ok) {
      return { status: 0x8055311e, smtpCode: mfReply.code, serverMsg: mfReply.text, transcript: sess.transcript, latencyMs: Date.now() - t0 };
    }

    const rcptResults = [];
    for (const r of recipients) {
      const bare = extractAddrBare(typeof r === "string" ? r : r.email);
      if (!bare) continue;
      let rcptCmd = `RCPT TO:<${bare}>`;
      if (dsn?.notify && sess.capabilities.has("DSN")) {
        rcptCmd += ` NOTIFY=${dsn.notify}`;
        rcptCmd += ` ORCPT=rfc822;${bare}`;
      }
      const rr = await sess.sendCmd(rcptCmd);
      rcptResults.push({ rcpt: bare, code: rr.code, text: rr.text });
      if (!rr.ok) {
        return { status: 0x8055311f, smtpCode: rr.code, serverMsg: rr.text, rcptResults, transcript: sess.transcript, latencyMs: Date.now() - t0 };
      }
    }

    let finalReply;
    const canChunk = useChunking && sess.capabilities.has("CHUNKING");
    if (canChunk) {
      sess.log("C", `BDAT ${wirePayload.length} LAST`);
      await adapter.write(enc.encode(`BDAT ${wirePayload.length} LAST\r\n`));
      await adapter.write(wirePayload);
      sess.log("C", `[${wirePayload.length} raw bytes sent via BDAT CHUNKING]`);
      finalReply = await sess.readReply();
    } else {
      const dReply = await sess.sendCmd("DATA");
      if (dReply.code !== 354) {
        return { status: 0x8055311d, smtpCode: dReply.code, serverMsg: dReply.text, transcript: sess.transcript, latencyMs: Date.now() - t0 };
      }
      if (skipDotStuffing) {
        const endsCrlf = wirePayload.length >= 2 && wirePayload[wirePayload.length - 2] === 0x0d && wirePayload[wirePayload.length - 1] === 0x0a;
        await adapter.write(wirePayload);
        await adapter.write(enc.encode(endsCrlf ? ".\r\n" : "\r\n.\r\n"));
        sess.log("C", `[${wirePayload.length} raw bytes (skipDotStuffing) + terminator]`);
      } else {
        const stuffed = dotStuffMessage(wirePayload);
        await adapter.write(stuffed);
        sess.log("C", `[${wirePayload.length} bytes + dot-stuffing + CRLF.CRLF]`);
      }
      finalReply = await sess.readReply();
    }

    await sess.sendCmd("QUIT").catch(() => {});
    const tlsInfo = adapter.getTlsInfo ? adapter.getTlsInfo() : null;
    if (finalReply.code >= 200 && finalReply.code < 300) {
      return {
        status: 0,
        smtpCode: finalReply.code,
        serverMsg: finalReply.text,
        banner: sess.banner,
        capabilities: Object.fromEntries(sess.capabilities),
        usedChunking: canChunk,
        tls: sess.secure,
        tlsInfo,
        rcptResults,
        transcript: sess.transcript,
        latencyMs: Date.now() - t0,
      };
    }
    return {
      status: 0x805530e5,
      smtpCode: finalReply.code,
      serverMsg: finalReply.text,
      tls: sess.secure,
      tlsInfo,
      transcript: sess.transcript,
      latencyMs: Date.now() - t0,
    };
  } catch (e) {
    return {
      status: 0x805530ec,
      smtpCode: e.smtpCode || 0,
      serverMsg: e.serverMsg || e.message || String(e),
      transcript: sess.transcript,
      latencyMs: Date.now() - t0,
    };
  } finally {
    await adapter.close().catch(() => {});
  }
}

/**
 * Interactive SMTP/LMTP probe ("Test Relay"): inspects banner, EHLO caps, SIZE, AUTH, TLS cert,
 * optional auth check, and optional custom commands (VRFY / EXPN / NOOP / HELP / raw).
 */
export async function probeOverAdapter(adapter, opts = {}) {
  const {
    ehloHost = "localhost",
    protocol = "ESMTP",
    socketType = 2,
    username = "",
    password = "",
    oauthToken = "",
    authMethod = "AUTO",
    customCommands = [],
  } = opts;
  const t0 = Date.now();
  const sess = new SmtpWireSession(adapter, { redactAuth: true });
  if (socketType === 3) sess.secure = true;
  let authVerdict = "skipped";
  const commandResults = [];

  try {
    const greet = await sess.readReply();
    sess.banner = greet.text;
    await sess.greet(ehloHost, protocol);
    if (socketType === 2 && sess.capabilities.has("STARTTLS")) {
      await sess.startTls(ehloHost, protocol);
    }
    if (username || oauthToken) {
      try {
        const ar = await sess.authenticate({ username, password, oauthToken, method: authMethod });
        authVerdict = ar.skipped ? "skipped" : `OK (${ar.method})`;
      } catch (e) {
        authVerdict = `FAIL (${e.message})`;
      }
    }
    for (const cmd of customCommands) {
      if (!cmd || !String(cmd).trim()) continue;
      const r = await sess.sendCmd(String(cmd).trim());
      commandResults.push({ cmd: String(cmd).trim(), code: r.code, text: r.text });
    }
    await sess.sendCmd("QUIT").catch(() => {});
    return {
      ok: greet.code === 220 && !authVerdict.startsWith("FAIL"),
      banner: sess.banner,
      capabilities: Object.fromEntries(sess.capabilities),
      sizeLimit: Number(sess.capabilities.get("SIZE") || 0),
      authMechanisms: (sess.capabilities.get("AUTH") || "").split(/\s+/).filter(Boolean),
      tls: sess.secure,
      tlsInfo: adapter.getTlsInfo ? adapter.getTlsInfo() : null,
      authVerdict,
      commandResults,
      transcript: sess.transcript,
      latencyMs: Date.now() - t0,
    };
  } catch (e) {
    return {
      ok: false,
      error: e.message || String(e),
      banner: sess.banner,
      tls: sess.secure,
      authVerdict,
      transcript: sess.transcript,
      latencyMs: Date.now() - t0,
    };
  } finally {
    await adapter.close().catch(() => {});
  }
}
