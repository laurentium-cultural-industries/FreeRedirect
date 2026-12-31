(function (exports) {
/* FreeRedirect 5.0 "Sovereign" Privileged Experiment API Bridge.
 * Loaded as classic JS via Services.scriptloader.loadSubScript.
 * Shares canonical pure ES modules from lib/ via resource://freeredirect/lib/.
 */

const { ExtensionCommon } = ChromeUtils.importESModule("resource://gre/modules/ExtensionCommon.sys.mjs");
const Services = globalThis.Services;
const { MailServices } = ChromeUtils.importESModule("resource:///modules/MailServices.sys.mjs");
const { FileUtils } = ChromeUtils.importESModule("resource://gre/modules/FileUtils.sys.mjs");
const { MsgUtils } = ChromeUtils.importESModule("resource:///modules/MimeMessageUtils.sys.mjs");
const { jsmime } = ChromeUtils.importESModule("resource:///modules/jsmime.sys.mjs");

let DNS = null;
try { ({ DNS } = ChromeUtils.importESModule("resource:///modules/DNS.sys.mjs")); } catch (e) {}

// Lazy-loaded shared pure ES modules after resource://freeredirect/ is registered in onStartup
let stripRules = null;
let smtpWire = null;
function ensureSharedLibs() {
  if (!stripRules) {
    try { stripRules = ChromeUtils.importESModule("resource://freeredirect/lib/strip_rules.js"); } catch (e) {}
  }
  if (!smtpWire) {
    try { smtpWire = ChromeUtils.importESModule("resource://freeredirect/lib/smtp_wire.js"); } catch (e) {}
  }
}

var prefs;
var initcalled = false;
var windows = {};
var gFilterUseCount;
var gFireFilterUseCount;
var gFireSmtpCapture;
var gFireWatchJob;
var gContext = null;
var m3p;
var gFilterPreset = null;

// Dual-mode local SMTP server state (loopback capture bench + opt-in LAN MFP/printer/fax bridge)
var gServerSocket = null;
var gServerConfig = null;
var gLoopbackCaptures = [];

// Watch Folder poller state
var gWatchTimer = null;
var gWatchConfig = null;
var gWatchSeen = new Set();

function getMainWin() {
  if (m3p && !m3p.closed) return m3p;
  try { m3p = Services.wm.getMostRecentWindow("mail:3pane"); } catch (e) {}
  return m3p;
}

function b64ToBytes(b64) {
  const bin = atob(String(b64 || "").replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < arr.length; i += 24576) {
    bin += String.fromCharCode(...arr.subarray(i, i + 24576));
  }
  return btoa(bin);
}

// Locale-independent RFC 5322 date formatter
const DOW = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
function getResentDate() {
  const d = new Date();
  const offEast = -d.getTimezoneOffset();
  const shifted = new Date(d.getTime() + offEast * 60000);
  const p = (n) => String(n).padStart(2, "0");
  const sign = offEast >= 0 ? "+" : "-";
  const absOff = Math.abs(Math.round(offEast));
  return `${DOW[shifted.getUTCDay()]}, ${p(shifted.getUTCDate())} ${MON[shifted.getUTCMonth()]} ${shifted.getUTCFullYear()} ${p(shifted.getUTCHours())}:${p(shifted.getUTCMinutes())}:${p(shifted.getUTCSeconds())} ${sign}${p(Math.floor(absOff / 60))}${p(absOff % 60)}`;
}

// ============================================================
// Direct Privileged Socket Adapters (TCPSocket + SOCKS5/Tor)
// ============================================================

function extractTlsInfoFromTransport(transport) {
  try {
    const secInfo = transport?.securityInfo;
    if (!secInfo) return null;
    const ti = secInfo.QueryInterface ? secInfo.QueryInterface(Ci.nsITransportSecurityInfo) : secInfo;
    const cert = ti.serverCert;
    return {
      protocolVersion: ti.protocolVersion ?? 0,
      cipherName: ti.cipherName || "",
      subject: cert?.subjectName || "",
      issuer: cert?.issuerName || "",
      sha256Fingerprint: cert?.sha256Fingerprint || "",
    };
  } catch (e) {
    return null;
  }
}

async function createTcpSocketAdapter({ host, port, socketType = 2, proxy = null, timeoutMs = 20000 }) {
  // Per-relay SOCKS5/SOCKS4/Tor proxy path (uses nsIProtocolProxyService + nsISocketTransportService)
  if (proxy && proxy.host && proxy.port) {
    return createProxiedTransportAdapter({ host, port, socketType, proxy, timeoutMs });
  }
  const TCPSocketCtor = globalThis.TCPSocket || getMainWin()?.TCPSocket;
  if (!TCPSocketCtor) {
    throw new Error("TCPSocket unavailable in this Thunderbird build.");
  }
  const useSsl = Number(socketType) === 3;
  const sock = new TCPSocketCtor(host, Number(port), {
    binaryType: "arraybuffer",
    useSecureTransport: useSsl,
  });

  let lineBuf = "";
  const lines = [];
  let lineWaiters = [];
  let closedErr = null;
  const dec = new TextDecoder("iso-8859-1");

  const flushWaiters = (err = null) => {
    if (err) closedErr = err;
    while (lineWaiters.length && (lines.length || closedErr)) {
      const w = lineWaiters.shift();
      clearTimeout(w.timer);
      if (lines.length) w.resolve(lines.shift());
      else w.reject(closedErr || new Error("Socket closed."));
    }
  };

  sock.ondata = (ev) => {
    const chunk = ev.data instanceof ArrayBuffer ? new Uint8Array(ev.data) : new Uint8Array(0);
    lineBuf += dec.decode(chunk);
    let idx;
    while ((idx = lineBuf.indexOf("\n")) >= 0) {
      let line = lineBuf.slice(0, idx);
      if (line.endsWith("\r")) line = line.slice(0, -1);
      lines.push(line);
      lineBuf = lineBuf.slice(idx + 1);
    }
    flushWaiters();
  };
  sock.onerror = (ev) => flushWaiters(new Error(ev?.data?.message || ev?.name || "TCP socket error"));
  sock.onclose = () => flushWaiters(new Error("TCP socket closed unexpectedly."));

  await new Promise((resolve, reject) => {
    const t = setTimeout(() => { try { sock.close(); } catch (e) {} reject(new Error(`SMTP connect timeout (${host}:${port})`)); }, timeoutMs);
    sock.onopen = () => { clearTimeout(t); resolve(); };
    const origErr = sock.onerror;
    sock.onerror = (ev) => { clearTimeout(t); origErr(ev); reject(new Error(ev?.data?.message || `TCP connect failed (${host}:${port})`)); };
  });

  return {
    async readLine() {
      if (lines.length) return lines.shift();
      if (closedErr) throw closedErr;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          lineWaiters = lineWaiters.filter(w => w.resolve !== resolve);
          reject(new Error(`SMTP read timeout (${host}:${port})`));
        }, timeoutMs);
        lineWaiters.push({ resolve, reject, timer });
      });
    },
    async write(bytes) {
      const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
      const copy = arr.buffer.slice(arr.byteOffset, arr.byteOffset + arr.byteLength);
      const ok = sock.send(copy);
      if (ok === false) {
        await new Promise((resolve) => { sock.ondrain = () => resolve(); });
      }
    },
    async upgradeToSecure() {
      if (typeof sock.upgradeToSecure !== "function") {
        throw new Error("TCPSocket.upgradeToSecure() not supported.");
      }
      sock.upgradeToSecure();
    },
    getTlsInfo() { return null; },
    async close() {
      try { sock.close(); } catch (e) {}
    },
  };
}

async function createProxiedTransportAdapter({ host, port, socketType = 2, proxy, timeoutMs = 20000 }) {
  const pps = Cc["@mozilla.org/network/protocol-proxy-service;1"].getService(Ci.nsIProtocolProxyService);
  const sts = Cc["@mozilla.org/network/socket-transport-service;1"].getService(Ci.nsISocketTransportService);
  const proxyType = proxy.type === "socks4" ? "socks4" : "socks";
  const flags = Ci.nsIProxyInfo.TRANSPARENT_PROXY_RESOLVES_HOST; // .onion & DNS-over-Tor safe!
  const proxyInfo = (proxy.username && typeof pps.newProxyInfoWithAuth === "function")
    ? pps.newProxyInfoWithAuth(proxyType, proxy.host, Number(proxy.port), proxy.username, proxy.password || "", "", "", flags, -1, null)
    : pps.newProxyInfo(proxyType, proxy.host, Number(proxy.port), "", "", flags, -1, null);

  const socketTypes = Number(socketType) === 3 ? ["ssl"] : (Number(socketType) === 2 ? ["starttls"] : []);
  const transport = sts.createTransport(socketTypes, host, Number(port), proxyInfo, null);
  transport.setTimeout(Ci.nsISocketTransport.TIMEOUT_CONNECT, Math.ceil(timeoutMs / 1000));
  transport.setTimeout(Ci.nsISocketTransport.TIMEOUT_READ_WRITE, Math.ceil(timeoutMs / 1000));

  const inStream = transport.openInputStream(0, 0, 0).QueryInterface(Ci.nsIAsyncInputStream);
  const outStream = transport.openOutputStream(0, 0, 0);
  const binIn = Cc["@mozilla.org/binaryinputstream;1"].createInstance(Ci.nsIBinaryInputStream);
  binIn.setInputStream(inStream);

  let lineBuf = "";
  const lines = [];
  let lineWaiters = [];
  let closedErr = null;

  const pump = () => {
    inStream.asyncWait({
      onInputStreamReady(stream) {
        try {
          const avail = stream.available();
          if (avail === 0) {
            closedErr = new Error("Proxied socket closed.");
            while (lineWaiters.length) {
              const w = lineWaiters.shift();
              clearTimeout(w.timer);
              w.reject(closedErr);
            }
            return;
          }
          lineBuf += binIn.readBytes(avail);
          let idx;
          while ((idx = lineBuf.indexOf("\n")) >= 0) {
            let line = lineBuf.slice(0, idx);
            if (line.endsWith("\r")) line = line.slice(0, -1);
            lines.push(line);
            lineBuf = lineBuf.slice(idx + 1);
          }
          while (lineWaiters.length && lines.length) {
            const w = lineWaiters.shift();
            clearTimeout(w.timer);
            w.resolve(lines.shift());
          }
          pump();
        } catch (e) {
          closedErr = e;
          while (lineWaiters.length) {
            const w = lineWaiters.shift();
            clearTimeout(w.timer);
            w.reject(e);
          }
        }
      },
    }, 0, 0, Services.tm.currentThread);
  };
  pump();

  return {
    async readLine() {
      if (lines.length) return lines.shift();
      if (closedErr) throw closedErr;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          lineWaiters = lineWaiters.filter(w => w.resolve !== resolve);
          reject(new Error(`Proxied SMTP read timeout (${host}:${port})`));
        }, timeoutMs);
        lineWaiters.push({ resolve, reject, timer });
      });
    },
    async write(bytes) {
      const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
      let str = "";
      for (let i = 0; i < arr.length; i += 24576) {
        str += String.fromCharCode(...arr.subarray(i, i + 24576));
      }
      outStream.write(str, str.length);
      outStream.flush();
    },
    async upgradeToSecure() {
      const ctrl = transport.tlsSocketControl || transport.securityInfo?.QueryInterface?.(Ci.nsITLSSocketControl);
      if (ctrl && typeof ctrl.startTLS === "function") ctrl.startTLS();
      else if (ctrl && typeof ctrl.StartTLS === "function") ctrl.StartTLS();
      else throw new Error("SOCKS5 STARTTLS upgrade unavailable on this Thunderbird build.");
    },
    getTlsInfo() { return extractTlsInfoFromTransport(transport); },
    async close() {
      try { inStream.close(); } catch (e) {}
      try { outStream.close(); } catch (e) {}
      try { transport.close(0); } catch (e) {}
    },
  };
}

// ============================================================
// Dual-Mode Local SMTP Server (Loopback Bench + LAN MFP Bridge)
// ============================================================

function startLocalSmtpServer(options = {}) {
  stopLocalSmtpServer();
  const port = Number(options.port) || 0;
  const bindLan = !!options.bindLan;
  const authUser = String(options.authUser || "");
  const authPass = String(options.authPass || "");
  const allowedIps = Array.isArray(options.allowedIps) ? options.allowedIps.filter(Boolean) : [];
  const maxCaptures = options.maxCaptures === 0 ? 0 : (Number(options.maxCaptures) || 500);
  gServerConfig = { bindLan, authUser, authPass, allowedIps, maxCaptures, bridgeConfig: options.bridgeConfig || null };

  const server = Cc["@mozilla.org/network/server-socket;1"].createInstance(Ci.nsIServerSocket);
  // loopbackOnly = !bindLan (127.0.0.1 by default; 0.0.0.0 ONLY when explicitly opted in for LAN MFP/printers!)
  server.init(port, !bindLan, 16);

  server.asyncListen({
    onSocketAccepted(serv, transport) {
      const peerHost = transport.host || "";
      if (allowedIps.length && !allowedIps.includes(peerHost)) {
        try { transport.close(0); } catch (e) {}
        return;
      }
      const inS = transport.openInputStream(0, 0, 0).QueryInterface(Ci.nsIAsyncInputStream);
      const outS = transport.openOutputStream(0, 0, 0);
      const binIn = Cc["@mozilla.org/binaryinputstream;1"].createInstance(Ci.nsIBinaryInputStream);
      binIn.setInputStream(inS);
      const write = (s) => { try { outS.write(s, s.length); outS.flush(); } catch (e) {} };

      let buf = "";
      let inData = false;
      let bdatRemaining = 0;
      let bdatLast = false;
      let dataBuf = "";
      let mailFrom = "";
      let rcptTo = [];
      let authed = !(authUser || authPass);
      let awaitingAuthLogin = 0;
      let awaitingAuthPlain = false;
      let pendingUser = "";

      write("220 FreeRedirect Local SMTP Bridge Ready\r\n");

      const stripEsmtpEnvelope = (raw) => {
        const s = String(raw || "").trim();
        const m = s.match(/^<([^>]*)>/);
        if (m) return `<${m[1]}>`;
        return s.split(/\s+/)[0] || "";
      };

      const recordCapture = () => {
        const rawBytes = new Uint8Array(dataBuf.length);
        for (let i = 0; i < dataBuf.length; i++) rawBytes[i] = dataBuf.charCodeAt(i) & 0xff;
        const cap = {
          id: Services.uuid.generateUUID().toString().replace(/[{}]/g, ""),
          receivedAt: new Date().toISOString(),
          peerHost,
          mailFrom,
          rcptTo: [...rcptTo],
          size: rawBytes.length,
          rawB64: bytesToB64(rawBytes),
          bridgeConfig: gServerConfig?.bridgeConfig || null,
        };
        gLoopbackCaptures.unshift(cap);
        if (maxCaptures > 0 && gLoopbackCaptures.length > maxCaptures) gLoopbackCaptures.length = maxCaptures;
        if (gFireSmtpCapture) gFireSmtpCapture.async(cap);
        write("250 2.0.0 Ok: captured by FreeRedirect\r\n");
        mailFrom = ""; rcptTo = []; dataBuf = "";
      };

      const checkAuthPlainB64 = (b64) => {
        try {
          const parts = atob(b64).split("\0");
          if (parts[1] === authUser && parts[2] === authPass) { authed = true; write("235 2.7.0 Authentication successful\r\n"); }
          else write("535 5.7.8 Authentication failed\r\n");
        } catch (e) { write("535 5.7.8 Auth decode error\r\n"); }
      };

      const handleLine = (line) => {
        if (inData) {
          if (line === ".") {
            inData = false;
            recordCapture();
          } else {
            dataBuf += (line.startsWith("..") ? line.slice(1) : line) + "\r\n";
          }
          return;
        }
        if (awaitingAuthPlain) {
          awaitingAuthPlain = false;
          checkAuthPlainB64(line.trim());
          return;
        }
        if (awaitingAuthLogin === 1) {
          try { pendingUser = atob(line.trim()); } catch (e) { pendingUser = ""; }
          awaitingAuthLogin = 2;
          write("334 UGFzc3dvcmQ6\r\n");
          return;
        }
        if (awaitingAuthLogin === 2) {
          let pass = "";
          try { pass = atob(line.trim()); } catch (e) {}
          awaitingAuthLogin = 0;
          if (pendingUser === authUser && pass === authPass) {
            authed = true;
            write("235 2.7.0 Authentication successful\r\n");
          } else {
            write("535 5.7.8 Authentication failed\r\n");
          }
          return;
        }

        const upper = line.toUpperCase();
        if (upper.startsWith("EHLO")) {
          write("250-FreeRedirect\r\n250-8BITMIME\r\n250-CHUNKING\r\n250-SIZE 52428800\r\n" +
            ((authUser || authPass) ? "250-AUTH PLAIN LOGIN\r\n250-AUTH=LOGIN\r\n" : "") + "250 OK\r\n");
        } else if (upper.startsWith("HELO")) {
          write("250 FreeRedirect\r\n");
        } else if (upper === "AUTH PLAIN") {
          awaitingAuthPlain = true;
          write("334 \r\n");
        } else if (upper.startsWith("AUTH PLAIN ")) {
          checkAuthPlainB64(line.slice(11).trim());
        } else if (upper === "AUTH LOGIN") {
          awaitingAuthLogin = 1;
          write("334 VXNlcm5hbWU6\r\n");
        } else if (upper.startsWith("AUTH LOGIN ")) {
          try { pendingUser = atob(line.slice(11).trim()); } catch (e) { pendingUser = ""; }
          awaitingAuthLogin = 2;
          write("334 UGFzc3dvcmQ6\r\n");
        } else if (upper.startsWith("MAIL FROM:")) {
          if (!authed) { write("530 5.7.0 Authentication required\r\n"); return; }
          mailFrom = stripEsmtpEnvelope(line.slice(10));
          write("250 2.1.0 Ok\r\n");
        } else if (upper.startsWith("RCPT TO:")) {
          if (!authed) { write("530 5.7.0 Authentication required\r\n"); return; }
          rcptTo.push(stripEsmtpEnvelope(line.slice(8)));
          write("250 2.1.5 Ok\r\n");
        } else if (upper.startsWith("BDAT ")) {
          if (!authed) { write("530 5.7.0 Authentication required\r\n"); return; }
          const m = line.match(/^BDAT\s+(\d+)(?:\s+(LAST))?$/i);
          if (!m) { write("501 Syntax error in BDAT\r\n"); return; }
          bdatRemaining = Number(m[1]) || 0;
          bdatLast = !!m[2];
          if (bdatRemaining === 0) {
            if (bdatLast) { bdatLast = false; recordCapture(); }
            else write("250 2.0.0 Chunk OK\r\n");
          }
        } else if (upper === "DATA") {
          if (!authed) { write("530 5.7.0 Authentication required\r\n"); return; }
          inData = true; dataBuf = "";
          write("354 End data with <CR><LF>.<CR><LF>\r\n");
        } else if (upper.startsWith("VRFY")) {
          write("252 Cannot VRFY user, accepting message\r\n");
        } else if (upper.startsWith("HELP")) {
          write("214 FreeRedirect Local SMTP Bridge (ESMTP, 8BITMIME, CHUNKING, AUTH PLAIN/LOGIN)\r\n");
        } else if (upper === "RSET") {
          mailFrom = ""; rcptTo = []; dataBuf = ""; inData = false; bdatRemaining = 0; bdatLast = false;
          write("250 2.0.0 Ok\r\n");
        } else if (upper === "NOOP") {
          write("250 2.0.0 Ok\r\n");
        } else if (upper === "QUIT") {
          write("221 2.0.0 Bye\r\n");
          try { inS.close(); outS.close(); transport.close(0); } catch (e) {}
        } else {
          write("502 Command not implemented\r\n");
        }
      };

      const waitMore = () => {
        inS.asyncWait({
          onInputStreamReady(stream) {
            try {
              const avail = stream.available();
              if (avail === 0) { try { inS.close(); outS.close(); transport.close(0); } catch (e) {} return; }
              buf += binIn.readBytes(avail);
              while (buf.length > 0) {
                if (bdatRemaining > 0) {
                  const take = Math.min(bdatRemaining, buf.length);
                  dataBuf += buf.slice(0, take);
                  buf = buf.slice(take);
                  bdatRemaining -= take;
                  if (bdatRemaining === 0) {
                    if (bdatLast) { bdatLast = false; recordCapture(); }
                    else write("250 2.0.0 Chunk OK\r\n");
                  }
                  continue;
                }
                const idx = buf.indexOf("\n");
                if (idx < 0) break;
                let l = buf.slice(0, idx);
                if (l.endsWith("\r")) l = l.slice(0, -1);
                buf = buf.slice(idx + 1);
                handleLine(l);
              }
              waitMore();
            } catch (e) {}
          },
        }, 0, 0, Services.tm.currentThread);
      };
      waitMore();
    },
    onStopListening() {},
  });

  gServerSocket = server;
  return { ok: true, port: server.port, host: bindLan ? "0.0.0.0" : "127.0.0.1", bindLan };
}

function stopLocalSmtpServer() {
  if (gServerSocket) {
    try { gServerSocket.close(); } catch (e) {}
    gServerSocket = null;
    gServerConfig = null;
  }
  return { ok: true };
}

// ============================================================
// Watch Folder Poller (nsIFile)
// ============================================================

function configureWatchFolder(cfg) {
  if (gWatchTimer) { gWatchTimer.cancel(); gWatchTimer = null; }
  gWatchConfig = cfg && cfg.enabled && cfg.path ? cfg : null;
  if (!gWatchConfig) return { ok: true, enabled: false };

  const intervalMs = Math.max(2000, Number(gWatchConfig.intervalMs) || 5000);
  gWatchTimer = Cc["@mozilla.org/timer;1"].createInstance(Ci.nsITimer);
  gWatchTimer.initWithCallback(async () => {
    try {
      const dir = new FileUtils.File(gWatchConfig.path);
      if (!dir.exists() || !dir.isDirectory()) return;
      const entries = dir.directoryEntries;
      while (entries.hasMoreElements()) {
        const f = entries.getNext().QueryInterface(Ci.nsIFile);
        if (!f.isFile() || !/\.eml$/i.test(f.leafName)) continue;
        const key = `${f.path}:${f.lastModifiedTime}`;
        if (gWatchSeen.has(key)) continue;
        gWatchSeen.add(key);

        const io = globalThis.IOUtils || getMainWin()?.IOUtils;
        const pu = globalThis.PathUtils || getMainWin()?.PathUtils;
        const rawBytes = await io.read(f.path);
        const sidecarPath = f.path.replace(/\.eml$/i, ".json");
        let meta = {};
        try {
          if (await io.exists(sidecarPath)) {
            meta = JSON.parse(await io.readUTF8(sidecarPath));
          }
        } catch (e) {}
        if (gFireWatchJob) {
          gFireWatchJob.async({ path: f.path, filename: f.leafName, rawB64: bytesToB64(rawBytes), meta });
        }
        if (gWatchConfig.moveProcessed) {
          const doneDir = new FileUtils.File(pu.join(gWatchConfig.path, "processed"));
          if (!doneDir.exists()) doneDir.create(Ci.nsIFile.DIRECTORY_TYPE, 0o700);
          f.moveTo(doneDir, f.leafName);
        }
      }
    } catch (e) {}
  }, intervalMs, Ci.nsITimer.TYPE_REPEATING_SLACK);
  return { ok: true, enabled: true, path: gWatchConfig.path, intervalMs };
}

// ============================================================
// Main ExtensionAPI Class
// ============================================================

var smr = class extends ExtensionCommon.ExtensionAPI {
  onStartup() {
    const { extension } = this;
    const resProto = Cc["@mozilla.org/network/protocol;1?name=resource"]
      .getService(Ci.nsISubstitutingProtocolHandler);
    const uri = Services.io.newURI("", null, extension.rootURI);
    resProto.setSubstitutionWithFlags("freeredirect", uri, resProto.ALLOW_CONTENT_ACCESS);
    ensureSharedLibs();
  }

  onShutdown(isAppShutdown) {
    if (isAppShutdown) return;
    stopLocalSmtpServer();
    if (gWatchTimer) { gWatchTimer.cancel(); gWatchTimer = null; }
    Services.obs.notifyObservers(null, "startupcache-invalidate");
  }

  getAPI(context) {
    if (!gContext) {
      gContext = context;
      context.callOnClose(this);
      m3p = getMainWin();
      ensureSharedLibs();
      gFilterUseCount = redirectFilterWrapper.onStartup();
      if (gFireFilterUseCount) gFireFilterUseCount.async(gFilterUseCount);
    }

    return {
      smr: {
        getCapabilities: async () => ({
          experiment: true,
          nativeDns: !!DNS,
          tcpSocket: !!(globalThis.TCPSocket || getMainWin()?.TCPSocket),
          socks5Proxy: true,
          serverSocket: true,
          watchFolder: true,
          directMx: !!DNS,
          version: "5.0.0",
        }),

        resolveTxt: async (hostname) => {
          if (!DNS) throw new Error("DNS.sys.mjs unavailable in this Thunderbird build.");
          const recs = await DNS.txt(String(hostname || "").trim());
          // Verified comm-central DNS.worker.mjs shape: TXTRecord { strings: string[], type, nsclass, ttl }
          return (recs || []).map(r => Array.isArray(r.strings) ? r.strings.join("") : String(r.data || r || ""));
        },

        resolveMx: async (hostname) => {
          if (!DNS) throw new Error("DNS.sys.mjs unavailable in this Thunderbird build.");
          const recs = await DNS.mx(String(hostname || "").trim());
          // Verified comm-central DNS.worker.mjs shape: MXRecord { prio, host, type, nsclass, ttl }
          return (recs || []).map(r => ({ prio: Number(r.prio) || 0, host: String(r.host || "").toLowerCase() }))
            .sort((a, b) => a.prio - b.prio);
        },

        resolveSrv: async (hostname) => {
          if (!DNS) throw new Error("DNS.sys.mjs unavailable in this Thunderbird build.");
          const recs = await DNS.srv(String(hostname || "").trim());
          return (recs || []).map(r => ({ prio: Number(r.prio) || 0, weight: Number(r.weight) || 0, host: String(r.host || "").toLowerCase(), port: Number(r.port) || 0 }))
            .sort((a, b) => a.prio - b.prio || b.weight - a.weight);
        },

        queryDnsTcp: async ({ host, port = 53, tls = false, queryB64, timeoutMs = 10000 }) => {
          const TCPSocketCtor = globalThis.TCPSocket || getMainWin()?.TCPSocket;
          if (!TCPSocketCtor) throw new Error("TCPSocket unavailable in this Thunderbird build.");
          if (!host || !queryB64) throw new Error("queryDnsTcp requires host and queryB64.");
          const qBytes = b64ToBytes(queryB64);
          const framed = new Uint8Array(2 + qBytes.length);
          framed[0] = (qBytes.length >>> 8) & 0xff;
          framed[1] = qBytes.length & 0xff;
          framed.set(qBytes, 2);
          const sock = new TCPSocketCtor(String(host).trim(), Number(port) || (tls ? 853 : 53), {
            binaryType: "arraybuffer",
            useSecureTransport: !!tls,
          });
          const chunks = [];
          let total = 0;
          let expected = -1;
          const respBytes = await new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
              try { sock.close(); } catch (e) {}
              reject(new Error(`DNS TCP/DoT timeout (${host}:${port})`));
            }, Number(timeoutMs) || 10000);
            const fail = (err) => { clearTimeout(timer); try { sock.close(); } catch (e) {} reject(err); };
            sock.onopen = () => { sock.send(framed.buffer); };
            sock.ondata = (ev) => {
              const part = new Uint8Array(ev.data);
              chunks.push(part);
              total += part.length;
              if (expected < 0 && total >= 2) {
                const flat = new Uint8Array(total);
                let o = 0; for (const c of chunks) { flat.set(c, o); o += c.length; }
                expected = 2 + ((flat[0] << 8) | flat[1]);
              }
              if (expected >= 2 && total >= expected) {
                clearTimeout(timer);
                const flat = new Uint8Array(total);
                let o = 0; for (const c of chunks) { flat.set(c, o); o += c.length; }
                try { sock.close(); } catch (e) {}
                resolve(flat.subarray(2, expected));
              }
            };
            sock.onerror = (ev) => fail(new Error(ev?.data?.message || `DNS TCP/DoT socket error (${host}:${port})`));
            sock.onclose = () => {
              if (expected >= 2 && total >= expected) return;
              fail(new Error(`DNS TCP/DoT socket closed early (${total}B)`));
            };
          });
          return { ok: true, responseB64: bytesToB64(respBytes) };
        },

        sendDirectSmtp: async (params) => {
          ensureSharedLibs();
          if (!smtpWire) throw new Error("resource://freeredirect/lib/smtp_wire.js failed to load.");
          const adapter = await createTcpSocketAdapter({
            host: params.host,
            port: Number(params.port) || 587,
            socketType: params.socketType ?? 2,
            proxy: params.proxy || null,
            timeoutMs: Number(params.timeoutMs) || 25000,
          });
          return smtpWire.sendOverAdapter(adapter, {
            ...params,
            rawBytes: params.rawB64 ? b64ToBytes(params.rawB64) : new Uint8Array(0),
          });
        },

        sendDirectMx: async (params) => {
          ensureSharedLibs();
          if (!DNS) throw new Error("DNS.sys.mjs required for Direct-to-MX.");
          if (!smtpWire) throw new Error("smtp_wire.js unavailable.");
          const byDomain = new Map();
          for (const r of params.recipients || []) {
            const addr = typeof r === "string" ? r : r.email;
            const bare = (String(addr).match(/<([^<>]+)>\s*$/)?.[1] || addr).trim();
            const dom = bare.slice(bare.lastIndexOf("@") + 1).toLowerCase();
            if (!byDomain.has(dom)) byDomain.set(dom, []);
            byDomain.get(dom).push(r);
          }
          const rawBytes = params.rawB64 ? b64ToBytes(params.rawB64) : new Uint8Array(0);
          const results = [];
          for (const [dom, rcpts] of byDomain) {
            const mxList = (await DNS.mx(dom) || []).map(x => ({ prio: Number(x.prio) || 0, host: String(x.host || "").toLowerCase() })).sort((a, b) => a.prio - b.prio);
            const hosts = mxList.length ? mxList.map(x => x.host) : [dom];
            let sent = null;
            for (const host of hosts) {
              if (!host || host === ".") continue;
              try {
                const adapter = await createTcpSocketAdapter({ host, port: Number(params.port) || 25, socketType: params.socketType ?? 2, proxy: params.proxy || null, timeoutMs: Number(params.timeoutMs) || 20000 });
                sent = await smtpWire.sendOverAdapter(adapter, {
                  rawBytes,
                  envFrom: params.envFrom || "",
                  recipients: rcpts,
                  ehloHost: params.ehloHost || "localhost",
                  socketType: params.socketType ?? 2,
                  authMethod: "NONE",
                  requireTls: !!params.requireTls,
                  useChunking: !!params.useChunking,
                  dsn: params.dsn || null,
                });
                if (sent.status === 0) break;
              } catch (e) {
                sent = { status: 0x80553121, serverMsg: e.message || String(e), mxHost: host };
              }
            }
            results.push({ domain: dom, mxTried: hosts, ...(sent || { status: 0x80553120, serverMsg: "No MX hosts found" }) });
          }
          const allOk = results.every(r => r.status === 0);
          return {
            status: allOk ? 0 : (results.find(r => r.status !== 0)?.status || 0x80004005),
            serverMsg: results.map(r => `${r.domain}: ${r.status === 0 ? "OK" : r.serverMsg}`).join("; "),
            transcript: results.flatMap(r => r.transcript || []),
            results,
          };
        },

        testRelay: async (params) => {
          ensureSharedLibs();
          if (!smtpWire) throw new Error("smtp_wire.js unavailable.");
          const adapter = await createTcpSocketAdapter({
            host: params.host,
            port: Number(params.port) || 587,
            socketType: params.socketType ?? 2,
            proxy: params.proxy || null,
            timeoutMs: Number(params.timeoutMs) || 15000,
          });
          return smtpWire.probeOverAdapter(adapter, params);
        },

        // Raw TCP writer for LAN JetDirect (port 9100) / LPR (port 515) printers
        sendRawTcp: async ({ host, port, dataB64, expectReply = false, timeoutMs = 15000 }) => {
          const adapter = await createTcpSocketAdapter({ host, port: Number(port) || 9100, socketType: 0, timeoutMs });
          try {
            await adapter.write(b64ToBytes(dataB64));
            let reply = "";
            if (expectReply) {
              try { reply = await adapter.readLine(); } catch (e) {}
            }
            return { ok: true, reply };
          } finally {
            await adapter.close().catch(() => {});
          }
        },

        startLoopbackSmtp: async (options) => startLocalSmtpServer(options || {}),
        stopLoopbackSmtp: async () => stopLocalSmtpServer(),
        getLoopbackCaptures: async () => gLoopbackCaptures,
        clearLoopbackCaptures: async () => { gLoopbackCaptures = []; return { ok: true }; },

        configureWatchFolder: async (cfg) => configureWatchFolder(cfg),
        pickWatchFolder: async () => {
          const fp = Cc["@mozilla.org/filepicker;1"].createInstance(Ci.nsIFilePicker);
          const win = getMainWin();
          fp.init(win?.browsingContext || win, "Select FreeRedirect Watch Folder", Ci.nsIFilePicker.modeGetFolder);
          const rv = await new Promise(r => fp.open(r));
          if (rv !== Ci.nsIFilePicker.returnOK) return null;
          return fp.file.path;
        },

        listSmtpServers: async function () {
          const out = [];
          const defKey = MailServices.outgoingServer.defaultServer?.key || "";
          for (const srv of MailServices.outgoingServer.servers) {
            let hostname = "", port = 0;
            try {
              const smtp = srv.QueryInterface(Ci.nsISmtpServer);
              hostname = smtp.hostname || "";
              port = smtp.port || 0;
            } catch (e) {}
            out.push({
              key: srv.key,
              type: srv.type || "smtp",
              description: srv.description || "",
              hostname,
              port,
              username: srv.username || "",
              socketType: srv.socketType ?? 0,
              authMethod: srv.authMethod ?? 0,
              isDefault: srv.key === defKey,
            });
          }
          return out;
        },

        setFilterPreset: async function (config) {
          gFilterPreset = config || null;
          return true;
        },

        sendPrepared: async function (job) {
          ensureSharedLibs();
          const identity = job.identityId ? MailServices.accounts.getIdentity(job.identityId) : null;

          // Prefer direct TCPSocket SMTP (ZERO identity mutation!) for ad-hoc relays and non-OAuth2 TB SMTP servers
          if (smtpWire && job.preferDirect !== false) {
            let targetRelay = job.adHocRelay || null;
            if (!targetRelay && job.smtpServerKey) {
              for (const srv of MailServices.outgoingServer.servers) {
                if (srv.key === job.smtpServerKey && srv.authMethod !== 10 /* not OAuth2 */) {
                  try {
                    const smtp = srv.QueryInterface(Ci.nsISmtpServer);
                    targetRelay = {
                      host: smtp.hostname,
                      port: smtp.port,
                      socketType: srv.socketType,
                      username: srv.username || "",
                      password: srv.password || "",
                      authMethod: "AUTO",
                    };
                  } catch (e) {}
                  break;
                }
              }
            }
            if (targetRelay && targetRelay.host && targetRelay.authMethod !== 10) {
              const adapter = await createTcpSocketAdapter({
                host: targetRelay.host,
                port: Number(targetRelay.port) || 587,
                socketType: targetRelay.socketType ?? 2,
                proxy: targetRelay.proxy || null,
                timeoutMs: Number(job.timeoutMs) || 25000,
              });
              const res = await smtpWire.sendOverAdapter(adapter, {
                rawBytes: b64ToBytes(job.rawB64),
                envFrom: job.envFrom || "",
                recipients: job.recipients || [],
                ehloHost: targetRelay.ehloHost || job.ehloHost || "localhost",
                protocol: targetRelay.protocol || "ESMTP",
                socketType: targetRelay.socketType ?? 2,
                username: targetRelay.username || "",
                password: targetRelay.password || "",
                oauthToken: targetRelay.oauthToken || "",
                authMethod: targetRelay.authMethod || "AUTO",
                requireTls: !!job.requireTls || !!targetRelay.requireTls,
                useChunking: !!job.useChunking || !!targetRelay.useChunking,
                dsn: job.dsn || null,
                keepBccHeader: !!job.keepBccHeader,
              });
              if (res.status === 0 && job.markMsgId) {
                try {
                  const mh = context.extension.messageManager.get(job.markMsgId);
                  if (mh) markAsRedirected(mh, true);
                } catch (e) {}
              }
              return res;
            }
          }

          // Fallback: Thunderbird nsIMsgSend (solely for OAuth2 authMethod=10 or explicit TB-native sends)
          if (!identity) throw new Error("Selected SMTP identity no longer exists.");
          const pu = globalThis.PathUtils || getMainWin()?.PathUtils;
          const tmpFile = new FileUtils.File(pu.join(pu.tempDir, "tb_freeredirect_queue.tmp"));
          tmpFile.createUnique(tmpFile.NORMAL_FILE_TYPE, parseInt("0600", 8));
          const fos = Cc["@mozilla.org/network/file-output-stream;1"].createInstance(Ci.nsIFileOutputStream);
          try {
            fos.init(tmpFile, -1, parseInt("0600", 8), 0);
            const rawBin = atob(job.rawB64);
            for (let pos = 0; pos < rawBin.length; pos += 65536) {
              const part = rawBin.slice(pos, pos + 65536);
              fos.write(part, part.length);
            }
            fos.close();
          } catch (e) {
            try { fos.close(); } catch (_) {}
            try { tmpFile.remove(false); } catch (_) {}
            throw e;
          }

          const identityFrom = MailServices.headerParser.makeMimeHeader([{ name: identity.fullName, email: identity.email }], 1);
          let envFrom = "";
          if (typeof job.envFrom === "string" && job.envFrom.trim()) {
            const trimmed = job.envFrom.trim();
            if (/[\r\n\0]/.test(trimmed)) throw new Error("Invalid SMTP MAIL FROM value");
            envFrom = trimmed === "<>" ? "<>" : (trimmed.match(/<([^<>]+)>\s*$/)?.[1] || trimmed).trim();
          }
          const compFields = Cc["@mozilla.org/messengercompose/composefields;1"].createInstance(Ci.nsIMsgCompFields);
          const normKind = (a) => String(a?.to || a?.type || "TO").toUpperCase();
          const toList = (job.recipients || []).filter(a => normKind(a) === "TO").map(a => a.email).join(",");
          const ccList = (job.recipients || []).filter(a => normKind(a) === "CC").map(a => a.email).join(",");
          const bccList = (job.recipients || []).filter(a => normKind(a) === "BCC").map(a => a.email).join(",");
          if (toList) compFields.to = toList;
          if (ccList) compFields.cc = ccList;
          if (bccList) compFields.bcc = bccList;
          compFields.from = envFrom || identityFrom;
          // Arbitrary FCC folder URI/ID override (not locked to identity.fccFolder!)
          let resolvedFcc = job.fccFolderUri || "";
          if (!resolvedFcc && job.fccFolderId) {
            try { resolvedFcc = context.extension.folderManager.get(job.fccFolderId)?.URI || ""; } catch (e) {}
          }
          compFields.fcc = resolvedFcc ? resolvedFcc : (job.copy2sent ? identity.fccFolder : "nocopy://");
          compFields.fcc2 = "";

          let msgHdr = null;
          if (job.markMsgId) {
            try {
              msgHdr = context.extension.messageManager.get(job.markMsgId);
              if (msgHdr) markAsRedirected(msgHdr, true);
            } catch (e) {}
          }

          const hasEnvOverride = Boolean(envFrom);
          if (hasEnvOverride) acquireUseSenderPref();
          const smtpToken = acquireSmtpOverride(identity, job.smtpServerKey || "", job.adHocRelay || null);

          return await new Promise((resolve) => {
            let done = false;
            const finish = (status, serverMsg) => {
              if (done) return;
              done = true;
              if (hasEnvOverride) releaseUseSenderPref();
              releaseSmtpOverride(smtpToken);
              if (status && msgHdr) {
                try { markAsRedirected(msgHdr, false); } catch (e) {}
              }
              if (status) {
                try { tmpFile.remove(false); } catch (e) {}
              }
              resolve({ status: Number(status) || 0, serverMsg: serverMsg || "" });
            };
            const listener = {
              QueryInterface(iid) {
                if (iid.equals(Ci.nsIMsgSendListener) || iid.equals(Ci.nsIMsgCopyServiceListener) || iid.equals(Ci.nsISupports)) return this;
                throw Components.results.NS_NOINTERFACE;
              },
              onProgress() {},
              onStartSending() {},
              onStopSending(aMsgID, aStatus, aMsg) { finish(aStatus, aMsg); },
              onGetDraftFolderURI() {},
              onStatus() {},
              onSendNotPerformed(aMsgID, aStatus) { finish(aStatus || 0x80004005, "Send not performed"); },
              onTransportSecurityError(msgID, status, secInfo, location) {
                finish(status || 0x805a0000, location ? "TLS error: " + location : "TLS transport security error");
              },
            };
            try {
              const msgSend = Cc["@mozilla.org/messengercompose/send;1"].createInstance(Ci.nsIMsgSend);
              msgSend.sendMessageFile(identity, job.accountId || "", compFields, tmpFile, true, false, msgSend.nsMsgDeliverNow, null, listener, null, smtpToken.password || "");
            } catch (e) {
              finish(e.result || 0x80004005, e.message || String(e));
            }
          });
        },

        preview: async function ({ id, addresses, custom }) {
          const identity = MailServices.accounts.getIdentity(id);
          const fields = Cc["@mozilla.org/messengercompose/composefields;1"].createInstance(Ci.nsIMsgCompFields);
          fields.from = MailServices.headerParser.makeMimeHeader([{ name: identity.fullName, email: identity.email }], 1);
          for (const key of ["to", "cc", "bcc"]) {
            fields[key] = (addresses || []).filter(a => a.to === key.toUpperCase()).map(a => a.email).join(",");
          }
          fields.messageId = "<generated-at-send>";
          return { headers: getResentHeaders(fields, identity, custom), from: fields.from };
        },

        init: async function (options) {
          prefs = options;
          const win = getMainWin();
          if (initcalled) return { width: win?.screen?.width || 1280, height: win?.screen?.height || 800 };
          const timer = Cc["@mozilla.org/timer;1"].createInstance(Ci.nsITimer);
          timer.initWithCallback(() => { stylesheets(context, true); }, 1000, Ci.nsITimer.TYPE_ONE_SHOT);
          Services.obs.addObserver(observer, "fr_laurentium", false);
          initcalled = true;
          return { width: win?.screen?.width || 1280, height: win?.screen?.height || 800 };
        },

        redirect: async function (mhs, rts, params, windowId, options) {
          prefs = options;
          for (const wid in windows) {
            if (!windows[wid].fire) delete windows[wid];
          }
          const win = windows[windowId];
          win.window = context.extension.windowManager.get(windowId, context).window;
          win.mhs = mhs;
          win.msgCount = mhs.length;
          win.doneCount = 0;
          mhs.forEach(mh => {
            if (mh.sending) {
              mh.state = "waiting";
              mh.msgHdr = context.extension.messageManager.get(mh.id);
              win?.fire?.async({ msgid: mh.id, type: "waiting" });
            }
          });
          win.allowResend = false;
          win.params = params;
          const resent = {};
          rts.forEach(addr => {
            resent[addr.to] = resent[addr.to] ? resent[addr.to] + "," : "";
            resent[addr.to] += addr.email;
          });
          win.resent = resent;
          win.slot = true;
          win.accountId = params.accountId;
          win.identity = MailServices.accounts.getIdentity(params.identityId);
          Services.obs.notifyObservers({ windowId }, "fr_laurentium", "convert");
        },

        abort: async function (windowId, msgId) {
          if (msgId) {
            const msg = windows[windowId]?.mhs?.find(m => m.id == msgId);
            if (!msg) return;
            if (msg.msgSend) msg.msgSend.abort();
            msg.state = "abort";
            if (msg.tmpFile) try { msg.tmpFile.remove(false); } catch (e) {}
          } else {
            for (const msg of windows[windowId]?.mhs || []) {
              if (msg.sending && msg.state !== "finished" && !msg?.msgSend) {
                msg.state = "abort";
                if (msg.tmpFile) try { msg.tmpFile.remove(false); } catch (e) {}
                markAsRedirected(msg.msgHdr, false);
                windows[windowId]?.fire?.async({ msgid: msg.id, type: "aborted", state: 1, allowResend: 1 });
              }
            }
            for (const msg of windows[windowId]?.mhs || []) {
              if (msg.msgSend) msg.msgSend.abort();
            }
          }
        },

        onMailSent: new ExtensionCommon.EventManager({
          context,
          name: "smr.onMailSent",
          register(fire, windowIdparam) {
            const windowId = windowIdparam;
            windows[windowId] = { fire };
            return function () {
              if (!windows[windowId]) return;
              windows[windowId].fire = null;
              if (windows[windowId].mhs) for (const msg of windows[windowId].mhs) {
                if (msg.msgSend) msg.msgSend.abort();
                msg.state = "abort";
              }
              delete windows[windowId];
            };
          },
        }).api(),

        onFilterUseCount: new ExtensionCommon.EventManager({
          context,
          name: "smr.onFilterUseCount",
          register(fire) {
            gFireFilterUseCount = fire;
            if (gFilterUseCount !== undefined) gFireFilterUseCount.async(gFilterUseCount);
            return function () { gFireFilterUseCount = null; };
          },
        }).api(),

        onSmtpCapture: new ExtensionCommon.EventManager({
          context,
          name: "smr.onSmtpCapture",
          register(fire) {
            gFireSmtpCapture = fire;
            return function () { gFireSmtpCapture = null; };
          },
        }).api(),

        onWatchJob: new ExtensionCommon.EventManager({
          context,
          name: "smr.onWatchJob",
          register(fire) {
            gFireWatchJob = fire;
            return function () { gFireWatchJob = null; };
          },
        }).api(),
      },
    };
  }

  close() {
    if (useSenderOverrideCount > 0 && savedUseSenderPref === false) {
      try { Services.prefs.setBoolPref("mail.smtp.useSenderForSmtpMailFrom", false); } catch (e) {}
    }
    useSenderOverrideCount = 0;
    savedUseSenderPref = null;
    cleanupAllSmtpOverrides();
    stopLocalSmtpServer();
    if (gWatchTimer) { gWatchTimer.cancel(); gWatchTimer = null; }
    try { Services.obs.removeObserver(observer, "fr_laurentium"); } catch (e) {}
    redirectFilterWrapper.onShutdown();
    stylesheets(gContext, false);
  }
};

function stylesheets(context, load) {
  const sss = Cc["@mozilla.org/content/style-sheet-service;1"].getService(Ci.nsIStyleSheetService);
  const uri = Services.io.newURI(context.extension.getURL("skin/simplemailredirection.css"), null, null);
  if (load) sss.loadAndRegisterSheet(uri, sss.USER_SHEET);
  else sss.unregisterSheet(uri, sss.USER_SHEET);
}

// ============================================================
// Legacy nsIMsgSend helpers (OAuth2 fallback & stream path)
// ============================================================
const MAX_HEADER_LENGTH = 1048576;
let useSenderOverrideCount = 0;
let savedUseSenderPref = null;
function acquireUseSenderPref() {
  if (useSenderOverrideCount === 0) {
    const cur = Services.prefs.getBoolPref("mail.smtp.useSenderForSmtpMailFrom", true);
    if (!cur) {
      savedUseSenderPref = false;
      Services.prefs.setBoolPref("mail.smtp.useSenderForSmtpMailFrom", true);
    } else savedUseSenderPref = null;
  }
  useSenderOverrideCount++;
}
function releaseUseSenderPref() {
  if (useSenderOverrideCount > 0) {
    useSenderOverrideCount--;
    if (useSenderOverrideCount === 0 && savedUseSenderPref === false) {
      Services.prefs.setBoolPref("mail.smtp.useSenderForSmtpMailFrom", false);
      savedUseSenderPref = null;
    }
  }
}

const activeSmtpOverrides = new Map();
const activeTempServers = new Set();

function acquireSmtpOverride(identity, smtpServerKey, adHocRelay) {
  const token = { identity, tempServer: null, swapped: false, password: "" };
  if (!identity) return token;
  let targetKey = "";
  if (adHocRelay && adHocRelay.host) {
    const outServer = MailServices.outgoingServer.createServer("smtp");
    const smtp = outServer.QueryInterface(Ci.nsISmtpServer);
    smtp.hostname = String(adHocRelay.host).trim();
    smtp.port = Number(adHocRelay.port) || 587;
    outServer.socketType = Number(adHocRelay.socketType ?? 2);
    outServer.username = String(adHocRelay.username || "");
    outServer.authMethod = outServer.username ? Number(adHocRelay.authMethod || 3) : 1;
    outServer.description = "FreeRedirect Temporary Relay";
    if (adHocRelay.password) {
      token.password = String(adHocRelay.password);
      try { outServer.password = token.password; } catch (e) {}
    }
    token.tempServer = outServer;
    activeTempServers.add(outServer);
    targetKey = outServer.key;
  } else if (smtpServerKey) {
    targetKey = String(smtpServerKey);
  }
  if (targetKey) {
    let entry = activeSmtpOverrides.get(identity.key);
    if (!entry) {
      entry = { identity, origKey: identity.smtpServerKey, count: 0 };
      activeSmtpOverrides.set(identity.key, entry);
    }
    entry.count++;
    identity.smtpServerKey = targetKey;
    token.swapped = true;
  }
  return token;
}

function releaseSmtpOverride(token) {
  if (!token) return;
  if (token.swapped && token.identity) {
    token.swapped = false;
    const entry = activeSmtpOverrides.get(token.identity.key);
    if (entry) {
      entry.count--;
      if (entry.count <= 0) {
        try { entry.identity.smtpServerKey = entry.origKey; } catch (e) {}
        activeSmtpOverrides.delete(token.identity.key);
      }
    }
  }
  if (token.tempServer) {
    const srv = token.tempServer;
    token.tempServer = null;
    activeTempServers.delete(srv);
    try { MailServices.outgoingServer.deleteServer(srv); } catch (e) {}
  }
}

function cleanupAllSmtpOverrides() {
  for (const [, entry] of activeSmtpOverrides) {
    try { entry.identity.smtpServerKey = entry.origKey; } catch (e) {}
  }
  activeSmtpOverrides.clear();
  for (const srv of activeTempServers) {
    try { MailServices.outgoingServer.deleteServer(srv); } catch (e) {}
  }
  activeTempServers.clear();
}

const observer = {
  observe: function (subject, topic, data) {
    if (topic !== "fr_laurentium") return;
    const windowId = subject?.wrappedJSObject.windowId;
    const win = windows[windowId];
    if (!win) return;

    if (data === "convert") {
      const nextMsg = win.mhs.find(msg => msg.sending && msg.state === "waiting");
      if (nextMsg) {
        nextMsg.state = "converting";
        prepareMessage(nextMsg.msgHdr, win.accountId, win.identity, win.params, win.resent, windowId, nextMsg.id);
      }
    }
    if (data === "convert" || data === "send") {
      const nextSend = windowId < 0 ? win : win.mhs.find(msg => msg.sending && msg.state === "converted");
      if (nextSend && win.slot) {
        nextSend.state = "sending";
        const useOverridePref = !!nextSend.hasMailFromOverride;
        if (useOverridePref) acquireUseSenderPref();
        const smtpToken = acquireSmtpOverride(win.identity, nextSend.smtpServerKey || win.params?.smtpServerKey || "", nextSend.adHocRelay || win.params?.adHocRelay || null);
        const msgSendListener = new nsMsgSendListener(nextSend.id, windowId, nextSend.uri, nextSend.tmpFile, useOverridePref, smtpToken);
        const msgSend = Cc["@mozilla.org/messengercompose/send;1"].createInstance(Ci.nsIMsgSend);
        nextSend.msgSend = msgSend;
        try {
          msgSend.sendMessageFile(win.identity, win.accountId, nextSend.compFields, nextSend.tmpFile, true, false, msgSend.nsMsgDeliverNow, null, msgSendListener, null, smtpToken.password || "");
        } catch (e) {
          if (msgSendListener.releasePref) { msgSendListener.releasePref = false; releaseUseSenderPref(); }
          if (msgSendListener.smtpToken) { const tok = msgSendListener.smtpToken; msgSendListener.smtpToken = null; releaseSmtpOverride(tok); }
          throw e;
        }
        win.slot = false;
      }
    }
    if (windowId > 0 && !win.msgCount && !win.allowResend) delete windows[windowId];
  },
};

async function prepareMessage(msgHdr, accountId, identity, params, resent, windowId, msgId) {
  if (windowId) windows[windowId]?.fire?.async({ msgid: msgId, type: "converting" });
  else msgId = msgHdr.messageKey;
  markAsRedirected(msgHdr, true);

  const msgUri = msgHdr.folder.generateMessageURI(msgHdr.messageKey);
  const identityFrom = MailServices.headerParser.makeMimeHeader([{ name: identity.fullName, email: identity.email }], 1);
  const rawEnvFrom = params.envFroms?.[msgId] ?? (params.custom?.matchFromEnv ? "" : (params.custom?.mailFrom || ""));
  let envFrom = "";
  if (typeof rawEnvFrom === "string" && rawEnvFrom.trim()) {
    const trimmed = rawEnvFrom.trim();
    if (/[\r\n\0]/.test(trimmed)) throw new Error("Invalid SMTP MAIL FROM value");
    envFrom = trimmed === "<>" ? "<>" : (trimmed.match(/<([^<>]+)>\s*$/)?.[1] || trimmed).trim();
  }
  const msgCompFields = Cc["@mozilla.org/messengercompose/composefields;1"].createInstance(Ci.nsIMsgCompFields);
  if (resent.TO) msgCompFields.to = resent.TO;
  if (resent.CC) msgCompFields.cc = resent.CC;
  if (resent.BCC) msgCompFields.bcc = resent.BCC;
  msgCompFields.from = envFrom || identityFrom;
  msgCompFields.fcc = params.fccFolderUri ? params.fccFolderUri : (params.copy2sent ? identity.fccFolder : "nocopy://");
  msgCompFields.fcc2 = "";

  let envHost = null;
  if (envFrom && envFrom !== "<>" && envFrom.includes("@")) {
    envHost = envFrom.slice(envFrom.lastIndexOf("@") + 1).replace(/[>\s]/g, "") || null;
  }
  msgCompFields.messageId = Cc["@mozilla.org/messengercompose/computils;1"]
    .createInstance(Ci.nsIMsgCompUtils)
    .msgGenerateMessageId(identity, envHost);

  resentMessage(msgId, windowId, msgUri, accountId, msgCompFields, identity, {
    ...params.custom,
    ...params.bodies?.[msgId],
    _identityFrom: identityFrom,
    _hasMailFromOverride: Boolean(envFrom),
    _smtpServerKey: params.smtpServerKey || "",
    _adHocRelay: params.adHocRelay || null,
  }, params.rewrite);
}

function nsMsgSendListener(msgId, windowId, msgUri, tmpFile, releasePref = false, smtpToken = null) {
  this.msgId = msgId; this.windowId = windowId; this.msgUri = msgUri; this.tmpFile = tmpFile;
  this.size = tmpFile.fileSize; this.releasePref = releasePref; this.smtpToken = smtpToken;
}
nsMsgSendListener.prototype = {
  QueryInterface(iid) {
    if (iid.equals(Ci.nsIMsgSendListener) || iid.equals(Ci.nsIMsgCopyServiceListener) || iid.equals(Ci.nsISupports)) return this;
    throw Components.results.NS_NOINTERFACE;
  },
  onProgress() {},
  onStartSending() {
    if (this.windowId < 0) return;
    windows[this.windowId]?.fire?.async({ msgid: this.msgId, type: "sending", size: this.size });
  },
  onStopSending(aMsgID, aStatus, aMsg) {
    if (this.releasePref) { this.releasePref = false; releaseUseSenderPref(); }
    if (this.smtpToken) { const tok = this.smtpToken; this.smtpToken = null; releaseSmtpOverride(tok); }
    if (this.windowId && !windows[this.windowId]) return;
    let allowResend = "";
    if (aStatus) {
      allowResend = "sendError";
      try { this.tmpFile.remove(false); } catch (e) {}
      markAsRedirected(this.msgUri, false);
    }
    if (this.windowId > 0) {
      const win = windows[this.windowId];
      win.doneCount++;
      const msg = win.mhs.find(m => m.id == this.msgId);
      if (msg) { msg.msgSend = null; msg.state = aStatus ? "failed" : "finished"; }
      win?.fire?.async({ msgid: this.msgId, type: "finished", state: aStatus, serverMsg: aMsg || "", allowResend });
      win.slot = true;
      Services.obs.notifyObservers({ windowId: this.windowId }, "fr_laurentium", "send");
    }
  },
  onGetDraftFolderURI() {},
  onStatus() {},
  onSendNotPerformed(aMsgID, aStatus) { this.onStopSending(aMsgID, aStatus || 0x80004005, "Send not performed"); },
  onTransportSecurityError(msgID, status, secInfo, location) { this.onStopSending(msgID, status || 0x805a0000, location || "TLS error"); },
};

function resentMessage(msgId, windowId, uri, accountId, msgCompFields, identity, custom, changeFrom) {
  ensureSharedLibs();
  const pu = globalThis.PathUtils || getMainWin()?.PathUtils;
  const tmpFile = new FileUtils.File(pu.join(pu.tempDir, "tb_freeredirect.tmp"));
  tmpFile.createUnique(tmpFile.NORMAL_FILE_TYPE, parseInt("0600", 8));
  const aFileOutputStream = Cc["@mozilla.org/network/file-output-stream;1"].createInstance(Ci.nsIFileOutputStream);
  aFileOutputStream.init(tmpFile, -1, parseInt("0600", 8), 0);

  if (custom.rawSource && custom.rawB64) {
    const rawBin = atob(custom.rawB64);
    if (custom.rawPrependResent && custom.block !== false) {
      const rh = getResentHeaders(msgCompFields, identity, { ...custom, bodyHeader: "", edits: {}, rawHeaders: [], reply: "", dropReply: false, skipDefaultCustom: true });
      aFileOutputStream.write(rh, rh.length);
    }
    for (let pos = 0; pos < rawBin.length; pos += 65536) {
      const part = rawBin.slice(pos, pos + 65536);
      aFileOutputStream.write(part, part.length);
    }
    aFileOutputStream.close();
    const win = windowId ? windows[windowId] : null;
    if (win) {
      const m = win.mhs.find(x => x.id == msgId);
      if (m) { m.tmpFile = tmpFile; m.compFields = msgCompFields; m.uri = uri; m.state = "converted"; m.hasMailFromOverride = !!custom._hasMailFromOverride; m.smtpServerKey = custom._smtpServerKey || ""; m.adHocRelay = custom._adHocRelay || null; }
      win.fire?.async({ msgid: msgId, type: "converted" });
      Services.obs.notifyObservers({ windowId }, "fr_laurentium", "send");
    }
    return;
  }

  let resenthdrs = getResentHeaders(msgCompFields, identity, custom);
  let buf = "", inHeader = true, leftovers = "", skipping = false, inFrom = false, replyTo = "", haveReplyTo = false;
  const rawNames = new Set((custom.rawHeaders || []).map(h => h.name.toLowerCase()));
  const hasCustomFrom = Object.prototype.hasOwnProperty.call(custom.edits || {}, "from") || rawNames.has("from");

  const aCopyListener = {
    QueryInterface(iid) { if (iid.equals(Ci.nsIStreamListener) || iid.equals(Ci.nsISupports)) return this; throw Components.results.NS_NOINTERFACE; },
    onStartRequest() { aFileOutputStream.write(resenthdrs, resenthdrs.length); },
    onStopRequest() {
      aFileOutputStream.close();
      const win = windowId ? windows[windowId] : null;
      if (win) {
        const m = win.mhs.find(x => x.id == msgId);
        if (m) { m.tmpFile = tmpFile; m.compFields = msgCompFields; m.uri = uri; m.state = "converted"; m.hasMailFromOverride = !!custom._hasMailFromOverride; m.smtpServerKey = custom._smtpServerKey || ""; m.adHocRelay = custom._adHocRelay || null; }
        win.fire?.async({ msgid: msgId, type: "converted" });
        Services.obs.notifyObservers({ windowId }, "fr_laurentium", "send");
      }
    },
    onDataAvailable(req, inputStream, offset, count) {
      const sis = Cc["@mozilla.org/scriptableinputstream;1"].createInstance(Ci.nsIScriptableInputStream);
      sis.init(inputStream);
      buf += sis.read(count);
      if (inHeader) {
        const parts = (leftovers + buf).split(/\r\n|\n\r|\r|\n/);
        buf = ""; leftovers = parts.pop() || "";
        for (const line of parts) {
          if (line === "") {
            if (!haveReplyTo && replyTo && changeFrom && !custom.dropReply && !custom.reply) {
              aFileOutputStream.write(replyTo + "\r\n", replyTo.length + 2);
            }
            if (custom.bodyData) {
              aFileOutputStream.write("\r\n" + custom.bodyData, custom.bodyData.length + 2);
              inHeader = false; return;
            }
            aFileOutputStream.write("\r\n", 2);
            inHeader = false; break;
          }
          if (inFrom) {
            if (line[0] === " " || line[0] === "\t") { replyTo += "\r\n" + line; if (changeFrom) continue; }
            else inFrom = false;
          } else if (skipping) {
            if (line[0] === " " || line[0] === "\t") continue;
            skipping = false;
          }
          if (!hasCustomFrom && /^from:/i.test(line)) {
            replyTo = line.replace(/^from:/i, "Reply-To:");
            inFrom = true;
            if (changeFrom) line = "From: " + (custom._identityFrom || msgCompFields.from);
          } else if (/^reply-to:/i.test(line)) haveReplyTo = true;

          const lowerLine = line.toLowerCase();
          const colonPos = lowerLine.indexOf(":");
          const lineHeaderName = colonPos > 0 ? lowerLine.slice(0, colonPos) : "";
          const scrubRuleHit = stripRules
            ? stripRules.shouldStripHeaderLine(line, {
                stripTbInternal: custom.scrub?.stripTbInternal ?? true,
                stripMbox: custom.scrub?.stripMbox ?? true,
                stripBcc: custom.scrub?.stripBcc ?? true,
                emitResentBcc: !!custom.scrub?.emitResentBcc,
                keepTransport: !!custom.keepTransport,
                stripReceived: !!custom.scrub?.stripReceived,
                stripClient: !!custom.scrub?.stripClient,
                regenMessageId: !!custom.scrub?.regenMessageId,
              })
            : /^(?:bcc|resent-bcc|fcc|content-length|lines|status|x-mozilla-status2?|x-mozilla-draft-info|x-mozilla-newshost|x-uidl|x-vm-\S+|x-identity-key|x-account-key):/i.test(line);

          if ((custom.bodyHeader && /^(mime-version|content-[^:]+):/i.test(line)) ||
              (custom.edits && Object.keys(custom.edits).some(k => lowerLine.startsWith(k + ":"))) ||
              (lineHeaderName && rawNames.has(lineHeaderName)) ||
              ((custom.reply || custom.dropReply) && /^reply-to:/i.test(line)) ||
              scrubRuleHit) {
            skipping = true;
          }
          if (!skipping) aFileOutputStream.write(line + "\r\n", line.length + 2);
        }
      } else {
        const norm = buf.replace(/\r\n|\n\r|\r|\n/g, "\r\n");
        aFileOutputStream.write(norm, norm.length);
        buf = "";
      }
    },
  };
  const msgService = MailServices.messageServiceFromURI(uri);
  msgService.copyMessage(uri, aCopyListener, false, null, null);
}

function markAsRedirected(hdrOrUri, onOff) {
  const msgHdr = typeof hdrOrUri === "string"
    ? MailServices.messageServiceFromURI(hdrOrUri).messageURIToMsgHdr(hdrOrUri)
    : hdrOrUri;
  if (!msgHdr) return;
  try {
    if (onOff) msgHdr.folder.addKeywordsToMessages([msgHdr], "redirected");
    else msgHdr.folder.removeKeywordsFromMessages([msgHdr], "redirected");
  } catch (e) {}
  try { msgHdr.folder.msgDatabase.markRedirected(msgHdr.messageKey, onOff, null); } catch (e) {}
}

function getResentHeaders(msgCompFields, identity, custom = {}) {
  let resenthdrs = custom.bodyHeader || "";
  const headers = new Map();
  if (!custom.skipDefaultCustom) {
    for (const { headerName, headerValue } of MsgUtils.getDefaultCustomHeaders(identity)) {
      headers.set(headerName, [headerValue]);
    }
  }
  if (headers.size) {
    resenthdrs += jsmime.headeremitter.emitStructuredHeaders(headers, { useASCII: true, sanitizeDate: false });
  }
  for (const [key, name] of [["from", "From"], ["to", "To"], ["cc", "Cc"], ["subject", "Subject"], ["date", "Date"]]) {
    const value = custom.edits?.[key];
    if (!value) continue;
    if (/[\r\n\0]/.test(value)) throw new Error("Invalid header value");
    if (key === "subject") resenthdrs += jsmime.headeremitter.emitStructuredHeaders(new Map([["Subject", [value]]]), { useASCII: true });
    else if (key === "date") resenthdrs += "Date: " + value + "\r\n";
    else resenthdrs += encodeMimeHeader(name + ": " + value);
  }
  if (custom.scrub?.regenMessageId) {
    const dom = (custom.scrub.messageIdDomain || "").trim().replace(/^@/, "") || (identity.email || "").split("@")[1] || "localhost";
    resenthdrs += "Message-ID: <" + Services.uuid.generateUUID().toString().replace(/[{}-]/g, "") + "." + Date.now() + "@" + dom + ">\r\n";
  }
  if (custom.reply) resenthdrs += encodeMimeHeader("Reply-To: " + custom.reply);
  if (Array.isArray(custom.rawHeaders)) {
    for (const h of custom.rawHeaders) {
      if (!h || h.remove || !h.name) continue;
      if (/[\r\n\0]/.test(h.name) || /[\r\n\0]/.test(h.value || "")) throw new Error("Invalid raw header");
      const rawLine = h.name + ": " + (h.value || "");
      resenthdrs += /^[\x20-\x7e]*$/.test(rawLine) ? (rawLine + "\r\n") : encodeMimeHeader(rawLine);
    }
  }
  if (custom.block === false) return resenthdrs;
  resenthdrs += encodeMimeHeader("Resent-From: " + (custom.alias || custom._identityFrom || msgCompFields.from));
  if (custom.agent) resenthdrs += encodeMimeHeader("Resent-Sender: " + custom.agent);
  if (msgCompFields.to) resenthdrs += encodeMimeHeader("Resent-To: " + msgCompFields.to);
  if (msgCompFields.cc) resenthdrs += encodeMimeHeader("Resent-Cc: " + msgCompFields.cc);
  if (custom.scrub?.emitResentBcc && msgCompFields.bcc) resenthdrs += encodeMimeHeader("Resent-Bcc: " + msgCompFields.bcc);

  // 3-way undisclosed-recipients control: inject (default) | omit | custom
  if (!msgCompFields.to && !msgCompFields.cc) {
    const mode = custom.undisclosedMode || "inject";
    if (mode === "inject") {
      try {
        const bundle = Services.strings.createBundle("chrome://messenger/locale/messengercompose/composeMsgs.properties");
        resenthdrs += encodeMimeHeader("Resent-To: " + bundle.GetStringFromName("undisclosedRecipients") + ":;");
      } catch (e) {
        resenthdrs += "Resent-To: undisclosed-recipients:;\r\n";
      }
    } else if (mode === "custom" && custom.undisclosedCustom) {
      resenthdrs += encodeMimeHeader("Resent-To: " + custom.undisclosedCustom);
    }
    // mode === "omit": emit nothing!
  }

  resenthdrs += "Resent-Date: " + (custom.resentDate || getResentDate()) + "\r\n";
  if (custom.resentMid) resenthdrs += "Resent-Message-ID: " + custom.resentMid + "\r\n";
  else if (custom.mid !== false && msgCompFields.messageId) resenthdrs += "Resent-Message-ID: " + msgCompFields.messageId + "\r\n";
  return resenthdrs;
}

function encodeMimePartIIStr_UTF8(aHeader, aFieldNameLen) {
  return MailServices.mimeConverter.encodeMimePartIIStr_UTF8(aHeader, true, aFieldNameLen, Ci.nsIMimeConverter.MIME_ENCODED_WORD_SIZE);
}
function encodeMimeHeader(header) {
  const fieldNameLen = header.indexOf(": ") + 2;
  if (header.length <= MAX_HEADER_LENGTH) {
    return header.substr(0, fieldNameLen) + encodeMimePartIIStr_UTF8(header.substr(fieldNameLen), fieldNameLen) + "\r\n";
  }
  return header + "\r\n";
}

// ============================================================
// Thunderbird Message Filter Action (rich syntax!)
// Supports: `a@x, b@y | to=cc | preset=Name | relay=Name | dkim=Profile`
// ============================================================
const SMR_FILTER_ID = "freeredirect@laurentium.co#redirect";
var filterUseCount = 0;

function parseFilterActionValue(actionValue) {
  const segments = String(actionValue || "").split("|").map(s => s.trim()).filter(Boolean);
  const addrStr = segments.shift() || "";
  const addresses = addrStr.split(/[;,]/).map(s => s.trim()).filter(Boolean);
  const opts = { toField: "TO", presetName: "", relayName: "", dkimName: "" };
  for (const seg of segments) {
    const eq = seg.indexOf("=");
    if (eq <= 0) continue;
    const k = seg.slice(0, eq).trim().toLowerCase();
    const v = seg.slice(eq + 1).trim();
    if (k === "to") opts.toField = v.toUpperCase();
    else if (k === "preset") opts.presetName = v;
    else if (k === "relay") opts.relayName = v;
    else if (k === "dkim") opts.dkimName = v;
  }
  return { addresses, ...opts };
}

const redirectFilterAction = {
  active: false,
  isValidForType() { return true; },
  validateActionValue(actionValue) {
    if (gFireFilterUseCount) gFireFilterUseCount.async(filterUseCount);
    const parsed = parseFilterActionValue(actionValue);
    if (!parsed.addresses.length || parsed.addresses.some(a => a.length < 3 || a.indexOf("@") < 1)) {
      return gContext.extension.localeData.localizeMessage("needvalidaddress");
    }
    return null;
  },
  async applyAction(msgHdrs, actionValue, copyListener) {
    const parsed = parseFilterActionValue(actionValue);
    const msgHdr0 = msgHdrs[0];
    const account = MailServices.accounts.findAccountForServer(msgHdr0.folder.server);
    let accountId = account.key;
    let identity = account.defaultIdentity;
    const resent = { [parsed.toField || "TO"]: parsed.addresses.join(", ") };
    let params = {};
    if (gFilterPreset && gFilterPreset.enabled) {
      if (gFilterPreset.accountId) accountId = gFilterPreset.accountId;
      if (gFilterPreset.identityId) identity = MailServices.accounts.getIdentity(gFilterPreset.identityId) || identity;
      params = {
        copy2sent: !!gFilterPreset.copy2sent,
        fccFolderUri: gFilterPreset.fccFolderUri || "",
        rewrite: !!gFilterPreset.rewrite,
        custom: gFilterPreset.custom || {},
        smtpServerKey: gFilterPreset.smtpServerKey || "",
        adHocRelay: gFilterPreset.adHocRelay || null,
        envFroms: {},
      };
    }
    if (copyListener?.onStartCopy) copyListener.onStartCopy();
    for (const msgHdr of msgHdrs) {
      await prepareMessage(msgHdr, accountId, identity, params, resent, null, null);
    }
    if (copyListener?.onStopCopy) copyListener.onStopCopy(0);
  },
};

var redirectFilter = {
  onStartup() { redirectFilterAction.active = true; Services.wm.addListener(domListener); },
  onShutdown() { redirectFilterAction.active = false; Services.wm.removeListener(domListener); },
  redirect: redirectFilterAction,
};
var redirectFilterWrapper = {
  onStartup() {
    m3p.de_ggbs_SimpleMailRedirect_Filter = redirectFilter;
    addFilterIfNotExists();
    m3p.de_ggbs_SimpleMailRedirect_Filter.onStartup();
    filterUseCount = findFilterUses();
    return filterUseCount;
  },
  onShutdown() {
    if (m3p?.de_ggbs_SimpleMailRedirect_Filter) {
      m3p.de_ggbs_SimpleMailRedirect_Filter.onShutdown();
      m3p.de_ggbs_SimpleMailRedirect_Filter = null;
    }
  },
};

function addCustomFilter() {
  MailServices.filters.addCustomAction({
    id: SMR_FILTER_ID,
    name: gContext.extension.localeData.localizeMessage("filter"),
    isValidForType: (t, s) => m3p.de_ggbs_SimpleMailRedirect_Filter?.redirect.isValidForType(t, s) || false,
    validateActionValue: (v, f, t) => m3p.de_ggbs_SimpleMailRedirect_Filter?.redirect.validateActionValue(v, f, t) || null,
    allowDuplicates: true,
    applyAction: async (h, v, l, t, w) => {
      if (m3p.de_ggbs_SimpleMailRedirect_Filter) await m3p.de_ggbs_SimpleMailRedirect_Filter.redirect.applyAction(h, v, l, t, w);
    },
    isAsync: true,
    needsBody: true,
  });
}

function patchRuleactiontargetWrapper(w) {
  const wrapper = w.customElements.get("ruleactiontarget-wrapper");
  if (!wrapper || wrapper.prototype.hasOwnProperty("_freeRedirectWrapper")) return;
  const prevMethod = wrapper.prototype._getChildNode;
  if (prevMethod) {
    wrapper.prototype._getChildNode = function (type) {
      if (type === SMR_FILTER_ID) return w.document.createXULElement("ruleactiontarget-forwardto");
      return prevMethod(type);
    };
    wrapper.prototype._freeRedirectWrapper = true;
  }
}

const domListener = {
  onOpenWindow(appWindow) {
    const w = appWindow.docShell.domWindow;
    w.addEventListener("DOMContentLoaded", () => {
      if (w.document.location.href === "chrome://messenger/content/FilterEditor.xhtml") patchRuleactiontargetWrapper(w);
    }, { once: true });
  },
  onCloseWindow() {},
};

function addFilterIfNotExists() {
  try { MailServices.filters.getCustomAction(SMR_FILTER_ID); }
  catch (e) { addCustomFilter(); }
}

function findFilterUses() {
  let count = 0;
  for (const a of MailServices.accounts.accounts) {
    try {
      const fl = a.incomingServer.rootMsgFolder.getEditableFilterList(null);
      for (let i = 0; i < fl.filterCount; i++) {
        const f = fl.getFilterAt(i);
        for (let j = 0; j < f.actionCount; j++) {
          if (f.getActionAt(j).customId === SMR_FILTER_ID) count++;
        }
      }
    } catch (e) {}
  }
  return count;
}

exports.smr = smr;
})(this);
