// FreeRedirect 5.0 "Sovereign" Persistent Background Service
// - Mutex-locked IndexedDB queue runner with crash recovery (sending -> interrupted)
// - Parallel (identity, target) pool with jitter, 421 backoff & multi-relay failover
// - Dual-track support: TB 153 ESR (full Experiment API) + TB 162+ Release (HTTPS/JMAP/pure WebExt)
// - Direct SMTP / Direct-MX / Microsoft Graph / ACS / JMAP / SES / Mailgun / Postal / Fax APIs
// - LAN MFP/Printer/Scanner SMTP Bridge auto-relay handler + Watch Folder + Cron scheduler
// - Compose-New (0 messages) + in-memory composeAction / onBeforeSend handoff
// - Optional nativeMessaging daemon CLI bridge

import { decodeSendStatus, decodeHttpStatus } from "./lib/errors.js";
import { createStorageStore } from "./lib/storage_idb.js";
import { IdentityTargetPool, computeJitterDelay, sendWithFailover } from "./lib/routing.js";
import { sendViaHttpBackend } from "./lib/http_transport.js";
import { nextCronDate } from "./lib/cron.js";
import { scrubMessage, applyMessageTransforms, parseFindReplaceRules } from "./lib/mime_tools.js";
import { signMessageBytes, latin1ToBytes, bytesToLatin1 } from "./lib/dkim.js";
import { buildMergeRowContext } from "./lib/merge.js";

const ALARM_NAME = "freeredirect-queue-wake";
const CRON_ALARM_NAME = "freeredirect-cron-tick";

const store = createStorageStore();
let prefs = {};
let queueRunning = false;
let queueLock = Promise.resolve();
let nativePort = null;

function withQueueLock(fn) {
  const next = queueLock.then(fn, fn);
  queueLock = next.catch(() => {});
  return next;
}

function strToWireBytes(str) {
  const s = String(str || "");
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) > 0xff) return new TextEncoder().encode(s);
  }
  return latin1ToBytes(s);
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

async function hasExperimentApi() {
  try {
    if (!messenger.smr?.getCapabilities) return false;
    await messenger.smr.getCapabilities();
    return true;
  } catch {
    return false;
  }
}

async function getQueue() {
  const { queue = [] } = await messenger.storage.local.get({ queue: [] });
  return Array.isArray(queue) ? queue : [];
}

async function saveQueue(queue) {
  await messenger.storage.local.set({ queue });
}

function scheduleNextWake(nextTs) {
  messenger.alarms.clear(ALARM_NAME);
  if (nextTs && nextTs > Date.now()) {
    messenger.alarms.create(ALARM_NAME, { when: Math.max(Date.now() + 1000, nextTs) });
  }
}

async function recoverInterruptedJobs() {
  await withQueueLock(async () => {
    const queue = await getQueue();
    let changed = false;
    for (const job of queue) {
      let hadInterrupted = false;
      for (const item of job.items || []) {
        if (item.status === "sending" || item.status === "building") {
          item.status = "interrupted";
          item.error = "Thunderbird restarted while sending (click Retry to resend safely).";
          hadInterrupted = true;
          changed = true;
        }
      }
      if (hadInterrupted || job.status === "sending") {
        job.status = "interrupted";
        changed = true;
      }
    }
    if (changed) await saveQueue(queue);
  });
}

async function saveSentCopyIfRequested(job, rawBytes) {
  if (!job.copy2sent && !job.fccFolderId) return;
  try {
    let targetFolderId = job.fccFolderId || "";
    if (!targetFolderId && job.accountId && messenger.accounts?.get) {
      const acc = await messenger.accounts.get(job.accountId);
      const findSent = (folders) => {
        for (const f of folders || []) {
          if (f.type === "sent") return f.id;
          const nested = findSent(f.subFolders);
          if (nested) return nested;
        }
        return "";
      };
      targetFolderId = findSent(acc?.folders);
    }
    if (targetFolderId && messenger.messages?.import) {
      const file = new File([rawBytes], `sent-${Date.now()}.eml`, { type: "message/rfc822" });
      await messenger.messages.import(file, targetFolderId);
    }
  } catch (e) {
    console.warn("FreeRedirect: failed to import Sent copy", e);
  }
}

async function syncFilterPresetToExperiment() {
  if (!messenger.smr?.setFilterPreset) return;
  try {
    const { filterConfig = null, presets = {}, templates = [], relays = [] } = await messenger.storage.local.get({
      filterConfig: null, presets: {}, templates: [], relays: [],
    });
    if (!filterConfig || !filterConfig.enabled) {
      await messenger.smr.setFilterPreset(null);
      return;
    }
    const tplEntry = templates.find(([name]) => name === filterConfig.presetName);
    const tpl = presets?.[filterConfig.presetName] || (tplEntry ? tplEntry[1] : null);
    const relay = filterConfig.relayId ? relays.find(r => r.id === filterConfig.relayId) || null : null;
    const [accountId = "", identityId = ""] = (filterConfig.identityKey || "").split("|");
    await messenger.smr.setFilterPreset({
      enabled: true,
      accountId,
      identityId,
      copy2sent: !!filterConfig.copy2sent,
      fccFolderUri: filterConfig.fccFolderUri || "",
      rewrite: !!filterConfig.rewrite,
      smtpServerKey: filterConfig.smtpServerKey || "",
      adHocRelay: relay,
      custom: tpl || {},
    });
  } catch (e) {
    console.warn("FreeRedirect: failed to sync filter preset", e);
  }
}

async function dispatchSingleItem(job, item, relayOverride = null) {
  let rawBytes = null;
  if (item.blobKey) {
    const stored = await store.get("payloads", item.blobKey);
    if (stored) rawBytes = stored instanceof Uint8Array ? stored : new Uint8Array(stored);
  } else if (item.rawB64) {
    rawBytes = b64ToBytes(item.rawB64);
  } else if (job.jitTemplate && item.row) {
    // JIT mail-merge row rendering: build message just-in-time at drain time!
    let text = job.jitTemplate;
    const ctx = buildMergeRowContext(item.row, { recipient_email: item.recipients?.[0]?.email || "" });
    const rules = parseFindReplaceRules(job.findReplaceRules || "");
    text = applyMessageTransforms(text, ctx, rules, job.transformScope || "both");
    rawBytes = strToWireBytes(text);
    if (job.dkimConfig?.enabled) {
      rawBytes = await signMessageBytes(rawBytes, job.dkimConfig);
    }
  }
  if (!rawBytes) throw new Error("Missing queued message payload.");

  const rawB64 = bytesToB64(rawBytes);
  const relay = relayOverride || job.adHocRelay || null;

  // HTTPS / JMAP / Microsoft Graph / ACS / Fax API backends (work on TB 162+ Release too!)
  if (job.httpBackend && job.httpBackend.type) {
    const r = await sendViaHttpBackend(rawBytes, job.httpBackend, {
      envFrom: item.envFrom || "",
      recipients: item.recipients || [],
    });
    if (r.ok) {
      await saveSentCopyIfRequested(job, rawBytes);
      return { status: 0, serverMsg: r.serverMsg || r.messageId || "OK", response: r };
    }
    return { status: 0x80004005, ...decodeHttpStatus(r.httpStatus || 0, r.detail || r.error || "", r.jmapErrorType || "") };
  }

  // Direct-to-MX
  if (job.directMx) {
    if (!messenger.smr?.sendDirectMx) throw new Error("Direct-to-MX requires Thunderbird ESR Experiment API.");
    const mxRes = await messenger.smr.sendDirectMx({
      rawB64,
      envFrom: item.envFrom || "",
      recipients: item.recipients || [],
      ehloHost: job.ehloHost || "localhost",
      port: job.directMxPort || 25,
      requireTls: !!job.requireTls,
      useChunking: !!job.useChunking,
      dsn: job.dsn || null,
    });
    if (mxRes.status === 0) await saveSentCopyIfRequested(job, rawBytes);
    return mxRes;
  }

  // Direct TCPSocket / SOCKS5 SMTP or Thunderbird nsIMsgSend fallback
  if (!messenger.smr?.sendPrepared) {
    throw new Error("SMTP Experiment API unavailable on this Thunderbird Release build. Use an HTTPS/JMAP backend.");
  }
  const smtpRes = await messenger.smr.sendPrepared({
    accountId: job.accountId,
    identityId: job.identityId,
    copy2sent: !!job.copy2sent,
    fccFolderId: job.fccFolderId || "",
    fccFolderUri: job.fccFolderUri || "",
    smtpServerKey: job.smtpServerKey || "",
    adHocRelay: relay,
    envFrom: item.envFrom || "",
    recipients: item.recipients || [],
    rawB64,
    markMsgId: item.msgId || 0,
    requireTls: !!job.requireTls,
    useChunking: !!job.useChunking,
    dsn: job.dsn || null,
    keepBccHeader: !!job.keepBccHeader,
    ehloHost: job.ehloHost || relay?.ehloHost || "localhost",
  });
  // Direct TCPSocket SMTP returns a wire transcript and does not invoke nsIMsgSend FCC copy
  if (smtpRes.status === 0 && Array.isArray(smtpRes.transcript)) {
    await saveSentCopyIfRequested(job, rawBytes);
  }
  return smtpRes;
}

async function processQueue() {
  if (queueRunning) return;
  queueRunning = true;
  try {
    let nextWake = null;
    const snapshot = await withQueueLock(() => getQueue());

    for (const jobRef of snapshot) {
      if (jobRef.status !== "queued") continue;
      if (jobRef.sendAt && jobRef.sendAt > Date.now()) {
        if (!nextWake || jobRef.sendAt < nextWake) nextWake = jobRef.sendAt;
        continue;
      }

      const pool = new IdentityTargetPool({ maxConn: Number(jobRef.maxConn) || 1 });
      const targetKey = jobRef.httpBackend?.type || (jobRef.directMx ? "direct-mx" : (jobRef.adHocRelay?.host || jobRef.smtpServerKey || "default"));
      const delayMin = Number(jobRef.delayMinMs ?? jobRef.delayMs ?? 0);
      const delayMax = Number(jobRef.delayMaxMs ?? jobRef.delayMs ?? 0);

      await withQueueLock(async () => {
        const q = await getQueue();
        const j = q.find(x => x.id === jobRef.id);
        if (j && j.status === "queued") { j.status = "sending"; j.startedAt = Date.now(); await saveQueue(q); }
      });

      const workItems = jobRef.items.map((item, idx) => ({ item, idx })).filter(x => x.item.status === "queued");
      const tasks = workItems.map(async ({ item, idx }) => {
        // Re-check cancellation
        const checkQ = await withQueueLock(() => getQueue());
        const liveJob = checkQ.find(x => x.id === jobRef.id);
        if (!liveJob || liveJob.status === "cancelled") return;

        await withQueueLock(async () => {
          const q = await getQueue();
          const j = q.find(x => x.id === jobRef.id);
          if (j?.items[idx]) { j.items[idx].status = "sending"; await saveQueue(q); }
        });

        const res = await pool.run(jobRef.identityId || "default", targetKey, async () => {
          try {
            const relays = Array.isArray(jobRef.failoverRelays) && jobRef.failoverRelays.length
              ? [jobRef.adHocRelay, ...jobRef.failoverRelays].filter(Boolean)
              : [jobRef.adHocRelay || null];
            return await sendWithFailover(relays, (r) => dispatchSingleItem(liveJob, item, r));
          } catch (e) {
            return { status: 0x80004005, serverMsg: e.message || String(e) };
          }
        });

        const decoded = decodeSendStatus(res);
        const ok = res.status === 0;
        const stamp = new Date().toISOString();

        // Store full SMTP/HTTP wire transcript in IndexedDB
        let transcriptKey = "";
        if (res.transcript?.length) {
          transcriptKey = `tr:${stamp}:${crypto.randomUUID()}`;
          await store.put("transcripts", transcriptKey, res.transcript);
        }

        // Append tamper-evident hash-chained audit receipt
        await store.appendAuditReceipt({
          jobId: jobRef.id,
          subject: item.subject || "",
          recipients: (item.recipients || []).map(r => r.email || r),
          outcome: ok ? "OK" : decoded.code,
          detail: ok ? (res.serverMsg || "Accepted") : decoded.detail,
          transcriptKey,
        });

        if (ok && item.blobKey) await store.del("payloads", item.blobKey);

        await withQueueLock(async () => {
          const q = await getQueue();
          const j = q.find(x => x.id === jobRef.id);
          if (j?.items[idx]) {
            j.items[idx].status = ok ? "done" : "failed";
            j.items[idx].error = ok ? "" : decoded.detail;
            j.items[idx].transcriptKey = transcriptKey;
            if (ok) delete j.items[idx].rawB64;
            j.currentIndex = idx + 1;
          }
          await messenger.storage.local.set({
            queue: q,
            [`receipt:${stamp}:${crypto.randomUUID()}`]:
              `${stamp} · queued · ${ok ? "OK" : `${decoded.code} (${decoded.detail})`}`,
          });
        });

        const sleepMs = computeJitterDelay(delayMin, delayMax);
        if (sleepMs > 0 && idx + 1 < jobRef.items.length) {
          await new Promise(r => setTimeout(r, sleepMs));
        }
      });

      await Promise.all(tasks);

      await withQueueLock(async () => {
        const q = await getQueue();
        const j = q.find(x => x.id === jobRef.id);
        if (j && j.status !== "cancelled") {
          const failedCount = j.items.filter(it => it.status === "failed" || it.status === "interrupted").length;
          const doneCount = j.items.filter(it => it.status === "done").length;
          j.status = failedCount ? (doneCount ? "partial" : "failed") : "done";
          j.completedAt = Date.now();
          await saveQueue(q);
        }
      });
    }

    const remaining = await withQueueLock(() => getQueue());
    for (const j of remaining) {
      if (j.status === "queued" && (!nextWake || j.sendAt < nextWake)) nextWake = j.sendAt;
    }
    scheduleNextWake(nextWake);
  } finally {
    queueRunning = false;
  }
}

async function runCronTick() {
  const { cronJobs = [] } = await messenger.storage.local.get({ cronJobs: [] });
  const now = Date.now();
  let changed = false;
  for (const cj of cronJobs) {
    if (!cj.enabled || !cj.expr) continue;
    if (!cj.nextRunAt || cj.nextRunAt <= now) {
      try {
        if (cj.nextRunAt && cj.jobTemplate) {
          await enqueueJobObject(cj.jobTemplate);
        }
        cj.nextRunAt = nextCronDate(cj.expr, new Date(now)).getTime();
        cj.lastRunAt = now;
        changed = true;
      } catch (e) {
        cj.lastError = e.message;
        changed = true;
      }
    }
  }
  if (changed) await messenger.storage.local.set({ cronJobs });
}

async function enqueueJobObject(rawJob) {
  const jobId = rawJob.id || crypto.randomUUID();
  const items = [];
  for (const it of rawJob.items || []) {
    const copy = { ...it, status: "queued" };
    // Offload binary/raw payloads to IndexedDB to avoid Gecko 5-10 MB storage.local quota!
    if (copy.rawB64 && copy.rawB64.length > 8192) {
      const key = `pl:${jobId}:${items.length}`;
      await store.put("payloads", key, b64ToBytes(copy.rawB64));
      copy.blobKey = key;
      delete copy.rawB64;
    }
    items.push(copy);
  }
  const job = {
    ...rawJob,
    id: jobId,
    createdAt: Date.now(),
    status: "queued",
    currentIndex: 0,
    items,
  };
  await withQueueLock(async () => {
    const q = await getQueue();
    q.unshift(job);
    await saveQueue(q);
  });
  processQueue();
  return job;
}

// ============================================================
// Window Launcher (supports 0 selected messages = Compose-New!)
// ============================================================
const redirect = {
  msgs: [],
  composeHandoff: null,

  async openWindow(msgs = [], composeHandoff = null) {
    this.msgs = msgs || [];
    this.composeHandoff = composeHandoff;
    const pos = await messenger.storage.local.get(["top", "left", "height", "width", "size"]);
    const size = pos.size || 12;
    const height = Math.min(Math.max(660, 560 + 4 * (size + 10) + Math.min(this.msgs.length, 12) * (size + 8)), 920);
    const win = await messenger.windows.create({
      height: pos.height || height,
      width: pos.width || 960,
      allowScriptsToClose: true,
      url: "smr_addresses.html",
      type: "popup",
    });
    if (pos.top !== undefined && pos.left !== undefined) {
      await messenger.windows.update(win.id, { top: pos.top, left: pos.left }).catch(() => {});
    }
  },

  getAddress: async function (type, info, info2) {
    let msgs = [];
    let ml = null;
    let curTab = null;
    if (type === "keyboard") {
      curTab = (await messenger.tabs.query({ active: true, currentWindow: true }))[0];
    } else if (type === "contextMenu") {
      if (info.menuItemId === "smr_redirect_mail") ml = info.selectedMessages;
      else if (info.menuItemId === "smr_redirect_msg") msgs = await messenger.messageDisplay.getDisplayedMessages(info2.id);
      else return;
    } else if (type === "browserAction") {
      curTab = info;
    } else if (type === "messageDisplayAction") {
      msgs = await messenger.messageDisplay.getDisplayedMessages(info.id);
    }

    if (curTab) {
      if (curTab.mailTab) ml = await messenger.mailTabs.getSelectedMessages(curTab.id);
      else if (curTab.type === "messageDisplay") msgs = await messenger.messageDisplay.getDisplayedMessages(curTab.id);
    }
    if (ml) {
      msgs = ml.messages || [];
      while (ml.id) {
        ml = await messenger.messages.continueList(ml.id);
        msgs = msgs.concat(ml.messages || []);
      }
    }
    // Always open even with 0 messages selected (Compose-New Workbench!)
    await this.openWindow(msgs, null);
  },

  async handleComposeHandoff(tab) {
    // In-memory handoff via compose.getComposeDetails + listAttachments (no IMAP Drafts leak!)
    const details = await messenger.compose.getComposeDetails(tab.id);
    const attList = await messenger.compose.listAttachments(tab.id);
    const attachments = [];
    for (const a of attList || []) {
      try {
        const f = await a.getFile();
        attachments.push({ name: a.name, type: f.type || "application/octet-stream", size: f.size, dataB64: bytesToB64(new Uint8Array(await f.arrayBuffer())) });
      } catch {}
    }
    await this.openWindow([], { details, attachments });
  },

  handleMessage: function (request, sender, sendResponse) {
    if (!request || !request.action) return false;
    (async () => {
      switch (request.action) {
        case "requestData":
          prefs = request.prefs || prefs;
          if (messenger.smr?.init) await messenger.smr.init(prefs).catch(() => {});
          sendResponse({ msgs: redirect.msgs || [], composeHandoff: redirect.composeHandoff });
          redirect.composeHandoff = null;
          break;
        case "enqueueJob": {
          const job = await enqueueJobObject(request.job);
          sendResponse({ ok: true, id: job.id });
          break;
        }
        case "getQueue":
          sendResponse(await withQueueLock(() => getQueue()));
          break;
        case "cancelJob":
          await withQueueLock(async () => {
            const q = await getQueue();
            const j = q.find(x => x.id === request.id);
            if (j && (j.status === "queued" || j.status === "sending" || j.status === "interrupted")) {
              j.status = "cancelled";
              await saveQueue(q);
            }
          });
          sendResponse({ ok: true });
          break;
        case "sendJobNow":
          await withQueueLock(async () => {
            const q = await getQueue();
            const j = q.find(x => x.id === request.id);
            if (j && j.status === "queued") { j.sendAt = Date.now(); await saveQueue(q); }
          });
          processQueue();
          sendResponse({ ok: true });
          break;
        case "retryFailedItems":
          await withQueueLock(async () => {
            const q = await getQueue();
            const j = q.find(x => x.id === request.id);
            if (j) {
              for (const it of j.items) {
                if (it.status === "failed" || it.status === "interrupted") { it.status = "queued"; it.error = ""; }
              }
              j.status = "queued";
              j.sendAt = Date.now();
              await saveQueue(q);
            }
          });
          processQueue();
          sendResponse({ ok: true });
          break;
        case "clearFinishedJobs":
          await withQueueLock(async () => {
            const q = (await getQueue()).filter(j => j.status === "queued" || j.status === "sending" || j.status === "interrupted");
            await saveQueue(q);
          });
          sendResponse({ ok: true });
          break;
        case "getTranscript":
          sendResponse(await store.get("transcripts", request.key));
          break;
        case "listAuditReceipts":
          sendResponse(await store.listAuditReceipts());
          break;
        case "verifyAuditChain":
          sendResponse(await store.verifyAuditChain());
          break;
        case "saveDraft":
          await store.put("drafts", request.key, request.draft);
          sendResponse({ ok: true });
          break;
        case "getDraft":
          sendResponse(await store.get("drafts", request.key));
          break;
        case "syncFilterPreset":
          await syncFilterPresetToExperiment();
          sendResponse({ ok: true });
          break;
        case "connectNativeDaemon":
          connectNativeDaemon();
          if (nativePort) await messenger.storage.local.set({ autoConnectDaemon: true });
          sendResponse({ ok: !!nativePort });
          break;
        case "getCapabilities":
          sendResponse({ experiment: await hasExperimentApi(), storageBackend: store.backend, nativeDaemon: !!nativePort });
          break;
        default:
          sendResponse({ ok: false, error: "Unknown action: " + request.action });
      }
    })().catch(err => sendResponse({ ok: false, error: err.message }));
    return true;
  },
};

function connectNativeDaemon() {
  if (!messenger.runtime?.connectNative) return;
  try {
    nativePort = messenger.runtime.connectNative("freeredirect_host");
    nativePort.onMessage.addListener(async (msg) => {
      const { id, cmd, args } = msg || {};
      let response = { ok: false, error: "Unknown command" };
      try {
        if (cmd === "status") response = { ok: true, version: "5.0.0", experiment: await hasExperimentApi(), queueCount: (await getQueue()).length };
        else if (cmd === "capabilities") {
          const exp = await hasExperimentApi();
          const caps = exp && messenger.smr?.getCapabilities ? await messenger.smr.getCapabilities() : { experiment: false };
          response = { ok: true, experiment: exp, capabilities: caps, storageBackend: store.backend };
        } else if (cmd === "audit") {
          response = { ok: true, receipts: await store.listAuditReceipts() };
        } else if (cmd === "verify_audit") {
          response = await store.verifyAuditChain();
        } else if (cmd === "probe_relay") {
          if (!messenger.smr?.testRelay) throw new Error("probe_relay requires Thunderbird ESR Experiment API.");
          response = await messenger.smr.testRelay(args || {});
        } else if (cmd === "mfp_bridge") {
          const act = String(args?.action || "captures").toLowerCase();
          if (act === "start") {
            if (!messenger.smr?.startLoopbackSmtp) throw new Error("mfp_bridge requires Thunderbird ESR Experiment API.");
            response = await messenger.smr.startLoopbackSmtp(args?.options || args || {});
          } else if (act === "stop") {
            if (!messenger.smr?.stopLoopbackSmtp) throw new Error("mfp_bridge requires Thunderbird ESR Experiment API.");
            response = await messenger.smr.stopLoopbackSmtp();
          } else if (act === "clear") {
            if (!messenger.smr?.clearLoopbackCaptures) throw new Error("mfp_bridge requires Thunderbird ESR Experiment API.");
            response = await messenger.smr.clearLoopbackCaptures();
          } else {
            if (!messenger.smr?.getLoopbackCaptures) throw new Error("mfp_bridge requires Thunderbird ESR Experiment API.");
            response = { ok: true, captures: await messenger.smr.getLoopbackCaptures() };
          }
        } else if (cmd === "queue") response = { ok: true, queue: await getQueue() };
        else if (cmd === "drain") { processQueue(); response = { ok: true }; }
        else if (cmd === "cancel") {
          await withQueueLock(async () => {
            const q = await getQueue();
            const j = q.find(x => x.id === args?.id);
            if (j) { j.status = "cancelled"; await saveQueue(q); }
          });
          response = { ok: true };
        } else if (cmd === "send" && args?.job) {
          const j = await enqueueJobObject(args.job);
          response = { ok: true, id: j.id };
        } else if (cmd === "export") {
          const data = await messenger.storage.local.get(["saved", "aliases", "presets", "templates", "routingRules", "scrubDefaults"]);
          response = { ok: true, data };
        } else if (cmd === "import" && args?.data) {
          await messenger.storage.local.set(args.data);
          response = { ok: true };
        }
      } catch (e) {
        response = { ok: false, error: e.message };
      }
      nativePort.postMessage({ id, response });
    });
    nativePort.onDisconnect.addListener(() => { nativePort = null; });
  } catch (e) {
    console.warn("FreeRedirect: native daemon connect failed", e);
    nativePort = null;
  }
}

// MFP / Printer / Scanner / Fax SMTP Bridge Auto-Relay Listener
if (messenger.smr?.onSmtpCapture) {
  messenger.smr.onSmtpCapture.addListener(async (cap) => {
    await store.appendAuditReceipt({
      event: "mfp-capture",
      peerHost: cap.peerHost,
      mailFrom: cap.mailFrom,
      recipients: cap.rcptTo,
      size: cap.size,
    });
    const bridge = cap.bridgeConfig;
    if (bridge && bridge.enabled) {
      let rawBytes = b64ToBytes(cap.rawB64);
      if (bridge.scrub) {
        const scrubbed = scrubMessage(bytesToLatin1(rawBytes), bridge.scrub);
        rawBytes = strToWireBytes(scrubbed);
      }
      if (bridge.dkim?.enabled) rawBytes = await signMessageBytes(rawBytes, bridge.dkim);
      await enqueueJobObject({
        sendAt: Date.now(),
        source: "mfp-bridge",
        httpBackend: bridge.httpBackend || null,
        adHocRelay: bridge.adHocRelay || null,
        smtpServerKey: bridge.smtpServerKey || "",
        accountId: bridge.accountId || "",
        identityId: bridge.identityId || "",
        items: [{
          msgId: 0,
          subject: `[MFP ${cap.peerHost}]`,
          recipients: (cap.rcptTo || []).map(e => ({ to: "TO", type: "TO", email: e.replace(/^<|>$/g, "") })),
          envFrom: cap.mailFrom.replace(/^<|>$/g, ""),
          rawB64: bytesToB64(rawBytes),
        }],
      });
    }
  });
}

// Watch Folder Job Listener
if (messenger.smr?.onWatchJob) {
  messenger.smr.onWatchJob.addListener(async (wj) => {
    const meta = wj.meta || {};
    await enqueueJobObject({
      sendAt: Date.now(),
      source: "watch-folder",
      ...meta,
      items: [{
        msgId: 0,
        subject: meta.subject || wj.filename,
        recipients: meta.recipients || [],
        envFrom: meta.envFrom || "",
        rawB64: wj.rawB64,
      }],
    });
  });
}

if (messenger.smr?.onFilterUseCount) {
  messenger.smr.onFilterUseCount.addListener(count => {
    messenger.storage.local.set({ filterUseCount: count });
  });
}

messenger.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === ALARM_NAME) processQueue();
  if (alarm.name === CRON_ALARM_NAME) runCronTick();
});
messenger.runtime.onMessage.addListener(redirect.handleMessage);

async function start() {
  const resent = messenger.i18n.getMessage("resent") || "Redirect";
  messenger.menus.create({ contexts: ["message_list"], id: "smr_redirect_mail", title: resent });
  messenger.menus.create({ contexts: ["page"], id: "smr_redirect_msg", title: resent });
  messenger.menus.onClicked.addListener(redirect.getAddress.bind(redirect, "contextMenu"));
  messenger.messageDisplayAction.setTitle({ title: resent });
  messenger.messageDisplayAction.onClicked.addListener(redirect.getAddress.bind(redirect, "messageDisplayAction"));
  messenger.browserAction.onClicked.addListener(redirect.getAddress.bind(redirect, "browserAction"));
  messenger.commands.onCommand.addListener(redirect.getAddress.bind(redirect, "keyboard"));

  if (messenger.composeAction) {
    messenger.composeAction.onClicked.addListener((tab) => redirect.handleComposeHandoff(tab));
  }
  if (messenger.compose?.onBeforeSend) {
    messenger.compose.onBeforeSend.addListener(async (tab) => {
      const { interceptCompose = false } = await messenger.storage.local.get({ interceptCompose: false });
      if (!interceptCompose) return {};
      redirect.handleComposeHandoff(tab);
      return { cancel: true };
    });
  }

  prefs = await messenger.storage.local.get({
    delay: 2, size: 12, identities: {}, changefrom: {},
    copytosent: false, closeonsuccess: true, defaults: {},
    tbBooks: null, cbBooks: null,
    autocompleteMinChars: 1, autocompleteDropAt: true, autocompleteMaxRows: 10,
  });

  if (messenger.smr?.init) {
    await messenger.smr.init(prefs).catch(() => {});
  }
  await syncFilterPresetToExperiment();
  await recoverInterruptedJobs();
  processQueue();

  messenger.alarms.create(CRON_ALARM_NAME, { periodInMinutes: 1 });

  const { autoConnectDaemon = false } = await messenger.storage.local.get({ autoConnectDaemon: false });
  if (autoConnectDaemon) connectNativeDaemon();

  messenger.management.getSelf().then(ei => {
    messenger.runtime.getBrowserInfo().then(bi => {
      console.info(`FreeRedirect ${ei.version} on ${bi.name} ${bi.version}`);
    });
  });
}

start();
