// IndexedDB binary store for queue payloads, headerMessageId-keyed drafts, SMTP/HTTP transcripts,
// and tamper-evident hash-chained audit receipts.
// Pure ES module with an automatic in-memory fallback adapter for headless Node testing.

const DB_NAME = "freeredirect_sovereign_db";
const DB_VERSION = 1;
const STORES = ["payloads", "drafts", "transcripts", "audit"];

async function sha256Hex(str) {
  const bytes = new TextEncoder().encode(String(str));
  const buf = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return [...buf].map(b => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Compute a stable cross-restart draft key from `headerMessageId`, falling back to
 * SHA-256 of `author|date|subject|size` (fixes 3.5.0 ephemeral m.id draft orphaning).
 */
export async function computeDraftKey(msg = {}) {
  const hmid = String(msg.headerMessageId || "").trim().replace(/[<>]/g, "");
  if (hmid) return `mid:${hmid}`;
  const fp = `${msg.author || ""}|${msg.date || ""}|${msg.subject || ""}|${msg.size || 0}`;
  return `fp:${(await sha256Hex(fp)).slice(0, 32)}`;
}

function createMemoryStore() {
  const maps = {
    payloads: new Map(),
    drafts: new Map(),
    transcripts: new Map(),
    audit: new Map(),
  };
  const api = {
    backend: "memory",
    async put(store, key, value) { maps[store].set(key, value); return key; },
    async get(store, key) { return maps[store].has(key) ? maps[store].get(key) : null; },
    async del(store, key) { maps[store].delete(key); },
    async listKeys(store) { return [...maps[store].keys()]; },
    async listAll(store) { return [...maps[store].entries()].map(([key, value]) => ({ key, value })); },
    async clear(store) { maps[store].clear(); },
    async appendAuditReceipt(receipt) {
      const existing = [...maps.audit.values()].sort((a, b) => a.seq - b.seq);
      const prev = existing[existing.length - 1];
      const seq = prev ? prev.seq + 1 : 1;
      const prevHash = prev ? prev.hash : "0".repeat(64);
      const ts = new Date().toISOString();
      const body = { seq, ts, prevHash, ...receipt };
      const hash = await sha256Hex(`${prevHash}||${JSON.stringify(body)}`);
      const row = { ...body, hash };
      maps.audit.set(String(seq).padStart(10, "0"), row);
      return row;
    },
    async listAuditReceipts() {
      return [...maps.audit.values()].sort((a, b) => a.seq - b.seq);
    },
    async verifyAuditChain() {
      const rows = await api.listAuditReceipts();
      let expectedPrev = "0".repeat(64);
      for (const r of rows) {
        if (r.prevHash !== expectedPrev) {
          return { ok: false, brokenAtSeq: r.seq, reason: `prevHash mismatch at seq ${r.seq}` };
        }
        const { hash, ...body } = r;
        const recomputed = await sha256Hex(`${expectedPrev}||${JSON.stringify(body)}`);
        if (recomputed !== hash) {
          return { ok: false, brokenAtSeq: r.seq, reason: `hash tampered at seq ${r.seq}` };
        }
        expectedPrev = hash;
      }
      return { ok: true, count: rows.length, tipHash: expectedPrev };
    },
  };
  return api;
}

export function createStorageStore(idbFactory = globalThis.indexedDB) {
  if (!idbFactory || typeof idbFactory.open !== "function") {
    return createMemoryStore();
  }

  let dbPromise = null;
  const openDb = () => {
    if (dbPromise) return dbPromise;
    dbPromise = new Promise((resolve, reject) => {
      const req = idbFactory.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        for (const s of STORES) {
          if (!db.objectStoreNames.contains(s)) db.createObjectStore(s);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error("IndexedDB open failed"));
    });
    return dbPromise;
  };

  const tx = async (store, mode, fn) => {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const t = db.transaction(store, mode);
      const os = t.objectStore(store);
      const req = fn(os);
      if (req && typeof req.onsuccess !== "undefined") {
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      } else {
        t.oncomplete = () => resolve(req);
        t.onerror = () => reject(t.error);
      }
    });
  };

  const api = {
    backend: "indexeddb",
    async put(store, key, value) { return tx(store, "readwrite", os => os.put(value, key)); },
    async get(store, key) { const r = await tx(store, "readonly", os => os.get(key)); return r === undefined ? null : r; },
    async del(store, key) { return tx(store, "readwrite", os => os.delete(key)); },
    async listKeys(store) { return (await tx(store, "readonly", os => os.getAllKeys())) || []; },
    async listAll(store) {
      const db = await openDb();
      return new Promise((resolve, reject) => {
        const out = [];
        const req = db.transaction(store, "readonly").objectStore(store).openCursor();
        req.onsuccess = () => {
          const cur = req.result;
          if (!cur) { resolve(out); return; }
          out.push({ key: cur.key, value: cur.value });
          cur.continue();
        };
        req.onerror = () => reject(req.error);
      });
    },
    async clear(store) { return tx(store, "readwrite", os => os.clear()); },
    async appendAuditReceipt(receipt) {
      const existing = await api.listAuditReceipts();
      const prev = existing[existing.length - 1];
      const seq = prev ? prev.seq + 1 : 1;
      const prevHash = prev ? prev.hash : "0".repeat(64);
      const ts = new Date().toISOString();
      const body = { seq, ts, prevHash, ...receipt };
      const hash = await sha256Hex(`${prevHash}||${JSON.stringify(body)}`);
      const row = { ...body, hash };
      await api.put("audit", String(seq).padStart(10, "0"), row);
      return row;
    },
    async listAuditReceipts() {
      const all = await api.listAll("audit");
      return all.map(x => x.value).sort((a, b) => a.seq - b.seq);
    },
    async verifyAuditChain() {
      const rows = await api.listAuditReceipts();
      let expectedPrev = "0".repeat(64);
      for (const r of rows) {
        if (r.prevHash !== expectedPrev) {
          return { ok: false, brokenAtSeq: r.seq, reason: `prevHash mismatch at seq ${r.seq}` };
        }
        const { hash, ...body } = r;
        const recomputed = await sha256Hex(`${expectedPrev}||${JSON.stringify(body)}`);
        if (recomputed !== hash) {
          return { ok: false, brokenAtSeq: r.seq, reason: `hash tampered at seq ${r.seq}` };
        }
        expectedPrev = hash;
      }
      return { ok: true, count: rows.length, tipHash: expectedPrev };
    },
  };
  return api;
}
