// Exact/wildcard From-domain auto-routing, multi-relay failover/splitting, jitter,
// and concurrency-race-safe (identity, target) execution pool.
// Pure ES module (zero XPCOM / DOM imports).

import { isTransientSmtpError } from "./errors.js";

function extractDomain(addr) {
  const s = String(addr || "").trim();
  const box = (s.match(/<([^<>]+)>\s*$/)?.[1] || s).trim();
  const at = box.lastIndexOf("@");
  return at >= 0 ? box.slice(at + 1).toLowerCase() : box.toLowerCase();
}

/**
 * Matches an outgoing `From:` domain against routing rules (`example.org`, `*.example.org`, `*`).
 * More specific rules win over wildcards.
 */
export function matchRoutingRule(fromAddr, rules = []) {
  const domain = extractDomain(fromAddr);
  if (!domain || !Array.isArray(rules) || !rules.length) return null;

  let best = null;
  let bestScore = -1;
  for (const r of rules) {
    if (!r || r.enabled === false) continue;
    const pat = String(r.pattern || r.domain || "").trim().toLowerCase();
    if (!pat) continue;
    let score = -1;
    if (pat === domain) score = 1000 + pat.length;
    else if (pat.startsWith("*.")) {
      const suffix = pat.slice(1); // ".example.org"
      if (domain.endsWith(suffix)) score = 100 + pat.length;
    } else if (pat === "*") {
      score = 1;
    }
    if (score > bestScore) {
      bestScore = score;
      best = r;
    }
  }
  return best;
}

/**
 * Split a batch of items across multiple relays round-robin.
 */
export function splitBatchAcrossRelays(items = [], relays = []) {
  if (!Array.isArray(relays) || relays.length <= 1) {
    return items.map(item => ({ item, relay: relays?.[0] || null }));
  }
  return items.map((item, idx) => ({ item, relay: relays[idx % relays.length] }));
}

export function computeJitterDelay(minMs = 0, maxMs = 0, randFn = Math.random) {
  const lo = Math.max(0, Number(minMs) || 0);
  const hi = Math.max(lo, Number(maxMs) || lo);
  if (hi === 0) return 0;
  if (lo === hi) return Math.round(lo * (0.75 + randFn() * 0.5));
  return Math.round(lo + randFn() * (hi - lo));
}

/**
 * Executes tasks safely with respect to Thunderbird's identity-key swap race:
 *  - Tasks on the SAME `(identityId, targetKey)` run in parallel up to `maxConn`.
 *  - Tasks on the SAME `identityId` with DIFFERENT `targetKey`s are STRICTLY SERIALIZED
 *    (so one job never overwrites another job's active relay on the same identity).
 *  - Tasks on DIFFERENT `identityId`s run fully in parallel.
 *  - Automatic `421` / transient throttling halves effective concurrency for that target!
 */
export class IdentityTargetPool {
  constructor({ maxConn = 1, onThrottle = null } = {}) {
    this.maxConn = Math.max(1, Number(maxConn) || 1);
    this.onThrottle = onThrottle;
    this.effectiveLimit = new Map(); // targetKey -> current limit
    this.identityState = new Map();  // identityId -> { activeTarget, activeCount, queue: [] }
  }

  getLimit(targetKey) {
    return this.effectiveLimit.get(targetKey) || this.maxConn;
  }

  noteTransientFailure(targetKey) {
    const cur = this.getLimit(targetKey);
    const next = Math.max(1, Math.floor(cur / 2));
    this.effectiveLimit.set(targetKey, next);
    if (this.onThrottle) this.onThrottle(targetKey, next);
    return next;
  }

  async run(identityId, targetKey, taskFn) {
    const idKey = String(identityId || "default");
    const tgtKey = String(targetKey || "default");
    return new Promise((resolve, reject) => {
      let state = this.identityState.get(idKey);
      if (!state) {
        state = { activeTarget: null, activeCount: 0, queue: [] };
        this.identityState.set(idKey, state);
      }
      state.queue.push({ tgtKey, taskFn, resolve, reject });
      this._pump(idKey);
    });
  }

  _pump(idKey) {
    const state = this.identityState.get(idKey);
    if (!state || !state.queue.length) return;

    for (let i = 0; i < state.queue.length; ) {
      const entry = state.queue[i];
      const canEnter =
        state.activeTarget === null
        || (state.activeTarget === entry.tgtKey && state.activeCount < this.getLimit(entry.tgtKey));
      if (!canEnter) { i++; continue; }

      state.queue.splice(i, 1);
      state.activeTarget = entry.tgtKey;
      state.activeCount++;
      Promise.resolve()
        .then(() => entry.taskFn())
        .then(
          (res) => {
            if (isTransientSmtpError(res)) this.noteTransientFailure(entry.tgtKey);
            entry.resolve(res);
          },
          (err) => {
            entry.reject(err);
          }
        )
        .finally(() => {
          state.activeCount--;
          if (state.activeCount === 0) state.activeTarget = null;
          this._pump(idKey);
        });
    }
  }
}

/**
 * Execute a send with ordered failover across `relays[]` on transient (421/451/452/timeout) failures.
 */
export async function sendWithFailover(relays, sendFn) {
  const list = Array.isArray(relays) && relays.length ? relays : [null];
  const attempts = [];
  let lastRes = null;
  for (let i = 0; i < list.length; i++) {
    const relay = list[i];
    const res = await sendFn(relay, i);
    attempts.push({ relay: relay?.name || relay?.host || "default", status: res.status, smtpCode: res.smtpCode || 0 });
    lastRes = res;
    if (res.status === 0 || res.ok) return { ...res, attempts, usedRelay: relay };
    if (!isTransientSmtpError(res)) return { ...res, attempts, usedRelay: relay };
  }
  return { ...lastRes, attempts, usedRelay: list[list.length - 1] };
}
