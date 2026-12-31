// Secret-safe Profile / Bundle Export & Forward-Compatible Merge/Replace Import.
// Default export REDACTS all relay passwords, API keys, secrets, and DKIM/PGP/S-MIME private keys!

export function redactExportData(data = {}, { includeCredentials = false, includeSigningKeys = false } = {}) {
  const out = JSON.parse(JSON.stringify(data || {}));
  if (Array.isArray(out.relays) && !includeCredentials) {
    out.relays = out.relays.map(r => {
      const c = { ...r };
      delete c.password;
      delete c.oauthToken;
      if (c.proxy) { c.proxy = { ...c.proxy }; delete c.proxy.password; }
      return c;
    });
  }
  if (Array.isArray(out.httpBackends) && !includeCredentials) {
    out.httpBackends = out.httpBackends.map(b => {
      const c = { ...b };
      for (const k of ["apiKey", "apiSecret", "secretKey", "secretAccessKey", "clientSecret", "accessToken", "accessKey", "password"]) {
        delete c[k];
      }
      return c;
    });
  }
  if (Array.isArray(out.dkimProfiles) && !includeSigningKeys) {
    out.dkimProfiles = out.dkimProfiles.map(p => {
      const c = { ...p };
      delete c.privateKey;
      return c;
    });
  }
  if (out.dnsPublisher && typeof out.dnsPublisher === "object" && !includeCredentials) {
    out.dnsPublisher = { ...out.dnsPublisher };
    for (const k of ["apiToken", "apiKey", "secretKey", "password"]) {
      delete out.dnsPublisher[k];
    }
  }
  if (out.agentConfig && typeof out.agentConfig === "object" && !includeCredentials) {
    out.agentConfig = { ...out.agentConfig };
    for (const k of ["apiKey", "token", "secretKey", "password"]) {
      delete out.agentConfig[k];
    }
  }
  if (!includeSigningKeys) {
    delete out.pgpKeys;
    delete out.smimeKeys;
  }
  return out;
}

export function mergeProfileData(existing = {}, incoming = {}, mode = "merge") {
  if (mode === "replace") {
    return { ...existing, ...incoming };
  }
  const merged = { ...existing };
  // Merge keyed object maps (saved, presets, recipientGroups, prefs)
  for (const objKey of ["saved", "presets", "recipientGroups", "prefs"]) {
    if (incoming[objKey] && typeof incoming[objKey] === "object" && !Array.isArray(incoming[objKey])) {
      merged[objKey] = { ...(existing[objKey] || {}), ...incoming[objKey] };
    }
  }
  // Merge aliases uniquely
  if (Array.isArray(incoming.aliases)) {
    merged.aliases = [...new Set([...(existing.aliases || []), ...incoming.aliases])];
  }
  // Merge named [name, preset] tuples
  if (Array.isArray(incoming.templates)) {
    const map = new Map(Array.isArray(existing.templates) ? existing.templates : []);
    for (const entry of incoming.templates) {
      if (Array.isArray(entry) && entry.length >= 2) map.set(entry[0], entry[1]);
    }
    merged.templates = [...map.entries()];
  }
  // Keep presets object and templates tuple array synchronized
  if (incoming.presets || incoming.templates) {
    const combined = {};
    if (Array.isArray(merged.templates)) {
      for (const entry of merged.templates) {
        if (Array.isArray(entry) && entry.length >= 2) combined[entry[0]] = entry[1];
      }
    }
    if (merged.presets && typeof merged.presets === "object" && !Array.isArray(merged.presets)) {
      Object.assign(combined, merged.presets);
    }
    merged.presets = combined;
    merged.templates = Object.entries(combined);
  }
  // Merge named arrays (relays, dkimProfiles, routingRules, httpBackends) by name or id
  for (const key of ["relays", "dkimProfiles", "routingRules", "httpBackends", "scripts"]) {
    if (Array.isArray(incoming[key])) {
      const map = new Map();
      for (const item of existing[key] || []) map.set(item.id || item.name, item);
      for (const item of incoming[key]) {
        const k = item.id || item.name;
        map.set(k, { ...(map.get(k) || {}), ...item });
      }
      merged[key] = [...map.values()];
    }
  }
  // Preserve unknown future fields instead of hard-rejecting
  for (const [k, v] of Object.entries(incoming)) {
    if (!(k in merged)) merged[k] = v;
  }
  return merged;
}

const KNOWN_PROFILE_KEYS = [
  "saved", "aliases", "templates", "presets", "recipientGroups",
  "relays", "httpBackends", "dkimProfiles", "routingRules",
  "scrubDefaults", "scripts", "filterConfig", "dnsPublisher", "agentConfig", "prefs", "cronJobs",
];

function wireOptionsProfilesUi() {
  if (typeof document === "undefined" || typeof messenger === "undefined") return;
  const $ = (id) => document.getElementById(id);
  if (!$("saveFR")) return;

  let records = [];
  const refresh = async () => {
    const all = await messenger.storage.local.get(null);
    records = Object.entries(all).filter(([k]) => k.startsWith("receipt:")).map(([, v]) => v).sort().reverse();
    const filter = $("outcome")?.value || "All";
    const shown = records.filter(r => filter === "All" || (filter === "Successful" ? r.includes(" · OK") : !r.includes(" · OK")));
    if ($("history")) $("history").textContent = shown.join("\n") || "No receipts yet.";
    if ($("total")) $("total").textContent = ` ${shown.length} / ${records.length}`;
  };

  if ($("refresh")) $("refresh").onclick = refresh;
  if ($("clearHistory")) $("clearHistory").onclick = async () => {
    const all = await messenger.storage.local.get(null);
    const keys = Object.keys(all).filter(k => k.startsWith("receipt:"));
    if (keys.length) await messenger.storage.local.remove(keys);
    refresh();
  };
  if ($("forget")) $("forget").onclick = async () => {
    if (!confirm("Clear saved profiles, aliases, groups, and presets?")) return;
    await messenger.storage.local.remove(["saved", "aliases", "templates", "presets", "recipientGroups"]);
    $("status").textContent = "Cleared saved profiles, aliases, groups, and presets.";
  };

  $("saveFR").onclick = async () => {
    const data = await messenger.storage.local.get({
      saved: {}, aliases: [], templates: [], presets: {}, recipientGroups: {},
      relays: [], httpBackends: [], dkimProfiles: [], routingRules: [],
      scrubDefaults: null, scripts: [], filterConfig: null, dnsPublisher: null,
      agentConfig: null, prefs: {}, cronJobs: [],
    });
    const safe = redactExportData(data, {
      includeCredentials: !!$("exportIncludeCreds")?.checked,
      includeSigningKeys: !!$("exportIncludeKeys")?.checked,
    });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(safe, null, 2)], { type: "application/json" }));
    a.download = $("exportIncludeKeys")?.checked ? "FreeRedirect-key-bundle.json" : "FreeRedirect-profiles.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    $("status").textContent = `Exported (${$("exportIncludeCreds")?.checked ? "WITH credentials" : "credentials redacted"}, ${$("exportIncludeKeys")?.checked ? "WITH signing keys" : "keys redacted"}).`;
  };

  if ($("loadFR")) $("loadFR").onchange = async (e) => {
    try {
      const f = e.target.files?.[0];
      if (!f) return;
      const incoming = JSON.parse(await f.text());
      if (!incoming || typeof incoming !== "object" || Array.isArray(incoming)) throw new Error("Expected JSON object.");
      const mode = $("importMode")?.value || "merge";
      const existing = await messenger.storage.local.get(null);
      const merged = mergeProfileData(existing, incoming, mode);
      const unknown = Object.keys(incoming).filter(k => !KNOWN_PROFILE_KEYS.includes(k));
      await messenger.storage.local.set(merged);
      await messenger.runtime.sendMessage({ action: "syncFilterPreset" }).catch(() => {});
      $("status").textContent = `Imported (${mode}).${unknown.length ? " Preserved unknown field(s): " + unknown.join(", ") : ""}`;
    } catch (err) {
      $("status").textContent = "Import failed: " + err.message;
    } finally {
      e.target.value = "";
    }
  };

  if ($("outcome")) $("outcome").onchange = refresh;
  if ($("exportHistory")) $("exportHistory").onclick = async () => {
    await refresh();
    const rows = records.map(r => r.split(" · ").map(v => `"${v.replaceAll('"', '""')}"`).join(","));
    const a = document.createElement("a");
    a.download = "FreeRedirect-history.csv";
    a.href = URL.createObjectURL(new Blob([["UTC,Event,Status", ...rows].join("\r\n")], { type: "text/csv" }));
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  };

  refresh();
}

wireOptionsProfilesUi();
