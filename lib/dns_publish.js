// Live DNS Record Publisher (Cloudflare API, PowerDNS, deSEC, Generic Webhook)
// Supports dry-run diff preview BEFORE mutating any live DNS zone.
// Pure ES module (zero XPCOM / DOM imports).

export function diffDnsRecords(currentValues = [], proposedValue = "") {
  const norm = (s) => String(s || "").trim().replace(/^"|"$/g, "");
  const curList = (Array.isArray(currentValues) ? currentValues : [currentValues]).map(norm).filter(Boolean);
  const prop = norm(proposedValue);
  if (!curList.length) return { action: "create", current: curList, proposed: prop };
  if (curList.length === 1 && curList[0] === prop) return { action: "noop", current: curList, proposed: prop };
  return { action: "update", current: curList, proposed: prop };
}

function toSubname(name, zone) {
  const n = String(name || "").trim().toLowerCase().replace(/\.$/, "");
  const z = String(zone || "").trim().toLowerCase().replace(/\.$/, "");
  if (n === z || !n) return "@";
  if (n.endsWith("." + z)) return n.slice(0, -(z.length + 1));
  return n;
}

export async function publishDnsRecord({
  provider = "webhook",
  zone = "",
  name = "",
  type = "TXT",
  value = "",
  ttl = 3600,
  apiToken = "",
  apiUrl = "",
  serverId = "localhost",
  dryRun = false,
} = {}, fetchImpl = globalThis.fetch) {
  const prov = String(provider || "webhook").toLowerCase();
  const rType = String(type || "TXT").toUpperCase();
  const fqdn = String(name || "").trim().replace(/\.$/, "");
  const cleanZone = String(zone || "").trim().replace(/\.$/, "");
  const cleanVal = String(value || "").trim();
  if (!fqdn || !cleanVal) throw new Error("DNS publish requires record name and value.");

  if (prov === "cloudflare") {
    if (!cleanZone) throw new Error("Cloudflare DNS publish requires Zone ID.");
    if (!apiToken) throw new Error("Cloudflare DNS publish requires API Token.");
    const base = `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(cleanZone)}/dns_records`;
    const headers = { Authorization: `Bearer ${apiToken}`, "Content-Type": "application/json" };
    const listRes = await fetchImpl(`${base}?type=${encodeURIComponent(rType)}&name=${encodeURIComponent(fqdn)}`, { headers });
    if (!listRes.ok) throw new Error(`Cloudflare GET failed: HTTP ${listRes.status}`);
    const listJson = await listRes.json();
    const existing = (listJson.result || [])[0] || null;
    const diff = diffDnsRecords(existing ? [existing.content] : [], cleanVal);
    if (dryRun || diff.action === "noop") {
      return { ok: true, provider: prov, dryRun: !!dryRun, diff, recordId: existing?.id || null };
    }
    const payload = JSON.stringify({ type: rType, name: fqdn, content: cleanVal, ttl: Number(ttl) || 3600 });
    const mutRes = await fetchImpl(existing ? `${base}/${encodeURIComponent(existing.id)}` : base, {
      method: existing ? "PUT" : "POST",
      headers,
      body: payload,
    });
    const mutJson = await mutRes.json().catch(() => ({}));
    if (!mutRes.ok || mutJson.success === false) {
      throw new Error(`Cloudflare ${existing ? "PUT" : "POST"} failed: HTTP ${mutRes.status}`);
    }
    return { ok: true, provider: prov, dryRun: false, diff, recordId: mutJson.result?.id || existing?.id || null };
  }

  if (prov === "powerdns") {
    const base = String(apiUrl || "").replace(/\/$/, "");
    if (!base || !cleanZone) throw new Error("PowerDNS publish requires apiUrl and zone.");
    const url = `${base}/api/v1/servers/${encodeURIComponent(serverId)}/zones/${encodeURIComponent(cleanZone)}.`;
    const content = rType === "TXT" ? `"${cleanVal.replace(/"/g, '\\"')}"` : cleanVal;
    const diff = diffDnsRecords([], cleanVal);
    if (dryRun) return { ok: true, provider: prov, dryRun: true, diff, url };
    const res = await fetchImpl(url, {
      method: "PATCH",
      headers: { "X-API-Key": apiToken, "Content-Type": "application/json" },
      body: JSON.stringify({
        rrsets: [{
          name: `${fqdn}.`,
          type: rType,
          ttl: Number(ttl) || 3600,
          changetype: "REPLACE",
          records: [{ content, disabled: false }],
        }],
      }),
    });
    if (!res.ok) throw new Error(`PowerDNS PATCH failed: HTTP ${res.status}`);
    return { ok: true, provider: prov, dryRun: false, diff, httpStatus: res.status };
  }

  if (prov === "desec") {
    if (!cleanZone || !apiToken) throw new Error("deSEC publish requires zone and apiToken.");
    const subname = toSubname(fqdn, cleanZone);
    const url = `https://desec.io/api/v1/domains/${encodeURIComponent(cleanZone)}/rrsets/${encodeURIComponent(subname)}/${encodeURIComponent(rType)}/`;
    const diff = diffDnsRecords([], cleanVal);
    if (dryRun) return { ok: true, provider: prov, dryRun: true, diff, url };
    const res = await fetchImpl(url, {
      method: "PUT",
      headers: { Authorization: `Token ${apiToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        subname,
        type: rType,
        ttl: Number(ttl) || 3600,
        records: [rType === "TXT" ? `"${cleanVal.replace(/"/g, '\\"')}"` : cleanVal],
      }),
    });
    if (!res.ok) throw new Error(`deSEC PUT failed: HTTP ${res.status}`);
    return { ok: true, provider: prov, dryRun: false, diff, httpStatus: res.status };
  }

  // Generic webhook
  if (!apiUrl) throw new Error("Webhook DNS publisher requires apiUrl.");
  const diff = diffDnsRecords([], cleanVal);
  if (dryRun) return { ok: true, provider: "webhook", dryRun: true, diff, url: apiUrl };
  const headers = { "Content-Type": "application/json" };
  if (apiToken) headers.Authorization = `Bearer ${apiToken}`;
  const res = await fetchImpl(apiUrl, {
    method: "POST",
    headers,
    body: JSON.stringify({ zone: cleanZone, name: fqdn, type: rType, value: cleanVal, ttl: Number(ttl) || 3600 }),
  });
  if (!res.ok) throw new Error(`DNS webhook POST failed: HTTP ${res.status}`);
  return { ok: true, provider: "webhook", dryRun: false, diff, httpStatus: res.status };
}
