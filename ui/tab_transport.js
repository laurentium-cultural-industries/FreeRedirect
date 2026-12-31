// Tab 2 Controller: Direct TCPSocket / SOCKS5 / Direct-MX / Microsoft Graph/HVE/ACS / JMAP / SES / Mailgun / Postal,
// Printers (IPP/IPPS, JetDirect 9100, LPR 515, Email-to-Print), Fax (RFC 3192/3965, Cover Sheet, Phaxio/Telnyx),
// Dual-Mode LAN MFP SMTP Bridge, CSV/JSON Mail-Merge + Row Pager + Dry-Run ZIP, Cron & Queue.

import {
  PRINTER_GATEWAY_PRESETS, FAX_GATEWAY_PRESETS, MICROSOFT_RELAY_PRESETS,
  ippGetPrinterAttributes, ippPrintJob, buildJetDirectPayload, buildLprJobFrames,
  formatMessageForPrintGateway, formatFaxAddress, formatMessageForFaxGateway,
} from "../lib/printer_fax.js";
import { parseMergeInput } from "../lib/merge.js";
import { createZip } from "../lib/zip_writer.js";
import { describeCron } from "../lib/cron.js";

function bytesToB64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < arr.length; i += 24576) bin += String.fromCharCode(...arr.subarray(i, i + 24576));
  return btoa(bin);
}

export function wireTransportTab(el, ctx) {
  const { guard, invalidate, selected, buildForMessage, setStatus, download, state } = ctx;

  // Populate Microsoft Relay Presets
  const msSel = el("msPresetSel");
  for (const p of MICROSOFT_RELAY_PRESETS) msSel.add(new Option(p.label, p.id));
  msSel.onchange = () => {
    const p = MICROSOFT_RELAY_PRESETS.find(x => x.id === msSel.value);
    if (!p) return;
    el("transportMode").value = "smtp";
    el("smtpServerSel").value = "adhoc";
    el("adHocBox").hidden = false;
    el("httpBackendBox").hidden = true;
    el("relayName").value = p.label;
    el("relayHost").value = p.host;
    el("relayPort").value = p.port;
    el("relaySecurity").value = String(p.socketType);
    el("relayAuthMethod").value = p.authMethod;
    el("relayNotice").textContent = p.note;
    invalidate();
  };

  // Populate Printer & Fax Vendor Presets
  const pvSel = el("printVendorSel");
  for (const p of PRINTER_GATEWAY_PRESETS) pvSel.add(new Option(p.label, p.id));
  const fxSel = el("faxPresetSel");
  for (const f of FAX_GATEWAY_PRESETS) fxSel.add(new Option(f.label, f.id));

  el("transportMode").onchange = () => {
    const m = el("transportMode").value;
    const isHttp = !["smtp", "direct-mx"].includes(m);
    el("httpBackendBox").hidden = !isHttp;
    invalidate();
  };

  el("grantHttpPermBtn").onclick = guard(async () => {
    const ok = await messenger.permissions.request({ origins: ["https://*/*", "http://*/*"] });
    el("relayNotice").textContent = ok ? "HTTP/HTTPS permission granted (cloud APIs & LAN IPP printers enabled)." : "Permission denied.";
  });

  // Save/Delete/Test relay
  el("saveRelayBtn").onclick = guard(async () => {
    const host = el("relayHost").value.trim();
    if (!host) throw new Error("Enter a relay hostname.");
    const r = {
      id: el("smtpServerSel").value.startsWith("relay:") ? el("smtpServerSel").value.slice(6) : crypto.randomUUID(),
      name: el("relayName").value.trim() || host,
      host,
      port: Number(el("relayPort").value) || 587,
      socketType: Number(el("relaySecurity").value),
      protocol: el("relayProtocol").value,
      authMethod: el("relayAuthMethod").value,
      username: el("relayUser").value.trim(),
      password: el("relayPass").value,
      ehloHost: el("ehloHost").value.trim() || "localhost",
      proxy: el("proxyHost").value.trim() ? { type: "socks", host: el("proxyHost").value.trim(), port: Number(el("proxyPort").value) || 9050 } : null,
    };
    const idx = state.savedRelays.findIndex(x => x.id === r.id);
    if (idx >= 0) state.savedRelays[idx] = r; else state.savedRelays.push(r);
    await messenger.storage.local.set({ relays: state.savedRelays });
    ctx.renderSmtpSelector("relay:" + r.id);
    el("relayNotice").textContent = `Saved relay ${r.name}.`;
  });

  el("deleteRelayBtn").onclick = guard(async () => {
    const val = el("smtpServerSel").value;
    if (!val.startsWith("relay:")) return;
    state.savedRelays = state.savedRelays.filter(r => r.id !== val.slice(6));
    await messenger.storage.local.set({ relays: state.savedRelays });
    ctx.renderSmtpSelector("");
    el("relayNotice").textContent = "Deleted relay.";
  });

  el("testRelayBtn").onclick = guard(async () => {
    if (!messenger.smr?.testRelay) throw new Error("Direct socket probe requires Thunderbird ESR Experiment API.");
    const host = el("relayHost").value.trim();
    if (!host) throw new Error("Enter an SMTP hostname to probe.");
    el("relayNotice").textContent = `Probing ${host}...`;
    const customCmd = el("probeCmd").value.trim();
    const res = await messenger.smr.testRelay({
      host,
      port: Number(el("relayPort").value) || 587,
      socketType: Number(el("relaySecurity").value),
      protocol: el("relayProtocol").value,
      authMethod: el("relayAuthMethod").value,
      username: el("relayUser").value.trim(),
      password: el("relayPass").value,
      ehloHost: el("ehloHost").value.trim() || "localhost",
      proxy: el("proxyHost").value.trim() ? { type: "socks", host: el("proxyHost").value.trim(), port: Number(el("proxyPort").value) || 9050 } : null,
      customCommands: customCmd ? [customCmd] : [],
    });
    el("relayNotice").textContent = `${res.ok ? "OK" : "FAIL"} · ${res.latencyMs}ms · TLS=${res.tls} · Auth=${res.authVerdict} · Banner: ${res.banner || res.error}`;
    el("diagnosticsOut").textContent = (res.transcript || []).map(t => `[${t.dir}] ${t.text}`).join("\n");
  });

  // Printers: IPP/IPPS, JetDirect 9100, LPR 515, Email-to-Print
  el("ippInfoBtn").onclick = guard(async () => {
    const uri = el("ippUri").value.trim();
    if (!uri) throw new Error("Enter an IPP/IPPS printer URI.");
    const info = await ippGetPrinterAttributes({ printerUri: uri });
    el("printFaxStatus").textContent = `IPP ${info.statusHex} (${info.ok ? "OK" : "ERR"}) · ${JSON.stringify(info.attributes.printer)}`;
  });

  el("ippPrintBtn").onclick = guard(async () => {
    const uri = el("ippUri").value.trim();
    const m = selected();
    if (!uri || !m) throw new Error("Provide an IPP URI and select/create a message.");
    const built = await buildForMessage(m, "");
    const res = await ippPrintJob({
      printerUri: uri,
      documentBytes: built.bytes,
      documentFormat: "text/plain",
      jobName: m.subject || "FreeRedirect Print",
      copies: Number(el("ippCopies").value) || 1,
      sides: el("ippSides").value,
    });
    el("printFaxStatus").textContent = `IPP Print-Job ${res.statusHex} · job-id=${res.jobId ?? "?"} (${res.statusMessage || (res.ok ? "accepted" : "failed")})`;
  });

  el("jetDirectPrintBtn").onclick = guard(async () => {
    const [host, portStr] = (el("rawPrintHost").value.trim() || "").split(":");
    const m = selected();
    if (!host || !m) throw new Error("Enter printer host:9100 and select a message.");
    if (!messenger.smr?.sendRawTcp) throw new Error("Raw TCP printing requires Thunderbird ESR Experiment API.");
    const built = await buildForMessage(m, "");
    const payload = buildJetDirectPayload(built.bytes, { addFormFeed: true, pjlWrap: true, jobName: m.subject || "FreeRedirect" });
    await messenger.smr.sendRawTcp({ host, port: Number(portStr) || 9100, dataB64: bytesToB64(payload) });
    el("printFaxStatus").textContent = `Sent ${payload.length} bytes to JetDirect ${host}:${portStr || 9100}.`;
  });

  el("lprPrintBtn").onclick = guard(async () => {
    const [host, portStr] = (el("rawPrintHost").value.trim() || "").split(":");
    const m = selected();
    if (!host || !m) throw new Error("Enter printer host:515 and select a message.");
    if (!messenger.smr?.sendRawTcp) throw new Error("LPR printing requires Thunderbird ESR Experiment API.");
    const built = await buildForMessage(m, "");
    const job = buildLprJobFrames({ queue: "lp", host, jobName: m.subject || "FreeRedirect", dataBytes: built.bytes });
    const merged = new Uint8Array(job.frames.reduce((a, f) => a + f.length, 0));
    let off = 0; for (const f of job.frames) { merged.set(f, off); off += f.length; }
    await messenger.smr.sendRawTcp({ host, port: Number(portStr) || 515, dataB64: bytesToB64(merged), expectReply: true });
    el("printFaxStatus").textContent = `Submitted LPR job ${job.dfName} to ${host}:${portStr || 515}.`;
  });

  el("formatForPrintBtn").onclick = guard(async () => {
    const m = selected();
    if (!m) throw new Error("Select a message first.");
    const built = await buildForMessage(m, "");
    const formatted = formatMessageForPrintGateway(built.bytes, { subject: m.subject || "Print Job" });
    ctx.setRawDraftForMessage(m.id, new TextDecoder("iso-8859-1").decode(formatted));
    const vp = PRINTER_GATEWAY_PRESETS.find(p => p.id === el("printVendorSel").value);
    el("printFaxStatus").textContent = `Flattened message for ${vp?.label || "print gateway"} (base64 ASCII multipart/mixed).`;
  });

  // Fax Formatter & Recipient Injection
  el("formatForFaxBtn").onclick = guard(async () => {
    const m = selected();
    const num = el("faxNumberInput").value.trim();
    if (!m || !num) throw new Error("Enter a fax number and select a message.");
    const presetId = el("faxPresetSel").value;
    const customDomain = el("faxDomainInput").value.trim();
    const faxAddr = formatFaxAddress(num, presetId, customDomain);
    const built = await buildForMessage(m, "");
    const coverTo = el("faxCoverTo").value.trim();
    const formatted = formatMessageForFaxGateway(built.bytes, {
      presetId,
      faxNumber: num,
      customDomain,
      coverSheet: coverTo ? { toName: coverTo, faxNumber: num, subject: m.subject || "Fax" } : null,
    });
    ctx.setRawDraftForMessage(m.id, new TextDecoder("iso-8859-1").decode(formatted));
    ctx.setFirstRecipient(faxAddr);
    el("printFaxStatus").textContent = `Formatted RFC 3965 fax & added recipient ${faxAddr}.`;
  });

  // Dual-mode Loopback / LAN MFP SMTP Bridge
  el("startBridgeBtn").onclick = guard(async () => {
    if (!messenger.smr?.startLoopbackSmtp) throw new Error("SMTP bridge requires Thunderbird ESR Experiment API.");
    const res = await messenger.smr.startLoopbackSmtp({
      port: Number(el("bridgePort").value) || 2525,
      bindLan: el("bridgeBindLan").checked,
    });
    el("printFaxStatus").textContent = `SMTP Bridge listening on ${res.host}:${res.port} (${res.bindLan ? "LAN MFP mode" : "loopback only"}).`;
  });
  el("stopBridgeBtn").onclick = guard(async () => {
    if (!messenger.smr?.stopLoopbackSmtp) return;
    await messenger.smr.stopLoopbackSmtp();
    el("printFaxStatus").textContent = "SMTP Bridge stopped.";
  });
  el("refreshCapturesBtn").onclick = guard(async () => {
    const caps = (await messenger.smr?.getLoopbackCaptures?.()) || [];
    el("diagnosticsOut").textContent = caps.length
      ? caps.map(c => `${c.receivedAt} · from ${c.peerHost} · MAIL FROM ${c.mailFrom} -> ${c.rcptTo.join(",")} (${c.size} B)`).join("\n")
      : "No captured messages.";
  });

  // CSV / JSON Mail-Merge + Row Pager + Dry-Run ZIP
  function updateMergeLabel() {
    el("mergeRowLabel").textContent = state.mergeRows.length
      ? `Row ${state.mergeIndex + 1} of ${state.mergeRows.length} (${state.mergeHeaders.join(", ")})`
      : "No merge data";
  }
  el("loadMergeBtn").onclick = () => el("mergeFileInput").click();
  el("mergeFileInput").onchange = guard(async (e) => {
    const f = e.target.files?.[0]; e.target.value = "";
    if (!f) return;
    const parsed = parseMergeInput(await f.text());
    state.mergeHeaders = parsed.headers;
    state.mergeRows = parsed.rows;
    state.mergeIndex = 0;
    updateMergeLabel();
    setStatus(`Loaded ${parsed.rows.length} ${parsed.format.toUpperCase()} merge row(s).`);
    invalidate();
  });
  el("mergePrevBtn").onclick = () => {
    if (!state.mergeRows.length) return;
    state.mergeIndex = (state.mergeIndex - 1 + state.mergeRows.length) % state.mergeRows.length;
    updateMergeLabel(); invalidate();
  };
  el("mergeNextBtn").onclick = () => {
    if (!state.mergeRows.length) return;
    state.mergeIndex = (state.mergeIndex + 1) % state.mergeRows.length;
    updateMergeLabel(); invalidate();
  };
  el("dryRunZipBtn").onclick = guard(async () => {
    const m = selected();
    if (!m) throw new Error("Select or compose a message first.");
    const rows = state.mergeRows.length ? state.mergeRows : [null];
    const entries = [];
    for (let i = 0; i < rows.length; i++) {
      const built = await buildForMessage(m, "", rows[i]);
      entries.push({ name: `msg-${String(i + 1).padStart(4, "0")}.eml`, data: built.bytes });
    }
    entries.push({ name: "manifest.json", data: JSON.stringify({ generatedAt: new Date().toISOString(), count: rows.length }, null, 2) });
    download("FreeRedirect-dry-run.zip", new Blob([createZip(entries)], { type: "application/zip" }));
    setStatus(`Exported ${rows.length} dry-run .eml file(s) as ZIP (zero network I/O).`);
  });

  // Cron schedule helper
  el("saveCronBtn").onclick = guard(async () => {
    const expr = el("cronExpr").value.trim();
    if (!expr) throw new Error("Enter a 5-field cron expression.");
    const desc = describeCron(expr);
    if (desc.startsWith("Invalid")) throw new Error(desc);
    const { cronJobs = [] } = await messenger.storage.local.get({ cronJobs: [] });
    cronJobs.push({ id: crypto.randomUUID(), expr, enabled: true, nextRunAt: Date.now() + 60000, createdAt: Date.now() });
    await messenger.storage.local.set({ cronJobs });
    el("notice").textContent = desc;
  });

  // Presets & Queue buttons wired to ctx
  el("savePresetBtn").onclick = guard(() => ctx.savePreset());
  el("loadPresetBtn").onclick = guard(() => ctx.loadPreset());
  el("deletePresetBtn").onclick = guard(() => ctx.deletePreset());
  el("refreshQueueBtn").onclick = () => ctx.renderQueue();
  el("clearQueueBtn").onclick = async () => { await messenger.runtime.sendMessage({ action: "clearFinishedJobs" }); ctx.renderQueue(); };
}
