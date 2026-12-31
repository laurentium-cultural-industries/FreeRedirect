// Tab 4 Controller: Pipeline Hook Scripting (Worker Sandbox + Opt-In Full-Trust),
// Interactive JS REPL (`window.freeredirect`), .frjob.json Blueprints, Watch Folder,
// Native CLI Daemon, Passphrase Vault, Hash-Chained Audit Log & Bcc-SMTP Deliverability Report.

import { BUILTIN_EXAMPLE_SCRIPTS, runSandboxedHook, runFullTrustHook, serializeBlueprint, validateBlueprint } from "../lib/hooks.js";
import { encryptVault, decryptVault } from "../lib/vault.js";
import { extractDeliverabilityVerdicts } from "../lib/report.js";
import { runAgentLoop, exportToolSchemas } from "../lib/agent.js";

export function wireAutomationTab(el, ctx) {
  const { guard, selected, download, state } = ctx;

  // Populate example scripts
  const exSel = el("hookExampleSel");
  exSel.add(new Option("(Load example script)", ""));
  for (const s of BUILTIN_EXAMPLE_SCRIPTS) exSel.add(new Option(`${s.name} [${s.event}]`, s.id));
  exSel.onchange = () => {
    const s = BUILTIN_EXAMPLE_SCRIPTS.find(x => x.id === exSel.value);
    if (!s) return;
    el("hookEventSel").value = s.event;
    el("hookCode").value = s.code;
    el("hookFullTrust").checked = s.mode === "full-trust";
  };

  el("testHookBtn").onclick = guard(async () => {
    const m = selected();
    const fixture = { rawText: `From: a@example.org\r\nSubject: ${m?.subject || "Test"}\r\nDate: ${new Date().toUTCString()}\r\nX-Trace: 1\r\n\r\nHello world\r\n`, date: new Date().toISOString() };
    const code = el("hookCode").value;
    const res = el("hookFullTrust").checked
      ? await runFullTrustHook(code, fixture, { recipient_email: "bob@partner.org" }, { messenger })
      : await runSandboxedHook(code, fixture, { recipient_email: "bob@partner.org" }, { timeoutMs: 2000 });
    el("hookOut").textContent = `Hook OK (${el("hookFullTrust").checked ? "Full-Trust" : "Sandboxed Worker"}) · output len=${String(res.rawText || "").length} bytes.`;
  });

  el("saveHookBtn").onclick = guard(async () => {
    const event = el("hookEventSel").value;
    const entry = { event, code: el("hookCode").value, fullTrust: el("hookFullTrust").checked };
    const idx = state.scripts.findIndex(s => s.event === event);
    if (idx >= 0) state.scripts[idx] = entry; else state.scripts.push(entry);
    await messenger.storage.local.set({ scripts: state.scripts });
    el("hookOut").textContent = `Saved hook for "${event}".`;
  });

  // Agentic Copilot (BYO Local/Remote LLM ReAct tool loop)
  let stagedAgentRaw = null;
  if (state.agentConfig) {
    if (state.agentConfig.provider) el("agentProvider").value = state.agentConfig.provider;
    if (state.agentConfig.model) el("agentModel").value = state.agentConfig.model;
    if (state.agentConfig.endpoint) el("agentEndpoint").value = state.agentConfig.endpoint;
    if (state.agentConfig.apiKey) el("agentApiKey").value = state.agentConfig.apiKey;
  }
  el("agentSaveCfgBtn").onclick = guard(async () => {
    const agentConfig = {
      provider: el("agentProvider").value,
      model: el("agentModel").value.trim(),
      endpoint: el("agentEndpoint").value.trim(),
      apiKey: el("agentApiKey").value,
    };
    state.agentConfig = agentConfig;
    await messenger.storage.local.set({ agentConfig });
    el("agentStatus").textContent = "Saved local agent config (API key redacted on default export).";
  });
  el("agentRunBtn").onclick = guard(async () => {
    const endpoint = el("agentEndpoint").value.trim();
    const model = el("agentModel").value.trim();
    const goal = el("agentGoal").value.trim();
    if (!endpoint || !model || !goal) throw new Error("Enter Endpoint URL, Model, and Goal.");
    const m = selected();
    const activeRaw = m && ctx.buildForMessage ? (await ctx.buildForMessage(m, "", null)).rawText : "";
    const out = el("agentOut");
    out.hidden = false;
    out.textContent = "Running agent tool loop...";
    el("agentApplyBtn").disabled = true;
    stagedAgentRaw = null;
    const res = await runAgentLoop({
      goal,
      messageRaw: activeRaw,
      endpoint,
      model,
      provider: el("agentProvider").value,
      apiKey: el("agentApiKey").value,
      onStep: (s) => {
        out.textContent += `\n[step ${s.step}] ${s.tool} (${s.ok ? "ok" : "err"}): ${s.summary}`;
      },
    });
    if (res.changed && res.mutatedRawText) {
      stagedAgentRaw = res.mutatedRawText;
      el("agentApplyBtn").disabled = false;
    }
    el("agentStatus").textContent = `Done (${res.toolCallsCount} tool call${res.toolCallsCount === 1 ? "" : "s"}${res.changed ? " · staged draft ready to apply" : ""}).`;
    out.textContent += `\n\n--- Agent Final Answer ---\n${res.finalAnswer || "(no text summary)"}`;
  });
  el("agentApplyBtn").onclick = guard(() => {
    const m = selected();
    if (!m || !stagedAgentRaw) throw new Error("No staged agent draft to apply.");
    ctx.setRawDraftForMessage?.(m.id, stagedAgentRaw);
    el("agentApplyBtn").disabled = true;
    el("agentStatus").textContent = "Applied staged draft to active message (inspect in Compare / Wire Diff before sending).";
  });
  el("agentExportToolsBtn").onclick = () => {
    const bundle = {
      version: "5.0.0",
      mcp: exportToolSchemas("mcp"),
      openai: exportToolSchemas("openai"),
      anthropic: exportToolSchemas("anthropic"),
      gemini: exportToolSchemas("gemini"),
    };
    download("FreeRedirect-agent-tools.json", new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" }));
    el("agentStatus").textContent = "Exported MCP/OpenAI/Anthropic/Gemini tool schemas.";
  };

  // REPL console
  el("replRunBtn").onclick = guard(async () => {
    const code = el("replInput").value.trim();
    if (!code) return;
    const out = el("replOut");
    out.hidden = false;
    const fn = new Function("freeredirect", `return (async () => (${code}))();`);
    const result = await fn(globalThis.freeredirect);
    out.textContent = typeof result === "string" ? result : JSON.stringify(result, null, 2);
  });

  // .frjob.json Blueprints
  el("exportBlueprintBtn").onclick = () => {
    const json = serializeBlueprint({
      transportMode: el("transportMode").value,
      ehloHost: el("ehloHost").value,
      dkimDomain: el("dkimDomain").value,
      dkimSelector: el("dkimSelector").value,
      dkimCanon: el("dkimCanon").value,
      findReplaceRules: el("findReplaceRules").value,
      rawHeaders: el("rawHeaders").value,
    });
    download("FreeRedirect-job.frjob.json", new Blob([json], { type: "application/json" }));
  };
  el("importBlueprintBtn").onclick = () => el("importBlueprintFile").click();
  el("importBlueprintFile").onchange = guard(async (e) => {
    const f = e.target.files?.[0]; e.target.value = "";
    if (!f) return;
    const bp = validateBlueprint(await f.text());
    if (bp.transportMode) el("transportMode").value = bp.transportMode;
    if (bp.ehloHost) el("ehloHost").value = bp.ehloHost;
    if (bp.dkimDomain) el("dkimDomain").value = bp.dkimDomain;
    if (bp.dkimSelector) el("dkimSelector").value = bp.dkimSelector;
    if (bp.dkimCanon) el("dkimCanon").value = bp.dkimCanon;
    if (bp.findReplaceRules) el("findReplaceRules").value = bp.findReplaceRules;
    if (bp.rawHeaders) el("rawHeaders").value = bp.rawHeaders;
    ctx.invalidate?.();
    el("autoStatus").textContent = `Loaded blueprint (${bp.exportedAt || "local"}).`;
  });

  // Watch Folder & Native CLI Daemon
  el("pickWatchBtn").onclick = guard(async () => {
    if (!messenger.smr?.pickWatchFolder) throw new Error("Watch Folder requires Thunderbird ESR Experiment API.");
    const p = await messenger.smr.pickWatchFolder();
    if (p) el("watchPath").value = p;
  });
  el("enableWatchBtn").onclick = guard(async () => {
    if (!messenger.smr?.configureWatchFolder) throw new Error("Watch Folder requires Thunderbird ESR Experiment API.");
    const path = el("watchPath").value.trim();
    const res = await messenger.smr.configureWatchFolder({ enabled: !!path, path, intervalMs: 5000, moveProcessed: true });
    el("autoStatus").textContent = res.enabled ? `Watching ${res.path}` : "Watch Folder disabled.";
  });
  el("connectDaemonBtn").onclick = guard(async () => {
    await messenger.permissions.request({ permissions: ["nativeMessaging"] });
    const res = await messenger.runtime.sendMessage({ action: "connectNativeDaemon" });
    el("autoStatus").textContent = res?.ok ? "Native CLI daemon connected." : "Failed to connect native host (run cli/install_native_host.sh).";
  });

  // Optional PBKDF2 + AES-GCM Secret Vault (scrubs plaintext secrets from storage.local on lock!)
  el("lockVaultBtn").onclick = guard(async () => {
    const pass = el("vaultPass").value;
    if (!pass) throw new Error("Enter a vault passphrase first.");
    const secrets = { relays: state.savedRelays, dkimProfiles: state.savedDkimProfiles };
    const env = await encryptVault(secrets, pass);
    const redactedRelays = state.savedRelays.map(r => {
      const c = { ...r };
      delete c.password;
      delete c.oauthToken;
      if (c.proxy) { c.proxy = { ...c.proxy }; delete c.proxy.password; }
      return c;
    });
    const redactedDkim = state.savedDkimProfiles.map(p => {
      const c = { ...p };
      delete c.privateKey;
      return c;
    });
    await messenger.storage.local.set({
      secretVault: env,
      relays: redactedRelays,
      dkimProfiles: redactedDkim,
    });
    el("autoStatus").textContent = `Encrypted ${state.savedRelays.length} relay(s) & ${state.savedDkimProfiles.length} DKIM profile(s) into local vault and scrubbed plaintext copies from storage.`;
  });
  el("unlockVaultBtn").onclick = guard(async () => {
    const pass = el("vaultPass").value;
    const { secretVault = null } = await messenger.storage.local.get({ secretVault: null });
    if (!secretVault) throw new Error("No secret vault found in storage.");
    const secrets = await decryptVault(secretVault, pass);
    state.savedRelays = secrets.relays || [];
    state.savedDkimProfiles = secrets.dkimProfiles || [];
    ctx.renderSmtpSelector("");
    ctx.renderDkimProfiles("");
    el("autoStatus").textContent = `Unlocked vault: ${state.savedRelays.length} relay(s), ${state.savedDkimProfiles.length} DKIM profile(s).`;
  });

  // Hash-chained Audit Log & Bcc-SMTP Deliverability Report
  el("refreshAuditBtn").onclick = guard(async () => {
    const rows = (await messenger.runtime.sendMessage({ action: "listAuditReceipts" })) || [];
    el("diagnosticsOut").textContent = rows.length
      ? rows.slice(-40).reverse().map(r => `#${r.seq} ${r.ts} · ${r.outcome || r.event} · ${r.detail || ""} [${String(r.hash).slice(0, 12)}…]`).join("\n")
      : "No hash-chained audit receipts yet.";
  });
  el("verifyAuditBtn").onclick = guard(async () => {
    const res = await messenger.runtime.sendMessage({ action: "verifyAuditChain" });
    el("diagnosticsOut").textContent = res.ok
      ? `INTEGRITY VERIFIED: ${res.count} receipt(s) intact. Tip hash: ${res.tipHash}`
      : `TAMPER DETECTED at seq #${res.brokenAtSeq}: ${res.reason}`;
  });
  el("checkDeliverabilityBtn").onclick = guard(async () => {
    const mid = el("bccCheckMid").value.trim().replace(/[<>]/g, "");
    if (!mid) throw new Error("Enter a Message-ID to query for its Bcc-SMTP Authentication-Results verdict.");
    const page = await messenger.messages.query({ headerMessageId: mid });
    const found = page.messages?.[0];
    if (!found) { el("diagnosticsOut").textContent = `Message-ID <${mid}> not found in any folder yet.`; return; }
    const raw = await messenger.messages.getRaw(found.id, { data_format: "BinaryString" });
    const verdict = extractDeliverabilityVerdicts(raw);
    el("diagnosticsOut").textContent = `Deliverability Verdict for <${mid}>:\n${verdict.detail}`;
  });
}
