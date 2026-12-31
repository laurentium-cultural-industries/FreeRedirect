// FreeRedirect 5.0 Options Page Controller

const $ = (id) => document.getElementById(id);
let prefs = {};
let tbCount = 0, tbLength = 0;

async function loadFilterUi() {
  const { presets = {}, templates = [], relays = [], filterConfig = null } = await messenger.storage.local.get({
    presets: {}, templates: [], relays: [], filterConfig: null,
  });
  const presetNames = new Set([
    ...templates.map(e => Array.isArray(e) ? e[0] : "").filter(Boolean),
    ...Object.keys(presets || {}),
  ]);
  const presetSel = $("filterPreset");
  presetSel.replaceChildren(new Option("(None — raw identity defaults)", ""));
  for (const name of presetNames) presetSel.add(new Option(name, name));

  const idSel = $("filterIdentity");
  idSel.replaceChildren(new Option("(Account default identity)", ""));
  try {
    for (const acc of await messenger.accounts.list()) {
      for (const id of acc.identities || []) {
        idSel.add(new Option(`${id.name ? id.name + " " : ""}<${id.email}> (${acc.name})`, `${acc.id}|${id.id}`));
      }
    }
  } catch {}

  const smtpSel = $("filterSmtp");
  smtpSel.replaceChildren(new Option("(Identity default SMTP server)", ""));
  try {
    for (const s of (await messenger.smr?.listSmtpServers?.()) || []) {
      smtpSel.add(new Option(`TB: ${s.description || s.hostname}:${s.port}`, "tb:" + s.key));
    }
  } catch {}
  for (const r of relays) smtpSel.add(new Option(`Relay: ${r.name || r.host}:${r.port}`, "relay:" + r.id));

  $("filterEnabled").checked = !!filterConfig?.enabled;
  presetSel.value = filterConfig?.presetName || "";
  idSel.value = filterConfig?.identityKey || "";
  smtpSel.value = filterConfig?.relayId ? "relay:" + filterConfig.relayId : (filterConfig?.smtpServerKey ? "tb:" + filterConfig.smtpServerKey : "");
  $("filterRewrite").checked = !!filterConfig?.rewrite;
  $("filterCopySent").checked = !!filterConfig?.copy2sent;
}

async function renderOptQueue() {
  const box = $("optQueue");
  const queue = await messenger.runtime.sendMessage({ action: "getQueue" }).catch(() => []);
  box.replaceChildren();
  if (!queue?.length) { box.textContent = "No queued or recent background jobs."; return; }
  for (const job of queue) {
    const row = document.createElement("div");
    row.style.cssText = "display:flex;justify-content:space-between;align-items:center;gap:8px;padding:4px 6px;border:1px solid #8886;margin:4px 0";
    const done = (job.items || []).filter(i => i.status === "done").length;
    const failed = (job.items || []).filter(i => i.status === "failed" || i.status === "interrupted").length;
    const info = document.createElement("span");
    info.textContent = `[${job.status}] ${done}/${(job.items || []).length} sent${failed ? ` · ${failed} failed/interrupted` : ""}`;
    row.append(info);
    const btns = document.createElement("span");
    if (job.status === "queued") {
      const b = document.createElement("button"); b.textContent = "Send now";
      b.onclick = async () => { await messenger.runtime.sendMessage({ action: "sendJobNow", id: job.id }); renderOptQueue(); };
      btns.append(b, " ");
    }
    if (failed > 0) {
      const r = document.createElement("button"); r.textContent = "Retry failed";
      r.onclick = async () => { await messenger.runtime.sendMessage({ action: "retryFailedItems", id: job.id }); renderOptQueue(); };
      btns.append(r, " ");
    }
    if (job.status === "queued" || job.status === "sending" || job.status === "interrupted") {
      const c = document.createElement("button"); c.textContent = "Cancel";
      c.onclick = async () => { await messenger.runtime.sendMessage({ action: "cancelJob", id: job.id }); renderOptQueue(); };
      btns.append(c);
    }
    row.append(btns);
    box.append(row);
  }
}

async function load() {
  prefs = await messenger.storage.local.get({
    delay: 2, size: 12, identities: {}, changefrom: {}, copytosent: false,
    closeonsuccess: true, defaults: {}, tbBooks: null, cbBooks: null,
    autocompleteMinChars: 1, autocompleteDropAt: true, autocompleteMaxRows: 10,
    interceptCompose: false,
  });

  if ($("acMinChars")) $("acMinChars").value = prefs.autocompleteMinChars;
  if ($("acDropAt")) $("acDropAt").checked = prefs.autocompleteDropAt !== false;
  if ($("acMaxRows")) $("acMaxRows").value = prefs.autocompleteMaxRows;
  if ($("interceptCompose")) $("interceptCompose").checked = !!prefs.interceptCompose;
  if ($("saveOptPrefs")) $("saveOptPrefs").onclick = async () => {
    await messenger.storage.local.set({
      autocompleteMinChars: Math.max(1, Number($("acMinChars").value) || 1),
      autocompleteDropAt: $("acDropAt").checked,
      autocompleteMaxRows: Math.max(3, Number($("acMaxRows").value) || 10),
      interceptCompose: $("interceptCompose").checked,
    });
    $("optPrefsStatus").textContent = " Saved.";
  };

  if ($("saveFilterCfg")) $("saveFilterCfg").onclick = async () => {
    const smtpVal = $("filterSmtp").value;
    const filterConfig = {
      enabled: $("filterEnabled").checked,
      presetName: $("filterPreset").value,
      identityKey: $("filterIdentity").value,
      smtpServerKey: smtpVal.startsWith("tb:") ? smtpVal.slice(3) : "",
      relayId: smtpVal.startsWith("relay:") ? smtpVal.slice(6) : "",
      rewrite: $("filterRewrite").checked,
      copy2sent: $("filterCopySent").checked,
    };
    await messenger.storage.local.set({ filterConfig });
    await messenger.runtime.sendMessage({ action: "syncFilterPreset" }).catch(() => {});
    $("filterStatus").textContent = filterConfig.enabled ? " Filter preset active." : " Disabled.";
  };

  if ($("optRefreshQueue")) $("optRefreshQueue").onclick = renderOptQueue;
  if ($("optClearQueue")) $("optClearQueue").onclick = async () => {
    await messenger.runtime.sendMessage({ action: "clearFinishedJobs" });
    renderOptQueue();
  };

  await loadFilterUi();
  await renderOptQueue();

  // Address books (TB + optional CardBook)
  try {
    $("AllTB")?.addEventListener("click", toggleBook);
    if (!prefs.tbBooks && $("AllTB")) $("AllTB").checked = true;
    const abs = await messenger.addressBooks.list();
    tbLength = abs.length;
    const books = $("tbbooks");
    books.replaceChildren();
    for (const b of abs) {
      const d = document.createElement("div");
      const i = document.createElement("input"); i.id = b.id; i.type = "checkbox"; i.className = "TB";
      if (prefs.tbBooks?.includes(b.id)) { i.checked = true; tbCount++; }
      i.addEventListener("click", toggleBook);
      const l = document.createElement("label"); l.htmlFor = b.id; l.textContent = b.name;
      d.append(i, l); books.append(d);
    }
    $("thunderbird").style.display = "block";
  } catch {}
}

function toggleBook() {
  if (this.className !== "TB") return;
  if (this.id === "AllTB") {
    if (this.checked) {
      [...document.getElementsByClassName("TB")].forEach(e => { e.checked = false; });
      this.checked = true;
      prefs.tbBooks = null; tbCount = 0;
    } else { prefs.tbBooks = []; tbCount = 0; }
  } else {
    if (this.checked) {
      tbCount++;
      if (tbCount === tbLength) {
        [...document.getElementsByClassName("TB")].forEach(e => { e.checked = false; });
        $("AllTB").checked = true; tbCount = 0; prefs.tbBooks = null;
      } else {
        $("AllTB").checked = false;
        prefs.tbBooks = [...(prefs.tbBooks || []), this.id];
      }
    } else {
      tbCount--;
      prefs.tbBooks = (prefs.tbBooks || []).filter(id => id !== this.id);
    }
  }
  messenger.storage.local.set({ tbBooks: prefs.tbBooks });
}

document.addEventListener("DOMContentLoaded", load, { once: true });
