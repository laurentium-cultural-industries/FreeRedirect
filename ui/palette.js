// Native <dialog> Ctrl+K Command Palette (follows Modern Web Guidance).

export function initCommandPalette(el, commands = []) {
  const dlg = el("cmdPalette");
  const search = el("paletteSearch");
  const list = el("paletteList");

  function render(q = "") {
    const query = q.trim().toLowerCase();
    const hits = commands.filter(c => !query || c.label.toLowerCase().includes(query) || (c.group || "").toLowerCase().includes(query));
    list.replaceChildren();
    for (const cmd of hits) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "palette-item";
      btn.textContent = `${cmd.group ? cmd.group + " · " : ""}${cmd.label}`;
      btn.onclick = () => {
        dlg.close("run");
        cmd.run();
      };
      list.append(btn);
    }
    if (!hits.length) {
      const empty = document.createElement("div");
      empty.className = "hint";
      empty.textContent = "No matching commands.";
      list.append(empty);
    }
  }

  function open() {
    search.value = "";
    render("");
    if (typeof dlg.showModal === "function") dlg.showModal();
    else dlg.setAttribute("open", "");
    search.focus();
  }

  dlg.addEventListener("close", () => { dlg.returnValue = ""; });
  search.addEventListener("input", () => render(search.value));
  el("openPaletteBtn").addEventListener("click", open);

  document.addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
      ev.preventDefault();
      if (dlg.open) dlg.close();
      else open();
    }
  });

  // Fallback for browsers without <dialog closedby="any">
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    let pressedOutside = false;
    const outside = (e) => {
      const r = dlg.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    dlg.addEventListener("pointerdown", (e) => { pressedOutside = outside(e); });
    dlg.addEventListener("pointerup", (e) => { if (pressedOutside && outside(e)) dlg.close(); });
  }

  return { open };
}
