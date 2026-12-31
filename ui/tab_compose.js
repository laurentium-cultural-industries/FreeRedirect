// Tab 1 Controller: Compose-New, .eml/.mbox drop, Thread Stitching, Microsoft Headers + TNEF winmail.dat,
// Markdown/HTML/AMP/iCal Composer, Full Surgical MIME CRUD + Hex Inspector, Raw Wire with >128KB folding.

import {
  parseMimeTree, flattenMimeTree, decodePartText, replaceMimePartText, replaceMimePartBinary,
  addMimePart, deleteMimePart, updateMimePartHeaders, foldBinaryPartsForEditor,
  unfoldBinaryPartsFromEditor, buildThreadHeaders, parseMbox, exportMbox, formatHexDump,
  decodeBase64ToBytes,
} from "../lib/mime_tools.js";
import { parseTnefWinmailDat } from "../lib/printer_fax.js";

export function wireComposeTab(el, ctx) {
  const {
    guard, invalidate, selected, drafts, msgs, loadOriginalRaw,
    displayDraft, renderDraft, setStatus, download, updatePreflight,
  } = ctx;

  // Populate visible header override rows
  const keys = ["from", "to", "cc", "subject", "date"];
  const ov = el("overrides");
  ov.replaceChildren();
  for (const k of keys) {
    const row = document.createElement("div");
    row.className = "toolbar";
    const lbl = document.createElement("label");
    lbl.textContent = k[0].toUpperCase() + k.slice(1);
    lbl.style.width = "5em";
    const sel = document.createElement("select");
    sel.id = k + "Mode";
    for (const m of ["Keep", "Replace", "Remove"]) sel.add(new Option(m));
    const inp = document.createElement("input");
    inp.id = k + "Value";
    inp.type = "text";
    inp.disabled = true;
    inp.style.flex = "1";
    inp.placeholder = k === "date" ? "Thu, 31 Dec 2026 12:00:00 +0000" : "";
    sel.onchange = () => { inp.disabled = sel.value !== "Replace"; if (!inp.disabled) inp.focus(); invalidate(); };
    inp.oninput = () => invalidate();
    row.append(lbl, sel, inp);
    ov.append(row);
  }

  el("dropReply").onchange = () => { el("reply").disabled = el("dropReply").checked; invalidate(); };
  el("matchFromEnv").onchange = () => { el("mailFrom").disabled = el("matchFromEnv").checked; invalidate(); };

  el("fillEdit").onclick = guard(async () => {
    const m = selected();
    if (!m) return;
    if (m.author) { el("fromMode").value = "Replace"; el("fromValue").disabled = false; el("fromValue").value = m.author; }
    if (m.subject) { el("subjectMode").value = "Replace"; el("subjectValue").disabled = false; el("subjectValue").value = m.subject; }
    if (m.date) { el("dateMode").value = "Replace"; el("dateValue").disabled = false; el("dateValue").value = new Date(m.date).toUTCString().replace("GMT", "+0000"); }
    invalidate();
  });

  el("resetEdit").onclick = () => {
    for (const k of keys) { el(k + "Mode").value = "Keep"; el(k + "Value").value = ""; el(k + "Value").disabled = true; }
    el("rawHeaders").value = "";
    el("reply").value = "";
    el("dropReply").checked = false;
    el("reply").disabled = false;
    invalidate();
  };

  // Thread stitching helper
  el("stitchThreadBtn").onclick = guard(async () => {
    const m = selected();
    if (!m) throw new Error("Select a message first.");
    let parentMid = m.headerMessageId || "";
    let parentRefs = "";
    if (m.id > 0 && messenger.messages?.getHeaders) {
      const hdrs = await messenger.messages.getHeaders(m.id).catch(() => ({}));
      parentMid = hdrs["message-id"]?.[0] || parentMid;
      parentRefs = hdrs.references?.[0] || "";
    }
    const stitched = buildThreadHeaders({
      inReplyTo: parentMid,
      parentReferences: parentRefs,
      subject: m.subject || "",
      addRe: el("addRePrefix").checked,
    });
    el("inReplyTo").value = stitched.inReplyTo;
    el("references").value = stitched.references;
    if (el("addRePrefix").checked && stitched.subject) {
      el("subjectMode").value = "Replace";
      el("subjectValue").disabled = false;
      el("subjectValue").value = stitched.subject;
    }
    setStatus(`Stitched thread to ${stitched.inReplyTo || "(no Message-ID)"}`);
    invalidate();
  });

  // Microsoft winmail.dat (TNEF) unpacker
  el("unpackTnefBtn").onclick = () => el("tnefFileInput").click();
  el("tnefFileInput").onchange = guard(async (e) => {
    const f = e.target.files?.[0];
    e.target.value = "";
    if (!f) return;
    const res = parseTnefWinmailDat(new Uint8Array(await f.arrayBuffer()));
    if (!res.ok) throw new Error(res.error);
    el("tnefStatus").textContent = `Unpacked ${res.attachments.length} attachment(s) from TNEF (subject: "${res.subject || "—"}").`;
    const m = selected();
    if (m && res.attachments.length) {
      if (!drafts.has(m.id)) drafts.set(m.id, { mode: "body", format: "plain", content: "", attachments: [], inlineImages: [], uid: crypto.randomUUID() });
      const d = drafts.get(m.id);
      for (const att of res.attachments) {
        d.attachments.push({ name: att.filename, type: "application/octet-stream", size: att.bytes.length, bytes: att.bytes });
      }
      displayDraft();
    }
  });

  // Drag & drop .eml / .mbox onto dropZone
  const dz = el("dropZone");
  dz.addEventListener("dragover", (e) => { e.preventDefault(); });
  dz.addEventListener("drop", guard(async (e) => {
    e.preventDefault();
    const files = [...(e.dataTransfer?.files || [])];
    for (const file of files) await ctx.importEmlOrMboxFile(file);
  }));
  el("loadEmlBtn").onclick = () => el("loadEmlFile").click();
  el("loadEmlFile").onchange = guard(async (e) => {
    const f = e.target.files?.[0];
    e.target.value = "";
    if (f) await ctx.importEmlOrMboxFile(f);
  });
  el("exportMboxBtn").onclick = guard(async () => {
    const raws = [];
    for (const m of msgs) {
      const built = await ctx.buildForMessage(m, "");
      raws.push(new TextDecoder("iso-8859-1").decode(built.bytes));
    }
    download("FreeRedirect-export.mbox", new Blob([exportMbox(raws)], { type: "application/mbox" }));
  });

  // Body editor format/attachments/inline cid:
  el("format").onchange = () => {
    const d = drafts.get(selected()?.id);
    if (d) { d.format = el("format").value; renderDraft(); invalidate(); }
  };
  el("mdTheme").onchange = () => { renderDraft(); invalidate(); };
  el("textEdit").oninput = () => {
    const d = drafts.get(selected()?.id);
    if (d) { d.content = el("textEdit").value; renderDraft(); invalidate(); }
  };
  el("addFiles").onchange = async (e) => {
    const m = selected();
    if (!m) return;
    if (!drafts.has(m.id)) drafts.set(m.id, { mode: "body", format: el("format").value, content: "", attachments: [], inlineImages: [], uid: crypto.randomUUID() });
    const d = drafts.get(m.id);
    for (const f of e.target.files) {
      d.attachments.push({ name: f.name, type: f.type || "application/octet-stream", size: f.size, bytes: new Uint8Array(await f.arrayBuffer()) });
    }
    e.target.value = "";
    displayDraft();
    invalidate();
  };
  el("addInlineImg").onchange = async (e) => {
    const f = e.target.files?.[0];
    e.target.value = "";
    const m = selected();
    if (!f || !m) return;
    if (!drafts.has(m.id)) drafts.set(m.id, { mode: "body", format: "html", content: "", attachments: [], inlineImages: [], uid: crypto.randomUUID() });
    const d = drafts.get(m.id);
    const cid = `img-${crypto.randomUUID().slice(0, 8)}@freeredirect`;
    d.inlineImages = d.inlineImages || [];
    d.inlineImages.push({ name: f.name, type: f.type || "image/png", size: f.size, contentId: cid, disposition: "inline", bytes: new Uint8Array(await f.arrayBuffer()) });
    if (d.format === "plain") { d.format = "html"; el("format").value = "html"; }
    d.content = (d.content || "") + `\n<img src="cid:${cid}" alt="${f.name}">`;
    el("textEdit").value = d.content;
    displayDraft();
    invalidate();
  };

  // Surgical MIME CRUD
  function refreshSurgicalParts() {
    const d = drafts.get(selected()?.id);
    if (!d || d.mode !== "surgical") return;
    const tree = parseMimeTree(d.rawContent);
    const leaves = flattenMimeTree(tree).filter(p => !p.isMultipart);
    const sel = el("mimePartSel");
    const keep = d.selectedPart || sel.value;
    sel.replaceChildren();
    for (const p of leaves) {
      sel.add(new Option(`${p.path} · ${p.contentType} (${p.transferEncoding})${p.disposition ? " · " + p.disposition : ""}${p.filename ? " · " + p.filename : ""} · ${p.size}B`, p.path));
    }
    d.selectedPart = leaves.some(p => p.path === keep) ? keep : (leaves[0]?.path || "");
    sel.value = d.selectedPart;
    const part = leaves.find(p => p.path === d.selectedPart);
    if (!part) return;
    el("partCtEdit").value = part.contentType;
    el("partCidEdit").value = part.contentId;
    el("partCharsetEdit").value = part.charset;
    el("surgicalTextBox").hidden = !part.isText;
    el("surgicalFileBox").hidden = part.isText;
    if (part.isText) {
      el("surgicalText").value = decodePartText(d.rawContent.slice(part.bodyStart, part.bodyEnd), part.transferEncoding, part.charset);
    } else {
      el("surgicalFileInfo").textContent = `Part ${part.path}: ${part.contentType} · ${part.filename || "(unnamed)"} · ${part.size} bytes`;
    }
    el("surgicalStatus").textContent = `Selected part ${part.path} (${part.contentType}).`;
  }

  el("mimePartSel").onchange = () => {
    const d = drafts.get(selected()?.id);
    if (d) { d.selectedPart = el("mimePartSel").value; refreshSurgicalParts(); }
  };
  el("applySurgicalText").onclick = guard(async () => {
    const d = drafts.get(selected()?.id);
    if (!d?.selectedPart) return;
    const prevPart = flattenMimeTree(parseMimeTree(d.rawContent)).find(p => p.path === d.selectedPart);
    const nextCharset = el("partCharsetEdit").value.trim() || "UTF-8";
    d.rawContent = replaceMimePartText(d.rawContent, d.selectedPart, el("surgicalText").value, {
      cte: el("partCteEdit").value,
      charset: nextCharset,
    });
    const nextCt = el("partCtEdit").value.trim();
    const hdrUpdates = {};
    if (nextCt && prevPart && nextCt.toLowerCase() !== prevPart.contentType.toLowerCase()) {
      hdrUpdates["Content-Type"] = `${nextCt}; charset="${nextCharset}"`;
    }
    if (el("partCidEdit").value.trim()) {
      hdrUpdates["Content-ID"] = el("partCidEdit").value.trim();
    }
    if (Object.keys(hdrUpdates).length) {
      d.rawContent = updateMimePartHeaders(d.rawContent, d.selectedPart, hdrUpdates);
    }
    refreshSurgicalParts();
    invalidate();
    el("surgicalStatus").textContent = `Updated part ${d.selectedPart}.`;
  });
  el("addMimePartBtn").onclick = guard(async () => {
    const d = drafts.get(selected()?.id);
    if (!d) return;
    d.rawContent = addMimePart(d.rawContent, { text: "New part", contentType: "text/plain", charset: "UTF-8", cte: "quoted-printable" });
    refreshSurgicalParts();
    invalidate();
  });
  el("deleteMimePartBtn").onclick = guard(async () => {
    const d = drafts.get(selected()?.id);
    if (!d?.selectedPart) return;
    d.rawContent = deleteMimePart(d.rawContent, d.selectedPart);
    d.selectedPart = "";
    refreshSurgicalParts();
    invalidate();
  });
  el("toggleDispBtn").onclick = guard(async () => {
    const d = drafts.get(selected()?.id);
    if (!d?.selectedPart) return;
    const part = flattenMimeTree(parseMimeTree(d.rawContent)).find(p => p.path === d.selectedPart);
    if (!part) return;
    const nextDisp = part.disposition === "inline" ? "attachment" : "inline";
    d.rawContent = updateMimePartHeaders(d.rawContent, d.selectedPart, {
      "Content-Disposition": `${nextDisp}${part.filename ? `; filename="${part.filename}"` : ""}`,
    });
    refreshSurgicalParts();
    invalidate();
  });
  el("hexPartBtn").onclick = () => {
    const d = drafts.get(selected()?.id);
    if (!d?.selectedPart) return;
    const part = flattenMimeTree(parseMimeTree(d.rawContent)).find(p => p.path === d.selectedPart);
    if (!part) return;
    const body = d.rawContent.slice(part.bodyStart, part.bodyEnd);
    const bytes = part.transferEncoding === "base64" ? decodeBase64ToBytes(body) : new TextEncoder().encode(body);
    el("partHexOut").hidden = !el("partHexOut").hidden;
    el("partHexOut").textContent = formatHexDump(bytes, 1024);
  };
  el("replaceSurgicalFileBtn").onclick = () => el("surgicalFile").click();
  el("surgicalFile").onchange = guard(async (e) => {
    const f = e.target.files?.[0]; e.target.value = "";
    const d = drafts.get(selected()?.id);
    if (!f || !d?.selectedPart) return;
    d.rawContent = replaceMimePartBinary(d.rawContent, d.selectedPart, new Uint8Array(await f.arrayBuffer()), f.name, f.type);
    refreshSurgicalParts();
    invalidate();
  });
  el("surgicalToRaw").onclick = async () => {
    const d = drafts.get(selected()?.id);
    if (!d) return;
    d.mode = "raw";
    const folded = await foldBinaryPartsForEditor(d.rawContent, 131072);
    d.tokenMap = folded.tokenMap;
    el("rawSourceEdit").value = el("expandBinaryTokens").checked ? d.rawContent : folded.text;
    displayDraft();
  };

  // Raw RFC 5322 folding toggle
  el("expandBinaryTokens").onchange = async () => {
    const d = drafts.get(selected()?.id);
    if (!d || d.mode !== "raw") return;
    if (el("expandBinaryTokens").checked) {
      d.rawContent = unfoldBinaryPartsFromEditor(el("rawSourceEdit").value, d.tokenMap || {});
      el("rawSourceEdit").value = d.rawContent;
    } else {
      const folded = await foldBinaryPartsForEditor(d.rawContent, 131072);
      d.tokenMap = folded.tokenMap;
      el("rawSourceEdit").value = folded.text;
    }
  };
  el("rawSourceEdit").oninput = () => {
    const d = drafts.get(selected()?.id);
    if (!d || d.mode !== "raw") return;
    d.rawContent = el("expandBinaryTokens").checked
      ? el("rawSourceEdit").value
      : unfoldBinaryPartsFromEditor(el("rawSourceEdit").value, d.tokenMap || {});
    el("rawStats").textContent = `${d.rawContent.length} bytes`;
    invalidate();
  };
  el("rawPrependResent").onchange = () => {
    const d = drafts.get(selected()?.id);
    if (d) d.rawPrependResent = el("rawPrependResent").checked;
    invalidate();
  };
  el("rawPassthrough").onchange = () => {
    const d = drafts.get(selected()?.id);
    if (d) d.rawPassthrough = el("rawPassthrough").checked;
    invalidate();
  };
  el("saveRawEml").onclick = () => {
    const d = drafts.get(selected()?.id);
    if (!d) return;
    download("FreeRedirect-edited.eml", new Blob([d.rawContent || ""], { type: "message/rfc822" }));
  };
  el("resetRawEdit").onclick = guard(async () => {
    const m = selected();
    if (!m) return;
    const raw = m.id > 0 ? (await loadOriginalRaw(m.id)).text : "";
    const d = drafts.get(m.id);
    if (d) { d.rawContent = raw; el("rawSourceEdit").value = raw; }
    invalidate();
  });
  el("applyHeadersToRaw").onclick = guard(async () => {
    const m = selected();
    if (!m) return;
    const built = await ctx.buildForMessage(m, "");
    const d = drafts.get(m.id);
    if (d) { d.rawContent = new TextDecoder("iso-8859-1").decode(built.bytes); el("rawSourceEdit").value = d.rawContent; }
    invalidate();
  });

  // Expose helper to refresh surgical view when switching modes
  void updatePreflight;
  return { refreshSurgicalParts };
}
