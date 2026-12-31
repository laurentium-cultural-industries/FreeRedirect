// Tab 3 Controller: DKIM (RSA/Ed25519 keygen, dual-sign, RFC 6376 tags), DKIM2 (draft-12),
// ARC (RFC 8617), OpenPGP v6, S/MIME CMS, Native OS DNS X-Ray (RFC 9989), Inbound Verifier,
// Received Hop Waterfall, Canary/Watermark Scan & EXIF/Office Scrub.

import { generateDkimKeyPair, testDkimKey, detectEd25519Support } from "../lib/dkim.js";
import { verifyAllAuth } from "../lib/dkim_verify.js";
import { generatePgpKey } from "../lib/pgp.js";
import { runFullDnsXray, dmarcTreeWalk, createDohResolver } from "../lib/dns_check.js";
import { analyzeMessageForensics } from "../lib/forensics.js";
import { scanCanariesAndSpoofing } from "../lib/canary_scrub.js";

export function wireCryptoTab(el, ctx) {
  const { guard, invalidate, selected, buildForMessage, state } = ctx;

  // Runtime feature-detect Ed25519 (TB 128 compatibility)
  detectEd25519Support().then((supported) => {
    if (!supported) {
      el("genEdBtn").disabled = true;
      el("genEdBtn").title = "Ed25519 requires Thunderbird 129+";
    }
  });

  function renderDkimProfiles(keepId = "") {
    const sel = el("dkimProfileSel");
    const keep = keepId || sel.value;
    sel.replaceChildren(new Option("(Select saved DKIM profile)", ""));
    for (const p of state.savedDkimProfiles) {
      sel.add(new Option(`${p.name || `${p.domain} (${p.selector})`} [${p.algorithm}]`, p.id));
    }
    if ([...sel.options].some(o => o.value === keep)) sel.value = keep;
  }

  el("dkimProfileSel").onchange = () => {
    const p = state.savedDkimProfiles.find(x => x.id === el("dkimProfileSel").value);
    if (!p) return;
    el("dkimName").value = p.name || "";
    el("dkimAlgo").value = p.algorithm || "rsa-sha256";
    el("dkimDomain").value = p.domain || "";
    el("dkimSelector").value = p.selector || "";
    el("dkimCanon").value = p.canon || "relaxed/relaxed";
    el("dkimHeaders").value = p.headers || "from:to:cc:subject:date:message-id:reply-to:mime-version:content-type";
    el("dkimKey").value = p.privateKey || "";
    invalidate();
  };

  el("saveDkimProfileBtn").onclick = guard(async () => {
    const domain = el("dkimDomain").value.trim().toLowerCase();
    const selector = el("dkimSelector").value.trim();
    const privateKey = el("dkimKey").value.trim();
    if (!domain || !selector || !privateKey) throw new Error("Fill Domain, Selector, and Private Key PEM.");
    const entry = {
      id: el("dkimProfileSel").value || crypto.randomUUID(),
      name: el("dkimName").value.trim() || `${domain} (${selector})`,
      algorithm: el("dkimAlgo").value,
      domain,
      selector,
      canon: el("dkimCanon").value,
      headers: el("dkimHeaders").value.trim(),
      privateKey,
    };
    const idx = state.savedDkimProfiles.findIndex(x => x.id === entry.id);
    if (idx >= 0) state.savedDkimProfiles[idx] = entry; else state.savedDkimProfiles.push(entry);
    await messenger.storage.local.set({ dkimProfiles: state.savedDkimProfiles });
    renderDkimProfiles(entry.id);
    el("dkimNotice").textContent = `Saved DKIM profile ${entry.name}.`;
  });

  el("deleteDkimProfileBtn").onclick = guard(async () => {
    const id = el("dkimProfileSel").value;
    if (!id) return;
    state.savedDkimProfiles = state.savedDkimProfiles.filter(x => x.id !== id);
    await messenger.storage.local.set({ dkimProfiles: state.savedDkimProfiles });
    renderDkimProfiles("");
    el("dkimNotice").textContent = "Deleted DKIM profile.";
  });

  el("genRsaBtn").onclick = guard(async () => {
    el("dkimNotice").textContent = "Generating RSA-2048 keypair...";
    const kp = await generateDkimKeyPair({ algorithm: "rsa-2048" });
    el("dkimAlgo").value = "rsa-sha256";
    el("dkimKey").value = kp.privateKeyPem;
    el("dkimNotice").textContent = `Generated RSA-2048. DNS TXT:\n${kp.bindSplitRecord}`;
    invalidate();
  });

  el("genEdBtn").onclick = guard(async () => {
    const kp = await generateDkimKeyPair({ algorithm: "ed25519" });
    el("dkimAlgo").value = "ed25519-sha256";
    el("dkimKey").value = kp.privateKeyPem;
    el("dkimNotice").textContent = `Generated Ed25519. DNS TXT: ${kp.dnsRecord}`;
    invalidate();
  });

  el("testDkimBtn").onclick = guard(async () => {
    const res = await testDkimKey(el("dkimKey").value, el("dkimAlgo").value);
    el("dkimNotice").textContent = `Key OK & self-verified (${res.algorithm}, ${res.bits}-bit, ${res.signatureBytes}B sig) · DNS: ${res.dnsRecord}`;
  });

  // OpenPGP v6 keygen
  el("genPgpBtn").onclick = guard(async () => {
    el("pgpSmimeStatus").textContent = "Generating OpenPGP ECC keypair...";
    const kp = await generatePgpKey({ name: "FreeRedirect User", email: ctx.getCurrentIdentityEmail() || "user@example.org", passphrase: el("pgpPass").value });
    el("pgpPrivKey").value = kp.privateKey;
    el("pgpPubKey").value = kp.publicKey;
    el("pgpSmimeStatus").textContent = `Generated PGP key ${kp.keyID} (${kp.fingerprint}).`;
  });

  // Resolver helper (native OS DNS.sys.mjs primary, optional custom DoH URL)
  function getResolver() {
    const dohUrl = el("customDohUrl").value.trim();
    if (dohUrl) return createDohResolver(dohUrl);
    if (messenger.smr?.resolveTxt) {
      return {
        resolveTxt: (name) => messenger.smr.resolveTxt(name),
        resolveMx: (name) => messenger.smr.resolveMx(name),
        resolveTlsa: null,
      };
    }
    return null;
  }

  // Full DNS X-Ray (RFC 9989 DMARCbis, SPF-10, DKIM match, BIMI, MTA-STS, DANE)
  el("dnsCheckBtn").onclick = guard(async () => {
    const box = el("dnsResults");
    box.hidden = false;
    box.textContent = "Running DNS X-Ray...";
    const resolver = getResolver();
    if (!resolver) {
      box.textContent = "No native DNS (ESR) or custom DoH URL configured. Enter a custom DoH URL above.";
      return;
    }
    const m = selected();
    const fromAddr = el("fromValue").value.trim() || m?.author || ctx.getCurrentIdentityEmail() || "";
    const mailFromAddr = el("mailFrom").value.trim() || fromAddr;
    let localPub = "";
    if (el("dkimKey").value.trim()) {
      try { localPub = (await testDkimKey(el("dkimKey").value, el("dkimAlgo").value)).publicKeyB64; } catch {}
    }
    const report = await runFullDnsXray({
      fromAddr,
      mailFromAddr,
      dkimDomain: el("dkimDomain").value.trim(),
      dkimSelector: el("dkimSelector").value.trim(),
      localPublicKeyB64: localPub,
      ...resolver,
    });
    box.replaceChildren();
    const addRow = (cls, text) => {
      const d = document.createElement("div");
      d.className = `badge-row ${cls}`;
      d.textContent = text;
      box.append(d);
    };
    addRow(report.alignment.ok ? "pass" : "warn", report.alignment.summary);
    for (const c of report.alignment.checks) addRow(c.status, `${c.label}: ${c.detail}`);
    addRow("info", `MX (${report.fromDomain}): ${report.mx.map(x => `${x.prio} ${x.host}`).join(", ") || "none"}`);
    addRow(report.bimi.found ? "pass" : "info", `BIMI: ${report.bimi.detail}`);
    addRow(report.mtaSts.found ? "pass" : "info", `MTA-STS: ${report.mtaSts.found ? report.mtaSts.record : "not published"}`);
    addRow(report.tlsRpt.found ? "pass" : "info", `TLS-RPT: ${report.tlsRpt.found ? report.tlsRpt.record : "not published"}`);
  });

  // Inbound DKIM / ARC Cryptographic Verifier
  el("verifyInboundBtn").onclick = guard(async () => {
    const m = selected();
    if (!m) throw new Error("Select a message first.");
    const resolver = getResolver();
    if (!resolver) throw new Error("No DNS resolver available. Set a custom DoH URL or use Thunderbird ESR native DNS.");
    const built = await buildForMessage(m, "");
    const res = await verifyAllAuth(built.bytes, { resolveTxt: resolver.resolveTxt, dmarcTreeWalk });
    const out = el("forensicsOut");
    out.hidden = false;
    out.textContent = JSON.stringify(res, null, 2);
  });

  // Received Hop Waterfall Forensics
  el("forensicsBtn").onclick = guard(async () => {
    const m = selected();
    if (!m) throw new Error("Select a message first.");
    const raw = m.id > 0 ? (await ctx.loadOriginalRaw(m.id)).text : new TextDecoder("iso-8859-1").decode((await buildForMessage(m, "")).bytes);
    const f = analyzeMessageForensics(raw);
    const out = el("forensicsOut");
    out.hidden = false;
    const lines = [
      `Hops: ${f.hopCount} · Total transit: ${f.totalTransitMs !== null ? (f.totalTransitMs / 1000).toFixed(1) + "s" : "?"} · Clock skew: ${f.hasClockSkew}`,
      `Signatures: DKIM=${f.dkimSigCount} · DKIM2=${f.dkim2SigCount} · ARC=${f.arcSealCount}`,
      "---",
      ...f.hops.map(h => `#${h.hop} ${h.fromHost || "?"} -> ${h.byHost || "?"} [${h.protocol} | TLS:${h.tls}] IP:${h.ip || "?"} Δ=${h.deltaMs !== null ? h.deltaMs + "ms" : "—"}${h.clockSkew ? " [SKEW]" : ""}`),
    ];
    out.textContent = lines.join("\n");
  });

  // Canary / Watermark / Homoglyph Scan
  el("scanCanaryBtn").onclick = guard(async () => {
    const m = selected();
    if (!m) throw new Error("Select a message first.");
    const built = await buildForMessage(m, "");
    const scan = scanCanariesAndSpoofing(new TextDecoder("utf-8", { fatal: false }).decode(built.bytes));
    el("canaryOut").textContent =
      `Findings: ${scan.totalFindings} (ZW=${scan.zeroWidthCount}, SoftHyphen=${scan.softHyphenCount}, UnicodeTag=${scan.unicodeTagCount}, Bidi=${scan.bidiOverrideCount}, HTMLComments=${scan.htmlCommentCount}, HiddenSpans=${scan.hiddenSpanCount}, CSSBeacons=${scan.cssBeaconCount}, Punycode=${scan.punycode.length}, MixedScript=${scan.mixedScripts.length})`;
  });

  return { renderDkimProfiles };
}
