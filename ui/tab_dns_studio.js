// DNS Studio Controller (inside Tab 3): Custom TCP/DoT/DoH Resolver, Propagation Diff,
// FCrDNS & User-Configured DNSBL, SPF Adjuster/Flattener/Simulator, DMARCbis Adjuster/Simulator/RUA XML,
// DKIM Auditor/Scanner/Rotation, Companion Builders (MTA-STS/TLS-RPT/BIMI/DANE TLSA), Zone Export & Live Publisher.

import {
  createWireDohResolver, createTcpDnsResolver, checkDnsPropagation,
  checkFcrDns, checkDnsbl,
} from "../lib/dns_wire.js";
import {
  DEFAULT_DKIM_SELECTORS, adjustSpfRecord, lintSpfRecord, evaluateSpf, flattenSpf,
  parseDmarcTags, buildDmarcRecord, lintDmarcRecord, checkDmarcExternalReporting,
  simulateDmarc, parseDmarcRuaXml, buildDkimTxtRecord, auditDkimTxtRecord,
  scanDkimSelectors, planDkimRotation, buildMtaStsBundle, buildTlsRptRecord,
  buildBimiRecord, buildDaneTlsaFromCertPem, exportDnsRecords,
} from "../lib/dns_studio.js";
import { publishDnsRecord } from "../lib/dns_publish.js";
import { dmarcTreeWalk } from "../lib/dns_check.js";
import { testDkimKey } from "../lib/dkim.js";

function b64ToBytes(b64) {
  const bin = atob(String(b64 || "").replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < arr.length; i += 24576) bin += String.fromCharCode(...arr.subarray(i, i + 24576));
  return btoa(bin);
}

export function wireDnsStudioTab(el, ctx) {
  const { guard, selected, download, getCurrentIdentityEmail } = ctx;
  const out = (val) => {
    const node = el("dnsStudioOut");
    if (node) node.textContent = typeof val === "string" ? val : JSON.stringify(val, null, 2);
  };

  let lastRecords = [];

  function getActiveDomain() {
    const explicit = el("dnsStudioDomain").value.trim().toLowerCase().replace(/^@/, "");
    if (explicit) return explicit;
    const dkimDom = el("dkimDomain").value.trim().toLowerCase();
    if (dkimDom) return dkimDom;
    const fromVal = el("fromValue")?.value?.trim() || selected()?.author || getCurrentIdentityEmail() || "";
    const m = fromVal.match(/@([a-zA-Z0-9.-]+)/);
    return m ? m[1].toLowerCase() : "";
  }

  function makeTcpQueryFn() {
    if (!messenger.smr?.queryDnsTcp) return null;
    return async ({ host, port, tls, queryBytes, timeoutMs }) => {
      const res = await messenger.smr.queryDnsTcp({
        host, port, tls, queryB64: bytesToB64(queryBytes), timeoutMs,
      });
      return b64ToBytes(res.responseB64);
    };
  }

  function getResolver() {
    const tcpSpec = el("dnsTcpHost").value.trim();
    if (tcpSpec) {
      const [host, portStr] = tcpSpec.split(":");
      const tls = el("dnsTcpTls").checked;
      return createTcpDnsResolver({
        host,
        port: Number(portStr) || (tls ? 853 : 53),
        tls,
        queryTcpFn: makeTcpQueryFn(),
      });
    }
    const dohUrl = el("customDohUrl").value.trim();
    if (dohUrl) return createWireDohResolver(dohUrl);
    if (messenger.smr?.resolveTxt) {
      return {
        resolveTxt: (n) => messenger.smr.resolveTxt(n),
        resolveMx: (n) => messenger.smr.resolveMx(n),
        resolveSrv: messenger.smr.resolveSrv ? (n) => messenger.smr.resolveSrv(n) : null,
      };
    }
    return null;
  }

  function requireResolver() {
    const r = getResolver();
    if (!r) throw new Error("No DNS resolver available. Enter a custom DoH URL, custom TCP/DoT nameserver, or use Thunderbird ESR native DNS.");
    return r;
  }

  // ---- Propagation Diff, FCrDNS & User DNSBL ----
  el("dnsPropBtn").onclick = guard(async () => {
    const qname = el("dnsPropName").value.trim() || getActiveDomain();
    const qtype = el("dnsPropType").value || "TXT";
    if (!qname) throw new Error("Enter a record name (or domain) to check propagation.");
    const entries = el("dnsPropResolvers").value.split(/[\r\n,;]+/).map(x => x.trim()).filter(Boolean);
    const named = [];
    for (const entry of entries) {
      if (/^https?:\/\//i.test(entry)) {
        named.push({ label: entry, resolver: createWireDohResolver(entry) });
      } else {
        const [host, portStr] = entry.split(":");
        const tls = el("dnsTcpTls").checked || portStr === "853";
        named.push({
          label: entry,
          resolver: createTcpDnsResolver({ host, port: Number(portStr) || (tls ? 853 : 53), tls, queryTcpFn: makeTcpQueryFn() }),
        });
      }
    }
    if (!named.length) named.push({ label: "active", resolver: requireResolver() });
    const res = await checkDnsPropagation(qname, qtype, named);
    out(res);
  });

  el("dnsFcrBtn").onclick = guard(async () => {
    const ip = el("dnsSendIp").value.trim();
    if (!ip) throw new Error("Enter an IPv4 or IPv6 sending IP address.");
    const resolver = requireResolver();
    const fcr = await checkFcrDns(ip, resolver);
    const blZones = el("dnsBlZones").value.trim();
    const bl = blZones ? await checkDnsbl(ip, blZones, resolver) : null;
    out({ fcrDns: fcr, dnsbl: bl });
  });

  // ---- SPF Adjuster, Linter, Flattener & Simulator ----
  el("spfLoadBtn").onclick = guard(async () => {
    const dom = getActiveDomain();
    if (!dom) throw new Error("Enter a domain in DNS Studio Domain.");
    const txts = await requireResolver().resolveTxt(dom);
    const spf = txts.find(t => /^v=spf1(?:\s|$)/i.test(t.trim())) || "";
    el("spfDraftInput").value = spf;
    out(spf ? `Loaded SPF for ${dom}:\n${spf}` : `No v=spf1 record found at ${dom}.`);
  });

  el("spfAddMechBtn").onclick = guard(() => {
    const mech = el("spfMechInput").value.trim();
    if (!mech) throw new Error("Enter an SPF mechanism to add (e.g. include:relay.example or ip4:203.0.113.5).");
    const next = adjustSpfRecord(el("spfDraftInput").value || "v=spf1 ~all", {
      add: mech,
      allQualifier: el("spfAllSel").value || "",
    });
    el("spfDraftInput").value = next;
    el("dnsPubName").value = getActiveDomain();
    el("dnsPubValue").value = next;
    out(lintSpfRecord(next));
  });

  el("spfRemoveMechBtn").onclick = guard(() => {
    const mech = el("spfMechInput").value.trim();
    if (!mech) throw new Error("Enter an SPF mechanism to remove.");
    const next = adjustSpfRecord(el("spfDraftInput").value || "v=spf1 ~all", {
      remove: mech,
      allQualifier: el("spfAllSel").value || "",
    });
    el("spfDraftInput").value = next;
    el("dnsPubValue").value = next;
    out(lintSpfRecord(next));
  });

  el("spfLintBtn").onclick = guard(() => {
    const raw = el("spfDraftInput").value.trim();
    if (!raw) throw new Error("Enter or load an SPF record first.");
    out(lintSpfRecord(raw));
  });

  el("spfFlattenBtn").onclick = guard(async () => {
    const dom = getActiveDomain();
    if (!dom) throw new Error("Enter a domain.");
    const resolver = requireResolver();
    const res = await flattenSpf({
      domain: dom,
      record: el("spfDraftInput").value.trim(),
      ...resolver,
    });
    el("dnsPubName").value = dom;
    el("dnsPubValue").value = res.flattenedRecord;
    lastRecords = [{ name: dom, type: "TXT", value: res.flattenedRecord, ttl: 3600 }];
    out(res);
  });

  el("spfSimBtn").onclick = guard(async () => {
    const ip = el("dnsSendIp").value.trim();
    const dom = getActiveDomain();
    if (!ip || !dom) throw new Error("Provide both Sending IP and Domain.");
    const resolver = getResolver() || {};
    const res = await evaluateSpf({
      ip,
      domain: dom,
      mailFrom: el("mailFrom").value.trim() || `sender@${dom}`,
      draftRecord: el("spfDraftInput").value.trim(),
      ...resolver,
    });
    out(res);
  });

  // ---- DMARCbis (RFC 9989) Adjuster, Simulator & RUA XML Analyzer ----
  el("dmarcLoadBtn").onclick = guard(async () => {
    const dom = getActiveDomain();
    if (!dom) throw new Error("Enter a domain.");
    const walk = await dmarcTreeWalk(dom, requireResolver().resolveTxt);
    if (walk.found) {
      el("dmarcDraftInput").value = walk.raw;
      const t = parseDmarcTags(walk.raw);
      if (t.p) el("dmarcP").value = t.p;
      if (t.sp) el("dmarcSp").value = t.sp;
      if (t.np) el("dmarcNp").value = t.np;
      if (t.psd) el("dmarcPsd").value = t.psd;
      el("dmarcT").checked = t.t === "y";
      if (t.adkim) el("dmarcAdkim").value = t.adkim;
      if (t.aspf) el("dmarcAspf").value = t.aspf;
      if (t.fo) el("dmarcFo").value = t.fo;
      if (t.rua) el("dmarcRua").value = t.rua;
      if (t.ruf) el("dmarcRuf").value = t.ruf;
      if (t.auth) el("dmarcAuth").value = t.auth;
    }
    out(walk);
  });

  el("dmarcBuildBtn").onclick = guard(() => {
    const rec = buildDmarcRecord({
      p: el("dmarcP").value,
      sp: el("dmarcSp").value,
      np: el("dmarcNp").value,
      psd: el("dmarcPsd").value,
      t: el("dmarcT").checked,
      adkim: el("dmarcAdkim").value,
      aspf: el("dmarcAspf").value,
      fo: el("dmarcFo").value.trim(),
      rua: el("dmarcRua").value.trim(),
      ruf: el("dmarcRuf").value.trim(),
      auth: el("dmarcAuth").value.trim(),
      stripHistoricTags: el("dmarcStripHistoric").checked,
    });
    el("dmarcDraftInput").value = rec;
    const dom = getActiveDomain();
    if (dom) el("dnsPubName").value = `_dmarc.${dom}`;
    el("dnsPubValue").value = rec;
    lastRecords = [{ name: dom ? `_dmarc.${dom}` : "_dmarc.example.org", type: "TXT", value: rec, ttl: 3600 }];
    out({ record: rec, lint: lintDmarcRecord(rec) });
  });

  el("dmarcExtRuaBtn").onclick = guard(async () => {
    const dom = getActiveDomain();
    const rec = el("dmarcDraftInput").value.trim();
    if (!dom || !rec) throw new Error("Provide Domain and DMARC record.");
    out(await checkDmarcExternalReporting(dom, rec, requireResolver().resolveTxt));
  });

  el("dmarcSimBtn").onclick = guard(async () => {
    const dom = getActiveDomain();
    if (!dom) throw new Error("Enter a domain.");
    const fromAddr = el("fromValue")?.value?.trim() || selected()?.author || `user@${dom}`;
    const dkimDom = el("dkimDomain").value.trim();
    const sim = await simulateDmarc({
      fromAddr,
      mailFromAddr: el("mailFrom").value.trim() || fromAddr,
      sendingIp: el("dnsSendIp").value.trim(),
      dkimResults: el("dkimEnable").checked && dkimDom ? [{ status: "pass", d: dkimDom }] : [],
      draftDmarc: el("dmarcDraftInput").value.trim(),
      draftSpf: el("spfDraftInput").value.trim(),
      resolver: getResolver() || {},
    });
    out(sim);
  });

  el("ruaAnalyzeBtn").onclick = () => el("ruaFileInput").click();
  el("ruaFileInput").onchange = guard(async (e) => {
    const f = e.target.files?.[0];
    e.target.value = "";
    if (!f) return;
    const report = await parseDmarcRuaXml(new Uint8Array(await f.arrayBuffer()));
    out(report);
  });

  // ---- DKIM Auditor, Scanner, Rotation, Companion Records & Zone Export ----
  el("dkimScanBtn").onclick = guard(async () => {
    const dom = getActiveDomain();
    if (!dom) throw new Error("Enter a domain.");
    const rawSels = el("dkimScanSelectors").value.trim();
    const sels = rawSels ? rawSels.split(/[\s,;]+/).filter(Boolean) : DEFAULT_DKIM_SELECTORS;
    out(await scanDkimSelectors(dom, sels, requireResolver().resolveTxt));
  });

  el("dkimAuditLocalBtn").onclick = guard(async () => {
    const pem = el("dkimKey").value.trim();
    const info = await testDkimKey(pem, el("dkimAlgo").value);
    const built = buildDkimTxtRecord({
      k: info.k || (info.algorithm?.startsWith("ed25519") ? "ed25519" : "rsa"),
      publicKeyB64: info.publicKeyB64,
    });
    const dom = el("dkimDomain").value.trim() || getActiveDomain();
    const sel = el("dkimSelector").value.trim() || "s1";
    el("dnsPubName").value = `${sel}._domainkey.${dom}`;
    el("dnsPubValue").value = built.record;
    out({ ...info, audit: auditDkimTxtRecord(built.record, { localPublicKeyB64: info.publicKeyB64 }), bindSplit: built.bindSplit });
  });

  el("dkimRotPlanBtn").onclick = guard(async () => {
    const dom = getActiveDomain();
    if (!dom) throw new Error("Enter a domain.");
    const plan = await planDkimRotation({
      domain: dom,
      oldSelector: el("dkimRotOld").value.trim() || "s1",
      newSelector: el("dkimRotNew").value.trim() || "s2",
      dualEd25519: true,
    });
    lastRecords = plan.records;
    out({ steps: plan.steps, records: plan.records, rsaPublicTxt: plan.rsaKey.bindSplitRecord, edPublicTxt: plan.edKey?.dnsRecord || "" });
  });

  el("dkimRevokeBtn").onclick = guard(() => {
    const dom = el("dkimDomain").value.trim() || getActiveDomain();
    const sel = el("dkimRotOld").value.trim() || el("dkimSelector").value.trim() || "s1";
    const rev = buildDkimTxtRecord({ revoke: true });
    el("dnsPubName").value = `${sel}._domainkey.${dom}`;
    el("dnsPubValue").value = rev.record;
    out({ name: `${sel}._domainkey.${dom}`, ...rev });
  });

  el("buildBundleBtn").onclick = guard(async () => {
    const dom = getActiveDomain();
    if (!dom) throw new Error("Enter a domain.");
    const bundle = [];
    const sts = buildMtaStsBundle({
      domain: dom,
      mode: el("mtaStsMode").value || "testing",
      mxPatterns: el("mtaStsMx").value.trim() || `*.${dom}`,
    });
    bundle.push({ name: sts.txtName, type: "TXT", value: sts.txtValue, ttl: 3600 });
    if (el("tlsRptRua").value.trim()) {
      const rpt = buildTlsRptRecord({ domain: dom, rua: el("tlsRptRua").value.trim() });
      bundle.push({ name: rpt.txtName, type: "TXT", value: rpt.txtValue, ttl: 3600 });
    }
    if (el("bimiLogo").value.trim()) {
      const bimi = buildBimiRecord({ domain: dom, logoUrl: el("bimiLogo").value.trim(), vmcUrl: el("bimiVmc").value.trim() });
      bundle.push({ name: bimi.txtName, type: "TXT", value: bimi.txtValue, ttl: 3600 });
    }
    let dane = null;
    if (el("daneCertPem").value.trim() && el("daneHost").value.trim()) {
      dane = await buildDaneTlsaFromCertPem(el("daneCertPem").value.trim(), { host: el("daneHost").value.trim() });
      bundle.push({ name: dane.qname, type: "TLSA", value: dane.record, ttl: 3600 });
    }
    lastRecords = bundle;
    out({ records: bundle, mtaStsPolicyUrl: sts.policyUrl, mtaStsPolicyText: sts.policyText, dane });
  });

  el("zoneExportBtn").onclick = guard(() => {
    const fmt = el("zoneExportFmt").value || "bind";
    const records = lastRecords.length ? lastRecords : [];
    const dom = getActiveDomain();
    if (!records.length) {
      if (el("spfDraftInput").value.trim()) records.push({ name: dom || "example.org", type: "TXT", value: el("spfDraftInput").value.trim(), ttl: 3600 });
      if (el("dmarcDraftInput").value.trim()) records.push({ name: `_dmarc.${dom || "example.org"}`, type: "TXT", value: el("dmarcDraftInput").value.trim(), ttl: 3600 });
      if (el("dnsPubName").value.trim() && el("dnsPubValue").value.trim()) {
        records.push({ name: el("dnsPubName").value.trim(), type: "TXT", value: el("dnsPubValue").value.trim(), ttl: 3600 });
      }
    }
    if (!records.length) throw new Error("Build or adjust at least one DNS record first.");
    const text = exportDnsRecords(records, fmt);
    const ext = fmt === "json" ? "json" : fmt === "terraform" ? "tf" : fmt === "markdown" ? "md" : "zone";
    out(text);
    download(`freeredirect-dns.${ext}`, new Blob([text], { type: "text/plain" }));
  });

  // ---- Live DNS Publisher ----
  const runPublish = (dryRun) => guard(async () => {
    const res = await publishDnsRecord({
      provider: el("dnsPubProvider").value,
      zone: el("dnsPubZone").value.trim(),
      name: el("dnsPubName").value.trim(),
      type: "TXT",
      value: el("dnsPubValue").value.trim(),
      apiUrl: el("dnsPubUrl").value.trim(),
      apiToken: el("dnsPubToken").value.trim(),
      dryRun,
    });
    out(res);
  });
  el("dnsPubDryRunBtn").onclick = runPublish(true);
  el("dnsPubPushBtn").onclick = runPublish(false);

  return { getResolver, getActiveDomain };
}
