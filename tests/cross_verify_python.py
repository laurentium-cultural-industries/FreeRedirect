#!/usr/bin/env python3
"""
Cross-verification of FreeRedirect's pure-JS DKIM (RSA-2048/4096, PKCS#1/PKCS#8, Ed25519)
and ARC (RFC 8617) signatures against Python's reference `dkimpy` (1.1.8) + `authres`.
"""
import json
import subprocess
import sys
import tempfile
import os
import dkim

NODE_GEN = r"""
import { generateDkimKeyPair, signMessageBytesDetailed, latin1ToBytes } from "./lib/dkim.js";
import { sealMessageBytes } from "./lib/arc.js";
import crypto from "node:crypto";

const out = { vectors: [], arcVectors: [] };

const msgs = {
  ascii:
    "From: Alice <alice@example.org>\r\n" +
    "To: Bob <bob@partner.example>\r\n" +
    "Subject: Cross verify ASCII\r\n" +
    "Date: Thu, 31 Dec 2026 12:00:00 +0000\r\n" +
    "Message-ID: <cv-ascii@example.org>\r\n" +
    "MIME-Version: 1.0\r\n" +
    "Content-Type: text/plain; charset=\"us-ascii\"\r\n\r\n" +
    "Hello from FreeRedirect 5.0!\r\nSecond line   \r\n\r\n",
  utf8:
    "From: =?UTF-8?Q?Ren=C3=A9?= <rene@example.org>\r\n" +
    "To: Bob <bob@partner.example>\r\n" +
    "Subject: =?UTF-8?B?Q2Fmw6kgJiB0ZXN0?=\r\n" +
    "Date: Thu, 31 Dec 2026 12:00:00 +0000\r\n" +
    "Message-ID: <cv-utf8@example.org>\r\n" +
    "MIME-Version: 1.0\r\n" +
    "Content-Type: text/plain; charset=\"UTF-8\"\r\n" +
    "Content-Transfer-Encoding: 8bit\r\n\r\n" +
    "Caf\xC3\xA9 cr\xC3\xA8me \xE2\x80\x94 h\xC3\xA9llo!\r\n",
};

const rsa2048 = await generateDkimKeyPair({ algorithm: "rsa-2048" });
const rsa4096 = await generateDkimKeyPair({ algorithm: "rsa-4096" });
const ed25519 = await generateDkimKeyPair({ algorithm: "ed25519" });

// Also generate a PKCS#1 RSA-2048 key via node:crypto to verify PKCS#1 -> PKCS#8 conversion
const pkcs1Pair = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
  privateKeyEncoding: { type: "pkcs1", format: "pem" },
  publicKeyEncoding: { type: "spki", format: "der" },
});
const pkcs1Dns = `v=DKIM1; k=rsa; p=${pkcs1Pair.publicKey.toString("base64")}`;

const keys = [
  { name: "rsa2048", sel: "r2", algo: "rsa-sha256", pem: rsa2048.privateKeyPem, txt: rsa2048.dnsRecord },
  { name: "rsa4096", sel: "r4", algo: "rsa-sha256", pem: rsa4096.privateKeyPem, txt: rsa4096.dnsRecord },
  { name: "pkcs1_2048", sel: "p1", algo: "rsa-sha256", pem: pkcs1Pair.privateKey, txt: pkcs1Dns },
  { name: "ed25519", sel: "e1", algo: "ed25519-sha256", pem: ed25519.privateKeyPem, txt: ed25519.dnsRecord },
];

for (const k of keys) {
  for (const canon of ["relaxed/relaxed", "simple/simple", "relaxed/simple", "simple/relaxed"]) {
    for (const [mName, mStr] of Object.entries(msgs)) {
      const signed = await signMessageBytesDetailed(latin1ToBytes(mStr), {
        domain: "example.org",
        selector: k.sel,
        algorithm: k.algo,
        canon,
        privateKey: k.pem,
        headers: "from:from:to:subject:date:message-id:mime-version:content-type",
      });
      out.vectors.push({
        label: `${k.name}/${canon}/${mName}`,
        selector: k.sel,
        txt: k.txt,
        msgB64: Buffer.from(signed.bytes).toString("base64"),
      });
    }
  }
}

// Dual-signed message
const dual = await signMessageBytesDetailed(latin1ToBytes(msgs.ascii), [
  { domain: "example.org", selector: "r2", algorithm: "rsa-sha256", canon: "relaxed/relaxed", privateKey: rsa2048.privateKeyPem },
  { domain: "example.org", selector: "e1", algorithm: "ed25519-sha256", canon: "relaxed/relaxed", privateKey: ed25519.privateKeyPem },
]);
out.dual = {
  msgB64: Buffer.from(dual.bytes).toString("base64"),
  dns: { "r2._domainkey.example.org": rsa2048.dnsRecord, "e1._domainkey.example.org": ed25519.dnsRecord },
};

// ARC 1-hop & 2-hop chains
const withAr1 = latin1ToBytes("Authentication-Results: hop1.example; dkim=pass header.d=example.org\r\n" + msgs.ascii);
const arc1 = await sealMessageBytes(withAr1, {
  domain: "hop1.example", selector: "r2", algorithm: "rsa-sha256", privateKey: rsa2048.privateKeyPem, authservId: "hop1.example",
});
const rsa2048b = await generateDkimKeyPair({ algorithm: "rsa-2048" });
const withAr2 = latin1ToBytes("Authentication-Results: hop2.example; arc=pass\r\n" + Buffer.from(arc1).toString("latin1"));
const arc2 = await sealMessageBytes(withAr2, {
  domain: "hop2.example", selector: "r2b", algorithm: "rsa-sha256", privateKey: rsa2048b.privateKeyPem, authservId: "hop2.example", cv: "pass",
});
out.arcVectors.push({
  label: "arc_rsa_hop1",
  msgB64: Buffer.from(arc1).toString("base64"),
  dns: { "r2._domainkey.hop1.example": rsa2048.dnsRecord },
});
out.arcVectors.push({
  label: "arc_rsa_hop2",
  msgB64: Buffer.from(arc2).toString("base64"),
  dns: { "r2._domainkey.hop1.example": rsa2048.dnsRecord, "r2b._domainkey.hop2.example": rsa2048b.dnsRecord },
});

console.log(JSON.stringify(out));
"""

import base64

def main():
    cwd = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    proc = subprocess.run(["node", "--input-type=module", "-e", NODE_GEN], cwd=cwd, capture_output=True, text=True)
    if proc.returncode != 0:
        print("Node generator failed:", proc.stderr, file=sys.stderr)
        sys.exit(1)
    data = json.loads(proc.stdout)

    passed = 0
    failed = []
    for vec in data["vectors"]:
        raw = base64.b64decode(vec["msgB64"])
        txt = vec["txt"].encode("ascii")
        def dns_fn(domain, timeout=5, _txt=txt):
            return _txt
        ok = dkim.verify(raw, dnsfunc=dns_fn)
        if ok:
            passed += 1
        else:
            failed.append(vec["label"])

    # Dual sign check: verify both idx=0 and idx=1
    dual_raw = base64.b64decode(data["dual"]["msgB64"])
    dual_dns = data["dual"]["dns"]
    def dual_dns_fn(domain, timeout=5):
        key = domain.decode("ascii").rstrip(".").lower() if isinstance(domain, bytes) else domain.rstrip(".").lower()
        return dual_dns.get(key, "").encode("ascii")
    verifier = dkim.DKIM(dual_raw)
    for idx in (0, 1):
        ok = verifier.verify(idx=idx, dnsfunc=dual_dns_fn)
        if ok:
            passed += 1
        else:
            failed.append(f"dual_sig_idx_{idx}")

    # ARC chain checks
    for av in data["arcVectors"]:
        raw = base64.b64decode(av["msgB64"])
        adns = av["dns"]
        def arc_dns_fn(domain, timeout=5, _d=adns):
            key = domain.decode("ascii").rstrip(".").lower() if isinstance(domain, bytes) else domain.rstrip(".").lower()
            v = _d.get(key, "")
            return v.encode("ascii") if v else None
        cv, results, comment = dkim.arc_verify(raw, dnsfunc=arc_dns_fn)
        if cv == b"pass":
            passed += 1
        else:
            failed.append(f"{av['label']}(cv={cv}, comment={comment})")

    print(f"dkimpy cross-verification: {passed} passed, {len(failed)} failed")
    if failed:
        print("FAILED:", failed, file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
