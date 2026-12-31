import test from "node:test";
import assert from "node:assert/strict";
import {
  generateDkimKeyPair, signMessageBytesDetailed, inspectPkcs8Oid,
  parsePemPrivateKey, testDkimKey, formatBindSplitTxt, latin1ToBytes, bytesToLatin1,
} from "../lib/dkim.js";
import { signDkim2MessageBytes, verifyDkim2Chain, generateReverseRecipe, applyReverseRecipe } from "../lib/dkim2.js";
import { sealMessageBytes, detectArcState } from "../lib/arc.js";
import { verifyDkimSignatures, verifyArcChain, verifyAllAuth } from "../lib/dkim_verify.js";

const BASE_MSG =
  "From: Alice <alice@example.org>\r\n" +
  "To: Bob <bob@partner.example>\r\n" +
  "Subject: Test DKIM message\r\n" +
  "Date: Thu, 31 Dec 2026 12:00:00 +0000\r\n" +
  "Message-ID: <test-1@example.org>\r\n" +
  "MIME-Version: 1.0\r\n" +
  "Content-Type: text/plain; charset=\"UTF-8\"\r\n" +
  "\r\n" +
  "Hello world!\r\nSecond line with trailing spaces   \r\n\r\n";

test("DKIM: RSA-2048 & Ed25519 keygen, OID guard, BIND split TXT, self-verify", async () => {
  const rsa = await generateDkimKeyPair({ algorithm: "rsa-2048" });
  assert.ok(rsa.privateKeyPem.includes("BEGIN PRIVATE KEY"));
  assert.ok(rsa.dnsRecord.startsWith("v=DKIM1; k=rsa; p="));
  const rsaInfo = await testDkimKey(rsa.privateKeyPem, "rsa-sha256");
  assert.equal(rsaInfo.bits, 2048);
  assert.ok(rsaInfo.signatureBytes === 256);

  const split = formatBindSplitTxt(rsa.dnsRecord, 250);
  assert.ok(split.includes("\"\n") || split.includes("\" \""));

  const ed = await generateDkimKeyPair({ algorithm: "ed25519" });
  assert.ok(ed.dnsRecord.startsWith("v=DKIM1; k=ed25519; p="));
  const parsedEd = parsePemPrivateKey(ed.privateKeyPem);
  const oidInfo = inspectPkcs8Oid(parsedEd.pkcs8);
  assert.equal(oidInfo.kind, "ed25519");

  // Fake X25519 OID (1.3.101.110 = 2B 65 6E) must be caught by Gecko Bug 2100611 guard
  const fakeX25519 = new Uint8Array([0x30, 0x0e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x02, 0x04, 0x00]);
  assert.equal(inspectPkcs8Oid(fakeX25519).kind, "x25519");
});

test("DKIM: dual-signing (RSA + Ed25519), all 4 canonicalizations, oversigning verification", async () => {
  const rsa = await generateDkimKeyPair({ algorithm: "rsa-2048" });
  const ed = await generateDkimKeyPair({ algorithm: "ed25519" });

  const dns = {
    "r1._domainkey.example.org": [rsa.dnsRecord],
    "e1._domainkey.example.org": [ed.dnsRecord],
  };
  const resolveTxt = async (n) => dns[n.toLowerCase()] || [];

  for (const canon of ["relaxed/relaxed", "simple/simple", "relaxed/simple", "simple/relaxed"]) {
    const res = await signMessageBytesDetailed(latin1ToBytes(BASE_MSG), [
      { domain: "example.org", selector: "r1", algorithm: "rsa-sha256", canon, privateKey: rsa.privateKeyPem, headers: "from:from:to:subject:date:message-id" },
      { domain: "example.org", selector: "e1", algorithm: "ed25519-sha256", canon, privateKey: ed.privateKeyPem, headers: "from:to:subject:date" },
    ]);
    assert.equal(res.signatures.length, 2);
    const verified = await verifyDkimSignatures(res.bytes, resolveTxt);
    assert.equal(verified.status, "pass", `canon=${canon} status=${verified.status}`);
    assert.equal(verified.results.length, 2, `canon=${canon} expected 2 sigs`);
    for (const v of verified.results) {
      assert.equal(v.status, "pass", `canon=${canon} selector=${v.s} failed: ${v.detail}`);
    }

    // Tamper check: injecting a second From header MUST break the oversigned r1 signature (h=from:from)!
    const tampered = latin1ToBytes("From: Evil <evil@attacker.test>\r\n" + bytesToLatin1(res.bytes));
    const vTampered = await verifyDkimSignatures(tampered, resolveTxt);
    const r1 = vTampered.results.find(x => x.s === "r1");
    assert.equal(r1.status, "fail", `oversigned r1 must fail when extra From injected (${canon})`);
  }
});

test("DKIM: missing From header hard-stops by default, allowed with expertAllowNoFrom", async () => {
  const rsa = await generateDkimKeyPair({ algorithm: "rsa-2048" });
  const noFrom = latin1ToBytes("To: b@example.org\r\nSubject: NoFrom\r\n\r\nHi\r\n");
  await assert.rejects(
    () => signMessageBytesDetailed(noFrom, { domain: "example.org", selector: "r1", privateKey: rsa.privateKeyPem }),
    /no From header/i
  );
  const ok = await signMessageBytesDetailed(noFrom, {
    domain: "example.org", selector: "r1", privateKey: rsa.privateKeyPem, expertAllowNoFrom: true,
  });
  assert.ok(ok.warnings.length > 0);
});

test("DKIM2 (draft-12): sign, reverse-diff recipe roundtrip, multi-hop chain verify", async () => {
  const ed1 = await generateDkimKeyPair({ algorithm: "ed25519" });
  const ed2 = await generateDkimKeyPair({ algorithm: "ed25519" });
  const dns = {
    "k1._domainkey.example.org": [ed1.dnsRecord],
    "k2._domainkey.relay.example": [ed2.dnsRecord],
  };
  const resolveTxt = async (n) => dns[n.toLowerCase()] || [];

  const hop1 = await signDkim2MessageBytes(latin1ToBytes(BASE_MSG), {
    domain: "example.org",
    selector: "k1",
    algorithm: "ed25519-sha256",
    privateKey: ed1.privateKeyPem,
    mailFrom: "alice@example.org",
    rcptTo: ["bob@partner.example"],
  });
  const hop1Str = bytesToLatin1(hop1);
  assert.ok(hop1Str.includes("DKIM2-Signature:"));
  assert.ok(hop1Str.includes("Message-Instance:"));

  const v1 = await verifyDkim2Chain(hop1, { resolveTxt });
  assert.equal(v1.status, "pass", JSON.stringify(v1));

  // Simulate mailing-list footer modification + reverse recipe check
  const prevStr = BASE_MSG;
  const currStr = BASE_MSG + "--\r\nList Footer\r\n";
  const recipe = generateReverseRecipe(prevStr, currStr);
  assert.equal(applyReverseRecipe(currStr, recipe), prevStr);

  // Hop 2 seals on top
  const hop2 = await signDkim2MessageBytes(hop1, {
    domain: "relay.example",
    selector: "k2",
    algorithm: "ed25519-sha256",
    privateKey: ed2.privateKeyPem,
    mailFrom: "list@relay.example",
    rcptTo: ["bob@partner.example"],
  });
  const v2 = await verifyDkim2Chain(hop2, { resolveTxt });
  assert.equal(v2.status, "pass", JSON.stringify(v2));
  assert.equal(v2.hops.length, 2);
});

test("ARC (RFC 8617): precondition guard, 2-hop chain sealing & verification", async () => {
  const rsa1 = await generateDkimKeyPair({ algorithm: "rsa-2048" });
  const rsa2 = await generateDkimKeyPair({ algorithm: "rsa-2048" });
  const dns = {
    "a1._domainkey.hop1.example": [rsa1.dnsRecord],
    "a2._domainkey.hop2.example": [rsa2.dnsRecord],
  };
  const resolveTxt = async (n) => dns[n.toLowerCase()] || [];

  // Missing matching Authentication-Results must fail unless expert override / customArResults
  await assert.rejects(
    () => sealMessageBytes(latin1ToBytes(BASE_MSG), { domain: "hop1.example", selector: "a1", privateKey: rsa1.privateKeyPem }),
    /precondition/i
  );

  const withAr = latin1ToBytes("Authentication-Results: hop1.example; dkim=pass header.d=example.org; spf=pass\r\n" + BASE_MSG);
  const st0 = detectArcState(withAr, "hop1.example");
  assert.equal(st0.nextInstance, 1);

  const sealed1 = await sealMessageBytes(withAr, {
    domain: "hop1.example", selector: "a1", privateKey: rsa1.privateKeyPem, authservId: "hop1.example",
  });
  const ar2 = latin1ToBytes("Authentication-Results: hop2.example; arc=pass\r\n" + bytesToLatin1(sealed1));
  const sealed2 = await sealMessageBytes(ar2, {
    domain: "hop2.example", selector: "a2", privateKey: rsa2.privateKeyPem, authservId: "hop2.example",
    cv: "pass",
  });

  const arcRes = await verifyArcChain(sealed2, resolveTxt);
  assert.equal(arcRes.cv, "pass", JSON.stringify(arcRes));
  assert.equal(arcRes.instances, 2);

  const all = await verifyAllAuth(sealed2, { resolveTxt });
  assert.equal(all.arc.cv, "pass");
});
