import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  generatePgpKey, signInlinePgp, signPgpMime, encryptPgpMime,
  verifyPgpMessage, decryptPgpMessage, checkPgpUidMismatch, buildAutocryptHeader,
} from "../lib/pgp.js";
import { signSmimeDetached, parseX509CertPem, checkSmimeSanMismatch, parseSmimePart } from "../lib/smime.js";
import { encryptVault, decryptVault, verifyVaultPassphrase } from "../lib/vault.js";

const SAMPLE_MSG =
  "From: Alice <alice@example.org>\r\n" +
  "To: Bob <bob@partner.example>\r\n" +
  "Subject: Crypto test\r\n" +
  "MIME-Version: 1.0\r\n" +
  "Content-Type: text/plain; charset=\"UTF-8\"\r\n\r\n" +
  "Secret sovereign payload.\r\n";

test("OpenPGP v6 (OpenPGP.js 6.4.0): keygen, UID-mismatch warn-only, sign, encrypt, verify, decrypt, Autocrypt", async () => {
  const kp = await generatePgpKey({ name: "Alice", email: "alice@example.org", passphrase: "pw1" });
  assert.ok(kp.publicKey.includes("BEGIN PGP PUBLIC KEY BLOCK"));

  const mismatch = await checkPgpUidMismatch(kp.publicKey, "other@different.example");
  assert.equal(mismatch.matched, false);

  // Signing with mismatched From still succeeds (warnings-not-walls)
  const signedMime = await signPgpMime(SAMPLE_MSG.replace("alice@example.org", "other@different.example"), {
    privateKeyArmored: kp.privateKey,
    passphrase: "pw1",
    fromAddr: "other@different.example",
  });
  assert.equal(signedMime.uidCheck.matched, false);
  assert.ok(signedMime.rawText.includes("multipart/signed"));
  assert.ok(signedMime.rawText.includes("application/pgp-signature"));

  const clearsigned = await signInlinePgp("Hello PGP world\n", {
    privateKeyArmored: kp.privateKey, passphrase: "pw1", fromAddr: "alice@example.org",
  });
  const ver = await verifyPgpMessage(clearsigned.armored, kp.publicKey);
  assert.equal(ver.valid, true);

  const enc = await encryptPgpMime(SAMPLE_MSG, {
    recipientPublicKeysArmored: kp.publicKey,
    signingPrivateKeyArmored: kp.privateKey,
    signingPassphrase: "pw1",
    fromAddr: "alice@example.org",
  });
  assert.ok(enc.rawText.includes("multipart/encrypted"));
  const armMatch = enc.rawText.match(/-----BEGIN PGP MESSAGE-----[\s\S]+-----END PGP MESSAGE-----/);
  assert.ok(armMatch);
  const dec = await decryptPgpMessage(armMatch[0], kp.privateKey, "pw1");
  assert.ok(dec.includes("Secret sovereign payload."));

  const ac = await buildAutocryptHeader({ addr: "alice@example.org", publicKeyArmored: kp.publicKey });
  assert.ok(ac.startsWith("Autocrypt: addr=alice@example.org;"));

  // Cross-verify clearsigned message with real `gpg` if available
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fr-gpg-"));
  try {
    const pubFile = path.join(tmpDir, "pub.asc");
    const sigFile = path.join(tmpDir, "msg.asc");
    fs.writeFileSync(pubFile, kp.publicKey);
    fs.writeFileSync(sigFile, clearsigned.armored);
    const gpgEnv = { ...process.env, GNUPGHOME: tmpDir };
    execFileSync("gpg", ["--batch", "--quiet", "--import", pubFile], { env: gpgEnv });
    const out = execFileSync("gpg", ["--batch", "--verify", sigFile], { env: gpgEnv, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] });
    void out;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("S/MIME CMS (RFC 5652/8551): SAN-mismatch warn-only & real `openssl cms -verify`", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fr-smime-"));
  try {
    const keyPath = path.join(tmpDir, "key.pem");
    const certPath = path.join(tmpDir, "cert.pem");
    execFileSync("openssl", [
      "req", "-x509", "-newkey", "rsa:2048", "-nodes",
      "-keyout", keyPath, "-out", certPath, "-days", "365",
      "-subj", "/CN=alice@example.org",
      "-addext", "subjectAltName=email:alice@example.org",
    ], { stdio: "pipe" });

    const keyPem = fs.readFileSync(keyPath, "utf8");
    const certPem = fs.readFileSync(certPath, "utf8");
    const certInfo = parseX509CertPem(certPem);
    assert.ok(certInfo.sanEmails.includes("alice@example.org"), JSON.stringify(certInfo));

    const mis = checkSmimeSanMismatch(certInfo, "bob@other.example");
    assert.equal(mis.matched, false);

    const rawBytes = new TextEncoder().encode(SAMPLE_MSG);
    const signed = await signSmimeDetached(rawBytes, { certPem, privateKeyPem: keyPem, fromAddr: "bob@other.example" });
    assert.equal(signed.sanCheck.matched, false);
    assert.equal(parseSmimePart(signed.bytes).isSmime, true);

    const msgPath = path.join(tmpDir, "signed.eml");
    fs.writeFileSync(msgPath, signed.bytes);
    const verified = execFileSync("openssl", [
      "cms", "-verify", "-in", msgPath, "-CAfile", certPath, "-noverify",
    ], { encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] });
    assert.ok(verified.includes("Secret sovereign payload."), `openssl output: ${verified}`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Vault (PBKDF2-SHA256 600k + AES-256-GCM): roundtrip, wrong passphrase, ciphertext tamper", async () => {
  const secret = { relays: [{ host: "smtp.example.org", password: "top-secret-password" }] };
  const env = await encryptVault(secret, "Correct-Horse-Battery", 10000); // fast iter for unit test
  assert.ok(!JSON.stringify(env).includes("top-secret-password"));
  assert.equal(await verifyVaultPassphrase(env, "Correct-Horse-Battery"), true);
  assert.equal(await verifyVaultPassphrase(env, "wrong-pass"), false);
  const dec = await decryptVault(env, "Correct-Horse-Battery");
  assert.deepEqual(dec, secret);

  // Flip a byte in ciphertext -> must throw authentication failure
  const tampered = { ...env, ciphertextB64: env.ciphertextB64.slice(0, -2) + (env.ciphertextB64.endsWith("AA") ? "BB" : "AA") };
  await assert.rejects(() => decryptVault(tampered, "Correct-Horse-Battery"));
});
