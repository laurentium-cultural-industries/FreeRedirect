// OpenPGP v6 (RFC 9580) & PGP/MIME (RFC 3156) wrapper around vendored OpenPGP.js 6.4.0 (LGPL-3.0+).
// Supports arbitrary keys with UID-mismatch WARNING (never a hard block).
// Pure ES module (zero XPCOM / DOM imports).

import * as openpgp from "../vendor/openpgp.min.mjs";

function normalizeEmail(addr) {
  const s = String(addr || "").trim();
  const box = (s.match(/<([^<>]+)>\s*$/)?.[1] || s).trim();
  return box.toLowerCase();
}

export async function generatePgpKey({ name = "Operator", email = "user@example.org", passphrase = "", type = "ecc", curve = "curve25519Legacy", v6Keys = false } = {}) {
  const opts = {
    type,
    userIDs: [{ name, email }],
    format: "armored",
    config: { v6Keys: !!v6Keys },
  };
  if (type === "rsa") opts.rsaBits = 3072;
  else opts.curve = curve;
  if (passphrase) opts.passphrase = passphrase;
  const { privateKey, publicKey, revocationCertificate } = await openpgp.generateKey(opts);
  const info = await inspectPgpKey(publicKey);
  return { privateKey, publicKey, revocationCertificate, ...info };
}

export async function inspectPgpKey(armoredKey) {
  const key = await openpgp.readKey({ armoredKey: String(armoredKey || "").trim() });
  const users = key.getUserIDs();
  const primary = await key.getPrimaryUser();
  const exp = await key.getExpirationTime();
  return {
    fingerprint: key.getFingerprint().toUpperCase(),
    keyID: key.getKeyID().toHex().toUpperCase(),
    isPrivate: key.isPrivate(),
    algorithm: key.getAlgorithmInfo(),
    userIDs: users,
    primaryUserID: primary?.user?.userID?.userID || users[0] || "",
    created: key.getCreationTime()?.toISOString?.() || "",
    expires: exp instanceof Date ? exp.toISOString() : (exp === Infinity ? "never" : ""),
    version: key.keyPacket?.version || 4,
  };
}

/**
 * Checks whether a PGP key's User IDs match `fromAddr`.
 * Always returns `{ matched, warning }` — NEVER blocks signing or encryption!
 */
export async function checkPgpUidMismatch(armoredKey, fromAddr) {
  const info = await inspectPgpKey(armoredKey);
  const target = normalizeEmail(fromAddr);
  if (!target) return { matched: false, warning: "No From address provided to compare against PGP User IDs.", keyEmails: [] };
  const keyEmails = info.userIDs.map(u => normalizeEmail(u)).filter(Boolean);
  const matched = keyEmails.includes(target);
  return {
    matched,
    keyEmails,
    fingerprint: info.fingerprint,
    warning: matched
      ? ""
      : `PGP UID mismatch: From <${target}> is not listed in key ${info.keyID} (${keyEmails.join(", ") || "no email UID"}). Proceeding under Expert freedom policy.`,
  };
}

async function readPrivateKeyUnlocked(privateKeyArmored, passphrase = "") {
  const priv = await openpgp.readPrivateKey({ armoredKey: String(privateKeyArmored || "").trim() });
  if (priv.isDecrypted()) return priv;
  return await openpgp.decryptKey({ privateKey: priv, passphrase: String(passphrase || "") });
}

export async function signInlinePgp(text, { privateKeyArmored, passphrase = "", fromAddr = "" }) {
  const uidCheck = fromAddr ? await checkPgpUidMismatch(privateKeyArmored, fromAddr) : { matched: true, warning: "" };
  const signingKeys = await readPrivateKeyUnlocked(privateKeyArmored, passphrase);
  const message = await openpgp.createCleartextMessage({ text: String(text || "").replace(/\r\n|\r|\n/g, "\r\n") });
  const signed = await openpgp.sign({ message, signingKeys });
  return { armored: signed, uidCheck };
}

/**
 * Wraps an RFC 5322 message's MIME body (headers + body after top headers) in RFC 3156 PGP/MIME `multipart/signed`.
 * Preserves arbitrary top-level headers (`From`, `Date`, `Message-ID`, `Resent-*`, etc.) untouched!
 */
export async function signPgpMime(rawMimeText, { privateKeyArmored, passphrase = "", fromAddr = "" }) {
  const norm = String(rawMimeText || "").replace(/\r\n|\r|\n/g, "\r\n");
  const sepIdx = norm.indexOf("\r\n\r\n");
  const topHeadersRaw = sepIdx >= 0 ? norm.slice(0, sepIdx) : norm;
  const origBody = sepIdx >= 0 ? norm.slice(sepIdx + 4) : "";

  const uidCheck = fromAddr ? await checkPgpUidMismatch(privateKeyArmored, fromAddr) : { matched: true, warning: "" };
  const signingKeys = await readPrivateKeyUnlocked(privateKeyArmored, passphrase);

  const lines = topHeadersRaw ? topHeadersRaw.split(/\r\n(?![ \t])/) : [];
  const outerHeaders = [];
  const signedPartHeaders = [];
  for (const l of lines) {
    if (/^(content-type|content-transfer-encoding|content-disposition|content-description|content-id):/i.test(l)) {
      signedPartHeaders.push(l);
    } else if (/^mime-version:/i.test(l)) {
      // placed on outer message
    } else {
      outerHeaders.push(l);
    }
  }
  if (!signedPartHeaders.some(l => /^content-type:/i.test(l))) {
    signedPartHeaders.push('Content-Type: text/plain; charset="UTF-8"');
  }

  const canonicalEntity = `${signedPartHeaders.join("\r\n")}\r\n\r\n${origBody}`;
  const message = await openpgp.createMessage({ text: canonicalEntity });
  const detachedSig = await openpgp.sign({ message, signingKeys, detached: true, format: "armored" });

  const boundary = `fr-pgp-${crypto.randomUUID().replaceAll("-", "")}`;
  outerHeaders.push("MIME-Version: 1.0");
  outerHeaders.push(
    `Content-Type: multipart/signed; micalg=pgp-sha256;\r\n` +
    `\tprotocol="application/pgp-signature";\r\n` +
    `\tboundary="${boundary}"`
  );

  const result =
    `${outerHeaders.join("\r\n")}\r\n\r\n` +
    `--${boundary}\r\n` +
    `${canonicalEntity}\r\n` +
    `--${boundary}\r\n` +
    `Content-Type: application/pgp-signature; name="signature.asc"\r\n` +
    `Content-Description: OpenPGP digital signature\r\n` +
    `Content-Disposition: attachment; filename="signature.asc"\r\n\r\n` +
    `${detachedSig.replace(/\r?\n/g, "\r\n").trimEnd()}\r\n` +
    `--${boundary}--\r\n`;

  return { rawText: result, signature: detachedSig, uidCheck };
}

/**
 * Encrypts (and optionally signs) a MIME entity into RFC 3156 PGP/MIME `multipart/encrypted`.
 */
export async function encryptPgpMime(rawMimeText, { recipientPublicKeysArmored, signingPrivateKeyArmored = "", signingPassphrase = "", fromAddr = "", v6Aead = false }) {
  const pubArr = Array.isArray(recipientPublicKeysArmored) ? recipientPublicKeysArmored : [recipientPublicKeysArmored];
  const encryptionKeys = await Promise.all(pubArr.map(k => openpgp.readKey({ armoredKey: String(k).trim() })));
  const norm = String(rawMimeText || "").replace(/\r\n|\r|\n/g, "\r\n");
  const sepIdx = norm.indexOf("\r\n\r\n");
  const topHeadersRaw = sepIdx >= 0 ? norm.slice(0, sepIdx) : norm;
  const origBody = sepIdx >= 0 ? norm.slice(sepIdx + 4) : "";

  const lines = topHeadersRaw ? topHeadersRaw.split(/\r\n(?![ \t])/) : [];
  const outerHeaders = [];
  const entityHeaders = [];
  for (const l of lines) {
    if (/^(content-type|content-transfer-encoding|content-disposition|content-description|content-id):/i.test(l)) {
      entityHeaders.push(l);
    } else if (!/^mime-version:/i.test(l)) {
      outerHeaders.push(l);
    }
  }
  if (!entityHeaders.some(l => /^content-type:/i.test(l))) {
    entityHeaders.push('Content-Type: text/plain; charset="UTF-8"');
  }

  let signingKeys;
  let uidCheck = { matched: true, warning: "" };
  if (signingPrivateKeyArmored) {
    signingKeys = await readPrivateKeyUnlocked(signingPrivateKeyArmored, signingPassphrase);
    if (fromAddr) uidCheck = await checkPgpUidMismatch(signingPrivateKeyArmored, fromAddr);
  }

  const plaintext = `${entityHeaders.join("\r\n")}\r\n\r\n${origBody}`;
  const message = await openpgp.createMessage({ text: plaintext });
  const encrypted = await openpgp.encrypt({
    message,
    encryptionKeys,
    ...(signingKeys ? { signingKeys } : {}),
    format: "armored",
    config: { aeadProtect: !!v6Aead },
  });

  const boundary = `fr-pgpenc-${crypto.randomUUID().replaceAll("-", "")}`;
  outerHeaders.push("MIME-Version: 1.0");
  outerHeaders.push(`Content-Type: multipart/encrypted;\r\n\tprotocol="application/pgp-encrypted";\r\n\tboundary="${boundary}"`);

  const rawText =
    `${outerHeaders.join("\r\n")}\r\n\r\n` +
    `--${boundary}\r\n` +
    `Content-Type: application/pgp-encrypted\r\n` +
    `Content-Description: PGP/MIME version identification\r\n\r\n` +
    `Version: 1\r\n\r\n` +
    `--${boundary}\r\n` +
    `Content-Type: application/octet-stream; name="encrypted.asc"\r\n` +
    `Content-Description: OpenPGP encrypted message\r\n` +
    `Content-Disposition: inline; filename="encrypted.asc"\r\n\r\n` +
    `${encrypted.replace(/\r?\n/g, "\r\n").trimEnd()}\r\n` +
    `--${boundary}--\r\n`;

  return { rawText, encrypted, uidCheck };
}

export async function verifyPgpMessage(armoredMessage, publicKeyArmored, detachedSigArmored = "") {
  const verificationKeys = await openpgp.readKey({ armoredKey: String(publicKeyArmored).trim() });
  let result;
  if (detachedSigArmored) {
    const message = await openpgp.createMessage({ text: String(armoredMessage).replace(/\r\n|\r|\n/g, "\r\n") });
    const signature = await openpgp.readSignature({ armoredSignature: String(detachedSigArmored).trim() });
    result = await openpgp.verify({ message, signature, verificationKeys });
  } else {
    const message = await openpgp.readCleartextMessage({ cleartextMessage: String(armoredMessage).trim() });
    result = await openpgp.verify({ message, verificationKeys });
  }
  const first = result.signatures[0];
  let valid = false;
  let error = "";
  try {
    await first.verified;
    valid = true;
  } catch (e) {
    error = e.message;
  }
  return { valid, keyID: first?.keyID?.toHex?.()?.toUpperCase() || "", error };
}

export async function decryptPgpMessage(encryptedArmored, privateKeyArmored, passphrase = "") {
  const decryptionKeys = await readPrivateKeyUnlocked(privateKeyArmored, passphrase);
  const message = await openpgp.readMessage({ armoredMessage: String(encryptedArmored).trim() });
  const { data } = await openpgp.decrypt({ message, decryptionKeys });
  return String(data);
}

/**
 * Generates an Autocrypt Level 1 header (`Autocrypt: addr=...; prefer-encrypt=mutual; keydata=...`).
 */
export async function buildAutocryptHeader({ addr, publicKeyArmored, preferEncrypt = "nopreference" }) {
  const key = await openpgp.readKey({ armoredKey: String(publicKeyArmored).trim() });
  const bytes = key.write();
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  const b64 = btoa(bin);
  const cleanAddr = normalizeEmail(addr);
  const pref = preferEncrypt === "mutual" ? "prefer-encrypt=mutual; " : "";
  const lines = [];
  for (let i = 0; i < b64.length; i += 72) lines.push(b64.slice(i, i + 72));
  return `Autocrypt: addr=${cleanAddr}; ${pref}keydata=\r\n\t${lines.join("\r\n\t")}`;
}
