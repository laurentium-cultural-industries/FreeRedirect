// Optional local PBKDF2-SHA256 + AES-256-GCM secret vault for DKIM keys, PGP keys, and relay/API credentials.
// Zero external dependencies; pure ES module.

import { bytesToB64, b64ToBytes } from "./dkim.js";

const DEFAULT_ITERATIONS = 600000;

async function deriveAesKey(passphrase, saltBytes, iterations = DEFAULT_ITERATIONS) {
  if (typeof passphrase !== "string" || !passphrase.length) {
    throw new Error("Vault passphrase must be non-empty.");
  }
  const baseKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

/**
 * Encrypts an arbitrary JSON-serializable object into a portable vault envelope.
 */
export async function encryptVault(obj, passphrase, iterations = DEFAULT_ITERATIONS) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(passphrase, salt, iterations);
  const plaintext = new TextEncoder().encode(JSON.stringify(obj));
  const cipherBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
  return {
    version: 1,
    kdf: "PBKDF2-SHA256",
    iterations,
    cipher: "AES-256-GCM",
    saltB64: bytesToB64(salt),
    ivB64: bytesToB64(iv),
    ciphertextB64: bytesToB64(new Uint8Array(cipherBuf)),
    updatedAt: new Date().toISOString(),
  };
}

/**
 * Decrypts a vault envelope created by `encryptVault`. Throws on wrong passphrase or tampering.
 */
export async function decryptVault(blob, passphrase) {
  if (!blob || blob.version !== 1 || !blob.saltB64 || !blob.ivB64 || !blob.ciphertextB64) {
    throw new Error("Invalid vault envelope.");
  }
  const salt = b64ToBytes(blob.saltB64);
  const iv = b64ToBytes(blob.ivB64);
  const ciphertext = b64ToBytes(blob.ciphertextB64);
  const key = await deriveAesKey(passphrase, salt, Number(blob.iterations) || DEFAULT_ITERATIONS);
  let plainBuf;
  try {
    plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
  } catch {
    throw new Error("Vault unlock failed: wrong passphrase or corrupted/tampered ciphertext.");
  }
  return JSON.parse(new TextDecoder().decode(plainBuf));
}

export async function verifyVaultPassphrase(blob, passphrase) {
  try {
    await decryptVault(blob, passphrase);
    return true;
  } catch {
    return false;
  }
}
