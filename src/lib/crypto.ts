import type { AppBindings } from "../types";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(input));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function timingSafeEqualString(a: string, b: string): Promise<boolean> {
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(a)),
    crypto.subtle.digest("SHA-256", encoder.encode(b))
  ]);
  if (typeof (crypto.subtle as { timingSafeEqual?: unknown }).timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(hashA, hashB);
  }
  const viewA = new Uint8Array(hashA);
  const viewB = new Uint8Array(hashB);
  if (viewA.length !== viewB.length) return false;
  let diff = 0;
  for (let i = 0; i < viewA.length; i++) {
    diff |= viewA[i] ^ viewB[i];
  }
  return diff === 0;
}

export function randomHex(bytes: number): string {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return Array.from(arr)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export interface EncryptionKeyRing {
  activeKid: string;
  keys: Record<string, string>;
  dedicatedKeyConfigured: boolean;
}

const KID_RE = /^[a-zA-Z0-9_-]{2,32}$/;

/**
 * Resolves the enterprise encryption key ring with strict separation from JWT signing keys
 * when `ENCRYPTION_KEY_RING_JSON` or `ENCRYPTION_MASTER_KEY` is configured.
 * Falls back to `JWT_SECRET` only during transition so existing deployments continue working.
 */
export function resolveEncryptionKeyRing(
  env: Pick<AppBindings, "ENCRYPTION_KEY_RING_JSON" | "ENCRYPTION_MASTER_KEY" | "JWT_SECRET">
): EncryptionKeyRing {
  if (env.ENCRYPTION_KEY_RING_JSON) {
    const parsed = JSON.parse(env.ENCRYPTION_KEY_RING_JSON) as {
      activeKid?: string;
      keys?: Record<string, string>;
    };
    if (
      !parsed ||
      typeof parsed.activeKid !== "string" ||
      !KID_RE.test(parsed.activeKid) ||
      !parsed.keys ||
      typeof parsed.keys[parsed.activeKid] !== "string" ||
      parsed.keys[parsed.activeKid].length < 32
    ) {
      throw new Error(
        "Malformed ENCRYPTION_KEY_RING_JSON: requires valid activeKid and >=32-char keys."
      );
    }
    const keys: Record<string, string> = { ...parsed.keys };
    if (env.JWT_SECRET && env.JWT_SECRET.length >= 32 && !keys["jwt-fallback"]) {
      keys["jwt-fallback"] = env.JWT_SECRET;
    }
    return { activeKid: parsed.activeKid, keys, dedicatedKeyConfigured: true };
  }

  if (env.ENCRYPTION_MASTER_KEY && env.ENCRYPTION_MASTER_KEY.length >= 32) {
    const keys: Record<string, string> = { "kms-v1": env.ENCRYPTION_MASTER_KEY };
    if (env.JWT_SECRET && env.JWT_SECRET.length >= 32) {
      keys["jwt-fallback"] = env.JWT_SECRET;
    }
    return { activeKid: "kms-v1", keys, dedicatedKeyConfigured: true };
  }

  if (!env.JWT_SECRET || env.JWT_SECRET.length < 32) {
    throw new Error(
      "At least one >=32-char encryption key (ENCRYPTION_MASTER_KEY, ENCRYPTION_KEY_RING_JSON, or JWT_SECRET) is required."
    );
  }
  return {
    activeKid: "jwt-fallback",
    keys: { "jwt-fallback": env.JWT_SECRET },
    dedicatedKeyConfigured: false
  };
}

async function deriveLegacyAesGcmKeyV1(masterSecret: string): Promise<CryptoKey> {
  if (!masterSecret || masterSecret.length < 32) {
    throw new Error(
      "Master secret of at least 32 chars (256-bit post-quantum floor) is required for AES-256-GCM encryption."
    );
  }
  const rawKey = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(`port4:aes-gcm:v1:${masterSecret}`)
  );
  return crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt"
  ]);
}

async function deriveHkdfAes256GcmKey(
  masterSecret: string,
  salt: Uint8Array,
  info = "port4:aes-256-gcm:v2"
): Promise<CryptoKey> {
  if (!masterSecret || masterSecret.length < 32) {
    throw new Error(
      "Master secret of at least 32 chars (256-bit post-quantum floor) is required for AES-256-GCM encryption."
    );
  }
  const ikm = await crypto.subtle.importKey(
    "raw",
    encoder.encode(masterSecret),
    { name: "HKDF" },
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: encoder.encode(info)
    },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export function isEncryptedSecretAtRest(value: string): boolean {
  return (
    value.startsWith("enc:v3:") || value.startsWith("enc:v2:") || value.startsWith("enc:v1:")
  );
}

export function getEncryptedSecretMetadata(stored: string): {
  version: "v3" | "v2" | "v1" | "plaintext";
  kid: string | null;
} {
  if (stored.startsWith("enc:v3:")) {
    const parts = stored.split(":");
    return { version: "v3", kid: parts.length === 6 ? parts[2] : null };
  }
  if (stored.startsWith("enc:v2:")) {
    return { version: "v2", kid: null };
  }
  if (stored.startsWith("enc:v1:")) {
    return { version: "v1", kid: null };
  }
  return { version: "plaintext", kid: null };
}

/**
 * Enterprise KMS-grade encryption with explicit key identifier (`kid`) and HKDF domain separation.
 * Stored format: `enc:v3:<kid>:<16-byte-salt-hex>:<12-byte-iv-hex>:<ciphertext+tag-hex>`
 */
export async function encryptSecretWithKeyRing(
  plaintext: string,
  keyRing: EncryptionKeyRing,
  context = "upstream-secret"
): Promise<string> {
  const kid = keyRing.activeKid;
  const masterSecret = keyRing.keys[kid];
  if (!KID_RE.test(kid) || !masterSecret || masterSecret.length < 32) {
    throw new Error(`Invalid active encryption key '${kid}'.`);
  }
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);
  const info = `port4:kms:aes-256-gcm:v3:${kid}:${context}`;
  const key = await deriveHkdfAes256GcmKey(masterSecret, salt, info);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoder.encode(plaintext)
  );
  return `enc:v3:${kid}:${bytesToHex(salt)}:${bytesToHex(iv)}:${bytesToHex(new Uint8Array(ciphertext))}`;
}

/**
 * Decrypts `enc:v3:<kid>:...`, `enc:v2:...`, or legacy `enc:v1:...` secrets using the key ring.
 * When `options.rejectPlaintext` is true, unencrypted plaintext values are rejected.
 */
export async function decryptSecretWithKeyRing(
  stored: string,
  keyRing: EncryptionKeyRing,
  options: { rejectPlaintext?: boolean; context?: string } = {}
): Promise<string> {
  const context = options.context ?? "upstream-secret";

  if (stored.startsWith("enc:v3:")) {
    const parts = stored.split(":");
    if (parts.length !== 6) {
      throw new Error("Malformed enc:v3 encrypted secret format.");
    }
    const kid = parts[2];
    const masterSecret = keyRing.keys[kid];
    if (!masterSecret) {
      throw new Error(`Encryption key '${kid}' not found in active key ring (revoked or missing).`);
    }
    const salt = hexToBytes(parts[3]);
    const iv = hexToBytes(parts[4]);
    const cipherBytes = hexToBytes(parts[5]);
    const info = `port4:kms:aes-256-gcm:v3:${kid}:${context}`;
    const key = await deriveHkdfAes256GcmKey(masterSecret, salt, info);
    const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, cipherBytes);
    return decoder.decode(decrypted);
  }

  if (stored.startsWith("enc:v2:") || stored.startsWith("enc:v1:")) {
    // Try jwt-fallback first (legacy records encrypted with JWT_SECRET), then active key, then all keys
    const candidates = [
      keyRing.keys["jwt-fallback"],
      keyRing.keys[keyRing.activeKid],
      ...Object.values(keyRing.keys)
    ].filter((v, idx, arr): v is string => Boolean(v) && arr.indexOf(v) === idx);

    let lastErr: unknown;
    for (const candidate of candidates) {
      try {
        return await decryptSecretAtRest(stored, candidate, {
          rejectPlaintext: options.rejectPlaintext
        });
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr instanceof Error ? lastErr : new Error("Failed to decrypt secret with key ring.");
  }

  if (options.rejectPlaintext) {
    throw new Error("Plaintext secrets are rejected by security policy (REJECT_PLAINTEXT_SECRETS=true).");
  }
  return stored;
}

/**
 * Re-encrypts an existing secret (plaintext, v1, v2, or older v3 kid) under `keyRing.activeKid`.
 */
export async function rotateEncryptedSecret(
  stored: string,
  keyRing: EncryptionKeyRing,
  options: { rejectPlaintext?: boolean; context?: string } = {}
): Promise<{
  ciphertext: string;
  rotated: boolean;
  previousVersion: "v3" | "v2" | "v1" | "plaintext";
  previousKid: string | null;
  activeKid: string;
}> {
  const meta = getEncryptedSecretMetadata(stored);
  if (meta.version === "v3" && meta.kid === keyRing.activeKid) {
    return {
      ciphertext: stored,
      rotated: false,
      previousVersion: "v3",
      previousKid: meta.kid,
      activeKid: keyRing.activeKid
    };
  }
  const plaintext = await decryptSecretWithKeyRing(stored, keyRing, options);
  const ciphertext = await encryptSecretWithKeyRing(plaintext, keyRing, options.context);
  return {
    ciphertext,
    rotated: true,
    previousVersion: meta.version,
    previousKid: meta.kid,
    activeKid: keyRing.activeKid
  };
}

/**
 * Encrypts sensitive third-party upstream credentials at rest using HKDF-SHA256 + AES-256-GCM.
 * Stored format: `enc:v2:<16-byte-salt-hex>:<12-byte-iv-hex>:<ciphertext+tag-hex>`
 */
export async function encryptSecretAtRest(
  plaintext: string,
  masterSecret: string
): Promise<string> {
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);
  const key = await deriveHkdfAes256GcmKey(masterSecret, salt);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoder.encode(plaintext)
  );
  return `enc:v2:${bytesToHex(salt)}:${bytesToHex(iv)}:${bytesToHex(new Uint8Array(ciphertext))}`;
}

/**
 * Decrypts an `enc:v2:<saltHex>:<ivHex>:<cipherHex>` (HKDF-SHA256 + AES-256-GCM) or
 * legacy `enc:v1:<ivHex>:<cipherHex>` secret at rest.
 * Rejects unencrypted plaintext when `options.rejectPlaintext` is true.
 */
export async function decryptSecretAtRest(
  stored: string,
  masterSecret: string,
  options: { rejectPlaintext?: boolean } = {}
): Promise<string> {
  if (stored.startsWith("enc:v3:")) {
    const parts = stored.split(":");
    if (parts.length !== 6) {
      throw new Error("Malformed enc:v3 encrypted secret format.");
    }
    const kid = parts[2];
    const salt = hexToBytes(parts[3]);
    const iv = hexToBytes(parts[4]);
    const cipherBytes = hexToBytes(parts[5]);
    const info = `port4:kms:aes-256-gcm:v3:${kid}:upstream-secret`;
    const key = await deriveHkdfAes256GcmKey(masterSecret, salt, info);
    const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, cipherBytes);
    return decoder.decode(decrypted);
  }
  if (stored.startsWith("enc:v2:")) {
    const parts = stored.split(":");
    if (parts.length !== 5) {
      throw new Error("Malformed encrypted secret format.");
    }
    const salt = hexToBytes(parts[2]);
    const iv = hexToBytes(parts[3]);
    const cipherBytes = hexToBytes(parts[4]);
    const key = await deriveHkdfAes256GcmKey(masterSecret, salt);
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      key,
      cipherBytes
    );
    return decoder.decode(decrypted);
  }
  if (!stored.startsWith("enc:v1:")) {
    if (options.rejectPlaintext) {
      throw new Error("Plaintext secrets are rejected by security policy.");
    }
    return stored;
  }
  const parts = stored.split(":");
  if (parts.length !== 4) {
    throw new Error("Malformed encrypted secret format.");
  }
  const iv = hexToBytes(parts[2]);
  const cipherBytes = hexToBytes(parts[3]);
  const key = await deriveLegacyAesGcmKeyV1(masterSecret);
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    cipherBytes
  );
  return decoder.decode(decrypted);
}

const FORBIDDEN_EXACT_HEADERS = new Set([
  "host",
  "content-length",
  "content-type",
  "transfer-encoding",
  "connection",
  "upgrade",
  "origin",
  "referer",
  "cookie",
  "set-cookie",
  "idempotency-key"
]);

/**
 * Validates a custom upstream authentication header name and blocks reserved
 * protocol/security headers from being overridden.
 */
export function isValidCustomAuthHeaderName(name: string): boolean {
  const trimmed = name.trim();
  if (!/^[A-Za-z0-9-]{2,64}$/.test(trimmed)) return false;
  const lower = trimmed.toLowerCase();
  if (FORBIDDEN_EXACT_HEADERS.has(lower)) return false;
  if (
    lower.startsWith("x-port4-") ||
    lower.startsWith("cf-") ||
    lower.startsWith("payment-") ||
    lower.startsWith("mcp-")
  ) {
    return false;
  }
  return true;
}

export function encodeBase64Json(value: unknown): string {
  const json = JSON.stringify(value);
  const bytes = encoder.encode(json);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function decodeBase64Json<T>(base64: string): T {
  const binary = atob(base64.trim());
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return JSON.parse(decoder.decode(bytes)) as T;
}

export function usdToAtomicUsdc(
  priceUsd: string,
  options?: { allowZero?: boolean }
): string {
  const cleaned = priceUsd.replace(/^\$/, "").trim();
  if (!/^\d+(?:\.\d{1,6})?$/.test(cleaned)) {
    throw new Error("Price must be a non-negative USD decimal with no more than 6 fractional digits.");
  }
  const [whole, fraction = ""] = cleaned.split(".");
  const atomic = BigInt(whole) * 1_000_000n + BigInt(fraction.padEnd(6, "0"));
  const minAtomic = options?.allowZero ? 0n : 1n;
  if (atomic < minAtomic || atomic > 1_000_000_000_000n) {
    throw new Error(
      options?.allowZero
        ? "Price must be between 0 and 1,000,000 USD."
        : "Price must be between 0.000001 and 1,000,000 USD."
    );
  }
  return atomic.toString();
}

/**
 * Exact integer-minor-unit (BigInt) formatter for 6-decimal USDC atomic units.
 * Avoids IEEE-754 floating-point precision loss for financial balances.
 */
export function formatAtomicUsdc(atomic: string | bigint | number, decimals = 6): string {
  const raw = typeof atomic === "bigint" ? atomic : BigInt(String(atomic || "0"));
  const neg = raw < 0n;
  const abs = neg ? -raw : raw;
  const whole = abs / 1_000_000n;
  const frac = (abs % 1_000_000n).toString().padStart(6, "0").slice(0, Math.min(6, Math.max(0, decimals)));
  return `${neg ? "-" : ""}${whole.toString()}${decimals > 0 ? `.${frac}` : ""}`;
}
