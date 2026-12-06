/**
 * Port4 Post-Quantum & Hybrid Cryptographic Architecture (NIST FIPS 203 & FIPS 204)
 *
 * Implements real, verifiable Web Crypto post-quantum primitives:
 * - NIST FIPS 204: ML-DSA-44, ML-DSA-65, ML-DSA-87 digital signatures
 * - NIST FIPS 203: ML-KEM-768, ML-KEM-1024 key encapsulation mechanism (KEM)
 * - Hybrid Classical + Post-Quantum Signing (Ed25519 + ML-DSA-65 / ML-DSA-87)
 * - Hybrid Classical + Post-Quantum Key Exchange (X25519 + ML-KEM-768 / ML-KEM-1024) + HKDF-SHA256 + AES-256-GCM
 * - Cryptographic Agility Suite Registry with explicit policy negotiation
 * - Honest Blockchain Settlement Abstraction distinguishing gateway PQ trust from L1/L2 settlement signatures
 */

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export type MlDsaAlgorithm = "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";
export type MlKemAlgorithm = "ML-KEM-768" | "ML-KEM-1024";
export type CryptoSuiteId =
  | "pq-hybrid-v1"
  | "pq-strict-v1"
  | "pq-balanced-v1"
  | "classical-compat-v1";

export interface CryptoSuiteSpec {
  id: CryptoSuiteId;
  name: string;
  signingScheme: "hybrid-ed25519-ml-dsa-65" | "ml-dsa-87" | "ml-dsa-65" | "ed25519";
  kemScheme: "hybrid-x25519-ml-kem-768" | "ml-kem-1024" | "ml-kem-768" | "x25519";
  symmetricCipher: "AES-256-GCM";
  kdf: "HKDF-SHA256";
  nistLevel: 0 | 3 | 5;
  postQuantum: boolean;
  hybrid: boolean;
  allowedUnderPqOnly: boolean;
  status: "recommended" | "supported" | "legacy_transition";
}

export const CRYPTO_SUITES: Record<CryptoSuiteId, CryptoSuiteSpec> = {
  "pq-hybrid-v1": {
    id: "pq-hybrid-v1",
    name: "Hybrid Classical + Post-Quantum (Ed25519+ML-DSA-65 / X25519+ML-KEM-768)",
    signingScheme: "hybrid-ed25519-ml-dsa-65",
    kemScheme: "hybrid-x25519-ml-kem-768",
    symmetricCipher: "AES-256-GCM",
    kdf: "HKDF-SHA256",
    nistLevel: 3,
    postQuantum: true,
    hybrid: true,
    allowedUnderPqOnly: true,
    status: "recommended"
  },
  "pq-strict-v1": {
    id: "pq-strict-v1",
    name: "CNSA 2.0 Level-5 Post-Quantum (ML-DSA-87 / ML-KEM-1024)",
    signingScheme: "ml-dsa-87",
    kemScheme: "ml-kem-1024",
    symmetricCipher: "AES-256-GCM",
    kdf: "HKDF-SHA256",
    nistLevel: 5,
    postQuantum: true,
    hybrid: false,
    allowedUnderPqOnly: true,
    status: "supported"
  },
  "pq-balanced-v1": {
    id: "pq-balanced-v1",
    name: "NIST Level-3 Post-Quantum (ML-DSA-65 / ML-KEM-768)",
    signingScheme: "ml-dsa-65",
    kemScheme: "ml-kem-768",
    symmetricCipher: "AES-256-GCM",
    kdf: "HKDF-SHA256",
    nistLevel: 3,
    postQuantum: true,
    hybrid: false,
    allowedUnderPqOnly: true,
    status: "supported"
  },
  "classical-compat-v1": {
    id: "classical-compat-v1",
    name: "Classical Interoperability (Ed25519 / X25519 — not quantum-resistant)",
    signingScheme: "ed25519",
    kemScheme: "x25519",
    symmetricCipher: "AES-256-GCM",
    kdf: "HKDF-SHA256",
    nistLevel: 0,
    postQuantum: false,
    hybrid: false,
    allowedUnderPqOnly: false,
    status: "legacy_transition"
  }
};

/**
 * Honest settlement-layer cryptographic disclosure.
 * Adding ML-DSA/ML-KEM to Port4's identity, transport, and audit layers does NOT
 * alter Ethereum (secp256k1) or Solana (Ed25519) L1 transaction signatures.
 */
export interface SettlementCryptoProfile {
  family: "evm" | "solana" | "pq_native_future";
  l1SignatureScheme: string;
  l1QuantumResistant: boolean;
  port4TrustLayerQuantumResistant: boolean;
  notes: string;
}

export const SETTLEMENT_CRYPTO_PROFILES: Record<string, SettlementCryptoProfile> = {
  evm: {
    family: "evm",
    l1SignatureScheme: "ECDSA secp256k1 (EIP-712 / EIP-3009)",
    l1QuantumResistant: false,
    port4TrustLayerQuantumResistant: true,
    notes:
      "Port4 wraps EVM settlement with ML-DSA identity, hybrid audit evidence, and PQ-ready API auth; L1 settlement remains secp256k1 until EVM PQ account abstraction (e.g. EIP-7560/ML-DSA precompiles) is deployed."
  },
  solana: {
    family: "solana",
    l1SignatureScheme: "Ed25519",
    l1QuantumResistant: false,
    port4TrustLayerQuantumResistant: true,
    notes:
      "Port4 wraps Solana settlement with ML-DSA identity and tamper-evident PQ audit trails; L1 Solana transactions remain Ed25519."
  },
  pq_native_future: {
    family: "pq_native_future",
    l1SignatureScheme: "ML-DSA-65 / SLH-DSA (Reserved Abstraction)",
    l1QuantumResistant: true,
    port4TrustLayerQuantumResistant: true,
    notes:
      "Settlement abstraction slot reserved for native post-quantum L1/L2 payment rails."
  }
};

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(input: string): Uint8Array {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (padded.length % 4)) % 4;
  const binary = atob(padded + "=".repeat(padLen));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

export function negotiateCryptoSuite(
  clientSuites: string[],
  options: { postQuantumOnly?: boolean } = {}
): CryptoSuiteSpec | null {
  const pqOnly = options.postQuantumOnly === true;
  const preferenceOrder: CryptoSuiteId[] = [
    "pq-strict-v1",
    "pq-hybrid-v1",
    "pq-balanced-v1",
    "classical-compat-v1"
  ];
  const offered = new Set(clientSuites);
  for (const id of preferenceOrder) {
    if (!offered.has(id)) continue;
    const spec = CRYPTO_SUITES[id];
    if (pqOnly && !spec.allowedUnderPqOnly) continue;
    return spec;
  }
  return null;
}

// ---------------------------------------------------------------------------
// 1. Pure Post-Quantum Digital Signatures (NIST FIPS 204 — ML-DSA-44/65/87)
// ---------------------------------------------------------------------------

export interface MlDsaKeyPairExport {
  algorithm: MlDsaAlgorithm;
  publicKeyJwk: JsonWebKey & { kty: string; alg?: string; pub?: string };
  privateKeyJwk: JsonWebKey;
  thumbprint: string;
}

export async function generateMlDsaKeyPair(
  algorithm: MlDsaAlgorithm = "ML-DSA-65"
): Promise<{
  keyPair: CryptoKeyPair;
  exported: MlDsaKeyPairExport;
}> {
  const keyPair = (await crypto.subtle.generateKey(
    { name: algorithm } as Parameters<SubtleCrypto["generateKey"]>[0],
    true,
    ["sign", "verify"]
  )) as CryptoKeyPair;

  const [publicKeyJwk, privateKeyJwk] = (await Promise.all([
    crypto.subtle.exportKey("jwk", keyPair.publicKey),
    crypto.subtle.exportKey("jwk", keyPair.privateKey)
  ])) as [JsonWebKey & { kty: string; alg?: string; pub?: string }, JsonWebKey];

  const canonical = JSON.stringify({
    alg: algorithm,
    kty: publicKeyJwk.kty,
    pub: publicKeyJwk.pub ?? ""
  });
  const thumbDigest = await crypto.subtle.digest("SHA-256", encoder.encode(canonical));
  const thumbprint = bytesToBase64Url(new Uint8Array(thumbDigest));

  return {
    keyPair,
    exported: {
      algorithm,
      publicKeyJwk,
      privateKeyJwk,
      thumbprint
    }
  };
}

export async function signMlDsa(
  algorithm: MlDsaAlgorithm,
  privateKey: CryptoKey,
  message: Uint8Array | string
): Promise<string> {
  const data = typeof message === "string" ? encoder.encode(message) : message;
  const sig = await crypto.subtle.sign(
    { name: algorithm } as Parameters<SubtleCrypto["sign"]>[0],
    privateKey,
    toArrayBuffer(data)
  );
  return bytesToBase64Url(new Uint8Array(sig));
}

export async function verifyMlDsa(
  algorithm: MlDsaAlgorithm,
  publicKey: CryptoKey | JsonWebKey,
  message: Uint8Array | string,
  signatureBase64Url: string
): Promise<boolean> {
  try {
    const key =
      publicKey instanceof CryptoKey
        ? publicKey
        : await crypto.subtle.importKey(
            "jwk",
            publicKey,
            { name: algorithm } as Parameters<SubtleCrypto["importKey"]>[2],
            false,
            ["verify"]
          );
    const data = typeof message === "string" ? encoder.encode(message) : message;
    const sig = base64UrlToBytes(signatureBase64Url);
    return await crypto.subtle.verify(
      { name: algorithm } as Parameters<SubtleCrypto["verify"]>[0],
      key,
      toArrayBuffer(sig),
      toArrayBuffer(data)
    );
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// 2. Hybrid Classical + Post-Quantum Signing (Ed25519 + ML-DSA-65/87)
// ---------------------------------------------------------------------------

export interface HybridSigningKeyPair {
  suite: "pq-hybrid-v1";
  mlDsaAlg: MlDsaAlgorithm;
  classical: CryptoKeyPair;
  pq: CryptoKeyPair;
  publicBundle: HybridPublicKeyBundle;
}

export interface HybridPublicKeyBundle {
  suite: "pq-hybrid-v1";
  mlDsaAlg: MlDsaAlgorithm;
  classicalPublicJwk: JsonWebKey;
  pqPublicJwk: JsonWebKey;
  thumbprint: string;
}

export interface HybridSignatureEnvelope {
  version: "hybrid-sig-v1";
  suite: "pq-hybrid-v1";
  domain: string;
  classicalAlg: "Ed25519";
  pqAlg: MlDsaAlgorithm;
  classicalSig: string;
  pqSig: string;
  keyThumbprint: string;
}

export async function generateHybridSigningKeyPair(
  mlDsaAlg: MlDsaAlgorithm = "ML-DSA-65"
): Promise<HybridSigningKeyPair> {
  const [classical, pqResult] = await Promise.all([
    crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]) as Promise<CryptoKeyPair>,
    generateMlDsaKeyPair(mlDsaAlg)
  ]);

  const classicalPublicJwk = (await crypto.subtle.exportKey(
    "jwk",
    classical.publicKey
  )) as JsonWebKey;
  const pqPublicJwk = pqResult.exported.publicKeyJwk;

  const combinedCanonical = JSON.stringify({
    classical: { crv: "Ed25519", kty: "OKP", x: classicalPublicJwk.x ?? "" },
    pq: { alg: mlDsaAlg, kty: pqPublicJwk.kty, pub: pqPublicJwk.pub ?? "" }
  });
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(combinedCanonical));
  const thumbprint = bytesToBase64Url(new Uint8Array(digest));

  return {
    suite: "pq-hybrid-v1",
    mlDsaAlg,
    classical,
    pq: pqResult.keyPair,
    publicBundle: {
      suite: "pq-hybrid-v1",
      mlDsaAlg,
      classicalPublicJwk,
      pqPublicJwk,
      thumbprint
    }
  };
}

async function buildHybridTranscript(
  domain: string,
  mlDsaAlg: MlDsaAlgorithm,
  message: Uint8Array | string
): Promise<Uint8Array> {
  const bytes = typeof message === "string" ? encoder.encode(message) : message;
  const payloadHash = await crypto.subtle.digest("SHA-256", toArrayBuffer(bytes));
  const hashB64 = bytesToBase64Url(new Uint8Array(payloadHash));
  return encoder.encode(`port4:hybrid-sig:v1:Ed25519+${mlDsaAlg}:${domain}:${hashB64}`);
}

export async function signHybrid(
  keyPair: HybridSigningKeyPair,
  message: Uint8Array | string,
  domain = "port4-agent-auth"
): Promise<HybridSignatureEnvelope> {
  const transcript = await buildHybridTranscript(domain, keyPair.mlDsaAlg, message);
  const [classicalRaw, pqSig] = await Promise.all([
    crypto.subtle.sign({ name: "Ed25519" }, keyPair.classical.privateKey, toArrayBuffer(transcript)),
    signMlDsa(keyPair.mlDsaAlg, keyPair.pq.privateKey, transcript)
  ]);

  return {
    version: "hybrid-sig-v1",
    suite: "pq-hybrid-v1",
    domain,
    classicalAlg: "Ed25519",
    pqAlg: keyPair.mlDsaAlg,
    classicalSig: bytesToBase64Url(new Uint8Array(classicalRaw)),
    pqSig,
    keyThumbprint: keyPair.publicBundle.thumbprint
  };
}

/**
 * Verifies BOTH Ed25519 AND ML-DSA signatures independently.
 * Returns `true` ONLY if BOTH classical and post-quantum verifications succeed.
 */
export async function verifyHybrid(
  publicBundle: HybridPublicKeyBundle,
  message: Uint8Array | string,
  envelope: HybridSignatureEnvelope,
  expectedDomain?: string
): Promise<{ ok: boolean; classicalValid: boolean; pqValid: boolean; reason?: string }> {
  try {
    if (envelope.version !== "hybrid-sig-v1" || envelope.pqAlg !== publicBundle.mlDsaAlg) {
      return { ok: false, classicalValid: false, pqValid: false, reason: "envelope_or_alg_mismatch" };
    }
    if (envelope.keyThumbprint !== publicBundle.thumbprint) {
      return { ok: false, classicalValid: false, pqValid: false, reason: "key_thumbprint_mismatch" };
    }
    if (expectedDomain && envelope.domain !== expectedDomain) {
      return { ok: false, classicalValid: false, pqValid: false, reason: "domain_mismatch" };
    }
    const transcript = await buildHybridTranscript(envelope.domain, publicBundle.mlDsaAlg, message);
    const classicalPubKey = await crypto.subtle.importKey(
      "jwk",
      publicBundle.classicalPublicJwk,
      { name: "Ed25519" },
      false,
      ["verify"]
    );
    const [classicalValid, pqValid] = await Promise.all([
      crypto.subtle.verify(
        { name: "Ed25519" },
        classicalPubKey,
        toArrayBuffer(base64UrlToBytes(envelope.classicalSig)),
        toArrayBuffer(transcript)
      ),
      verifyMlDsa(publicBundle.mlDsaAlg, publicBundle.pqPublicJwk, transcript, envelope.pqSig)
    ]);
    return {
      ok: classicalValid && pqValid,
      classicalValid,
      pqValid
    };
  } catch {
    return { ok: false, classicalValid: false, pqValid: false };
  }
}

// ---------------------------------------------------------------------------
// 3. Hybrid Post-Quantum Key Establishment (X25519 + ML-KEM-768/1024 + AES-256-GCM)
// ---------------------------------------------------------------------------

interface SubtleCryptoWithKem extends SubtleCrypto {
  encapsulateBits(
    algorithm: { name: string },
    encapsulationKey: CryptoKey
  ): Promise<{ ciphertext: ArrayBuffer; sharedKey: ArrayBuffer }>;
  decapsulateBits(
    algorithm: { name: string },
    decapsulationKey: CryptoKey,
    ciphertext: BufferSource
  ): Promise<ArrayBuffer>;
}

export interface HybridKemKeyPair {
  kemAlg: MlKemAlgorithm;
  classical: CryptoKeyPair;
  pq: CryptoKeyPair;
  publicBundle: {
    kemAlg: MlKemAlgorithm;
    x25519PublicJwk: JsonWebKey;
    mlKemPublicJwk: JsonWebKey;
  };
}

export interface HybridSealedEnvelope {
  version: "hybrid-kem-v1";
  kemAlg: MlKemAlgorithm;
  ephemeralX25519PublicJwk: JsonWebKey;
  mlKemCiphertext: string;
  salt: string;
  iv: string;
  ciphertext: string;
}

export async function generateHybridKemKeyPair(
  kemAlg: MlKemAlgorithm = "ML-KEM-768"
): Promise<HybridKemKeyPair> {
  const [classical, pq] = (await Promise.all([
    crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]),
    crypto.subtle.generateKey(
      { name: kemAlg } as Parameters<SubtleCrypto["generateKey"]>[0],
      true,
      ["encapsulateBits", "decapsulateBits"] as unknown as Parameters<SubtleCrypto["generateKey"]>[2]
    )
  ])) as [CryptoKeyPair, CryptoKeyPair];

  const [x25519PublicJwk, mlKemPublicJwk] = (await Promise.all([
    crypto.subtle.exportKey("jwk", classical.publicKey),
    crypto.subtle.exportKey("jwk", pq.publicKey)
  ])) as [JsonWebKey, JsonWebKey];

  return {
    kemAlg,
    classical,
    pq,
    publicBundle: {
      kemAlg,
      x25519PublicJwk,
      mlKemPublicJwk
    }
  };
}

async function combineHybridSecretsToAesKey(
  x25519Bits: ArrayBuffer,
  mlKemBits: ArrayBuffer,
  salt: Uint8Array,
  kemAlg: MlKemAlgorithm
): Promise<CryptoKey> {
  const xBytes = new Uint8Array(x25519Bits);
  const pqBytes = new Uint8Array(mlKemBits);
  const combined = new Uint8Array(xBytes.length + pqBytes.length);
  combined.set(xBytes, 0);
  combined.set(pqBytes, xBytes.length);

  const ikm = await crypto.subtle.importKey("raw", combined, { name: "HKDF" }, false, [
    "deriveKey"
  ]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: encoder.encode(`port4:hybrid-kem:v1:X25519+${kemAlg}:AES-256-GCM`)
    },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

/**
 * Seals plaintext to a recipient's Hybrid X25519 + ML-KEM-768/1024 public bundle.
 * Combines ephemeral X25519 ECDH + ML-KEM shared secrets via HKDF-SHA256 into an AES-256-GCM key.
 */
export async function hybridSealMessage(
  recipientPublic: HybridKemKeyPair["publicBundle"],
  plaintext: string
): Promise<HybridSealedEnvelope> {
  const subtleKem = crypto.subtle as SubtleCryptoWithKem;
  const ephemeralX25519 = (await crypto.subtle.generateKey(
    { name: "X25519" },
    true,
    ["deriveBits"]
  )) as CryptoKeyPair;

  const [recipientX25519Pub, recipientMlKemPub, ephemeralX25519PublicJwk] = await Promise.all([
    crypto.subtle.importKey("jwk", recipientPublic.x25519PublicJwk, { name: "X25519" }, false, []),
    crypto.subtle.importKey(
      "jwk",
      recipientPublic.mlKemPublicJwk,
      { name: recipientPublic.kemAlg } as Parameters<SubtleCrypto["importKey"]>[2],
      false,
      ["encapsulateBits"] as unknown as Parameters<SubtleCrypto["importKey"]>[4]
    ),
    crypto.subtle.exportKey("jwk", ephemeralX25519.publicKey) as Promise<JsonWebKey>
  ]);

  const [x25519Bits, kemResult] = await Promise.all([
    crypto.subtle.deriveBits(
      { name: "X25519", public: recipientX25519Pub } as unknown as Parameters<
        SubtleCrypto["deriveBits"]
      >[0],
      ephemeralX25519.privateKey,
      256
    ),
    subtleKem.encapsulateBits({ name: recipientPublic.kemAlg }, recipientMlKemPub)
  ]);

  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);

  const mlKemCiphertextB64 = bytesToBase64Url(new Uint8Array(kemResult.ciphertext));
  const aad = encoder.encode(
    `port4:hybrid-kem-aad:v1:${recipientPublic.kemAlg}:${ephemeralX25519PublicJwk.x ?? ""}:${mlKemCiphertextB64}`
  );

  const aesKey = await combineHybridSecretsToAesKey(
    x25519Bits,
    kemResult.sharedKey,
    salt,
    recipientPublic.kemAlg
  );
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: toArrayBuffer(aad) },
    aesKey,
    encoder.encode(plaintext)
  );

  return {
    version: "hybrid-kem-v1",
    kemAlg: recipientPublic.kemAlg,
    ephemeralX25519PublicJwk,
    mlKemCiphertext: mlKemCiphertextB64,
    salt: bytesToBase64Url(salt),
    iv: bytesToBase64Url(iv),
    ciphertext: bytesToBase64Url(new Uint8Array(encrypted))
  };
}

/**
 * Opens a Hybrid X25519 + ML-KEM-768/1024 sealed envelope using the recipient's private key pair.
 */
export async function hybridOpenMessage(
  recipientKeyPair: HybridKemKeyPair,
  envelope: HybridSealedEnvelope
): Promise<string> {
  if (envelope.version !== "hybrid-kem-v1" || envelope.kemAlg !== recipientKeyPair.kemAlg) {
    throw new Error("Incompatible hybrid KEM envelope version or algorithm.");
  }
  const subtleKem = crypto.subtle as SubtleCryptoWithKem;
  const ephemeralX25519Pub = await crypto.subtle.importKey(
    "jwk",
    envelope.ephemeralX25519PublicJwk,
    { name: "X25519" },
    false,
    []
  );
  const mlKemCt = base64UrlToBytes(envelope.mlKemCiphertext);

  const [x25519Bits, mlKemBits] = await Promise.all([
    crypto.subtle.deriveBits(
      { name: "X25519", public: ephemeralX25519Pub } as unknown as Parameters<
        SubtleCrypto["deriveBits"]
      >[0],
      recipientKeyPair.classical.privateKey,
      256
    ),
    subtleKem.decapsulateBits(
      { name: recipientKeyPair.kemAlg },
      recipientKeyPair.pq.privateKey,
      toArrayBuffer(mlKemCt)
    )
  ]);

  const salt = base64UrlToBytes(envelope.salt);
  const iv = base64UrlToBytes(envelope.iv);
  const ciphertext = base64UrlToBytes(envelope.ciphertext);

  const aad = encoder.encode(
    `port4:hybrid-kem-aad:v1:${envelope.kemAlg}:${envelope.ephemeralX25519PublicJwk.x ?? ""}:${envelope.mlKemCiphertext}`
  );

  const aesKey = await combineHybridSecretsToAesKey(
    x25519Bits,
    mlKemBits,
    salt,
    recipientKeyPair.kemAlg
  );
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad) },
    aesKey,
    toArrayBuffer(ciphertext)
  );
  return decoder.decode(decrypted);
}
