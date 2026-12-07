/**
 * Port4 Tamper-Evident Cryptographic Audit & Evidence Chain
 *
 * Every sensitive governance, financial, or cryptographic lifecycle event is:
 * 1. Linked to the previous event via SHA-256 hash chaining (`prevHash -> eventHash`)
 * 2. Cryptographically signed (ML-DSA-65 / Hybrid Ed25519+ML-DSA-65 / HMAC-SHA256)
 * 3. Independently verifiable via `verifyAuditChain()` to detect any mutation,
 *    deletion, or reordering in the audit trail.
 */

import { hmacSha256Hex, sha256Hex, timingSafeEqualString } from "./crypto";
import {
  type HybridPublicKeyBundle,
  type HybridSignatureEnvelope,
  type HybridSigningKeyPair,
  type MlDsaAlgorithm,
  type NoblePqKeyHandle,
  signHybrid,
  signMlDsa,
  verifyHybrid,
  verifyMlDsa
} from "./post-quantum";

export const GENESIS_AUDIT_HASH = "0".repeat(64);

export type AuditSignatureAlg = "HMAC-SHA256" | "ML-DSA-65" | "ML-DSA-87" | "hybrid-ed25519-ml-dsa-65";

export interface AuditChainEntry {
  id: string;
  seq: number;
  eventType: string;
  actor: string;
  tenantId: string | null;
  payloadJson: string;
  prevHash: string;
  eventHash: string;
  signature: string;
  signatureAlg: AuditSignatureAlg;
  keyId: string;
  occurredAt: string;
}

export type AuditSigner =
  | { alg: "HMAC-SHA256"; keyId: string; secret: string }
  | { alg: "ML-DSA-65" | "ML-DSA-87"; keyId: string; privateKey: CryptoKey | NoblePqKeyHandle }
  | { alg: "hybrid-ed25519-ml-dsa-65"; keyId: string; keyPair: HybridSigningKeyPair };

export type AuditVerifier =
  | { alg: "HMAC-SHA256"; secret: string }
  | { alg: "ML-DSA-65" | "ML-DSA-87"; publicKey: CryptoKey | JsonWebKey }
  | { alg: "hybrid-ed25519-ml-dsa-65"; publicBundle: HybridPublicKeyBundle };

export async function computeAuditEventHash(fields: {
  seq: number;
  eventType: string;
  actor: string;
  tenantId: string | null;
  payloadJson: string;
  prevHash: string;
  occurredAt: string;
}): Promise<string> {
  const canonical = [
    String(fields.seq),
    fields.eventType,
    fields.actor,
    fields.tenantId ?? "",
    fields.occurredAt,
    fields.prevHash,
    fields.payloadJson
  ].join("|");
  return sha256Hex(`port4:audit-chain:v1:${canonical}`);
}

export async function createSignedAuditEntry(params: {
  seq: number;
  eventType: string;
  actor: string;
  tenantId?: string | null;
  payload: Record<string, unknown>;
  prevHash?: string;
  occurredAt?: string;
  signer: AuditSigner;
}): Promise<AuditChainEntry> {
  const id = `aud_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
  const occurredAt = params.occurredAt ?? new Date().toISOString();
  const prevHash = params.prevHash ?? GENESIS_AUDIT_HASH;
  const tenantId = params.tenantId ?? null;
  const payloadJson = JSON.stringify(params.payload);

  const eventHash = await computeAuditEventHash({
    seq: params.seq,
    eventType: params.eventType,
    actor: params.actor,
    tenantId,
    payloadJson,
    prevHash,
    occurredAt
  });

  let signature: string;
  if (params.signer.alg === "HMAC-SHA256") {
    signature = await hmacSha256Hex(params.signer.secret, eventHash);
  } else if (params.signer.alg === "hybrid-ed25519-ml-dsa-65") {
    const env = await signHybrid(params.signer.keyPair, eventHash, "port4-audit-chain");
    signature = JSON.stringify(env);
  } else {
    signature = await signMlDsa(params.signer.alg, params.signer.privateKey, eventHash);
  }

  return {
    id,
    seq: params.seq,
    eventType: params.eventType,
    actor: params.actor,
    tenantId,
    payloadJson,
    prevHash,
    eventHash,
    signature,
    signatureAlg: params.signer.alg,
    keyId: params.signer.keyId,
    occurredAt
  };
}

export async function verifyAuditChain(
  entries: AuditChainEntry[],
  verifier?: AuditVerifier
): Promise<{
  valid: boolean;
  checkedCount: number;
  brokenAtSeq?: number;
  reason?: string;
}> {
  let expectedPrevHash = GENESIS_AUDIT_HASH;

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (entry.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        checkedCount: i,
        brokenAtSeq: entry.seq,
        reason: `prev_hash_mismatch_at_seq_${entry.seq}`
      };
    }

    const recomputedHash = await computeAuditEventHash({
      seq: entry.seq,
      eventType: entry.eventType,
      actor: entry.actor,
      tenantId: entry.tenantId,
      payloadJson: entry.payloadJson,
      prevHash: entry.prevHash,
      occurredAt: entry.occurredAt
    });

    if (recomputedHash !== entry.eventHash) {
      return {
        valid: false,
        checkedCount: i,
        brokenAtSeq: entry.seq,
        reason: `event_hash_tampered_at_seq_${entry.seq}`
      };
    }

    if (verifier) {
      let sigOk = false;
      if (verifier.alg === "HMAC-SHA256" && entry.signatureAlg === "HMAC-SHA256") {
        const expectedSig = await hmacSha256Hex(verifier.secret, entry.eventHash);
        sigOk = await timingSafeEqualString(expectedSig, entry.signature);
      } else if (
        verifier.alg === "hybrid-ed25519-ml-dsa-65" &&
        entry.signatureAlg === "hybrid-ed25519-ml-dsa-65"
      ) {
        try {
          const env = JSON.parse(entry.signature) as HybridSignatureEnvelope;
          const res = await verifyHybrid(verifier.publicBundle, entry.eventHash, env);
          sigOk = res.ok;
        } catch {
          sigOk = false;
        }
      } else if (
        (verifier.alg === "ML-DSA-65" || verifier.alg === "ML-DSA-87") &&
        entry.signatureAlg === verifier.alg
      ) {
        sigOk = await verifyMlDsa(
          verifier.alg as MlDsaAlgorithm,
          verifier.publicKey,
          entry.eventHash,
          entry.signature
        );
      }

      if (!sigOk) {
        return {
          valid: false,
          checkedCount: i,
          brokenAtSeq: entry.seq,
          reason: `signature_invalid_at_seq_${entry.seq}`
        };
      }
    }

    expectedPrevHash = entry.eventHash;
  }

  return {
    valid: true,
    checkedCount: entries.length
  };
}
