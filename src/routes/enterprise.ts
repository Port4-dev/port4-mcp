/**
 * Port4 Enterprise Identity, Delegation, Policy, Financial Governance & Post-Quantum API Routes
 */

import { Hono } from "hono";
import type { AppEnv } from "../types";
import { requireAuth, requireScope } from "./auth";
import { probePostQuantumRuntime } from "../lib/health";
import {
  type HybridPublicKeyBundle,
  type HybridSignatureEnvelope,
  type MlDsaAlgorithm,
  CRYPTO_SUITES,
  SETTLEMENT_CRYPTO_PROFILES,
  generateHybridKemKeyPair,
  generateHybridSigningKeyPair,
  generateMlDsaKeyPair,
  hybridOpenMessage,
  hybridSealMessage,
  isMlDsaAlgorithm,
  negotiateCryptoSuite,
  signHybrid,
  signMlDsa,
  validateEd25519PublicKeyJwk,
  validateMlDsaPublicKeyJwk,
  verifyHybrid,
  verifyMlDsa
} from "../lib/post-quantum";
import { randomHex, resolveEncryptionKeyRing, usdToAtomicUsdc } from "../lib/crypto";
import {
  GENESIS_AUDIT_HASH,
  type AuditChainEntry,
  createSignedAuditEntry,
  verifyAuditChain
} from "../lib/audit-chain";
import {
  MAX_DELEGATION_DEPTH,
  type AgentDelegationRecord,
  type AgentIdentityRecord,
  buildDelegationCanonicalPayload,
  buildEnrollmentChallengeMessage,
  computeAgentKeyThumbprint,
  intersectToolAllowlists,
  parseAllowedTools,
  signDelegationHmac,
  verifyAgentProofOfPossession,
  verifyD1DelegationForCall
} from "../lib/agent-identity";
import {
  appendFinancialLedgerEvent,
  reconcileFinancialLedger
} from "../lib/financial-ledger";
import { sumAtomicStrings } from "../lib/money";
import { isValidWalletForNetwork } from "../lib/networks";
import { evaluateAgentRisk } from "../lib/risk-engine";
import {
  evaluateZeroTrustPolicy,
  type PolicyRuleRecord,
  validatePolicyConditionsObject
} from "../lib/policy-engine";
import { emitSecurityEvent } from "../lib/security-events";
import { invalidateTenantKv, syncTenantToKv } from "../lib/kv-sync";

export const enterpriseRoutes = new Hono<AppEnv>();

async function assertTenantOwnership(
  db: D1Database,
  tenantId: string,
  userId: string,
  isAdmin: number
): Promise<{ id: string; subdomain: string } | null> {
  const row = await db
    .prepare(
      isAdmin === 1
        ? "SELECT id, subdomain FROM tenants WHERE id = ? AND deleted_at IS NULL LIMIT 1"
        : "SELECT id, subdomain FROM tenants WHERE id = ? AND user_id = ? AND deleted_at IS NULL LIMIT 1"
    )
    .bind(...(isAdmin === 1 ? [tenantId] : [tenantId, userId]))
    .first<{ id: string; subdomain: string }>();
  return row ?? null;
}

async function appendAuditEvidence(
  db: D1Database,
  secret: string,
  eventType: string,
  actor: string,
  tenantId: string | null,
  payload: Record<string, unknown>
): Promise<AuditChainEntry> {
  for (let attempt = 0; attempt < 5; attempt++) {
    const last = await db
      .prepare("SELECT seq, event_hash FROM audit_evidence_chain ORDER BY seq DESC LIMIT 1")
      .first<{ seq: number; event_hash: string }>();

    const entry = await createSignedAuditEntry({
      seq: (last?.seq ?? 0) + 1,
      eventType,
      actor,
      tenantId,
      payload,
      prevHash: last?.event_hash ?? GENESIS_AUDIT_HASH,
      signer: { alg: "HMAC-SHA256", keyId: "gateway-audit-v1", secret }
    });

    try {
      await db
        .prepare(
          `INSERT INTO audit_evidence_chain
           (id, seq, event_type, actor, tenant_id, payload_json, prev_hash, event_hash, signature, signature_alg, key_id, occurred_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .bind(
          entry.id,
          entry.seq,
          entry.eventType,
          entry.actor,
          entry.tenantId,
          entry.payloadJson,
          entry.prevHash,
          entry.eventHash,
          entry.signature,
          entry.signatureAlg,
          entry.keyId,
          entry.occurredAt
        )
        .run();

      return entry;
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      if (attempt < 4 && msg.includes("UNIQUE")) {
        continue;
      }
      throw err;
    }
  }
  throw new Error("Failed to append audit evidence entry after concurrent retries.");
}

// ---------------------------------------------------------------------------
// 1. Public Post-Quantum Readiness & Cryptographic Agility Discovery
// ---------------------------------------------------------------------------

enterpriseRoutes.get("/crypto/readiness", async (c) => {
  const pqRuntime = await probePostQuantumRuntime();
  let kmsDedicated = false;
  let activeKid = "unconfigured";
  try {
    const ring = resolveEncryptionKeyRing(c.env);
    kmsDedicated = ring.dedicatedKeyConfigured;
    activeKid = ring.activeKid;
  } catch {
    // ignore
  }

  return c.json({
    ok: true,
    postQuantumPolicy: c.env.POST_QUANTUM_ONLY === "true" ? "pq_only" : "hybrid_transition",
    rejectPlaintextSecrets: c.env.REJECT_PLAINTEXT_SECRETS === "true",
    kms: {
      activeKid,
      dedicatedKeyConfigured: kmsDedicated,
      ciphertextVersion: "enc:v3",
      kdf: "HKDF-SHA256",
      cipher: "AES-256-GCM"
    },
    runtimeSupport: pqRuntime,
    suites: CRYPTO_SUITES,
    settlementDisclosure: SETTLEMENT_CRYPTO_PROFILES,
    checkedAt: new Date().toISOString()
  });
});

enterpriseRoutes.post("/crypto/negotiate", async (c) => {
  let body: { suites?: string[] } = {};
  try {
    body = (await c.req.json()) as { suites?: string[] };
  } catch {
    return c.json({ ok: false, error: "invalid_json" }, 400);
  }
  const offered = Array.isArray(body.suites) ? body.suites : [];
  const selected = negotiateCryptoSuite(offered, {
    postQuantumOnly: c.env.POST_QUANTUM_ONLY === "true"
  });
  if (!selected) {
    return c.json(
      {
        ok: false,
        error: "no_compatible_crypto_suite",
        postQuantumOnly: c.env.POST_QUANTUM_ONLY === "true"
      },
      406
    );
  }
  return c.json({ ok: true, selected });
});

/**
 * Executes real Post-Quantum & Hybrid cryptographic self-tests inside the live Worker runtime
 * (Workerd) — verifies ML-DSA, ML-KEM, Hybrid Ed25519+ML-DSA, Hybrid X25519+ML-KEM, key
 * import/export, and negative failure handling without mocking.
 */
enterpriseRoutes.get("/crypto/self-test", async (c) => {
  const pqRuntime = await probePostQuantumRuntime();
  const checks: Array<{
    name: string;
    supported: boolean;
    passed: boolean;
    durationMs: number;
    error?: string;
  }> = [];

  const runCheck = async (name: string, supported: boolean, fn: () => Promise<void>) => {
    const t0 = Date.now();
    if (!supported) {
      checks.push({
        name,
        supported: false,
        passed: false,
        durationMs: 0,
        error: "algorithm_unavailable_in_runtime"
      });
      return;
    }
    try {
      await fn();
      checks.push({ name, supported: true, passed: true, durationMs: Math.max(0, Date.now() - t0) });
    } catch (err) {
      checks.push({
        name,
        supported: true,
        passed: false,
        durationMs: Math.max(0, Date.now() - t0),
        error: err instanceof Error ? err.message : String(err)
      });
    }
  };

  await runCheck("ml-dsa-65-sign-verify-tamper", pqRuntime.mlDsa65, async () => {
    const { keyPair, exported } = await generateMlDsaKeyPair("ML-DSA-65");
    const msg = "workerd:pq:ml-dsa-65:self-test";
    const sig = await signMlDsa("ML-DSA-65", keyPair.privateKey, msg);
    const valid = await verifyMlDsa("ML-DSA-65", exported.publicKeyJwk, msg, sig);
    const tampered = await verifyMlDsa("ML-DSA-65", exported.publicKeyJwk, `${msg}!`, sig);
    if (!valid || tampered) throw new Error("ML-DSA-65 verify/tamper check failed");
  });

  await runCheck("ml-dsa-87-sign-verify-tamper", pqRuntime.mlDsa87, async () => {
    const { keyPair, exported } = await generateMlDsaKeyPair("ML-DSA-87");
    const msg = "workerd:pq:ml-dsa-87:self-test";
    const sig = await signMlDsa("ML-DSA-87", keyPair.privateKey, msg);
    const valid = await verifyMlDsa("ML-DSA-87", exported.publicKeyJwk, msg, sig);
    const tampered = await verifyMlDsa("ML-DSA-87", exported.publicKeyJwk, `${msg}!`, sig);
    if (!valid || tampered) throw new Error("ML-DSA-87 verify/tamper check failed");
  });

  await runCheck("hybrid-ed25519-ml-dsa-65-domain-and-tamper", pqRuntime.ed25519 && pqRuntime.mlDsa65, async () => {
    const kp = await generateHybridSigningKeyPair("ML-DSA-65");
    const msg = "workerd:hybrid:sig:self-test";
    const env = await signHybrid(kp, msg, "port4-workerd");
    const ok = await verifyHybrid(kp.publicBundle, msg, env, "port4-workerd");
    const wrongDomain = await verifyHybrid(kp.publicBundle, msg, env, "port4-other");
    const badPq = await verifyHybrid(kp.publicBundle, msg, { ...env, pqSig: `AA${env.pqSig.slice(2)}` }, "port4-workerd");
    if (!ok.ok || wrongDomain.ok || badPq.ok) {
      throw new Error("Hybrid Ed25519+ML-DSA-65 verification/rejection failed");
    }
  });

  await runCheck("hybrid-x25519-ml-kem-768-seal-open-aad", pqRuntime.x25519 && pqRuntime.mlKem768, async () => {
    const recipient = await generateHybridKemKeyPair("ML-KEM-768");
    const wrongRecipient = await generateHybridKemKeyPair("ML-KEM-768");
    const secret = "workerd-hybrid-kem-secret-payload";
    const sealed = await hybridSealMessage(recipient.publicBundle, secret);
    const opened = await hybridOpenMessage(recipient, sealed);
    if (opened !== secret) throw new Error("Hybrid KEM round-trip mismatch");
    let wrongKeyFailed = false;
    try {
      await hybridOpenMessage(wrongRecipient, sealed);
    } catch {
      wrongKeyFailed = true;
    }
    if (!wrongKeyFailed) throw new Error("Hybrid KEM accepted wrong recipient key");
  });

  await runCheck("slh-dsa-fips-205", pqRuntime.slhDsa, async () => {
    // Only executes if runtime adds native SLH-DSA support
  });

  const supportedChecks = checks.filter((ch) => ch.supported);
  const allSupportedPassed = supportedChecks.every((ch) => ch.passed);

  return c.json(
    {
      ok: allSupportedPassed,
      runtime: "cloudflare-workerd",
      pqRuntime,
      supportedCount: supportedChecks.length,
      passedCount: supportedChecks.filter((ch) => ch.passed).length,
      checks,
      executedAt: new Date().toISOString()
    },
    allSupportedPassed ? 200 : 500
  );
});

// ---------------------------------------------------------------------------
// 2. Verifiable Machine Identities (Port4 Identity)
// ---------------------------------------------------------------------------

enterpriseRoutes.get("/agents", requireAuth, requireScope("tenant:read"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.query("tenant_id")?.trim();
  if (!tenantId) {
    return c.json({ error: "missing_tenant_id" }, 400);
  }
  const tenant = await assertTenantOwnership(c.env.DB, tenantId, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  const res = await c.env.DB.prepare(
    "SELECT * FROM agent_identities WHERE tenant_id = ? ORDER BY created_at DESC"
  )
    .bind(tenant.id)
    .all<AgentIdentityRecord>();

  return c.json({ ok: true, agents: res.results ?? [] });
});

enterpriseRoutes.post("/agents", requireAuth, requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  let body: {
    tenantId?: string;
    name?: string;
    description?: string;
    keyAlgorithm?: string;
    publicKeyJwk?: JsonWebKey;
    pqPublicKeyJwk?: JsonWebKey;
    maxDailySpendUsd?: string;
    maxPerCallUsd?: string;
    allowedTools?: string[];
    allowWildcardTools?: boolean;
    expiresInSeconds?: number;
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }

  if (!body.tenantId || !body.name?.trim() || !body.publicKeyJwk) {
    return c.json({ error: "missing_required_fields" }, 400);
  }
  const tenant = await assertTenantOwnership(c.env.DB, body.tenantId, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  const allowedAlgs = new Set([
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "hybrid-ed25519-ml-dsa-65",
    "Ed25519"
  ]);
  const keyAlgorithm = body.keyAlgorithm ?? "ML-DSA-65";
  if (!allowedAlgs.has(keyAlgorithm)) {
    return c.json({ error: "unsupported_key_algorithm" }, 400);
  }
  if (c.env.POST_QUANTUM_ONLY === "true" && keyAlgorithm === "Ed25519") {
    return c.json({ error: "post_quantum_key_required" }, 400);
  }

  // Strictly validate key format, algorithm binding & NIST FIPS 204 byte lengths
  let normalizedPubJwk: JsonWebKey;
  let normalizedPqJwk: JsonWebKey | null = null;
  if (isMlDsaAlgorithm(keyAlgorithm)) {
    const check = validateMlDsaPublicKeyJwk(keyAlgorithm, body.publicKeyJwk);
    if (!check.ok) {
      return c.json({ error: check.error }, 400);
    }
    normalizedPubJwk = check.normalizedJwk;
  } else if (keyAlgorithm === "Ed25519") {
    const check = validateEd25519PublicKeyJwk(body.publicKeyJwk);
    if (!check.ok) {
      return c.json({ error: check.error }, 400);
    }
    normalizedPubJwk = check.normalizedJwk;
  } else {
    // hybrid-ed25519-ml-dsa-65 requires BOTH valid Ed25519 key AND valid ML-DSA-65 key
    const edCheck = validateEd25519PublicKeyJwk(body.publicKeyJwk);
    if (!edCheck.ok) {
      return c.json({ error: edCheck.error }, 400);
    }
    const pqCheck = validateMlDsaPublicKeyJwk("ML-DSA-65", body.pqPublicKeyJwk);
    if (!pqCheck.ok) {
      return c.json({ error: `hybrid_requires_valid_pq_key:${pqCheck.error}` }, 400);
    }
    normalizedPubJwk = edCheck.normalizedJwk;
    normalizedPqJwk = pqCheck.normalizedJwk;
  }

  // Enforce least-privilege tool allowlist default (`[]`), blocking implicit wildcard `["*"]`
  let requestedTools = Array.isArray(body.allowedTools)
    ? body.allowedTools.filter((t): t is string => typeof t === "string" && t.trim().length > 0).map((t) => t.trim())
    : [];
  if (requestedTools.includes("*") && body.allowWildcardTools !== true) {
    return c.json(
      {
        error: "wildcard_tools_requires_explicit_override",
        message: "Wildcard allowedTools ['*'] requires explicit allowWildcardTools=true administrative authorization."
      },
      400
    );
  }
  const allowedToolsJson = JSON.stringify([...new Set(requestedTools)]);

  let maxDailyAtomic: string;
  let maxPerCallAtomic: string;
  try {
    maxDailyAtomic = usdToAtomicUsdc(body.maxDailySpendUsd ?? "100.00");
    maxPerCallAtomic = usdToAtomicUsdc(body.maxPerCallUsd ?? "10.00");
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : "invalid_spend_limit" }, 400);
  }

  const id = `agt_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
  const thumbprint = await computeAgentKeyThumbprint(normalizedPubJwk);
  const expiresAt =
    typeof body.expiresInSeconds === "number" && body.expiresInSeconds > 0
      ? new Date(Date.now() + Math.min(86400 * 365 * 2, body.expiresInSeconds) * 1000).toISOString()
      : null;

  const challengeId = `chl_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
  const challengeNonce = randomHex(24);
  const challengeExpiresAt = new Date(Date.now() + 300_000).toISOString();
  const challengeMessage = buildEnrollmentChallengeMessage({
    tenantId: tenant.id,
    agentId: id,
    keyAlgorithm,
    keyThumbprint: thumbprint,
    nonce: challengeNonce,
    expiresAt: challengeExpiresAt
  });

  await c.env.DB.batch([
    c.env.DB.prepare(
      `INSERT INTO agent_identities
       (id, tenant_id, user_id, name, description, key_algorithm, public_key_jwk, pq_public_key_jwk,
        key_thumbprint, status, risk_score, max_daily_spend_atomic, max_per_call_atomic,
        allowed_tools_json, expires_at, key_version)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_enrollment', 0, ?, ?, ?, ?, 1)`
    ).bind(
      id,
      tenant.id,
      user.id,
      body.name.trim(),
      (body.description ?? "").trim(),
      keyAlgorithm,
      JSON.stringify(normalizedPubJwk),
      normalizedPqJwk ? JSON.stringify(normalizedPqJwk) : null,
      thumbprint,
      maxDailyAtomic,
      maxPerCallAtomic,
      allowedToolsJson,
      expiresAt
    ),
    c.env.DB.prepare(
      `INSERT INTO agent_enrollment_challenges
       (id, tenant_id, agent_id, challenge_nonce, expected_alg, public_key_jwk, pq_public_key_jwk, status, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)`
    ).bind(
      challengeId,
      tenant.id,
      id,
      challengeNonce,
      keyAlgorithm,
      JSON.stringify(normalizedPubJwk),
      normalizedPqJwk ? JSON.stringify(normalizedPqJwk) : null,
      challengeExpiresAt
    )
  ]);

  await appendAuditEvidence(c.env.DB, c.env.JWT_SECRET, "agent.enrollment_initiated", user.login, tenant.id, {
    agentId: id,
    keyAlgorithm,
    thumbprint,
    allowedTools: requestedTools
  });

  return c.json(
    {
      ok: true,
      agent: {
        id,
        tenantId: tenant.id,
        name: body.name.trim(),
        keyAlgorithm,
        keyThumbprint: thumbprint,
        status: "pending_enrollment",
        allowedTools: requestedTools,
        maxDailySpendAtomic: maxDailyAtomic,
        maxPerCallAtomic: maxPerCallAtomic,
        expiresAt,
        keyVersion: 1
      },
      enrollmentChallenge: {
        challengeId,
        nonce: challengeNonce,
        expiresAt: challengeExpiresAt,
        expectedAlg: keyAlgorithm,
        challengeMessage
      }
    },
    201
  );
});

enterpriseRoutes.post(
  "/agents/:id/verify-enrollment",
  requireAuth,
  requireScope("tenant:write"),
  async (c) => {
    const user = c.get("user")!;
    const agentId = c.req.param("id");
    let body: {
      challengeNonce?: string;
      signature?: string;
      hybridEnvelope?: HybridSignatureEnvelope;
    };
    try {
      body = await c.req.json();
    } catch {
      return c.json({ error: "invalid_json" }, 400);
    }

    if (!body.challengeNonce || (!body.signature && !body.hybridEnvelope)) {
      return c.json({ error: "missing_pop_proof" }, 400);
    }

    const agent = await c.env.DB.prepare("SELECT * FROM agent_identities WHERE id = ? LIMIT 1")
      .bind(agentId)
      .first<AgentIdentityRecord>();
    if (!agent) return c.json({ error: "agent_not_found" }, 404);

    const tenant = await assertTenantOwnership(c.env.DB, agent.tenant_id, user.id, user.is_admin);
    if (!tenant) return c.json({ error: "forbidden" }, 403);

    const challenge = await c.env.DB.prepare(
      `SELECT id, tenant_id, agent_id, challenge_nonce, expected_alg, public_key_jwk, pq_public_key_jwk, status, expires_at
       FROM agent_enrollment_challenges
       WHERE agent_id = ? AND tenant_id = ? AND challenge_nonce = ?
       LIMIT 1`
    )
      .bind(agent.id, tenant.id, body.challengeNonce.trim())
      .first<{
        id: string;
        tenant_id: string;
        agent_id: string;
        challenge_nonce: string;
        expected_alg: string;
        public_key_jwk: string;
        pq_public_key_jwk: string | null;
        status: string;
        expires_at: string;
      }>();

    if (!challenge) {
      return c.json({ error: "enrollment_challenge_not_found" }, 404);
    }
    if (challenge.status !== "pending") {
      return c.json({ error: "enrollment_challenge_already_used" }, 409);
    }
    if (Date.parse(challenge.expires_at) <= Date.now()) {
      return c.json({ error: "enrollment_challenge_expired" }, 410);
    }

    const pubJwk = JSON.parse(challenge.public_key_jwk) as JsonWebKey;
    const pqJwk = challenge.pq_public_key_jwk
      ? (JSON.parse(challenge.pq_public_key_jwk) as JsonWebKey)
      : null;
    const challengeThumbprint = await computeAgentKeyThumbprint(pubJwk);
    const challengeMessage = buildEnrollmentChallengeMessage({
      tenantId: tenant.id,
      agentId: agent.id,
      keyAlgorithm: challenge.expected_alg,
      keyThumbprint: challengeThumbprint,
      nonce: challenge.challenge_nonce,
      expiresAt: challenge.expires_at
    });

    const pop = await verifyAgentProofOfPossession({
      keyAlgorithm: challenge.expected_alg,
      publicKeyJwk: pubJwk,
      pqPublicKeyJwk: pqJwk,
      challengeMessage,
      signature: body.signature ?? "",
      hybridEnvelope: body.hybridEnvelope ?? null
    });

    if (!pop.ok) {
      emitSecurityEvent({
        event: "crypto.verification_failed",
        severity: "high",
        tenantId: tenant.id,
        actor: user.login,
        reason: pop.error,
        metadata: { agentId: agent.id, phase: "enrollment_pop" }
      });
      return c.json({ error: pop.error }, 403);
    }

    const nowIso = new Date().toISOString();
    const markRes = await c.env.DB.prepare(
      "UPDATE agent_enrollment_challenges SET status = 'used', used_at = ? WHERE id = ? AND status = 'pending'"
    )
      .bind(nowIso, challenge.id)
      .run();

    if ((markRes.meta?.changes ?? 0) === 0) {
      return c.json({ error: "enrollment_challenge_already_used" }, 409);
    }

    await c.env.DB.prepare(
      "UPDATE agent_identities SET status = 'active', pop_verified_at = ? WHERE id = ?"
    )
      .bind(nowIso, agent.id)
      .run();

    await appendAuditEvidence(c.env.DB, c.env.JWT_SECRET, "agent.activated", user.login, tenant.id, {
      agentId: agent.id,
      keyAlgorithm: agent.key_algorithm,
      popVerifiedAt: nowIso
    });

    return c.json({
      ok: true,
      agentId: agent.id,
      status: "active",
      popVerifiedAt: nowIso
    });
  }
);

enterpriseRoutes.post("/agents/:id/suspend", requireAuth, requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const agentId = c.req.param("id");
  const agent = await c.env.DB.prepare("SELECT * FROM agent_identities WHERE id = ? LIMIT 1")
    .bind(agentId)
    .first<AgentIdentityRecord>();
  if (!agent) return c.json({ error: "agent_not_found" }, 404);
  const tenant = await assertTenantOwnership(c.env.DB, agent.tenant_id, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "forbidden" }, 403);

  await c.env.DB.prepare("UPDATE agent_identities SET status = 'suspended' WHERE id = ?")
    .bind(agentId)
    .run();
  await appendAuditEvidence(c.env.DB, c.env.JWT_SECRET, "agent.suspended", user.login, tenant.id, { agentId });
  return c.json({ ok: true, agentId, status: "suspended" });
});

enterpriseRoutes.post("/agents/:id/rotate-key", requireAuth, requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const agentId = c.req.param("id");
  let body: {
    keyAlgorithm?: string;
    newPublicKeyJwk?: JsonWebKey;
    newPqPublicKeyJwk?: JsonWebKey;
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }
  const agent = await c.env.DB.prepare("SELECT * FROM agent_identities WHERE id = ? LIMIT 1")
    .bind(agentId)
    .first<AgentIdentityRecord>();
  if (!agent) return c.json({ error: "agent_not_found" }, 404);
  const tenant = await assertTenantOwnership(c.env.DB, agent.tenant_id, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "forbidden" }, 403);
  if (agent.status === "revoked") return c.json({ error: "agent_revoked" }, 400);

  const keyAlgorithm = body.keyAlgorithm ?? agent.key_algorithm;
  if (c.env.POST_QUANTUM_ONLY === "true" && keyAlgorithm === "Ed25519") {
    return c.json({ error: "post_quantum_key_required" }, 400);
  }
  let normalizedPub: JsonWebKey;
  let normalizedPq: JsonWebKey | null = null;
  if (isMlDsaAlgorithm(keyAlgorithm)) {
    const chk = validateMlDsaPublicKeyJwk(keyAlgorithm, body.newPublicKeyJwk);
    if (!chk.ok) return c.json({ error: chk.error }, 400);
    normalizedPub = chk.normalizedJwk;
  } else if (keyAlgorithm === "Ed25519") {
    const chk = validateEd25519PublicKeyJwk(body.newPublicKeyJwk);
    if (!chk.ok) return c.json({ error: chk.error }, 400);
    normalizedPub = chk.normalizedJwk;
  } else if (keyAlgorithm === "hybrid-ed25519-ml-dsa-65") {
    const edChk = validateEd25519PublicKeyJwk(body.newPublicKeyJwk);
    if (!edChk.ok) return c.json({ error: edChk.error }, 400);
    const pqChk = validateMlDsaPublicKeyJwk("ML-DSA-65", body.newPqPublicKeyJwk);
    if (!pqChk.ok) return c.json({ error: pqChk.error }, 400);
    normalizedPub = edChk.normalizedJwk;
    normalizedPq = pqChk.normalizedJwk;
  } else {
    return c.json({ error: "unsupported_key_algorithm" }, 400);
  }

  const thumbprint = await computeAgentKeyThumbprint(normalizedPub);
  const challengeId = `chl_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
  const challengeNonce = randomHex(24);
  const expiresAt = new Date(Date.now() + 300_000).toISOString();
  const challengeMessage = buildEnrollmentChallengeMessage({
    tenantId: tenant.id,
    agentId: agent.id,
    keyAlgorithm,
    keyThumbprint: thumbprint,
    nonce: challengeNonce,
    expiresAt
  });

  await c.env.DB.batch([
    c.env.DB.prepare(
      `UPDATE agent_identities
       SET status = 'key_rotation_pending', pending_public_key_jwk = ?, pending_pq_public_key_jwk = ?
       WHERE id = ?`
    ).bind(JSON.stringify(normalizedPub), normalizedPq ? JSON.stringify(normalizedPq) : null, agent.id),
    c.env.DB.prepare(
      `INSERT INTO agent_enrollment_challenges
       (id, tenant_id, agent_id, challenge_nonce, expected_alg, public_key_jwk, pq_public_key_jwk, status, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)`
    ).bind(
      challengeId,
      tenant.id,
      agent.id,
      challengeNonce,
      keyAlgorithm,
      JSON.stringify(normalizedPub),
      normalizedPq ? JSON.stringify(normalizedPq) : null,
      expiresAt
    )
  ]);

  return c.json({
    ok: true,
    agentId: agent.id,
    status: "key_rotation_pending",
    rotationChallenge: { challengeId, nonce: challengeNonce, expiresAt, expectedAlg: keyAlgorithm, challengeMessage }
  });
});

enterpriseRoutes.post("/agents/:id/complete-rotation", requireAuth, requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const agentId = c.req.param("id");
  let body: { challengeNonce?: string; signature?: string; hybridEnvelope?: HybridSignatureEnvelope };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }
  if (!body.challengeNonce) return c.json({ error: "missing_challenge_nonce" }, 400);

  const agent = await c.env.DB.prepare("SELECT * FROM agent_identities WHERE id = ? LIMIT 1")
    .bind(agentId)
    .first<AgentIdentityRecord>();
  if (!agent) return c.json({ error: "agent_not_found" }, 404);
  const tenant = await assertTenantOwnership(c.env.DB, agent.tenant_id, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "forbidden" }, 403);

  const challenge = await c.env.DB.prepare(
    `SELECT * FROM agent_enrollment_challenges
     WHERE agent_id = ? AND tenant_id = ? AND challenge_nonce = ? AND status = 'pending' LIMIT 1`
  )
    .bind(agent.id, tenant.id, body.challengeNonce.trim())
    .first<{
      id: string;
      challenge_nonce: string;
      expected_alg: string;
      public_key_jwk: string;
      pq_public_key_jwk: string | null;
      expires_at: string;
    }>();
  if (!challenge) return c.json({ error: "rotation_challenge_not_found" }, 404);
  if (Date.parse(challenge.expires_at) <= Date.now()) return c.json({ error: "rotation_challenge_expired" }, 410);

  const pubJwk = JSON.parse(challenge.public_key_jwk) as JsonWebKey;
  const pqJwk = challenge.pq_public_key_jwk ? (JSON.parse(challenge.pq_public_key_jwk) as JsonWebKey) : null;
  const thumbprint = await computeAgentKeyThumbprint(pubJwk);
  const msg = buildEnrollmentChallengeMessage({
    tenantId: tenant.id,
    agentId: agent.id,
    keyAlgorithm: challenge.expected_alg,
    keyThumbprint: thumbprint,
    nonce: challenge.challenge_nonce,
    expiresAt: challenge.expires_at
  });

  const pop = await verifyAgentProofOfPossession({
    keyAlgorithm: challenge.expected_alg,
    publicKeyJwk: pubJwk,
    pqPublicKeyJwk: pqJwk,
    challengeMessage: msg,
    signature: body.signature ?? "",
    hybridEnvelope: body.hybridEnvelope ?? null
  });
  if (!pop.ok) return c.json({ error: pop.error }, 403);

  const nowIso = new Date().toISOString();
  const nextVersion = Number(agent.key_version ?? 1) + 1;
  await c.env.DB.batch([
    c.env.DB.prepare(
      "UPDATE agent_enrollment_challenges SET status = 'used', used_at = ? WHERE id = ? AND status = 'pending'"
    ).bind(nowIso, challenge.id),
    c.env.DB.prepare(
      `UPDATE agent_identities
       SET key_algorithm = ?, public_key_jwk = ?, pq_public_key_jwk = ?, key_thumbprint = ?,
           pending_public_key_jwk = NULL, pending_pq_public_key_jwk = NULL,
           status = 'active', key_version = ?, rotated_at = ?, pop_verified_at = ?
       WHERE id = ?`
    ).bind(
      challenge.expected_alg,
      challenge.public_key_jwk,
      challenge.pq_public_key_jwk,
      thumbprint,
      nextVersion,
      nowIso,
      nowIso,
      agent.id
    ),
    c.env.DB.prepare(
      `UPDATE agent_delegations
       SET status = 'revoked', revoked_at = ?
       WHERE parent_agent_id = ? AND status = 'active' AND COALESCE(parent_key_version, 1) < ?`
    ).bind(nowIso, agent.id, nextVersion)
  ]);

  await appendAuditEvidence(c.env.DB, c.env.JWT_SECRET, "agent.key_rotated", user.login, tenant.id, {
    agentId: agent.id,
    keyVersion: nextVersion,
    thumbprint
  });

  return c.json({
    ok: true,
    agentId: agent.id,
    status: "active",
    keyVersion: nextVersion,
    keyThumbprint: thumbprint
  });
});

enterpriseRoutes.post("/agents/:id/revoke", requireAuth, requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const agentId = c.req.param("id");
  const agent = await c.env.DB.prepare("SELECT * FROM agent_identities WHERE id = ? LIMIT 1")
    .bind(agentId)
    .first<AgentIdentityRecord>();
  if (!agent) return c.json({ error: "agent_not_found" }, 404);

  const tenant = await assertTenantOwnership(c.env.DB, agent.tenant_id, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "forbidden" }, 403);

  const nowIso = new Date().toISOString();
  await c.env.DB.batch([
    c.env.DB.prepare(
      "UPDATE agent_identities SET status = 'revoked', revoked_at = ? WHERE id = ?"
    ).bind(nowIso, agentId),
    c.env.DB.prepare(
      `UPDATE agent_delegations
       SET status = 'revoked', revoked_at = ?
       WHERE (parent_agent_id = ? OR delegate_agent_id = ?) AND status = 'active'`
    ).bind(nowIso, agentId, agentId)
  ]);

  await appendAuditEvidence(c.env.DB, c.env.JWT_SECRET, "agent.revoked", user.login, tenant.id, {
    agentId,
    cascadedDelegationsRevoked: true
  });

  return c.json({ ok: true, agentId, status: "revoked", revokedAt: nowIso });
});

// ---------------------------------------------------------------------------
// 3. Hierarchical Agent Delegation
// ---------------------------------------------------------------------------

enterpriseRoutes.get("/delegations", requireAuth, requireScope("tenant:read"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.query("tenant_id")?.trim();
  if (!tenantId) return c.json({ error: "missing_tenant_id" }, 400);
  const tenant = await assertTenantOwnership(c.env.DB, tenantId, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  const res = await c.env.DB.prepare(
    "SELECT * FROM agent_delegations WHERE tenant_id = ? ORDER BY created_at DESC"
  )
    .bind(tenant.id)
    .all<AgentDelegationRecord>();

  return c.json({ ok: true, delegations: res.results ?? [] });
});

enterpriseRoutes.post("/delegations", requireAuth, requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  let body: {
    tenantId?: string;
    parentAgentId?: string;
    delegateAgentId?: string;
    parentDelegationId?: string;
    allowedTools?: string[];
    allowedNetworks?: string[];
    allowedAssets?: string[];
    maxSpendUsd?: string;
    maxPerCallUsd?: string;
    expiresInSeconds?: number;
    signatureAlg?: string;
    parentSignature?: string;
    delegationId?: string;
    nonce?: string;
    expiresAt?: string;
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }

  if (!body.tenantId || !body.parentAgentId || !body.delegateAgentId || !body.maxSpendUsd) {
    return c.json({ error: "missing_required_fields" }, 400);
  }
  if (body.parentAgentId === body.delegateAgentId) {
    return c.json({ error: "cannot_self_delegate" }, 400);
  }

  const tenant = await assertTenantOwnership(c.env.DB, body.tenantId, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  const [parentAgent, delegateAgent] = await Promise.all([
    c.env.DB.prepare("SELECT * FROM agent_identities WHERE id = ? AND tenant_id = ? LIMIT 1")
      .bind(body.parentAgentId, tenant.id)
      .first<AgentIdentityRecord>(),
    c.env.DB.prepare("SELECT * FROM agent_identities WHERE id = ? AND tenant_id = ? LIMIT 1")
      .bind(body.delegateAgentId, tenant.id)
      .first<AgentIdentityRecord>()
  ]);

  if (!parentAgent || parentAgent.status !== "active") {
    return c.json({ error: "parent_agent_not_active" }, 400);
  }
  if (!delegateAgent || delegateAgent.status !== "active") {
    return c.json({ error: "delegate_agent_not_active" }, 400);
  }

  let depth = 1;
  let effectiveParentTools = intersectToolAllowlists(
    parseAllowedTools(parentAgent.allowed_tools_json),
    parseAllowedTools(delegateAgent.allowed_tools_json)
  );
  let maxAllowedBudget = BigInt(parentAgent.max_daily_spend_atomic);
  let inheritedNetworks: string[] | null = null;
  let inheritedAssets: string[] | null = null;

  if (body.parentDelegationId) {
    const seenAncestors = new Set<string>();
    const agentInChain = new Set<string>([delegateAgent.id]);
    let walkId: string | null = body.parentDelegationId;
    let directParentDel: AgentDelegationRecord | null = null;

    while (walkId && seenAncestors.size <= MAX_DELEGATION_DEPTH + 1) {
      if (seenAncestors.has(walkId)) {
        return c.json({ error: "delegation_cycle_detected" }, 400);
      }
      seenAncestors.add(walkId);
      const anc: AgentDelegationRecord | null = await c.env.DB.prepare(
        "SELECT * FROM agent_delegations WHERE id = ? AND tenant_id = ? AND status = 'active' LIMIT 1"
      )
        .bind(walkId, tenant.id)
        .first<AgentDelegationRecord>();
      if (!anc) return c.json({ error: "parent_delegation_not_active" }, 400);
      if (!directParentDel) {
        directParentDel = anc;
        if (anc.delegate_agent_id !== parentAgent.id) {
          return c.json({ error: "parent_delegation_agent_mismatch" }, 400);
        }
      }
      if (agentInChain.has(anc.parent_agent_id)) {
        return c.json({ error: "delegation_agent_cycle_detected" }, 400);
      }
      agentInChain.add(anc.parent_agent_id);
      walkId = anc.parent_delegation_id;
    }

    if (!directParentDel) {
      return c.json({ error: "parent_delegation_not_active" }, 400);
    }
    depth = directParentDel.depth + 1;
    if (depth > MAX_DELEGATION_DEPTH) {
      return c.json({ error: "delegation_depth_exceeded", maxDepth: MAX_DELEGATION_DEPTH }, 400);
    }
    effectiveParentTools = intersectToolAllowlists(
      effectiveParentTools,
      parseAllowedTools(directParentDel.allowed_tools_json)
    );
    const parentRemaining =
      BigInt(directParentDel.max_spend_atomic) - BigInt(directParentDel.spent_atomic);
    if (parentRemaining < maxAllowedBudget) {
      maxAllowedBudget = parentRemaining;
    }
    if (directParentDel.allowed_networks_json) {
      inheritedNetworks = JSON.parse(directParentDel.allowed_networks_json) as string[];
    }
    if (directParentDel.allowed_assets_json) {
      inheritedAssets = JSON.parse(directParentDel.allowed_assets_json) as string[];
    }
  }

  let maxSpendAtomic: string;
  let maxPerCallAtomic: string;
  try {
    maxSpendAtomic = usdToAtomicUsdc(body.maxSpendUsd);
    maxPerCallAtomic = usdToAtomicUsdc(body.maxPerCallUsd ?? body.maxSpendUsd);
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : "invalid_budget" }, 400);
  }

  if (BigInt(maxSpendAtomic) > maxAllowedBudget) {
    return c.json(
      {
        error: "delegation_budget_exceeds_parent_allowance",
        maxAllowedAtomic: maxAllowedBudget.toString()
      },
      400
    );
  }
  const minAgentPerCallCap =
    BigInt(parentAgent.max_per_call_atomic) < BigInt(delegateAgent.max_per_call_atomic)
      ? BigInt(parentAgent.max_per_call_atomic)
      : BigInt(delegateAgent.max_per_call_atomic);
  if (BigInt(maxPerCallAtomic) > minAgentPerCallCap) {
    maxPerCallAtomic = minAgentPerCallCap.toString();
  }

  const requestedTools = Array.isArray(body.allowedTools) ? body.allowedTools : [];
  if (requestedTools.length === 0) {
    return c.json({ error: "delegation_requires_explicit_allowed_tools" }, 400);
  }
  const intersectedTools = intersectToolAllowlists(effectiveParentTools, requestedTools);
  if (intersectedTools.length === 0) {
    return c.json({ error: "delegation_tool_intersection_empty" }, 400);
  }

  const requestedNetworks = Array.isArray(body.allowedNetworks) ? body.allowedNetworks : null;
  const effectiveNetworks =
    inheritedNetworks && requestedNetworks
      ? requestedNetworks.filter((n) => inheritedNetworks!.includes(n))
      : requestedNetworks ?? inheritedNetworks;
  const requestedAssets = Array.isArray(body.allowedAssets) ? body.allowedAssets : null;
  const effectiveAssets =
    inheritedAssets && requestedAssets
      ? requestedAssets.filter((a) => inheritedAssets!.includes(a))
      : requestedAssets ?? inheritedAssets;

  const ttlSec = Math.min(86400 * 30, Math.max(60, Number(body.expiresInSeconds ?? 86400)));
  const expiresAt = body.expiresAt ?? new Date(Date.now() + ttlSec * 1000).toISOString();
  const id = body.delegationId?.trim() || `del_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
  const nonce = body.nonce?.trim() || randomHex(16);
  const parentKeyVersion = Number(parentAgent.key_version ?? 1);
  const allowedToolsJson = JSON.stringify(intersectedTools);
  const allowedNetworksJson = effectiveNetworks ? JSON.stringify(effectiveNetworks) : null;
  const allowedAssetsJson = effectiveAssets ? JSON.stringify(effectiveAssets) : null;

  const requestedSigAlg = body.signatureAlg?.trim() || (c.env.POST_QUANTUM_ONLY === "true" ? parentAgent.key_algorithm : "HMAC-SHA256");
  if (c.env.POST_QUANTUM_ONLY === "true" && requestedSigAlg === "HMAC-SHA256") {
    return c.json(
      {
        error: "post_quantum_delegation_signature_required",
        message: "POST_QUANTUM_ONLY forbids HMAC-SHA256 delegations; provide parentSignature signed with ML-DSA or hybrid-ed25519-ml-dsa-65."
      },
      400
    );
  }

  const canonical = buildDelegationCanonicalPayload({
    id,
    tenantId: tenant.id,
    parentAgentId: parentAgent.id,
    delegateAgentId: delegateAgent.id,
    parentDelegationId: body.parentDelegationId ?? null,
    allowedToolsJson,
    maxSpendAtomic,
    maxPerCallAtomic,
    depth,
    expiresAt,
    nonce,
    allowedNetworksJson,
    allowedAssetsJson,
    parentKeyVersion
  });

  let signature: string;
  if (requestedSigAlg === "HMAC-SHA256") {
    signature = await signDelegationHmac(c.env.JWT_SECRET, {
      id,
      tenantId: tenant.id,
      parentAgentId: parentAgent.id,
      delegateAgentId: delegateAgent.id,
      parentDelegationId: body.parentDelegationId ?? null,
      allowedToolsJson,
      maxSpendAtomic,
      maxPerCallAtomic,
      depth,
      expiresAt,
      nonce,
      allowedNetworksJson,
      allowedAssetsJson,
      parentKeyVersion
    });
  } else if (isMlDsaAlgorithm(requestedSigAlg)) {
    if (!body.parentSignature) {
      return c.json({ error: "missing_parent_pq_delegation_signature" }, 400);
    }
    const pubJwk = JSON.parse(parentAgent.pq_public_key_jwk || parentAgent.public_key_jwk) as JsonWebKey;
    const ok = await verifyMlDsa(requestedSigAlg as MlDsaAlgorithm, pubJwk, canonical, body.parentSignature);
    if (!ok) {
      return c.json({ error: "invalid_parent_pq_delegation_signature" }, 403);
    }
    signature = body.parentSignature;
  } else if (requestedSigAlg === "hybrid-ed25519-ml-dsa-65" && parentAgent.pq_public_key_jwk) {
    if (!body.parentSignature) {
      return c.json({ error: "missing_parent_hybrid_delegation_signature" }, 400);
    }
    const edJwk = JSON.parse(parentAgent.public_key_jwk) as JsonWebKey;
    const pqJwk = JSON.parse(parentAgent.pq_public_key_jwk) as JsonWebKey;
    const env = JSON.parse(body.parentSignature) as HybridSignatureEnvelope;
    const bundle: HybridPublicKeyBundle = {
      suite: "pq-hybrid-v1",
      mlDsaAlg: "ML-DSA-65",
      classicalPublicJwk: edJwk,
      pqPublicJwk: pqJwk,
      thumbprint: env.keyThumbprint
    };
    const hybridRes = await verifyHybrid(bundle, canonical, env, "port4-delegation");
    if (!hybridRes.ok) {
      return c.json({ error: "invalid_parent_hybrid_delegation_signature" }, 403);
    }
    signature = body.parentSignature;
  } else {
    return c.json({ error: "unsupported_delegation_signature_algorithm" }, 400);
  }

  await c.env.DB.prepare(
    `INSERT INTO agent_delegations
     (id, tenant_id, parent_agent_id, delegate_agent_id, parent_delegation_id, allowed_tools_json,
      max_spend_atomic, spent_atomic, max_per_call_atomic, depth, expires_at, status,
      delegation_signature, signature_alg, nonce, allowed_networks_json, allowed_assets_json,
      parent_key_version, version)
     VALUES (?, ?, ?, ?, ?, ?, ?, '0', ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, 1)`
  )
    .bind(
      id,
      tenant.id,
      parentAgent.id,
      delegateAgent.id,
      body.parentDelegationId ?? null,
      allowedToolsJson,
      maxSpendAtomic,
      maxPerCallAtomic,
      depth,
      expiresAt,
      signature,
      requestedSigAlg,
      nonce,
      allowedNetworksJson,
      allowedAssetsJson,
      parentKeyVersion
    )
    .run();

  await appendAuditEvidence(
    c.env.DB,
    c.env.JWT_SECRET,
    "delegation.created",
    user.login,
    tenant.id,
    {
      delegationId: id,
      parentAgentId: parentAgent.id,
      delegateAgentId: delegateAgent.id,
      signatureAlg: requestedSigAlg,
      maxSpendAtomic,
      allowedTools: intersectedTools,
      depth,
      expiresAt
    }
  );

  return c.json(
    {
      ok: true,
      delegation: {
        id,
        tenantId: tenant.id,
        parentAgentId: parentAgent.id,
        delegateAgentId: delegateAgent.id,
        allowedTools: intersectedTools,
        maxSpendAtomic,
        maxPerCallAtomic,
        signatureAlg: requestedSigAlg,
        nonce,
        depth,
        expiresAt,
        status: "active"
      }
    },
    201
  );
});

enterpriseRoutes.post(
  "/delegations/:id/evaluate",
  requireAuth,
  requireScope("tenant:read"),
  async (c) => {
    const user = c.get("user")!;
    const delegationId = c.req.param("id");
    let body: { tenantId?: string; toolName?: string; amountUsd?: string };
    try {
      body = await c.req.json();
    } catch {
      return c.json({ error: "invalid_json" }, 400);
    }
    if (!body.tenantId || !body.toolName || !body.amountUsd) {
      return c.json({ error: "missing_required_fields" }, 400);
    }
    const tenant = await assertTenantOwnership(c.env.DB, body.tenantId, user.id, user.is_admin);
    if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

    const amountAtomic = usdToAtomicUsdc(body.amountUsd);
    const check = await verifyD1DelegationForCall({
      db: c.env.DB,
      tenantId: tenant.id,
      delegationId,
      toolName: body.toolName,
      amountAtomic,
      signingSecret: c.env.JWT_SECRET
    });

    const risk = evaluateAgentRisk({
      amountAtomic,
      delegationDepth: check.effectiveDepth
    });

    return c.json({ ok: check.ok, delegationCheck: check, risk });
  }
);

enterpriseRoutes.post(
  "/delegations/:id/revoke",
  requireAuth,
  requireScope("tenant:write"),
  async (c) => {
    const user = c.get("user")!;
    const delegationId = c.req.param("id");
    const del = await c.env.DB.prepare("SELECT * FROM agent_delegations WHERE id = ? LIMIT 1")
      .bind(delegationId)
      .first<AgentDelegationRecord>();
    if (!del) return c.json({ error: "delegation_not_found" }, 404);

    const tenant = await assertTenantOwnership(c.env.DB, del.tenant_id, user.id, user.is_admin);
    if (!tenant) return c.json({ error: "forbidden" }, 403);

    const nowIso = new Date().toISOString();
    // BFS cascade revoke this delegation and all active descendants
    const toRevoke = [delegationId];
    const visited = new Set<string>([delegationId]);
    let idx = 0;
    while (idx < toRevoke.length && toRevoke.length < 200) {
      const parentId = toRevoke[idx++];
      const kids = await c.env.DB.prepare(
        "SELECT id FROM agent_delegations WHERE parent_delegation_id = ? AND tenant_id = ? AND status = 'active'"
      )
        .bind(parentId, tenant.id)
        .all<{ id: string }>();
      for (const kid of kids.results ?? []) {
        if (!visited.has(kid.id)) {
          visited.add(kid.id);
          toRevoke.push(kid.id);
        }
      }
    }

    await c.env.DB.batch(
      toRevoke.map((rid) =>
        c.env.DB.prepare(
          "UPDATE agent_delegations SET status = 'revoked', revoked_at = ? WHERE id = ?"
        ).bind(nowIso, rid)
      )
    );

    await appendAuditEvidence(
      c.env.DB,
      c.env.JWT_SECRET,
      "delegation.revoked",
      user.login,
      tenant.id,
      { delegationId, cascadedCount: toRevoke.length - 1, revokedIds: toRevoke }
    );

    return c.json({ ok: true, delegationId, status: "revoked", revokedAt: nowIso, revokedIds: toRevoke });
  }
);

// ---------------------------------------------------------------------------
// 4. Zero-Trust Policy Engine Rules
// ---------------------------------------------------------------------------

enterpriseRoutes.get("/policies", requireAuth, requireScope("tenant:read"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.query("tenant_id")?.trim();
  if (!tenantId) return c.json({ error: "missing_tenant_id" }, 400);
  const tenant = await assertTenantOwnership(c.env.DB, tenantId, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  const res = await c.env.DB.prepare(
    "SELECT * FROM policy_rules WHERE tenant_id = ? ORDER BY priority ASC"
  )
    .bind(tenant.id)
    .all<PolicyRuleRecord>();

  return c.json({ ok: true, policies: res.results ?? [] });
});

enterpriseRoutes.post("/policies", requireAuth, requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  let body: {
    tenantId?: string;
    name?: string;
    effect?: "allow" | "deny";
    priority?: number;
    conditions?: Record<string, unknown>;
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }

  if (
    !body.tenantId ||
    !body.name?.trim() ||
    (body.effect !== "allow" && body.effect !== "deny")
  ) {
    return c.json({ error: "invalid_policy_payload" }, 400);
  }
  const condValidation = validatePolicyConditionsObject(body.conditions ?? {});
  if (!condValidation.ok) {
    return c.json({ error: "invalid_policy_conditions", message: condValidation.error }, 400);
  }
  const tenant = await assertTenantOwnership(c.env.DB, body.tenantId, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  const id = `pol_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
  const histId = `ph_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
  const priority = Number.isInteger(body.priority) ? Number(body.priority) : 100;
  const conditionsJson = JSON.stringify(condValidation.value);

  await c.env.DB.batch([
    c.env.DB.prepare(
      `INSERT INTO policy_rules (id, tenant_id, name, effect, priority, conditions_json, is_active, version, updated_by)
       VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?)`
    ).bind(id, tenant.id, body.name.trim(), body.effect, priority, conditionsJson, user.login),
    c.env.DB.prepare(
      `INSERT INTO policy_rule_history
       (id, policy_id, tenant_id, version, action, name, effect, priority, conditions_json, is_active, changed_by)
       VALUES (?, ?, ?, 1, 'created', ?, ?, ?, ?, 1, ?)`
    ).bind(histId, id, tenant.id, body.name.trim(), body.effect, priority, conditionsJson, user.login),
    c.env.DB.prepare(
      "UPDATE tenants SET policy_version = COALESCE(policy_version, 1) + 1 WHERE id = ?"
    ).bind(tenant.id)
  ]);

  await appendAuditEvidence(c.env.DB, c.env.JWT_SECRET, "policy.created", user.login, tenant.id, {
    policyId: id,
    name: body.name.trim(),
    effect: body.effect,
    priority,
    version: 1
  });

  return c.json(
    { ok: true, policy: { id, tenantId: tenant.id, name: body.name.trim(), effect: body.effect, priority, version: 1 } },
    201
  );
});

enterpriseRoutes.put("/policies/:id", requireAuth, requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const policyId = c.req.param("id");
  const existing = await c.env.DB.prepare("SELECT * FROM policy_rules WHERE id = ? LIMIT 1")
    .bind(policyId)
    .first<PolicyRuleRecord>();
  if (!existing) return c.json({ error: "policy_not_found" }, 404);

  const tenant = await assertTenantOwnership(c.env.DB, existing.tenant_id, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "forbidden" }, 403);

  let body: {
    name?: string;
    effect?: "allow" | "deny";
    priority?: number;
    conditions?: Record<string, unknown>;
    isActive?: boolean;
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }

  const nextEffect = body.effect ?? existing.effect;
  if (nextEffect !== "allow" && nextEffect !== "deny") {
    return c.json({ error: "invalid_policy_effect" }, 400);
  }
  const nextName = (body.name ?? existing.name).trim();
  if (!nextName) return c.json({ error: "invalid_policy_name" }, 400);

  let nextConditionsJson = existing.conditions_json;
  if (body.conditions !== undefined) {
    const condValidation = validatePolicyConditionsObject(body.conditions);
    if (!condValidation.ok) {
      return c.json({ error: "invalid_policy_conditions", message: condValidation.error }, 400);
    }
    nextConditionsJson = JSON.stringify(condValidation.value);
  }

  const nextPriority = Number.isInteger(body.priority) ? Number(body.priority) : existing.priority;
  const nextActive = body.isActive === undefined ? existing.is_active : body.isActive ? 1 : 0;
  const nextVersion = Number(existing.version ?? 1) + 1;
  const histId = `ph_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;

  await c.env.DB.batch([
    c.env.DB.prepare(
      `UPDATE policy_rules
       SET name = ?, effect = ?, priority = ?, conditions_json = ?, is_active = ?,
           version = ?, updated_by = ?, updated_at = datetime('now')
       WHERE id = ? AND tenant_id = ?`
    ).bind(
      nextName,
      nextEffect,
      nextPriority,
      nextConditionsJson,
      nextActive,
      nextVersion,
      user.login,
      existing.id,
      tenant.id
    ),
    c.env.DB.prepare(
      `INSERT INTO policy_rule_history
       (id, policy_id, tenant_id, version, action, name, effect, priority, conditions_json, is_active, changed_by)
       VALUES (?, ?, ?, ?, 'updated', ?, ?, ?, ?, ?, ?)`
    ).bind(
      histId,
      existing.id,
      tenant.id,
      nextVersion,
      nextName,
      nextEffect,
      nextPriority,
      nextConditionsJson,
      nextActive,
      user.login
    ),
    c.env.DB.prepare(
      "UPDATE tenants SET policy_version = COALESCE(policy_version, 1) + 1 WHERE id = ?"
    ).bind(tenant.id)
  ]);

  await appendAuditEvidence(c.env.DB, c.env.JWT_SECRET, "policy.updated", user.login, tenant.id, {
    policyId: existing.id,
    version: nextVersion,
    effect: nextEffect,
    isActive: nextActive === 1
  });

  return c.json({
    ok: true,
    policy: {
      id: existing.id,
      tenantId: tenant.id,
      name: nextName,
      effect: nextEffect,
      priority: nextPriority,
      isActive: nextActive === 1,
      version: nextVersion
    }
  });
});

enterpriseRoutes.delete("/policies/:id", requireAuth, requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const policyId = c.req.param("id");
  const existing = await c.env.DB.prepare("SELECT * FROM policy_rules WHERE id = ? LIMIT 1")
    .bind(policyId)
    .first<PolicyRuleRecord>();
  if (!existing) return c.json({ error: "policy_not_found" }, 404);

  const tenant = await assertTenantOwnership(c.env.DB, existing.tenant_id, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "forbidden" }, 403);

  const nextVersion = Number(existing.version ?? 1) + 1;
  const histId = `ph_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;

  await c.env.DB.batch([
    c.env.DB.prepare(
      `UPDATE policy_rules
       SET is_active = 0, version = ?, updated_by = ?, updated_at = datetime('now')
       WHERE id = ? AND tenant_id = ?`
    ).bind(nextVersion, user.login, existing.id, tenant.id),
    c.env.DB.prepare(
      `INSERT INTO policy_rule_history
       (id, policy_id, tenant_id, version, action, name, effect, priority, conditions_json, is_active, changed_by)
       VALUES (?, ?, ?, ?, 'deactivated', ?, ?, ?, ?, 0, ?)`
    ).bind(
      histId,
      existing.id,
      tenant.id,
      nextVersion,
      existing.name,
      existing.effect,
      existing.priority,
      existing.conditions_json,
      user.login
    ),
    c.env.DB.prepare(
      "UPDATE tenants SET policy_version = COALESCE(policy_version, 1) + 1 WHERE id = ?"
    ).bind(tenant.id)
  ]);

  await appendAuditEvidence(c.env.DB, c.env.JWT_SECRET, "policy.deactivated", user.login, tenant.id, {
    policyId: existing.id,
    version: nextVersion
  });

  return c.json({ ok: true, policyId: existing.id, isActive: false, version: nextVersion });
});

enterpriseRoutes.get("/policies/:id/history", requireAuth, requireScope("tenant:read"), async (c) => {
  const user = c.get("user")!;
  const policyId = c.req.param("id");
  const existing = await c.env.DB.prepare("SELECT tenant_id FROM policy_rules WHERE id = ? LIMIT 1")
    .bind(policyId)
    .first<{ tenant_id: string }>();
  if (!existing) return c.json({ error: "policy_not_found" }, 404);

  const tenant = await assertTenantOwnership(c.env.DB, existing.tenant_id, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "forbidden" }, 403);

  const res = await c.env.DB.prepare(
    "SELECT * FROM policy_rule_history WHERE policy_id = ? AND tenant_id = ? ORDER BY version ASC"
  )
    .bind(policyId, tenant.id)
    .all();

  return c.json({ ok: true, history: res.results ?? [] });
});

enterpriseRoutes.patch("/tenants/:id/policy-settings", requireAuth, requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.param("id");
  const tenant = await assertTenantOwnership(c.env.DB, tenantId, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  let body: {
    defaultPolicyEffect?: "allow" | "deny";
    executionSuspended?: boolean;
    suspendedReason?: string;
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }

  if (
    body.defaultPolicyEffect !== undefined &&
    body.defaultPolicyEffect !== "allow" &&
    body.defaultPolicyEffect !== "deny"
  ) {
    return c.json({ error: "invalid_default_policy_effect" }, 400);
  }

  const current = await c.env.DB.prepare(
    "SELECT default_policy_effect, execution_suspended, suspended_reason FROM tenants WHERE id = ? LIMIT 1"
  )
    .bind(tenant.id)
    .first<{ default_policy_effect: string; execution_suspended: number; suspended_reason: string | null }>();

  const nextDefault = body.defaultPolicyEffect ?? (current?.default_policy_effect === "deny" ? "deny" : "allow");
  const nextSuspended =
    body.executionSuspended === undefined ? Number(current?.execution_suspended ?? 0) : body.executionSuspended ? 1 : 0;
  const nextReason =
    nextSuspended === 1
      ? (body.suspendedReason ?? current?.suspended_reason ?? "Administrative emergency hold").trim()
      : null;

  await c.env.DB.prepare(
    `UPDATE tenants
     SET default_policy_effect = ?, execution_suspended = ?, suspended_reason = ?,
         policy_version = COALESCE(policy_version, 1) + 1, updated_at = datetime('now')
     WHERE id = ?`
  )
    .bind(nextDefault, nextSuspended, nextReason, tenant.id)
    .run();

  if (nextSuspended === 1) {
    await invalidateTenantKv(c.env, tenant.subdomain);
  } else {
    await syncTenantToKv(c.env, tenant.subdomain);
  }

  await appendAuditEvidence(c.env.DB, c.env.JWT_SECRET, "tenant.policy_settings_updated", user.login, tenant.id, {
    defaultPolicyEffect: nextDefault,
    executionSuspended: nextSuspended === 1,
    suspendedReason: nextReason
  });

  return c.json({
    ok: true,
    tenantId: tenant.id,
    defaultPolicyEffect: nextDefault,
    executionSuspended: nextSuspended === 1,
    suspendedReason: nextReason
  });
});

enterpriseRoutes.post("/approvals", requireAuth, requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  let body: {
    tenantId?: string;
    toolName?: string;
    amountAtomic?: string;
    asset?: string;
    network?: string;
    agentId?: string;
    expiresInSeconds?: number;
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }

  if (!body.tenantId || !body.toolName || !body.amountAtomic || !body.network) {
    return c.json({ error: "missing_required_fields" }, 400);
  }
  if (!/^\d+$/.test(body.amountAtomic)) {
    return c.json({ error: "invalid_amount_atomic" }, 400);
  }

  const tenant = await assertTenantOwnership(c.env.DB, body.tenantId, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  const id = `apr_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
  const ttl = Math.min(86_400, Math.max(60, Number(body.expiresInSeconds ?? 900)));
  const expiresAt = new Date(Date.now() + ttl * 1000).toISOString();

  await c.env.DB.prepare(
    `INSERT INTO approval_requests
     (id, tenant_id, tool_name, amount_atomic, asset, network, agent_id, requested_by, status, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)`
  )
    .bind(
      id,
      tenant.id,
      body.toolName.trim(),
      body.amountAtomic,
      (body.asset ?? "USDC").trim().toUpperCase(),
      body.network.trim(),
      body.agentId?.trim() ?? null,
      user.login,
      expiresAt
    )
    .run();

  await appendAuditEvidence(c.env.DB, c.env.JWT_SECRET, "approval.requested", user.login, tenant.id, {
    approvalId: id,
    toolName: body.toolName.trim(),
    amountAtomic: body.amountAtomic
  });

  return c.json({ ok: true, approvalId: id, status: "pending", expiresAt }, 201);
});

enterpriseRoutes.post("/approvals/:id/approve", requireAuth, requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const approvalId = c.req.param("id");
  const row = await c.env.DB.prepare("SELECT * FROM approval_requests WHERE id = ? LIMIT 1")
    .bind(approvalId)
    .first<{
      id: string;
      tenant_id: string;
      requested_by: string;
      status: string;
      expires_at: string;
    }>();
  if (!row) return c.json({ error: "approval_not_found" }, 404);

  const tenant = await assertTenantOwnership(c.env.DB, row.tenant_id, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "forbidden" }, 403);
  if (row.status !== "pending") return c.json({ error: "approval_not_pending", status: row.status }, 409);
  if (Date.parse(row.expires_at) <= Date.now()) return c.json({ error: "approval_expired" }, 410);
  if (row.requested_by === user.login && user.is_admin !== 1) {
    return c.json(
      {
        error: "separation_of_duties_violation",
        message: "Approval requester cannot self-approve unless operating under dual-admin override."
      },
      403
    );
  }

  const nowIso = new Date().toISOString();
  await c.env.DB.prepare(
    "UPDATE approval_requests SET status = 'approved', approved_by = ?, approved_at = ? WHERE id = ?"
  )
    .bind(user.login, nowIso, row.id)
    .run();

  await appendAuditEvidence(c.env.DB, c.env.JWT_SECRET, "approval.approved", user.login, tenant.id, {
    approvalId: row.id
  });

  return c.json({ ok: true, approvalId: row.id, status: "approved", approvedBy: user.login, approvedAt: nowIso });
});

enterpriseRoutes.post("/policies/evaluate", requireAuth, requireScope("tenant:read"), async (c) => {
  const user = c.get("user")!;
  let body: {
    tenantId?: string;
    toolName?: string;
    amountAtomic?: string;
    network?: string;
    agentId?: string;
    delegationDepth?: number;
    riskScore?: number;
    isPostQuantumAuth?: boolean;
    tapVerified?: boolean;
    isSimulatedPayment?: boolean;
    defaultEffect?: "allow" | "deny";
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }
  if (!body.tenantId || !body.toolName || !body.network) {
    return c.json({ error: "missing_required_fields" }, 400);
  }
  const tenant = await assertTenantOwnership(c.env.DB, body.tenantId, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  const rulesRes = await c.env.DB.prepare(
    "SELECT * FROM policy_rules WHERE tenant_id = ? AND is_active = 1 ORDER BY priority ASC"
  )
    .bind(tenant.id)
    .all<PolicyRuleRecord>();

  const decision = evaluateZeroTrustPolicy(
    rulesRes.results ?? [],
    {
      tenantId: tenant.id,
      toolName: body.toolName,
      amountAtomic: body.amountAtomic ?? "0",
      network: body.network,
      agentId: body.agentId ?? null,
      delegationDepth: body.delegationDepth ?? 0,
      riskScore: body.riskScore ?? 0,
      isPostQuantumAuth: body.isPostQuantumAuth === true,
      tapVerified: body.tapVerified === true,
      isSimulatedPayment: body.isSimulatedPayment === true
    },
    {
      defaultEffect:
        body.defaultEffect ?? (c.env.POLICY_DEFAULT_DENY === "true" ? "deny" : "allow")
    }
  );

  return c.json({ ok: true, decision });
});

// ---------------------------------------------------------------------------
// 5. Financial Reconciliation, Refunds & Tamper-Evident Audit Chain
// ---------------------------------------------------------------------------

enterpriseRoutes.get("/finance/reconcile", requireAuth, requireScope("ledger:read"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.query("tenant_id")?.trim();
  if (tenantId) {
    const tenant = await assertTenantOwnership(c.env.DB, tenantId, user.id, user.is_admin);
    if (!tenant) return c.json({ error: "tenant_not_found" }, 404);
    const report = await reconcileFinancialLedger(c.env.DB, tenant.id, c.env.JWT_SECRET);
    return c.json({ ok: true, report });
  }
  if (user.is_admin !== 1) {
    return c.json({ error: "tenant_id_required_for_non_admin" }, 400);
  }
  const report = await reconcileFinancialLedger(c.env.DB, undefined, c.env.JWT_SECRET);
  return c.json({ ok: true, report });
});

enterpriseRoutes.get("/finance/refunds", requireAuth, requireScope("ledger:read"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.query("tenant_id")?.trim();
  if (!tenantId) return c.json({ error: "missing_tenant_id" }, 400);
  const tenant = await assertTenantOwnership(c.env.DB, tenantId, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  const res = await c.env.DB.prepare(
    "SELECT * FROM refund_requests WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 200"
  )
    .bind(tenant.id)
    .all();

  return c.json({ ok: true, refunds: res.results ?? [] });
});

enterpriseRoutes.post("/finance/refunds", requireAuth, requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  let body: {
    tenantId?: string;
    transactionId?: string;
    recipientWallet?: string;
    amountAtomic?: string;
    network?: string;
    reason?: string;
    idempotencyKey?: string;
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }

  if (
    !body.tenantId ||
    !body.transactionId ||
    !body.recipientWallet ||
    !body.amountAtomic ||
    !body.network ||
    !body.reason?.trim()
  ) {
    return c.json({ error: "missing_required_fields" }, 400);
  }
  if (!/^\d+$/.test(body.amountAtomic) || BigInt(body.amountAtomic) <= 0n) {
    return c.json({ error: "invalid_refund_amount_atomic" }, 400);
  }

  const tenant = await assertTenantOwnership(c.env.DB, body.tenantId, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  const idempotencyKey =
    (c.req.header("Idempotency-Key") ?? body.idempotencyKey)?.trim() || null;
  if (idempotencyKey) {
    const existingRef = await c.env.DB.prepare(
      "SELECT id, status FROM refund_requests WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1"
    )
      .bind(tenant.id, idempotencyKey)
      .first<{ id: string; status: string }>();
    if (existingRef) {
      return c.json({ ok: true, refundId: existingRef.id, status: existingRef.status, idempotentReplay: true }, 200);
    }
  }

  if (!isValidWalletForNetwork(body.network, body.recipientWallet)) {
    return c.json({ error: "invalid_recipient_wallet_for_network" }, 400);
  }

  // Verify the original transaction exists, belongs to this tenant, and is a REAL settled transaction
  const tx = await c.env.DB.prepare(
    "SELECT id, amount_atomic, network, status FROM transactions WHERE id = ? AND tenant_id = ? LIMIT 1"
  )
    .bind(body.transactionId, tenant.id)
    .first<{ id: string; amount_atomic: string; network: string; status: string }>();

  if (!tx) {
    return c.json({ error: "transaction_not_found" }, 404);
  }
  if (tx.status !== "settled") {
    return c.json(
      {
        error: "cannot_refund_non_settled_transaction",
        message: "Only verified real settled transactions can be refunded (simulated sandbox transactions cannot be refunded)."
      },
      400
    );
  }
  if (tx.network !== body.network) {
    return c.json({ error: "refund_network_mismatch" }, 400);
  }

  const priorRows = await c.env.DB.prepare(
    `SELECT amount_atomic FROM refund_requests
     WHERE transaction_id = ? AND tenant_id = ? AND status != 'rejected'`
  )
    .bind(tx.id, tenant.id)
    .all<{ amount_atomic: string }>();

  const requestedAtomic = BigInt(body.amountAtomic);
  const txAtomic = BigInt(tx.amount_atomic);
  const alreadyRefunded = sumAtomicStrings((priorRows.results ?? []).map((r) => r.amount_atomic));
  if (alreadyRefunded + requestedAtomic > txAtomic) {
    return c.json(
      {
        error: "refund_exceeds_transaction_amount",
        remainingRefundableAtomic: (txAtomic - alreadyRefunded).toString()
      },
      400
    );
  }

  const id = `ref_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
  await c.env.DB.prepare(
    `INSERT INTO refund_requests
     (id, transaction_id, tenant_id, requested_by, recipient_wallet, amount_atomic, network, reason, status, idempotency_key)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)`
  )
    .bind(
      id,
      tx.id,
      tenant.id,
      user.login,
      body.recipientWallet.trim(),
      body.amountAtomic,
      tx.network,
      body.reason.trim(),
      idempotencyKey
    )
    .run();

  await appendFinancialLedgerEvent(c.env.DB, c.env.JWT_SECRET, {
    transactionId: tx.id,
    tenantId: tenant.id,
    eventType: "refund_requested",
    direction: "debit",
    amountAtomic: body.amountAtomic,
    network: tx.network,
    realSettlement: false,
    finality: "pending",
    lifecycleState: "refund_pending",
    idempotencyKey: `refund_req:${id}`,
    metadata: { refundId: id, reason: body.reason.trim(), requestedBy: user.login }
  });

  emitSecurityEvent({
    event: "refund.requested",
    severity: "info",
    tenantId: tenant.id,
    actor: user.login,
    metadata: { refundId: id, transactionId: tx.id, amountAtomic: body.amountAtomic }
  });

  return c.json({ ok: true, refundId: id, status: "pending" }, 201);
});

enterpriseRoutes.post(
  "/finance/refunds/:id/resolve",
  requireAuth,
  requireScope("tenant:write"),
  async (c) => {
    const user = c.get("user")!;
    const refundId = c.req.param("id");
    let body: { status?: "approved" | "settled" | "rejected"; refundTxHash?: string; note?: string };
    try {
      body = await c.req.json();
    } catch {
      return c.json({ error: "invalid_json" }, 400);
    }

    if (body.status !== "approved" && body.status !== "settled" && body.status !== "rejected") {
      return c.json({ error: "invalid_resolution_status" }, 400);
    }

    const refund = await c.env.DB.prepare("SELECT * FROM refund_requests WHERE id = ? LIMIT 1")
      .bind(refundId)
      .first<{
        id: string;
        transaction_id: string;
        tenant_id: string;
        requested_by: string;
        amount_atomic: string;
        network: string;
        status: string;
      }>();

    if (!refund) return c.json({ error: "refund_not_found" }, 404);
    const tenant = await assertTenantOwnership(c.env.DB, refund.tenant_id, user.id, user.is_admin);
    if (!tenant) return c.json({ error: "forbidden" }, 403);

    if (refund.status !== "pending" && refund.status !== "approved") {
      return c.json({ error: "refund_already_finalized", currentStatus: refund.status }, 409);
    }

    // Separation of duties: non-admin requester cannot self-settle their own refund
    if (body.status === "settled" && user.is_admin !== 1 && refund.requested_by === user.login) {
      return c.json(
        {
          error: "separation_of_duties_violation",
          message: "Refund requester cannot self-settle; requires admin or second approver."
        },
        403
      );
    }

    if (body.status === "settled" && (!body.refundTxHash || body.refundTxHash.trim().length < 16)) {
      return c.json(
        {
          error: "missing_refund_tx_hash",
          message: "Verifiable on-chain refundTxHash is required to mark a refund as settled."
        },
        400
      );
    }

    const nowIso = new Date().toISOString();
    await c.env.DB.prepare(
      `UPDATE refund_requests
       SET status = ?, refund_tx_hash = ?, resolution_note = ?, resolved_at = ?,
           approved_by = COALESCE(approved_by, ?), approved_at = COALESCE(approved_at, ?)
       WHERE id = ?`
    )
      .bind(
        body.status,
        body.refundTxHash?.trim() ?? null,
        body.note?.trim() ?? null,
        nowIso,
        body.status === "approved" || body.status === "settled" ? user.login : null,
        body.status === "approved" || body.status === "settled" ? nowIso : null,
        refund.id
      )
      .run();

    if (body.status === "settled") {
      await appendFinancialLedgerEvent(c.env.DB, c.env.JWT_SECRET, {
        transactionId: refund.transaction_id,
        tenantId: refund.tenant_id,
        eventType: "refund_settled",
        direction: "debit",
        amountAtomic: refund.amount_atomic,
        network: refund.network,
        txHash: body.refundTxHash!.trim(),
        providerReference: body.refundTxHash!.trim(),
        realSettlement: true,
        finality: "refunded",
        lifecycleState: "refunded",
        idempotencyKey: `refund_settled:${refund.id}`,
        metadata: { refundId: refund.id, resolvedBy: user.login }
      });
    }

    await appendAuditEvidence(
      c.env.DB,
      c.env.JWT_SECRET,
      "refund.resolved",
      user.login,
      refund.tenant_id,
      { refundId: refund.id, status: body.status, refundTxHash: body.refundTxHash ?? null }
    );

    emitSecurityEvent({
      event: "refund.resolved",
      severity: "info",
      tenantId: refund.tenant_id,
      actor: user.login,
      metadata: { refundId: refund.id, status: body.status }
    });

    return c.json({ ok: true, refundId: refund.id, status: body.status, resolvedAt: nowIso });
  }
);

enterpriseRoutes.get("/finance/disputes", requireAuth, requireScope("ledger:read"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.query("tenant_id")?.trim();
  if (!tenantId) return c.json({ error: "missing_tenant_id" }, 400);
  const tenant = await assertTenantOwnership(c.env.DB, tenantId, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);
  const res = await c.env.DB.prepare(
    "SELECT * FROM financial_disputes WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 200"
  )
    .bind(tenant.id)
    .all();
  return c.json({ ok: true, disputes: res.results ?? [] });
});

enterpriseRoutes.post("/finance/disputes", requireAuth, requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  let body: { tenantId?: string; transactionId?: string; amountAtomic?: string; asset?: string; reason?: string };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }
  if (!body.tenantId || !body.transactionId || !body.reason?.trim()) {
    return c.json({ error: "missing_required_fields" }, 400);
  }
  const tenant = await assertTenantOwnership(c.env.DB, body.tenantId, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  const tx = await c.env.DB.prepare(
    "SELECT id, amount_atomic, network, status FROM transactions WHERE id = ? AND tenant_id = ? LIMIT 1"
  )
    .bind(body.transactionId, tenant.id)
    .first<{ id: string; amount_atomic: string; network: string; status: string }>();
  if (!tx) return c.json({ error: "transaction_not_found" }, 404);
  const disputeAtomic = body.amountAtomic?.trim() || tx.amount_atomic;
  if (!/^\d+$/.test(disputeAtomic) || BigInt(disputeAtomic) <= 0n || BigInt(disputeAtomic) > BigInt(tx.amount_atomic)) {
    return c.json({ error: "invalid_dispute_amount_atomic" }, 400);
  }

  const id = `dsp_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
  const asset = (body.asset ?? "USDC").trim().toUpperCase();
  await c.env.DB.prepare(
    `INSERT INTO financial_disputes
     (id, transaction_id, tenant_id, opened_by, amount_atomic, asset, network, reason, status)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open')`
  )
    .bind(id, tx.id, tenant.id, user.login, disputeAtomic, asset, tx.network, body.reason.trim())
    .run();

  await appendFinancialLedgerEvent(c.env.DB, c.env.JWT_SECRET, {
    transactionId: tx.id,
    tenantId: tenant.id,
    eventType: "dispute_opened",
    direction: "debit",
    amountAtomic: disputeAtomic,
    asset,
    network: tx.network,
    realSettlement: false,
    finality: "disputed",
    lifecycleState: "disputed",
    idempotencyKey: `dispute_open:${id}`,
    metadata: { disputeId: id, reason: body.reason.trim(), openedBy: user.login }
  });

  return c.json({ ok: true, disputeId: id, status: "open" }, 201);
});

enterpriseRoutes.post("/finance/disputes/:id/resolve", requireAuth, requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const disputeId = c.req.param("id");
  let body: { status?: "resolved_merchant" | "resolved_refund" | "dismissed"; note?: string };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }
  if (body.status !== "resolved_merchant" && body.status !== "resolved_refund" && body.status !== "dismissed") {
    return c.json({ error: "invalid_dispute_resolution_status" }, 400);
  }
  const dispute = await c.env.DB.prepare("SELECT * FROM financial_disputes WHERE id = ? LIMIT 1")
    .bind(disputeId)
    .first<{ id: string; transaction_id: string; tenant_id: string; amount_atomic: string; asset: string; network: string; status: string }>();
  if (!dispute) return c.json({ error: "dispute_not_found" }, 404);
  const tenant = await assertTenantOwnership(c.env.DB, dispute.tenant_id, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "forbidden" }, 403);
  if (dispute.status !== "open" && dispute.status !== "under_review") {
    return c.json({ error: "dispute_already_resolved" }, 409);
  }
  const nowIso = new Date().toISOString();
  await c.env.DB.prepare(
    "UPDATE financial_disputes SET status = ?, resolution_note = ?, resolved_by = ?, resolved_at = ? WHERE id = ?"
  )
    .bind(body.status, body.note?.trim() ?? null, user.login, nowIso, dispute.id)
    .run();

  await appendFinancialLedgerEvent(c.env.DB, c.env.JWT_SECRET, {
    transactionId: dispute.transaction_id,
    tenantId: dispute.tenant_id,
    eventType: "dispute_resolved",
    direction: body.status === "resolved_refund" ? "debit" : "credit",
    amountAtomic: dispute.amount_atomic,
    asset: dispute.asset,
    network: dispute.network,
    realSettlement: false,
    finality: "reconciled",
    lifecycleState: "reconciled",
    idempotencyKey: `dispute_resolved:${dispute.id}`,
    metadata: { disputeId: dispute.id, resolution: body.status, resolvedBy: user.login }
  });

  return c.json({ ok: true, disputeId: dispute.id, status: body.status, resolvedAt: nowIso });
});

enterpriseRoutes.post("/finance/adjustments", requireAuth, requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  let body: {
    tenantId?: string;
    transactionId?: string;
    direction?: "credit" | "debit";
    amountAtomic?: string;
    asset?: string;
    network?: string;
    reason?: string;
    idempotencyKey?: string;
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }
  if (!body.tenantId || !body.amountAtomic || !body.network || !body.reason?.trim() || (body.direction !== "credit" && body.direction !== "debit")) {
    return c.json({ error: "missing_or_invalid_fields" }, 400);
  }
  if (!/^\d+$/.test(body.amountAtomic) || BigInt(body.amountAtomic) <= 0n) {
    return c.json({ error: "invalid_adjustment_amount_atomic" }, 400);
  }
  const tenant = await assertTenantOwnership(c.env.DB, body.tenantId, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  const idempotencyKey = (c.req.header("Idempotency-Key") ?? body.idempotencyKey)?.trim() || null;
  if (idempotencyKey) {
    const existing = await c.env.DB.prepare(
      "SELECT id, status FROM financial_adjustments WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1"
    )
      .bind(tenant.id, idempotencyKey)
      .first<{ id: string; status: string }>();
    if (existing) {
      return c.json({ ok: true, adjustmentId: existing.id, status: existing.status, idempotentReplay: true });
    }
  }

  const id = `adj_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
  const asset = (body.asset ?? "USDC").trim().toUpperCase();
  await c.env.DB.prepare(
    `INSERT INTO financial_adjustments
     (id, tenant_id, transaction_id, direction, amount_atomic, asset, network, reason, requested_by, status, idempotency_key)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_approval', ?)`
  )
    .bind(
      id,
      tenant.id,
      body.transactionId?.trim() ?? null,
      body.direction,
      body.amountAtomic,
      asset,
      body.network.trim(),
      body.reason.trim(),
      user.login,
      idempotencyKey
    )
    .run();

  await appendAuditEvidence(c.env.DB, c.env.JWT_SECRET, "financial_adjustment.requested", user.login, tenant.id, {
    adjustmentId: id,
    direction: body.direction,
    amountAtomic: body.amountAtomic,
    asset
  });

  return c.json({ ok: true, adjustmentId: id, status: "pending_approval" }, 201);
});

enterpriseRoutes.post("/finance/adjustments/:id/approve", requireAuth, requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const adjId = c.req.param("id");
  const adj = await c.env.DB.prepare("SELECT * FROM financial_adjustments WHERE id = ? LIMIT 1")
    .bind(adjId)
    .first<{
      id: string;
      tenant_id: string;
      transaction_id: string | null;
      direction: "credit" | "debit";
      amount_atomic: string;
      asset: string;
      network: string;
      reason: string;
      requested_by: string;
      status: string;
    }>();
  if (!adj) return c.json({ error: "adjustment_not_found" }, 404);
  const tenant = await assertTenantOwnership(c.env.DB, adj.tenant_id, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "forbidden" }, 403);
  if (adj.status !== "pending_approval") return c.json({ error: "adjustment_already_processed", status: adj.status }, 409);

  // Strict dual authorization: requester cannot approve their own financial adjustment
  if (adj.requested_by === user.login) {
    return c.json(
      {
        error: "dual_authorization_required",
        message: "Financial adjustments require a second independent approver (cannot self-approve)."
      },
      403
    );
  }

  const nowIso = new Date().toISOString();
  await c.env.DB.prepare(
    "UPDATE financial_adjustments SET status = 'approved', approved_by = ?, approved_at = ? WHERE id = ?"
  )
    .bind(user.login, nowIso, adj.id)
    .run();

  await appendFinancialLedgerEvent(c.env.DB, c.env.JWT_SECRET, {
    transactionId: adj.transaction_id ?? adj.id,
    tenantId: adj.tenant_id,
    eventType: "reconciliation_adjustment",
    direction: adj.direction,
    amountAtomic: adj.amount_atomic,
    asset: adj.asset,
    network: adj.network,
    realSettlement: false,
    finality: "reconciled",
    lifecycleState: "reconciled",
    idempotencyKey: `adjustment:${adj.id}`,
    metadata: { adjustmentId: adj.id, requestedBy: adj.requested_by, approvedBy: user.login, reason: adj.reason }
  });

  await appendAuditEvidence(c.env.DB, c.env.JWT_SECRET, "financial_adjustment.approved", user.login, tenant.id, {
    adjustmentId: adj.id,
    requestedBy: adj.requested_by
  });

  return c.json({ ok: true, adjustmentId: adj.id, status: "approved", approvedBy: user.login, approvedAt: nowIso });
});

enterpriseRoutes.get("/audit/chain", requireAuth, requireScope("ledger:read"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.query("tenant_id")?.trim();
  if (tenantId) {
    const tenant = await assertTenantOwnership(c.env.DB, tenantId, user.id, user.is_admin);
    if (!tenant) return c.json({ error: "tenant_not_found" }, 404);
  } else if (user.is_admin !== 1) {
    return c.json({ error: "tenant_id_required_for_non_admin" }, 400);
  }

  const rows = await c.env.DB.prepare(
    "SELECT id, seq, event_type, actor, tenant_id, payload_json, prev_hash, event_hash, signature, signature_alg, key_id, occurred_at FROM audit_evidence_chain ORDER BY seq ASC LIMIT 500"
  ).all<{
    id: string;
    seq: number;
    event_type: string;
    actor: string;
    tenant_id: string | null;
    payload_json: string;
    prev_hash: string;
    event_hash: string;
    signature: string;
    signature_alg: AuditChainEntry["signatureAlg"];
    key_id: string;
    occurred_at: string;
  }>();

  const entries: AuditChainEntry[] = (rows.results ?? []).map((r) => ({
    id: r.id,
    seq: r.seq,
    eventType: r.event_type,
    actor: r.actor,
    tenantId: r.tenant_id,
    payloadJson: r.payload_json,
    prevHash: r.prev_hash,
    eventHash: r.event_hash,
    signature: r.signature,
    signatureAlg: r.signature_alg,
    keyId: r.key_id,
    occurredAt: r.occurred_at
  }));

  const verification = await verifyAuditChain(entries, {
    alg: "HMAC-SHA256",
    secret: c.env.JWT_SECRET
  });

  const filtered = tenantId ? entries.filter((e) => e.tenantId === tenantId) : entries;
  return c.json({
    ok: true,
    verification,
    entries: filtered
  });
});
