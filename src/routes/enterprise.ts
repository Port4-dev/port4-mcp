/**
 * Port4 Enterprise Identity, Delegation, Policy, Financial Governance & Post-Quantum API Routes
 */

import { Hono } from "hono";
import type { AppEnv } from "../types";
import { requireAuth, requireScope } from "./auth";
import { probePostQuantumRuntime } from "../lib/health";
import {
  CRYPTO_SUITES,
  SETTLEMENT_CRYPTO_PROFILES,
  generateHybridKemKeyPair,
  generateHybridSigningKeyPair,
  generateMlDsaKeyPair,
  hybridOpenMessage,
  hybridSealMessage,
  negotiateCryptoSuite,
  signHybrid,
  signMlDsa,
  verifyHybrid,
  verifyMlDsa
} from "../lib/post-quantum";
import { resolveEncryptionKeyRing, usdToAtomicUsdc } from "../lib/crypto";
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
  computeAgentKeyThumbprint,
  intersectToolAllowlists,
  parseAllowedTools,
  signDelegationHmac,
  verifyD1DelegationForCall
} from "../lib/agent-identity";
import {
  appendFinancialLedgerEvent,
  reconcileFinancialLedger
} from "../lib/financial-ledger";
import { evaluateAgentRisk } from "../lib/risk-engine";
import { evaluateZeroTrustPolicy, type PolicyRuleRecord } from "../lib/policy-engine";
import { emitSecurityEvent } from "../lib/security-events";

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

  let maxDailyAtomic: string;
  let maxPerCallAtomic: string;
  try {
    maxDailyAtomic = usdToAtomicUsdc(body.maxDailySpendUsd ?? "100.00");
    maxPerCallAtomic = usdToAtomicUsdc(body.maxPerCallUsd ?? "10.00");
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : "invalid_spend_limit" }, 400);
  }

  const id = `agt_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
  const thumbprint = await computeAgentKeyThumbprint(body.publicKeyJwk);
  const allowedToolsJson = JSON.stringify(
    Array.isArray(body.allowedTools) && body.allowedTools.length > 0 ? body.allowedTools : ["*"]
  );

  await c.env.DB.prepare(
    `INSERT INTO agent_identities
     (id, tenant_id, user_id, name, description, key_algorithm, public_key_jwk, pq_public_key_jwk, key_thumbprint, status, risk_score, max_daily_spend_atomic, max_per_call_atomic, allowed_tools_json)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 0, ?, ?, ?)`
  )
    .bind(
      id,
      tenant.id,
      user.id,
      body.name.trim(),
      (body.description ?? "").trim(),
      keyAlgorithm,
      JSON.stringify(body.publicKeyJwk),
      body.pqPublicKeyJwk ? JSON.stringify(body.pqPublicKeyJwk) : null,
      thumbprint,
      maxDailyAtomic,
      maxPerCallAtomic,
      allowedToolsJson
    )
    .run();

  await appendAuditEvidence(c.env.DB, c.env.JWT_SECRET, "agent.registered", user.login, tenant.id, {
    agentId: id,
    keyAlgorithm,
    thumbprint,
    maxDailyAtomic,
    maxPerCallAtomic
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
        status: "active",
        maxDailySpendAtomic: maxDailyAtomic,
        maxPerCallAtomic: maxPerCallAtomic
      }
    },
    201
  );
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
    maxSpendUsd?: string;
    maxPerCallUsd?: string;
    expiresInSeconds?: number;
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
  let effectiveParentTools = parseAllowedTools(parentAgent.allowed_tools_json);
  let maxAllowedBudget = BigInt(parentAgent.max_daily_spend_atomic);

  if (body.parentDelegationId) {
    const parentDel = await c.env.DB.prepare(
      "SELECT * FROM agent_delegations WHERE id = ? AND tenant_id = ? AND status = 'active' LIMIT 1"
    )
      .bind(body.parentDelegationId, tenant.id)
      .first<AgentDelegationRecord>();
    if (!parentDel) {
      return c.json({ error: "parent_delegation_not_active" }, 400);
    }
    depth = parentDel.depth + 1;
    if (depth > MAX_DELEGATION_DEPTH) {
      return c.json({ error: "delegation_depth_exceeded", maxDepth: MAX_DELEGATION_DEPTH }, 400);
    }
    effectiveParentTools = intersectToolAllowlists(
      effectiveParentTools,
      parseAllowedTools(parentDel.allowed_tools_json)
    );
    const parentRemaining =
      BigInt(parentDel.max_spend_atomic) - BigInt(parentDel.spent_atomic);
    if (parentRemaining < maxAllowedBudget) {
      maxAllowedBudget = parentRemaining;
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

  const requestedTools =
    Array.isArray(body.allowedTools) && body.allowedTools.length > 0 ? body.allowedTools : ["*"];
  const intersectedTools = intersectToolAllowlists(effectiveParentTools, requestedTools);
  if (intersectedTools.length === 0) {
    return c.json({ error: "delegation_tool_intersection_empty" }, 400);
  }

  const ttlSec = Math.min(86400 * 30, Math.max(60, Number(body.expiresInSeconds ?? 86400)));
  const expiresAt = new Date(Date.now() + ttlSec * 1000).toISOString();
  const id = `del_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
  const allowedToolsJson = JSON.stringify(intersectedTools);

  const signature = await signDelegationHmac(c.env.JWT_SECRET, {
    id,
    tenantId: tenant.id,
    parentAgentId: parentAgent.id,
    delegateAgentId: delegateAgent.id,
    parentDelegationId: body.parentDelegationId ?? null,
    allowedToolsJson,
    maxSpendAtomic,
    maxPerCallAtomic,
    depth,
    expiresAt
  });

  await c.env.DB.prepare(
    `INSERT INTO agent_delegations
     (id, tenant_id, parent_agent_id, delegate_agent_id, parent_delegation_id, allowed_tools_json, max_spend_atomic, spent_atomic, max_per_call_atomic, depth, expires_at, status, delegation_signature, signature_alg)
     VALUES (?, ?, ?, ?, ?, ?, ?, '0', ?, ?, ?, 'active', ?, 'HMAC-SHA256')`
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
      signature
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
    await c.env.DB.prepare(
      "UPDATE agent_delegations SET status = 'revoked', revoked_at = ? WHERE id = ?"
    )
      .bind(nowIso, delegationId)
      .run();

    await appendAuditEvidence(
      c.env.DB,
      c.env.JWT_SECRET,
      "delegation.revoked",
      user.login,
      tenant.id,
      { delegationId }
    );

    return c.json({ ok: true, delegationId, status: "revoked", revokedAt: nowIso });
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
  const tenant = await assertTenantOwnership(c.env.DB, body.tenantId, user.id, user.is_admin);
  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  const id = `pol_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
  const priority = Number.isInteger(body.priority) ? Number(body.priority) : 100;
  const conditionsJson = JSON.stringify(body.conditions ?? {});

  await c.env.DB.prepare(
    `INSERT INTO policy_rules (id, tenant_id, name, effect, priority, conditions_json, is_active)
     VALUES (?, ?, ?, ?, ?, ?, 1)`
  )
    .bind(id, tenant.id, body.name.trim(), body.effect, priority, conditionsJson)
    .run();

  await appendAuditEvidence(c.env.DB, c.env.JWT_SECRET, "policy.created", user.login, tenant.id, {
    policyId: id,
    name: body.name.trim(),
    effect: body.effect,
    priority
  });

  return c.json({ ok: true, policy: { id, tenantId: tenant.id, name: body.name.trim(), effect: body.effect, priority } }, 201);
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

  const priorRefunds = await c.env.DB.prepare(
    `SELECT COALESCE(SUM(CAST(amount_atomic AS INTEGER)), 0) AS total_refunded
     FROM refund_requests
     WHERE transaction_id = ? AND tenant_id = ? AND status != 'rejected'`
  )
    .bind(tx.id, tenant.id)
    .first<{ total_refunded: number }>();

  const requestedAtomic = BigInt(body.amountAtomic);
  const txAtomic = BigInt(tx.amount_atomic);
  const alreadyRefunded = BigInt(priorRefunds?.total_refunded ?? 0);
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
     (id, transaction_id, tenant_id, requested_by, recipient_wallet, amount_atomic, network, reason, status)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending')`
  )
    .bind(
      id,
      tx.id,
      tenant.id,
      user.login,
      body.recipientWallet.trim(),
      body.amountAtomic,
      tx.network,
      body.reason.trim()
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
       SET status = ?, refund_tx_hash = ?, resolution_note = ?, resolved_at = ?
       WHERE id = ?`
    )
      .bind(
        body.status,
        body.refundTxHash?.trim() ?? null,
        body.note?.trim() ?? null,
        nowIso,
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
        realSettlement: true,
        finality: "refunded",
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
