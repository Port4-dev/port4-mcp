/**
 * Port4 Agent Identity, Proof-of-Possession & Hierarchical Delegation Engine
 *
 * Implements verifiable machine identities and cryptographically signed
 * multi-hop Agent Delegation chains:
 * - Proof-of-Possession (PoP) challenge-response enrollment (pure PQ, Ed25519, or Hybrid)
 * - Strict identity lifecycle: pending_enrollment | active | suspended | revoked | expired | key_rotation_pending
 * - Zero-trust least privilege: default empty tool allowlist, full intersection across parent -> delegation -> child
 * - Overflow-safe arbitrary-precision BigInt budget reservations with optimistic CAS in D1
 * - PQ-only mode enforcement (blocks HMAC-SHA256 delegations when POST_QUANTUM_ONLY=true)
 */

import { hmacSha256Hex, sha256Hex, timingSafeEqualString } from "./crypto";
import {
  type HybridPublicKeyBundle,
  type HybridSignatureEnvelope,
  type MlDsaAlgorithm,
  isMlDsaAlgorithm,
  validateEd25519PublicKeyJwk,
  validateMlDsaPublicKeyJwk,
  verifyEd25519,
  verifyHybrid,
  verifyMlDsa
} from "./post-quantum";

export const MAX_DELEGATION_DEPTH = 3;

export type AgentLifecycleStatus =
  | "pending_enrollment"
  | "active"
  | "suspended"
  | "revoked"
  | "expired"
  | "key_rotation_pending";

export interface AgentIdentityRecord {
  id: string;
  tenant_id: string;
  user_id: string;
  name: string;
  description: string;
  key_algorithm: string;
  public_key_jwk: string;
  pq_public_key_jwk: string | null;
  key_thumbprint: string;
  status: AgentLifecycleStatus | string;
  risk_score: number;
  max_daily_spend_atomic: string;
  max_per_call_atomic: string;
  allowed_tools_json: string;
  created_at: string;
  revoked_at: string | null;
  expires_at?: string | null;
  rotated_at?: string | null;
  pending_public_key_jwk?: string | null;
  pending_pq_public_key_jwk?: string | null;
  key_version?: number;
  pop_verified_at?: string | null;
  daily_spent_atomic?: string;
  daily_spend_day?: string | null;
}

export interface AgentDelegationRecord {
  id: string;
  tenant_id: string;
  parent_agent_id: string;
  delegate_agent_id: string;
  parent_delegation_id: string | null;
  allowed_tools_json: string;
  max_spend_atomic: string;
  spent_atomic: string;
  max_per_call_atomic: string;
  depth: number;
  expires_at: string;
  status: "active" | "revoked" | "exhausted";
  delegation_signature: string;
  signature_alg: string;
  created_at: string;
  revoked_at: string | null;
  nonce?: string | null;
  allowed_networks_json?: string | null;
  allowed_assets_json?: string | null;
  parent_key_version?: number;
  version?: number;
}

export function parseAllowedTools(json: string | null | undefined): string[] {
  if (!json) return [];
  try {
    const parsed = JSON.parse(json) as unknown;
    if (Array.isArray(parsed)) {
      return parsed.filter((v): v is string => typeof v === "string" && v.trim().length > 0);
    }
  } catch {
    // ignore -> empty allowlist (fail closed)
  }
  return [];
}

export function isToolAllowed(allowedTools: string[], toolName: string): boolean {
  if (allowedTools.length === 0) return false;
  if (allowedTools.includes("*")) return true;
  return allowedTools.includes(toolName);
}

export function intersectToolAllowlists(parentTools: string[], childTools: string[]): string[] {
  if (parentTools.length === 0 || childTools.length === 0) return [];
  if (parentTools.includes("*")) return [...new Set(childTools)];
  if (childTools.includes("*")) return [...new Set(parentTools)];
  const parentSet = new Set(parentTools);
  return [...new Set(childTools.filter((t) => parentSet.has(t)))];
}

export function buildEnrollmentChallengeMessage(fields: {
  tenantId: string;
  agentId: string;
  keyAlgorithm: string;
  keyThumbprint: string;
  nonce: string;
  expiresAt: string;
}): string {
  return [
    "port4:agent-enrollment-pop:v1",
    fields.tenantId,
    fields.agentId,
    fields.keyAlgorithm,
    fields.keyThumbprint,
    fields.nonce,
    fields.expiresAt
  ].join("|");
}

/**
 * Verifies Proof-of-Possession (PoP) of the submitted public key(s) during agent enrollment or key rotation.
 * For `hybrid-ed25519-ml-dsa-65`, BOTH the Ed25519 signature AND the ML-DSA-65 signature must verify!
 */
export async function verifyAgentProofOfPossession(params: {
  keyAlgorithm: string;
  publicKeyJwk: JsonWebKey;
  pqPublicKeyJwk?: JsonWebKey | null;
  challengeMessage: string;
  signature: string;
  hybridEnvelope?: HybridSignatureEnvelope | null;
  classicalThumbprint?: string;
}): Promise<{ ok: true } | { ok: false; error: string }> {
  const alg = params.keyAlgorithm.trim();
  if (isMlDsaAlgorithm(alg)) {
    const check = validateMlDsaPublicKeyJwk(alg, params.publicKeyJwk);
    if (!check.ok) return check;
    const valid = await verifyMlDsa(alg, check.normalizedJwk, params.challengeMessage, params.signature);
    return valid ? { ok: true } : { ok: false, error: "pop_signature_invalid" };
  }

  if (alg === "Ed25519") {
    const check = validateEd25519PublicKeyJwk(params.publicKeyJwk);
    if (!check.ok) return check;
    const valid = await verifyEd25519(check.normalizedJwk, params.challengeMessage, params.signature);
    return valid ? { ok: true } : { ok: false, error: "pop_signature_invalid" };
  }

  if (alg === "hybrid-ed25519-ml-dsa-65") {
    const edCheck = validateEd25519PublicKeyJwk(params.publicKeyJwk);
    if (!edCheck.ok) return edCheck;
    const pqCheck = validateMlDsaPublicKeyJwk("ML-DSA-65", params.pqPublicKeyJwk);
    if (!pqCheck.ok) return { ok: false, error: `missing_or_invalid_pq_key:${pqCheck.error}` };

    let envelope = params.hybridEnvelope ?? null;
    if (!envelope && params.signature) {
      try {
        envelope = JSON.parse(params.signature) as HybridSignatureEnvelope;
      } catch {
        return { ok: false, error: "malformed_hybrid_pop_envelope" };
      }
    }
    if (!envelope) return { ok: false, error: "missing_hybrid_pop_signature" };

    const bundle: HybridPublicKeyBundle = {
      suite: "pq-hybrid-v1",
      mlDsaAlg: "ML-DSA-65",
      classicalPublicJwk: edCheck.normalizedJwk,
      pqPublicJwk: pqCheck.normalizedJwk,
      thumbprint: envelope.keyThumbprint
    };
    const hybridRes = await verifyHybrid(
      bundle,
      params.challengeMessage,
      envelope,
      "port4-agent-enrollment"
    );
    return hybridRes.ok
      ? { ok: true }
      : { ok: false, error: hybridRes.reason ?? "hybrid_pop_signature_invalid" };
  }

  return { ok: false, error: "unsupported_key_algorithm" };
}

export function buildDelegationCanonicalPayload(fields: {
  id: string;
  tenantId: string;
  parentAgentId: string;
  delegateAgentId: string;
  parentDelegationId: string | null;
  allowedToolsJson: string;
  maxSpendAtomic: string;
  maxPerCallAtomic: string;
  depth: number;
  expiresAt: string;
  nonce?: string | null;
  allowedNetworksJson?: string | null;
  allowedAssetsJson?: string | null;
  parentKeyVersion?: number;
}): string {
  if (fields.nonce) {
    return [
      "port4:delegation:v2",
      fields.id,
      fields.tenantId,
      fields.parentAgentId,
      fields.delegateAgentId,
      fields.parentDelegationId ?? "",
      fields.allowedToolsJson,
      fields.maxSpendAtomic,
      fields.maxPerCallAtomic,
      String(fields.depth),
      fields.expiresAt,
      fields.nonce,
      fields.allowedNetworksJson ?? "",
      fields.allowedAssetsJson ?? "",
      String(fields.parentKeyVersion ?? 1)
    ].join("|");
  }
  return [
    "port4:delegation:v1",
    fields.id,
    fields.tenantId,
    fields.parentAgentId,
    fields.delegateAgentId,
    fields.parentDelegationId ?? "",
    fields.allowedToolsJson,
    fields.maxSpendAtomic,
    fields.maxPerCallAtomic,
    String(fields.depth),
    fields.expiresAt
  ].join("|");
}

export async function signDelegationHmac(
  secret: string,
  fields: Parameters<typeof buildDelegationCanonicalPayload>[0]
): Promise<string> {
  const canonical = buildDelegationCanonicalPayload(fields);
  return hmacSha256Hex(secret, canonical);
}

export async function computeAgentKeyThumbprint(publicKeyJwk: JsonWebKey): Promise<string> {
  const sortedKeys = Object.keys(publicKeyJwk).sort();
  const canonicalObj: Record<string, unknown> = {};
  const raw = publicKeyJwk as unknown as Record<string, unknown>;
  for (const k of sortedKeys) {
    canonicalObj[k] = raw[k];
  }
  return sha256Hex(JSON.stringify(canonicalObj));
}

export interface DelegationCheckResult {
  ok: boolean;
  reason?: string;
  effectiveDepth: number;
  remainingSpendAtomic: string;
  chainIds: string[];
}

function parseOptionalStringArray(raw: string | null | undefined): string[] | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed)) {
      return parsed.filter((v): v is string => typeof v === "string" && v.trim().length > 0);
    }
  } catch {
    return [];
  }
  return null;
}

/**
 * Pure, deterministic evaluator for a delegation chain (`leaf -> root`).
 * Enforces:
 * - depth cap (MAX_DELEGATION_DEPTH = 3), cycle resistance & chain parent->child linkage
 * - active & unexpired status across all delegations & agents
 * - key version binding (invalidates prior delegations after key rotation)
 * - PQ-only signature policy (`HMAC-SHA256` rejected when `postQuantumOnly: true`)
 * - full least-privilege tool intersection across parent, delegation, AND delegate agent
 * - network/asset restrictions when configured
 * - exact BigInt per-call and cumulative spend caps across parent, delegation, and delegate
 */
export async function evaluateDelegationChain(params: {
  chain: AgentDelegationRecord[]; // ordered from leaf delegation -> root delegation
  agentsById: Map<string, AgentIdentityRecord>;
  toolName: string;
  amountAtomic: string;
  signingSecret: string;
  nowMs?: number;
  postQuantumOnly?: boolean;
  network?: string;
  asset?: string;
}): Promise<DelegationCheckResult> {
  const nowMs = params.nowMs ?? Date.now();
  if (!/^\d+$/.test(String(params.amountAtomic ?? "").trim())) {
    return {
      ok: false,
      reason: "invalid_amount_atomic",
      effectiveDepth: 0,
      remainingSpendAtomic: "0",
      chainIds: []
    };
  }
  const amount = BigInt(params.amountAtomic);

  if (params.chain.length === 0) {
    return {
      ok: false,
      reason: "empty_delegation_chain",
      effectiveDepth: 0,
      remainingSpendAtomic: "0",
      chainIds: []
    };
  }

  if (params.chain.length > MAX_DELEGATION_DEPTH) {
    return {
      ok: false,
      reason: "delegation_depth_exceeded",
      effectiveDepth: params.chain.length,
      remainingSpendAtomic: "0",
      chainIds: params.chain.map((d) => d.id)
    };
  }

  const seenIds = new Set<string>();
  let minRemaining = BigInt("999999999999999999999999999999");

  for (let i = 0; i < params.chain.length; i++) {
    const del = params.chain[i];
    if (seenIds.has(del.id)) {
      return {
        ok: false,
        reason: "delegation_cycle_detected",
        effectiveDepth: params.chain.length,
        remainingSpendAtomic: "0",
        chainIds: params.chain.map((d) => d.id)
      };
    }
    seenIds.add(del.id);

    if (del.depth > MAX_DELEGATION_DEPTH) {
      return {
        ok: false,
        reason: "delegation_depth_exceeded",
        effectiveDepth: del.depth,
        remainingSpendAtomic: "0",
        chainIds: params.chain.map((d) => d.id)
      };
    }

    // Verify parent->child agent continuity across multi-hop chain
    if (i + 1 < params.chain.length) {
      const parentDel = params.chain[i + 1];
      if (
        del.parent_delegation_id !== parentDel.id ||
        parentDel.delegate_agent_id !== del.parent_agent_id ||
        parentDel.tenant_id !== del.tenant_id
      ) {
        return {
          ok: false,
          reason: "delegation_chain_linkage_invalid",
          effectiveDepth: params.chain.length,
          remainingSpendAtomic: "0",
          chainIds: params.chain.map((d) => d.id)
        };
      }
    }

    if (del.status !== "active") {
      return {
        ok: false,
        reason: `delegation_${del.status}`,
        effectiveDepth: params.chain.length,
        remainingSpendAtomic: "0",
        chainIds: params.chain.map((d) => d.id)
      };
    }

    const expMs = Date.parse(del.expires_at);
    if (!Number.isFinite(expMs) || expMs <= nowMs) {
      return {
        ok: false,
        reason: "delegation_expired",
        effectiveDepth: params.chain.length,
        remainingSpendAtomic: "0",
        chainIds: params.chain.map((d) => d.id)
      };
    }

    const parentAgent = params.agentsById.get(del.parent_agent_id);
    const delegateAgent = params.agentsById.get(del.delegate_agent_id);
    if (!parentAgent || parentAgent.status !== "active") {
      return {
        ok: false,
        reason: "parent_agent_inactive_or_revoked",
        effectiveDepth: params.chain.length,
        remainingSpendAtomic: "0",
        chainIds: params.chain.map((d) => d.id)
      };
    }
    if (!delegateAgent || delegateAgent.status !== "active") {
      return {
        ok: false,
        reason: "delegate_agent_inactive_or_revoked",
        effectiveDepth: params.chain.length,
        remainingSpendAtomic: "0",
        chainIds: params.chain.map((d) => d.id)
      };
    }

    if (parentAgent.expires_at && (!Number.isFinite(Date.parse(parentAgent.expires_at)) || Date.parse(parentAgent.expires_at) <= nowMs)) {
      return {
        ok: false,
        reason: "parent_agent_expired",
        effectiveDepth: params.chain.length,
        remainingSpendAtomic: "0",
        chainIds: params.chain.map((d) => d.id)
      };
    }
    if (delegateAgent.expires_at && (!Number.isFinite(Date.parse(delegateAgent.expires_at)) || Date.parse(delegateAgent.expires_at) <= nowMs)) {
      return {
        ok: false,
        reason: "delegate_agent_expired",
        effectiveDepth: params.chain.length,
        remainingSpendAtomic: "0",
        chainIds: params.chain.map((d) => d.id)
      };
    }

    // Invalidate delegations minted prior to a parent key rotation
    const parentVer = Number(parentAgent.key_version ?? 1);
    const boundVer = Number(del.parent_key_version ?? 1);
    if (boundVer !== parentVer) {
      return {
        ok: false,
        reason: "delegation_invalidated_by_key_rotation",
        effectiveDepth: params.chain.length,
        remainingSpendAtomic: "0",
        chainIds: params.chain.map((d) => d.id)
      };
    }

    // PQ-only mode rejects HMAC-SHA256 or Ed25519-only delegations
    if (params.postQuantumOnly && del.signature_alg === "HMAC-SHA256") {
      return {
        ok: false,
        reason: "post_quantum_delegation_signature_required",
        effectiveDepth: params.chain.length,
        remainingSpendAtomic: "0",
        chainIds: params.chain.map((d) => d.id)
      };
    }

    // Network & asset bindings
    if (params.network && del.allowed_networks_json) {
      const allowedNets = parseOptionalStringArray(del.allowed_networks_json);
      if (!allowedNets || (allowedNets.length > 0 && !allowedNets.includes(params.network))) {
        return {
          ok: false,
          reason: "delegation_network_not_permitted",
          effectiveDepth: params.chain.length,
          remainingSpendAtomic: "0",
          chainIds: params.chain.map((d) => d.id)
        };
      }
    }
    if (params.asset && del.allowed_assets_json) {
      const allowedAssets = parseOptionalStringArray(del.allowed_assets_json);
      const assetUpper = params.asset.trim().toUpperCase();
      if (!allowedAssets || (allowedAssets.length > 0 && !allowedAssets.map((a) => a.toUpperCase()).includes(assetUpper))) {
        return {
          ok: false,
          reason: "delegation_asset_not_permitted",
          effectiveDepth: params.chain.length,
          remainingSpendAtomic: "0",
          chainIds: params.chain.map((d) => d.id)
        };
      }
    }

    // Verify delegation signature (v2 if nonce bound, otherwise v1)
    const canonical = buildDelegationCanonicalPayload({
      id: del.id,
      tenantId: del.tenant_id,
      parentAgentId: del.parent_agent_id,
      delegateAgentId: del.delegate_agent_id,
      parentDelegationId: del.parent_delegation_id,
      allowedToolsJson: del.allowed_tools_json,
      maxSpendAtomic: del.max_spend_atomic,
      maxPerCallAtomic: del.max_per_call_atomic,
      depth: del.depth,
      expiresAt: del.expires_at,
      nonce: del.nonce,
      allowedNetworksJson: del.allowed_networks_json,
      allowedAssetsJson: del.allowed_assets_json,
      parentKeyVersion: del.parent_key_version
    });

    let sigValid = false;
    if (del.signature_alg === "HMAC-SHA256") {
      const expected = await hmacSha256Hex(params.signingSecret, canonical);
      sigValid = await timingSafeEqualString(expected, del.delegation_signature);
    } else if (isMlDsaAlgorithm(del.signature_alg)) {
      const pubJwkRaw = parentAgent.pq_public_key_jwk || parentAgent.public_key_jwk;
      try {
        const pubJwk = JSON.parse(pubJwkRaw) as JsonWebKey;
        sigValid = await verifyMlDsa(
          del.signature_alg as MlDsaAlgorithm,
          pubJwk,
          canonical,
          del.delegation_signature
        );
      } catch {
        sigValid = false;
      }
    } else if (del.signature_alg === "hybrid-ed25519-ml-dsa-65" && parentAgent.pq_public_key_jwk) {
      try {
        const edJwk = JSON.parse(parentAgent.public_key_jwk) as JsonWebKey;
        const pqJwk = JSON.parse(parentAgent.pq_public_key_jwk) as JsonWebKey;
        const env = JSON.parse(del.delegation_signature) as HybridSignatureEnvelope;
        const bundle: HybridPublicKeyBundle = {
          suite: "pq-hybrid-v1",
          mlDsaAlg: "ML-DSA-65",
          classicalPublicJwk: edJwk,
          pqPublicJwk: pqJwk,
          thumbprint: env.keyThumbprint
        };
        const hybridRes = await verifyHybrid(bundle, canonical, env, "port4-delegation");
        sigValid = hybridRes.ok;
      } catch {
        sigValid = false;
      }
    }

    if (!sigValid) {
      return {
        ok: false,
        reason: "delegation_signature_invalid",
        effectiveDepth: params.chain.length,
        remainingSpendAtomic: "0",
        chainIds: params.chain.map((d) => d.id)
      };
    }

    // Least privilege tool allowlist: intersection of delegation + parentAgent + delegateAgent
    const delTools = parseAllowedTools(del.allowed_tools_json);
    const parentTools = parseAllowedTools(parentAgent.allowed_tools_json);
    const delegateTools = parseAllowedTools(delegateAgent.allowed_tools_json);
    if (
      !isToolAllowed(delTools, params.toolName) ||
      !isToolAllowed(parentTools, params.toolName) ||
      !isToolAllowed(delegateTools, params.toolName)
    ) {
      return {
        ok: false,
        reason: "tool_not_permitted_by_delegation",
        effectiveDepth: params.chain.length,
        remainingSpendAtomic: "0",
        chainIds: params.chain.map((d) => d.id)
      };
    }

    // Enforce per-call caps on delegation, parent, and delegate agent + cumulative delegation budget
    const maxPerCall = BigInt(del.max_per_call_atomic || "0");
    const parentMaxPerCall = BigInt(parentAgent.max_per_call_atomic || "0");
    const delegateMaxPerCall = BigInt(delegateAgent.max_per_call_atomic || "0");
    const maxSpend = BigInt(del.max_spend_atomic || "0");
    const spent = BigInt(del.spent_atomic || "0");
    const remaining = maxSpend > spent ? maxSpend - spent : 0n;

    if (amount > maxPerCall || amount > parentMaxPerCall || amount > delegateMaxPerCall) {
      return {
        ok: false,
        reason: "delegation_per_call_limit_exceeded",
        effectiveDepth: params.chain.length,
        remainingSpendAtomic: remaining.toString(),
        chainIds: params.chain.map((d) => d.id)
      };
    }

    if (spent + amount > maxSpend) {
      return {
        ok: false,
        reason: "delegation_budget_exhausted",
        effectiveDepth: params.chain.length,
        remainingSpendAtomic: remaining.toString(),
        chainIds: params.chain.map((d) => d.id)
      };
    }

    if (remaining - amount < minRemaining) {
      minRemaining = remaining - amount;
    }
  }

  return {
    ok: true,
    effectiveDepth: params.chain.length,
    remainingSpendAtomic: minRemaining.toString(),
    chainIds: params.chain.map((d) => d.id)
  };
}

/**
 * Loads a delegation chain from D1 (leaf -> root) and evaluates it against the requested call.
 */
export async function verifyD1DelegationForCall(params: {
  db: D1Database;
  tenantId: string;
  delegationId: string;
  expectedDelegateAgentId?: string | null;
  toolName: string;
  amountAtomic: string;
  signingSecret: string;
  postQuantumOnly?: boolean;
  network?: string;
  asset?: string;
}): Promise<DelegationCheckResult> {
  const chain: AgentDelegationRecord[] = [];
  const seen = new Set<string>();
  let currentId: string | null = params.delegationId;

  while (currentId && chain.length <= MAX_DELEGATION_DEPTH + 1) {
    if (seen.has(currentId)) {
      return {
        ok: false,
        reason: "delegation_cycle_detected",
        effectiveDepth: chain.length,
        remainingSpendAtomic: "0",
        chainIds: chain.map((d) => d.id)
      };
    }
    seen.add(currentId);
    const row: AgentDelegationRecord | null = await params.db
      .prepare(`SELECT * FROM agent_delegations WHERE id = ? AND tenant_id = ? LIMIT 1`)
      .bind(currentId, params.tenantId)
      .first<AgentDelegationRecord>();
    if (!row) {
      return {
        ok: false,
        reason: "delegation_not_found",
        effectiveDepth: chain.length,
        remainingSpendAtomic: "0",
        chainIds: chain.map((d) => d.id)
      };
    }
    chain.push(row);
    currentId = row.parent_delegation_id;
  }

  if (
    params.expectedDelegateAgentId &&
    chain.length > 0 &&
    chain[0].delegate_agent_id !== params.expectedDelegateAgentId
  ) {
    return {
      ok: false,
      reason: "delegation_agent_binding_mismatch",
      effectiveDepth: chain.length,
      remainingSpendAtomic: "0",
      chainIds: chain.map((d) => d.id)
    };
  }

  const agentIds = new Set<string>();
  for (const d of chain) {
    agentIds.add(d.parent_agent_id);
    agentIds.add(d.delegate_agent_id);
  }

  const agentsById = new Map<string, AgentIdentityRecord>();
  for (const agentId of agentIds) {
    const agent = await params.db
      .prepare(`SELECT * FROM agent_identities WHERE id = ? AND tenant_id = ? LIMIT 1`)
      .bind(agentId, params.tenantId)
      .first<AgentIdentityRecord>();
    if (agent) {
      agentsById.set(agent.id, agent);
    }
  }

  return evaluateDelegationChain({
    chain,
    agentsById,
    toolName: params.toolName,
    amountAtomic: params.amountAtomic,
    signingSecret: params.signingSecret,
    postQuantumOnly: params.postQuantumOnly,
    network: params.network,
    asset: params.asset
  });
}

/**
 * Concurrency-safe arbitrary-precision BigInt delegation pre-debit using optimistic CAS (`version` + `spent_atomic`)
 * with bounded retries and rollback across chain links. Zero `Number()` or SQLite `CAST AS INTEGER` overflow!
 */
export async function debitD1DelegationChain(
  db: D1Database,
  chainIds: string[],
  amountAtomic: string
): Promise<boolean> {
  if (!/^\d+$/.test(amountAtomic)) return false;
  const amount = BigInt(amountAtomic);
  if (amount === 0n) return true;

  const debited: string[] = [];
  for (const id of chainIds) {
    let linkSuccess = false;
    for (let attempt = 0; attempt < 8; attempt++) {
      const current = await db
        .prepare(
          `SELECT spent_atomic, max_spend_atomic, status, COALESCE(version, 1) AS version
           FROM agent_delegations WHERE id = ? LIMIT 1`
        )
        .bind(id)
        .first<{
          spent_atomic: string;
          max_spend_atomic: string;
          status: string;
          version: number;
        }>();

      if (!current || current.status !== "active") {
        break;
      }
      if (!/^\d+$/.test(current.spent_atomic) || !/^\d+$/.test(current.max_spend_atomic)) {
        break;
      }
      const spent = BigInt(current.spent_atomic);
      const maxSpend = BigInt(current.max_spend_atomic);
      const nextSpent = spent + amount;
      if (nextSpent > maxSpend) {
        break;
      }

      const nextStatus = nextSpent >= maxSpend ? "exhausted" : "active";
      const res = await db
        .prepare(
          `UPDATE agent_delegations
           SET spent_atomic = ?, status = ?, version = COALESCE(version, 1) + 1
           WHERE id = ? AND status = 'active' AND spent_atomic = ? AND COALESCE(version, 1) = ?`
        )
        .bind(nextSpent.toString(), nextStatus, id, current.spent_atomic, Number(current.version ?? 1))
        .run();

      if ((res.meta?.changes ?? 0) > 0) {
        linkSuccess = true;
        break;
      }
    }

    if (!linkSuccess) {
      if (debited.length > 0) {
        await refundD1DelegationChain(db, debited, amountAtomic);
      }
      return false;
    }
    debited.push(id);
  }
  return true;
}

/**
 * Concurrency-safe arbitrary-precision BigInt delegation refund using optimistic CAS.
 */
export async function refundD1DelegationChain(
  db: D1Database,
  chainIds: string[],
  amountAtomic: string
): Promise<void> {
  if (!/^\d+$/.test(amountAtomic)) return;
  const amount = BigInt(amountAtomic);
  if (amount <= 0n) return;

  for (const id of chainIds) {
    for (let attempt = 0; attempt < 8; attempt++) {
      const current = await db
        .prepare(
          `SELECT spent_atomic, max_spend_atomic, status, COALESCE(version, 1) AS version
           FROM agent_delegations WHERE id = ? AND status IN ('active', 'exhausted') LIMIT 1`
        )
        .bind(id)
        .first<{
          spent_atomic: string;
          max_spend_atomic: string;
          status: string;
          version: number;
        }>()
        .catch(() => null);

      if (!current || !/^\d+$/.test(current.spent_atomic) || !/^\d+$/.test(current.max_spend_atomic)) {
        break;
      }
      const spent = BigInt(current.spent_atomic);
      const maxSpend = BigInt(current.max_spend_atomic);
      const nextSpent = spent > amount ? spent - amount : 0n;
      const nextStatus =
        current.status === "exhausted" && nextSpent < maxSpend ? "active" : current.status;

      const res = await db
        .prepare(
          `UPDATE agent_delegations
           SET spent_atomic = ?, status = ?, version = COALESCE(version, 1) + 1
           WHERE id = ? AND spent_atomic = ? AND COALESCE(version, 1) = ?`
        )
        .bind(nextSpent.toString(), nextStatus, id, current.spent_atomic, Number(current.version ?? 1))
        .run()
        .catch(() => null);

      if (res && (res.meta?.changes ?? 0) > 0) {
        break;
      }
    }
  }
}
