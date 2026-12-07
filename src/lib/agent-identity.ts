/**
 * Port4 Agent Identity & Hierarchical Delegation Engine
 *
 * Implements verifiable machine identities and cryptographically signed
 * multi-hop Agent Delegation chains:
 * - Enterprise authorizes Agent A (e.g. $100/day on approved tools)
 * - Agent A delegates a bounded sub-budget (e.g. $10) & restricted tool subset to Sub-Agent B
 * - Port4 enforces:
 *   1. Active status across the entire agent & delegation chain (revoking parent invalidates children)
 *   2. Delegation expiry timestamps
 *   3. Cryptographic delegation signature verification (HMAC-SHA256 or ML-DSA-65/87)
 *   4. Tool allowlist intersection across parent -> child
 *   5. Per-call cap & cumulative budget atomic enforcement (BigInt precision)
 *   6. Maximum delegation depth guard (default 3)
 */

import { hmacSha256Hex, sha256Hex, timingSafeEqualString } from "./crypto";
import { verifyMlDsa, type MlDsaAlgorithm } from "./post-quantum";

export const MAX_DELEGATION_DEPTH = 3;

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
  status: "active" | "suspended" | "revoked";
  risk_score: number;
  max_daily_spend_atomic: string;
  max_per_call_atomic: string;
  allowed_tools_json: string;
  created_at: string;
  revoked_at: string | null;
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
}

export function parseAllowedTools(json: string): string[] {
  try {
    const parsed = JSON.parse(json) as unknown;
    if (Array.isArray(parsed)) {
      return parsed.filter((v): v is string => typeof v === "string" && v.trim().length > 0);
    }
  } catch {
    // ignore
  }
  return [];
}

export function isToolAllowed(allowedTools: string[], toolName: string): boolean {
  if (allowedTools.includes("*")) return true;
  return allowedTools.includes(toolName);
}

export function intersectToolAllowlists(parentTools: string[], childTools: string[]): string[] {
  if (parentTools.includes("*")) return [...new Set(childTools)];
  if (childTools.includes("*")) return [...new Set(parentTools)];
  const parentSet = new Set(parentTools);
  return [...new Set(childTools.filter((t) => parentSet.has(t)))];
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
}): string {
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

/**
 * Pure, deterministic evaluator for a delegation chain (supports both in-memory unit tests
 * and D1-backed gateway enforcement).
 */
export async function evaluateDelegationChain(params: {
  chain: AgentDelegationRecord[]; // ordered from leaf delegation -> root delegation
  agentsById: Map<string, AgentIdentityRecord>;
  toolName: string;
  amountAtomic: string;
  signingSecret: string;
  nowMs?: number;
}): Promise<DelegationCheckResult> {
  const nowMs = params.nowMs ?? Date.now();
  const amount = BigInt(params.amountAtomic || "0");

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

  let minRemaining = BigInt("999999999999999999");

  for (let i = 0; i < params.chain.length; i++) {
    const del = params.chain[i];
    if (del.depth > MAX_DELEGATION_DEPTH) {
      return {
        ok: false,
        reason: "delegation_depth_exceeded",
        effectiveDepth: del.depth,
        remainingSpendAtomic: "0",
        chainIds: params.chain.map((d) => d.id)
      };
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

    // Verify delegation signature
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
      expiresAt: del.expires_at
    });

    let sigValid = false;
    if (del.signature_alg === "HMAC-SHA256") {
      const expected = await hmacSha256Hex(params.signingSecret, canonical);
      sigValid = await timingSafeEqualString(expected, del.delegation_signature);
    } else if (
      del.signature_alg === "ML-DSA-44" ||
      del.signature_alg === "ML-DSA-65" ||
      del.signature_alg === "ML-DSA-87"
    ) {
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

    // Enforce tool permissions across parent agent, delegate agent, and delegation scope
    const delTools = parseAllowedTools(del.allowed_tools_json);
    const parentTools = parseAllowedTools(parentAgent.allowed_tools_json);
    if (!isToolAllowed(delTools, params.toolName) || !isToolAllowed(parentTools, params.toolName)) {
      return {
        ok: false,
        reason: "tool_not_permitted_by_delegation",
        effectiveDepth: params.chain.length,
        remainingSpendAtomic: "0",
        chainIds: params.chain.map((d) => d.id)
      };
    }

    // Enforce per-call cap and remaining spend budget
    const maxPerCall = BigInt(del.max_per_call_atomic || "0");
    const maxSpend = BigInt(del.max_spend_atomic || "0");
    const spent = BigInt(del.spent_atomic || "0");
    const remaining = maxSpend > spent ? maxSpend - spent : 0n;

    if (amount > maxPerCall) {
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
      .prepare(
        `SELECT * FROM agent_delegations WHERE id = ? AND tenant_id = ? LIMIT 1`
      )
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
    signingSecret: params.signingSecret
  });
}

/**
 * Atomically reserves (pre-debits) `amountAtomic` across all delegations in `chainIds` in D1
 * BEFORE upstream execution so concurrent calls cannot double-spend a delegation budget.
 * Rolls back any already-debited links if a parent link fails its conditional budget guard.
 */
export async function debitD1DelegationChain(
  db: D1Database,
  chainIds: string[],
  amountAtomic: string
): Promise<boolean> {
  if (!/^\d+$/.test(amountAtomic)) return false;
  const amountNum = Number(amountAtomic);
  if (!Number.isSafeInteger(amountNum) || amountNum < 0) return false;
  if (amountNum === 0) return true;

  const debited: string[] = [];
  for (const id of chainIds) {
    const res = await db
      .prepare(
        `UPDATE agent_delegations
         SET spent_atomic = CAST(CAST(spent_atomic AS INTEGER) + ? AS TEXT),
             status = CASE
               WHEN CAST(spent_atomic AS INTEGER) + ? >= CAST(max_spend_atomic AS INTEGER)
               THEN 'exhausted'
               ELSE status
             END
         WHERE id = ?
           AND status = 'active'
           AND CAST(spent_atomic AS INTEGER) + ? <= CAST(max_spend_atomic AS INTEGER)`
      )
      .bind(amountNum, amountNum, id, amountNum)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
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
 * Releases a previously reserved delegation budget if upstream execution fails with a transient 5xx.
 */
export async function refundD1DelegationChain(
  db: D1Database,
  chainIds: string[],
  amountAtomic: string
): Promise<void> {
  if (!/^\d+$/.test(amountAtomic)) return;
  const amountNum = Number(amountAtomic);
  if (!Number.isSafeInteger(amountNum) || amountNum <= 0) return;

  for (const id of chainIds) {
    await db
      .prepare(
        `UPDATE agent_delegations
         SET spent_atomic = CAST(MAX(0, CAST(spent_atomic AS INTEGER) - ?) AS TEXT),
             status = CASE
               WHEN status = 'exhausted' AND MAX(0, CAST(spent_atomic AS INTEGER) - ?) < CAST(max_spend_atomic AS INTEGER)
               THEN 'active'
               ELSE status
             END
         WHERE id = ? AND status IN ('active', 'exhausted')`
      )
      .bind(amountNum, amountNum, id)
      .run()
      .catch(() => {});
  }
}
