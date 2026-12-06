/**
 * Port4 Zero-Trust Policy Engine
 *
 * Evaluates fine-grained, priority-ordered authorization rules per tenant:
 * - Tool permissions
 * - Spend limits (per-call min/max atomic)
 * - Allowed settlement networks
 * - Post-quantum authentication requirement (ML-DSA)
 * - Visa TAP verification requirement
 * - Simulated payment blocking
 * - Maximum agent risk score & delegation depth
 */

export interface PolicyConditions {
  tools?: string[];
  agentIds?: string[];
  allowedNetworks?: string[];
  maxAmountAtomic?: string;
  minAmountAtomic?: string;
  requirePostQuantum?: boolean;
  requireVisaTap?: boolean;
  blockSimulated?: boolean;
  maxRiskScore?: number;
  maxDelegationDepth?: number;
}

export interface PolicyRuleRecord {
  id: string;
  tenant_id: string;
  name: string;
  effect: "allow" | "deny";
  priority: number;
  conditions_json: string;
  is_active: number;
}

export interface PolicyEvaluationContext {
  tenantId: string;
  toolName: string;
  amountAtomic: string;
  network: string;
  agentId?: string | null;
  delegationDepth?: number;
  riskScore?: number;
  isPostQuantumAuth?: boolean;
  tapVerified?: boolean;
  isSimulatedPayment?: boolean;
}

export interface PolicyEvaluationDecision {
  allowed: boolean;
  effect: "allow" | "deny";
  matchedRuleId: string | null;
  matchedRuleName: string | null;
  reason: string;
}

function parseConditions(raw: string): PolicyConditions {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as PolicyConditions;
    }
  } catch {
    // ignore
  }
  return {};
}

function conditionMatches(
  cond: PolicyConditions,
  ctx: PolicyEvaluationContext,
  effect: "allow" | "deny"
): boolean {
  if (Array.isArray(cond.tools) && cond.tools.length > 0 && !cond.tools.includes("*")) {
    if (!cond.tools.includes(ctx.toolName)) return false;
  }

  if (Array.isArray(cond.agentIds) && cond.agentIds.length > 0 && !cond.agentIds.includes("*")) {
    if (!ctx.agentId || !cond.agentIds.includes(ctx.agentId)) return false;
  }

  if (Array.isArray(cond.allowedNetworks) && cond.allowedNetworks.length > 0) {
    const inAllowed = cond.allowedNetworks.includes(ctx.network);
    if (effect === "deny") {
      // A deny rule with allowedNetworks triggers ONLY when the network is NOT in allowedNetworks
      if (inAllowed) return false;
    } else {
      if (!inAllowed) return false;
    }
  }

  const amount = BigInt(ctx.amountAtomic || "0");
  if (cond.minAmountAtomic !== undefined) {
    if (amount < BigInt(cond.minAmountAtomic)) return false;
  }
  if (cond.maxAmountAtomic !== undefined) {
    if (amount > BigInt(cond.maxAmountAtomic)) return false;
  }

  if (cond.blockSimulated === true && ctx.isSimulatedPayment !== true) {
    return false;
  }

  if (cond.requirePostQuantum === true && ctx.isPostQuantumAuth === true) {
    // Condition triggers only when PQ is missing (for deny rules)
    return false;
  }

  if (cond.requireVisaTap === true && ctx.tapVerified === true) {
    // Condition triggers only when Visa TAP is missing (for deny rules)
    return false;
  }

  if (typeof cond.maxRiskScore === "number") {
    const risk = ctx.riskScore ?? 0;
    if (risk <= cond.maxRiskScore) return false;
  }

  if (typeof cond.maxDelegationDepth === "number") {
    const depth = ctx.delegationDepth ?? 0;
    if (depth <= cond.maxDelegationDepth) return false;
  }

  return true;
}

/**
 * Evaluates active tenant policy rules ordered by `priority ASC` (`deny` beats `allow` on ties).
 * Default posture when no rule matches: allow (non-breaking for tenants without custom policies).
 */
export function evaluateZeroTrustPolicy(
  rules: PolicyRuleRecord[],
  ctx: PolicyEvaluationContext
): PolicyEvaluationDecision {
  const activeRules = rules
    .filter((r) => r.is_active === 1)
    .sort((a, b) => {
      if (a.priority !== b.priority) return a.priority - b.priority;
      if (a.effect === b.effect) return 0;
      return a.effect === "deny" ? -1 : 1;
    });

  for (const rule of activeRules) {
    const cond = parseConditions(rule.conditions_json);

    if (conditionMatches(cond, ctx, rule.effect)) {
      return {
        allowed: rule.effect === "allow",
        effect: rule.effect,
        matchedRuleId: rule.id,
        matchedRuleName: rule.name,
        reason:
          rule.effect === "allow"
            ? `Explicitly allowed by policy '${rule.name}'.`
            : `Blocked by zero-trust policy '${rule.name}'.`
      };
    }
  }

  return {
    allowed: true,
    effect: "allow",
    matchedRuleId: null,
    matchedRuleName: null,
    reason: "Default allow (no restrictive tenant policy matched)."
  };
}
