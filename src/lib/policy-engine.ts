/**
 * Port4 Zero-Trust Policy Engine
 *
 * Evaluates fine-grained, priority-ordered authorization rules per tenant with
 * strict effect-aware semantics:
 *
 * - For `effect === "allow"`:
 *   Every specified scope filter AND security requirement MUST be satisfied.
 *   An `allow` rule will NEVER authorize a request that violates `blockSimulated`,
 *   `requirePostQuantum`, `requireVisaTap`, `maxRiskScore`, `maxDelegationDepth`,
 *   `allowedNetworks`, or `minAmountAtomic`/`maxAmountAtomic`.
 *
 * - For `effect === "deny"`:
 *   Scope filters (`tools`, `agentIds`, `minAmountAtomic`, `maxAmountAtomic`) select
 *   which requests the rule applies to. If any security guard (`blockSimulated`,
 *   `requirePostQuantum`, `requireVisaTap`, `maxRiskScore`, `maxDelegationDepth`,
 *   `allowedNetworks`) is specified, the `deny` rule triggers when ANY specified
 *   guard is VIOLATED. If no security guard is specified, matching the scope filters
 *   directly triggers `deny`.
 *
 * - Configurable default posture (`defaultEffect: "allow" | "deny"`):
 *   Enterprise tenants can enforce strict default-deny when no explicit `allow` rule matches.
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

export interface PolicyEvaluationOptions {
  /** Default decision when no active rule matches. Set to `"deny"` for enterprise default-deny mode. */
  defaultEffect?: "allow" | "deny";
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

function matchesScopeFilters(cond: PolicyConditions, ctx: PolicyEvaluationContext): boolean {
  if (Array.isArray(cond.tools) && cond.tools.length > 0 && !cond.tools.includes("*")) {
    if (!cond.tools.includes(ctx.toolName)) return false;
  }

  if (Array.isArray(cond.agentIds) && cond.agentIds.length > 0 && !cond.agentIds.includes("*")) {
    if (!ctx.agentId || !cond.agentIds.includes(ctx.agentId)) return false;
  }

  const amount = BigInt(ctx.amountAtomic || "0");
  if (cond.minAmountAtomic !== undefined) {
    if (amount < BigInt(cond.minAmountAtomic)) return false;
  }
  if (cond.maxAmountAtomic !== undefined) {
    if (amount > BigInt(cond.maxAmountAtomic)) return false;
  }

  return true;
}

/**
 * Evaluates security guard predicates against `ctx`.
 * Returns whether any guards were declared and which (if any) were violated.
 */
function evaluateSecurityGuards(
  cond: PolicyConditions,
  ctx: PolicyEvaluationContext
): { hasGuards: boolean; violations: string[] } {
  let hasGuards = false;
  const violations: string[] = [];

  if (Array.isArray(cond.allowedNetworks) && cond.allowedNetworks.length > 0) {
    hasGuards = true;
    if (!cond.allowedNetworks.includes(ctx.network)) {
      violations.push(`network '${ctx.network}' not in allowedNetworks`);
    }
  }

  if (cond.blockSimulated === true) {
    hasGuards = true;
    if (ctx.isSimulatedPayment === true) {
      violations.push("simulated payment blocked");
    }
  }

  if (cond.requirePostQuantum === true) {
    hasGuards = true;
    if (ctx.isPostQuantumAuth !== true) {
      violations.push("post-quantum authentication required");
    }
  }

  if (cond.requireVisaTap === true) {
    hasGuards = true;
    if (ctx.tapVerified !== true) {
      violations.push("Visa TAP verification required");
    }
  }

  if (typeof cond.maxRiskScore === "number") {
    hasGuards = true;
    const risk = ctx.riskScore ?? 0;
    if (risk > cond.maxRiskScore) {
      violations.push(`riskScore ${risk} exceeds maxRiskScore ${cond.maxRiskScore}`);
    }
  }

  if (typeof cond.maxDelegationDepth === "number") {
    hasGuards = true;
    const depth = ctx.delegationDepth ?? 0;
    if (depth > cond.maxDelegationDepth) {
      violations.push(`delegationDepth ${depth} exceeds maxDelegationDepth ${cond.maxDelegationDepth}`);
    }
  }

  return { hasGuards, violations };
}

function evaluateRuleMatch(
  cond: PolicyConditions,
  ctx: PolicyEvaluationContext,
  effect: "allow" | "deny"
): { matched: boolean; detail?: string } {
  if (!matchesScopeFilters(cond, ctx)) {
    return { matched: false };
  }

  const { hasGuards, violations } = evaluateSecurityGuards(cond, ctx);

  if (effect === "allow") {
    // An allow rule matches ONLY when ALL specified security requirements are satisfied (0 violations).
    if (violations.length > 0) {
      return { matched: false };
    }
    return { matched: true };
  }

  // effect === "deny"
  if (!hasGuards) {
    // Pure scope-based deny rule (e.g. deny tool X or deny agent Y)
    return { matched: true };
  }
  if (violations.length > 0) {
    return { matched: true, detail: violations.join("; ") };
  }
  return { matched: false };
}

/**
 * Evaluates active tenant policy rules ordered by `priority ASC` (`deny` beats `allow` on ties).
 * Supports configurable enterprise `defaultEffect: "deny"` mode.
 */
export function evaluateZeroTrustPolicy(
  rules: PolicyRuleRecord[],
  ctx: PolicyEvaluationContext,
  options: PolicyEvaluationOptions = {}
): PolicyEvaluationDecision {
  const defaultEffect = options.defaultEffect ?? "allow";
  const activeRules = rules
    .filter((r) => r.is_active === 1)
    .sort((a, b) => {
      if (a.priority !== b.priority) return a.priority - b.priority;
      if (a.effect === b.effect) return 0;
      return a.effect === "deny" ? -1 : 1;
    });

  for (const rule of activeRules) {
    const cond = parseConditions(rule.conditions_json);
    const match = evaluateRuleMatch(cond, ctx, rule.effect);

    if (match.matched) {
      return {
        allowed: rule.effect === "allow",
        effect: rule.effect,
        matchedRuleId: rule.id,
        matchedRuleName: rule.name,
        reason:
          rule.effect === "allow"
            ? `Explicitly allowed by policy '${rule.name}'.`
            : match.detail
              ? `Blocked by zero-trust policy '${rule.name}': ${match.detail}.`
              : `Blocked by zero-trust policy '${rule.name}'.`
      };
    }
  }

  if (defaultEffect === "deny") {
    return {
      allowed: false,
      effect: "deny",
      matchedRuleId: null,
      matchedRuleName: null,
      reason: "Default deny (no enterprise allow policy matched)."
    };
  }

  return {
    allowed: true,
    effect: "allow",
    matchedRuleId: null,
    matchedRuleName: null,
    reason: "Default allow (no restrictive tenant policy matched)."
  };
}
