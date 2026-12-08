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
  allowedAssets?: string[];
  allowedCountries?: string[];
  blockedCountries?: string[];
  maxAmountAtomic?: string;
  minAmountAtomic?: string;
  requirePostQuantum?: boolean;
  requireVisaTap?: boolean;
  blockSimulated?: boolean;
  maxRiskScore?: number;
  maxDelegationDepth?: number;
  requireApproval?: boolean;
  approvalThresholdAtomic?: string;
}

export interface PolicyRuleRecord {
  id: string;
  tenant_id: string;
  name: string;
  effect: "allow" | "deny";
  priority: number;
  conditions_json: string;
  is_active: number;
  version?: number;
  updated_by?: string | null;
}

export interface PolicyEvaluationContext {
  tenantId: string;
  toolName: string;
  amountAtomic: string;
  network: string;
  asset?: string;
  agentId?: string | null;
  principal?: string | null;
  authMethod?: string | null;
  delegationDepth?: number;
  riskScore?: number;
  isPostQuantumAuth?: boolean;
  tapVerified?: boolean;
  isSimulatedPayment?: boolean;
  countryCode?: string | null;
  approvalVerified?: boolean;
}

export interface PolicyEvaluationOptions {
  /** Default decision when no active rule matches. Set to `"deny"` for enterprise default-deny mode. */
  defaultEffect?: "allow" | "deny";
}

export type PolicyDecisionType =
  | "explicit_allow"
  | "explicit_deny"
  | "default_allow"
  | "default_deny"
  | "policy_config_error"
  | "policy_store_unavailable"
  | "execution_suspended"
  | "approval_required";

export interface PolicyEvaluationDecision {
  allowed: boolean;
  effect: "allow" | "deny";
  decisionType: PolicyDecisionType;
  matchedRuleId: string | null;
  matchedRuleName: string | null;
  reason: string;
}

const ATOMIC_INT_RE = /^\d+$/;

export function validatePolicyConditionsObject(
  raw: unknown
): { ok: true; value: PolicyConditions } | { ok: false; error: string } {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, error: "Policy conditions must be a JSON object." };
  }
  const obj = raw as Record<string, unknown>;
  for (const intField of ["minAmountAtomic", "maxAmountAtomic", "approvalThresholdAtomic"] as const) {
    if (obj[intField] !== undefined) {
      if (typeof obj[intField] !== "string" && typeof obj[intField] !== "number") {
        return { ok: false, error: `${intField} must be a non-negative integer string.` };
      }
      const str = String(obj[intField]).trim();
      if (!ATOMIC_INT_RE.test(str)) {
        return { ok: false, error: `Invalid ${intField}: '${str}'.` };
      }
    }
  }
  for (const numField of ["maxRiskScore", "maxDelegationDepth"] as const) {
    if (obj[numField] !== undefined) {
      if (typeof obj[numField] !== "number" || !Number.isFinite(obj[numField]) || obj[numField] < 0) {
        return { ok: false, error: `${numField} must be a non-negative finite number.` };
      }
    }
  }
  for (const arrField of [
    "tools",
    "agentIds",
    "allowedNetworks",
    "allowedAssets",
    "allowedCountries",
    "blockedCountries"
  ] as const) {
    if (obj[arrField] !== undefined) {
      if (
        !Array.isArray(obj[arrField]) ||
        !(obj[arrField] as unknown[]).every((v) => typeof v === "string")
      ) {
        return { ok: false, error: `${arrField} must be an array of strings.` };
      }
    }
  }
  return { ok: true, value: obj as PolicyConditions };
}

function parseConditionsStrict(
  raw: string
): { ok: true; value: PolicyConditions } | { ok: false; error: string } {
  try {
    const parsed = JSON.parse(raw) as unknown;
    return validatePolicyConditionsObject(parsed);
  } catch {
    return { ok: false, error: "Invalid JSON in policy conditions_json." };
  }
}

function matchesScopeFilters(cond: PolicyConditions, ctx: PolicyEvaluationContext): boolean {
  if (Array.isArray(cond.tools) && cond.tools.length > 0 && !cond.tools.includes("*")) {
    if (!cond.tools.includes(ctx.toolName)) return false;
  }

  if (Array.isArray(cond.agentIds) && cond.agentIds.length > 0 && !cond.agentIds.includes("*")) {
    if (!ctx.agentId || !cond.agentIds.includes(ctx.agentId)) return false;
  }

  const amount = BigInt(ctx.amountAtomic);
  if (cond.minAmountAtomic !== undefined) {
    if (amount < BigInt(String(cond.minAmountAtomic).trim())) return false;
  }
  if (cond.maxAmountAtomic !== undefined) {
    if (amount > BigInt(String(cond.maxAmountAtomic).trim())) return false;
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
): { hasGuards: boolean; violations: string[]; approvalBlocked: boolean } {
  let hasGuards = false;
  let approvalBlocked = false;
  const violations: string[] = [];

  if (Array.isArray(cond.allowedNetworks) && cond.allowedNetworks.length > 0) {
    hasGuards = true;
    if (!cond.allowedNetworks.includes(ctx.network)) {
      violations.push(`network '${ctx.network}' not in allowedNetworks`);
    }
  }

  if (Array.isArray(cond.allowedAssets) && cond.allowedAssets.length > 0) {
    hasGuards = true;
    const assetUpper = (ctx.asset ?? "").trim().toUpperCase();
    const allowedUpper = cond.allowedAssets.map((a) => a.trim().toUpperCase());
    if (!assetUpper || !allowedUpper.includes(assetUpper)) {
      violations.push(`asset '${ctx.asset ?? ""}' not in allowedAssets`);
    }
  }

  if (Array.isArray(cond.allowedCountries) && cond.allowedCountries.length > 0) {
    hasGuards = true;
    const cc = (ctx.countryCode ?? "").trim().toUpperCase();
    const allowedCc = cond.allowedCountries.map((c) => c.trim().toUpperCase());
    if (!cc || !allowedCc.includes(cc)) {
      violations.push(`country '${ctx.countryCode ?? "unknown"}' not in allowedCountries`);
    }
  }

  if (Array.isArray(cond.blockedCountries) && cond.blockedCountries.length > 0) {
    hasGuards = true;
    const cc = (ctx.countryCode ?? "").trim().toUpperCase();
    const blockedCc = cond.blockedCountries.map((c) => c.trim().toUpperCase());
    if (cc && blockedCc.includes(cc)) {
      violations.push(`country '${cc}' is blocked by policy`);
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

  const requiresApprovalForAmount =
    cond.requireApproval === true ||
    (cond.approvalThresholdAtomic !== undefined &&
      BigInt(ctx.amountAtomic) >= BigInt(String(cond.approvalThresholdAtomic).trim()));
  if (requiresApprovalForAmount) {
    hasGuards = true;
    if (ctx.approvalVerified !== true) {
      approvalBlocked = true;
      violations.push("explicit human/admin approval required");
    }
  }

  return { hasGuards, violations, approvalBlocked };
}

function evaluateRuleMatch(
  cond: PolicyConditions,
  ctx: PolicyEvaluationContext,
  effect: "allow" | "deny"
): { matched: boolean; detail?: string; approvalBlocked?: boolean } {
  if (!matchesScopeFilters(cond, ctx)) {
    return { matched: false };
  }

  const { hasGuards, violations, approvalBlocked } = evaluateSecurityGuards(cond, ctx);

  if (effect === "allow") {
    if (violations.length > 0) {
      return { matched: false, approvalBlocked };
    }
    return { matched: true };
  }

  if (!hasGuards) {
    return { matched: true };
  }
  if (violations.length > 0) {
    return { matched: true, detail: violations.join("; "), approvalBlocked };
  }
  return { matched: false };
}

/**
 * Evaluates active tenant policy rules ordered by `priority ASC` (`deny` beats `allow` on ties).
 * Fails CLOSED on malformed rule configurations, invalid effects, or malformed monetary context.
 */
export function evaluateZeroTrustPolicy(
  rules: PolicyRuleRecord[],
  ctx: PolicyEvaluationContext,
  options: PolicyEvaluationOptions = {}
): PolicyEvaluationDecision {
  if (!ATOMIC_INT_RE.test(String(ctx.amountAtomic ?? "").trim())) {
    return {
      allowed: false,
      effect: "deny",
      decisionType: "policy_config_error",
      matchedRuleId: null,
      matchedRuleName: null,
      reason: "Invalid payment amountAtomic in policy evaluation context (fail-closed)."
    };
  }

  const defaultEffect = options.defaultEffect ?? "allow";
  const activeRules = rules
    .filter((r) => r.is_active === 1)
    .sort((a, b) => {
      if (a.priority !== b.priority) return a.priority - b.priority;
      if (a.effect === b.effect) return 0;
      return a.effect === "deny" ? -1 : 1;
    });

  for (const rule of activeRules) {
    if (rule.effect !== "allow" && rule.effect !== "deny") {
      return {
        allowed: false,
        effect: "deny",
        decisionType: "policy_config_error",
        matchedRuleId: rule.id,
        matchedRuleName: rule.name,
        reason: `Malformed policy rule '${rule.name}': unsupported effect '${String(rule.effect)}' (fail-closed).`
      };
    }

    const condRes = parseConditionsStrict(rule.conditions_json);
    if (!condRes.ok) {
      return {
        allowed: false,
        effect: "deny",
        decisionType: "policy_config_error",
        matchedRuleId: rule.id,
        matchedRuleName: rule.name,
        reason: `Malformed policy rule '${rule.name}': ${condRes.error} (fail-closed).`
      };
    }

    const match = evaluateRuleMatch(condRes.value, ctx, rule.effect);

    if (match.matched) {
      return {
        allowed: rule.effect === "allow",
        effect: rule.effect,
        decisionType: rule.effect === "allow" ? "explicit_allow" : match.approvalBlocked ? "approval_required" : "explicit_deny",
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
      decisionType: "default_deny",
      matchedRuleId: null,
      matchedRuleName: null,
      reason: "Default deny (no enterprise allow policy matched)."
    };
  }

  return {
    allowed: true,
    effect: "allow",
    decisionType: "default_allow",
    matchedRuleId: null,
    matchedRuleName: null,
    reason: "Default allow (no restrictive tenant policy matched)."
  };
}
