/**
 * Port4 Agent Risk Scoring & Fraud Detection Engine
 *
 * Evaluates real-time risk signals for autonomous agent commerce:
 * - High single-call spend anomalies
 * - Daily spend velocity / budget exhaustion pressure
 * - Deep delegation chains
 * - Unverified upstream origins or classical-only identity under PQ policy
 * - Elevated replay/error rates
 */

export interface RiskFactor {
  code: string;
  weight: number;
  detail: string;
}

export interface RiskEvaluationInput {
  amountAtomic: string;
  agentMaxPerCallAtomic?: string;
  agentDailySpentAtomic?: string;
  agentMaxDailySpendAtomic?: string;
  delegationDepth?: number;
  recentFailuresInWindow?: number;
  recentReplayAttempts?: number;
  isSimulatedPayment?: boolean;
  upstreamVerified?: boolean;
  tapVerified?: boolean;
  postQuantumAuthenticated?: boolean;
  requirePostQuantum?: boolean;
}

export interface RiskEvaluationResult {
  score: number;
  level: "low" | "medium" | "high" | "critical";
  decision: "allow" | "challenge" | "throttle" | "block";
  factors: RiskFactor[];
}

export function evaluateAgentRisk(input: RiskEvaluationInput): RiskEvaluationResult {
  const factors: RiskFactor[] = [];
  let score = 0;

  const amount = BigInt(input.amountAtomic || "0");
  const maxPerCall = input.agentMaxPerCallAtomic ? BigInt(input.agentMaxPerCallAtomic) : 10_000_000n; // $10 default
  const dailySpent = BigInt(input.agentDailySpentAtomic || "0");
  const maxDaily = input.agentMaxDailySpendAtomic ? BigInt(input.agentMaxDailySpendAtomic) : 100_000_000n; // $100 default

  // 1. Single-call spend spike
  if (amount > maxPerCall) {
    factors.push({
      code: "exceeds_per_call_cap",
      weight: 45,
      detail: `Call amount (${amount.toString()} atomic) exceeds per-call cap (${maxPerCall.toString()} atomic).`
    });
    score += 45;
  } else if (maxPerCall > 0n && amount * 10n >= maxPerCall * 8n) {
    factors.push({
      code: "near_per_call_cap",
      weight: 15,
      detail: "Call amount is >=80% of agent per-call spend cap."
    });
    score += 15;
  }

  // 2. Daily spend velocity
  if (dailySpent + amount > maxDaily) {
    factors.push({
      code: "exceeds_daily_spend_cap",
      weight: 50,
      detail: `Projected daily spend (${(dailySpent + amount).toString()}) exceeds daily cap (${maxDaily.toString()}).`
    });
    score += 50;
  } else if (maxDaily > 0n && (dailySpent + amount) * 10n >= maxDaily * 9n) {
    factors.push({
      code: "high_daily_budget_utilization",
      weight: 18,
      detail: "Projected daily spend exceeds 90% of daily allowance."
    });
    score += 18;
  }

  // 3. Delegation depth
  const depth = input.delegationDepth ?? 0;
  if (depth > 3) {
    factors.push({
      code: "excessive_delegation_depth",
      weight: 40,
      detail: `Delegation chain depth (${depth}) exceeds safe enterprise maximum (3).`
    });
    score += 40;
  } else if (depth >= 2) {
    factors.push({
      code: "multi_hop_delegation",
      weight: 10,
      detail: `Multi-hop agent delegation depth=${depth}.`
    });
    score += 10;
  }

  // 4. Abuse / replay signals
  const replays = input.recentReplayAttempts ?? 0;
  if (replays >= 3) {
    factors.push({
      code: "repeated_payment_replay_attempts",
      weight: 45,
      detail: `${replays} payment replay attempts observed in window.`
    });
    score += 45;
  } else if (replays >= 1) {
    factors.push({
      code: "payment_replay_attempt",
      weight: 15,
      detail: `${replays} payment replay attempt observed.`
    });
    score += 15;
  }

  const failures = input.recentFailuresInWindow ?? 0;
  if (failures >= 10) {
    factors.push({
      code: "high_failure_velocity",
      weight: 25,
      detail: `${failures} failed requests in recent window.`
    });
    score += 25;
  }

  // 5. Cryptographic & provenance posture
  if (input.requirePostQuantum && !input.postQuantumAuthenticated) {
    factors.push({
      code: "missing_post_quantum_auth",
      weight: 35,
      detail: "Tenant policy requires post-quantum authentication (ML-DSA), but caller used classical/unverified auth."
    });
    score += 35;
  }

  if (input.upstreamVerified === false) {
    factors.push({
      code: "unverified_upstream_origin",
      weight: 10,
      detail: "Tenant upstream origin domain ownership has not been verified."
    });
    score += 10;
  }

  if (input.isSimulatedPayment) {
    factors.push({
      code: "simulated_payment_mode",
      weight: 5,
      detail: "Request executed under simulated sandbox mode (not real settlement)."
    });
    score += 5;
  }

  const clamped = Math.min(100, Math.max(0, score));
  const level: RiskEvaluationResult["level"] =
    clamped >= 75 ? "critical" : clamped >= 50 ? "high" : clamped >= 25 ? "medium" : "low";
  const decision: RiskEvaluationResult["decision"] =
    clamped >= 75
      ? "block"
      : clamped >= 50
        ? "throttle"
        : clamped >= 25
          ? "challenge"
          : "allow";

  return {
    score: clamped,
    level,
    decision,
    factors
  };
}
