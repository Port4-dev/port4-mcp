/**
 * Port4 Immutable Financial Ledger, 12-State Lifecycle, Idempotency & Reconciliation Engine
 *
 * Provides:
 * - Append-only hash-chained financial ledger events with DB-enforced UNIQUE(tenant_id, seq)
 * - Idempotency keys per (tenant_id, idempotency_key) preventing double charges or duplicate entries
 * - Full 12-state transaction lifecycle & validated state transition graph
 * - Pure BigInt atomic-unit aggregation (zero IEEE-754 float math, zero SQLite CAST AS INTEGER overflow)
 * - Strict chain verification detecting modified, missing/gapped, reordered, duplicate-seq, and cross-tenant events
 * - Automated reconciliation across `transactions`, `usage_rollups`, `financial_ledger_events`, `refund_requests`, and `financial_disputes`
 */

import { hmacSha256Hex, sha256Hex, timingSafeEqualString } from "./crypto";
import { GENESIS_AUDIT_HASH } from "./audit-chain";
import { sumAtomicStrings } from "./money";

export { sumAtomicStrings };

export type FinancialEventType =
  | "settlement_initiated"
  | "settlement_authorized"
  | "settlement_reserved"
  | "settlement_submitted"
  | "settlement_confirmed"
  | "settlement_finalized"
  | "settlement_failed"
  | "settlement_reversed"
  | "sandbox_simulated"
  | "refund_requested"
  | "refund_settled"
  | "dispute_opened"
  | "dispute_resolved"
  | "reconciliation_adjustment";

export type FinancialLifecycleState =
  | "initiated"
  | "authorized"
  | "reserved"
  | "submitted"
  | "pending"
  | "settled"
  | "failed"
  | "reversed"
  | "refund_pending"
  | "refunded"
  | "disputed"
  | "reconciled";

/** Legacy + extended finality aliases for backward compatibility */
export type SettlementFinality =
  | FinancialLifecycleState
  | "simulated"
  | "confirmed"
  | "finalized";

export const ALLOWED_LEDGER_TRANSITIONS: Record<
  FinancialLifecycleState,
  readonly FinancialLifecycleState[]
> = {
  initiated: ["authorized", "failed", "reversed"],
  authorized: ["reserved", "submitted", "pending", "failed", "reversed"],
  reserved: ["submitted", "pending", "settled", "failed", "reversed"],
  submitted: ["pending", "settled", "failed", "reversed"],
  pending: ["settled", "failed", "reversed", "disputed"],
  settled: ["refund_pending", "refunded", "disputed", "reconciled"],
  failed: ["reconciled"],
  reversed: ["reconciled"],
  refund_pending: ["refunded", "settled", "disputed"],
  refunded: ["reconciled"],
  disputed: ["settled", "refund_pending", "refunded", "reversed", "reconciled"],
  reconciled: []
};

export function isValidLedgerTransition(
  fromState: FinancialLifecycleState,
  toState: FinancialLifecycleState
): boolean {
  if (fromState === toState) return true;
  return (ALLOWED_LEDGER_TRANSITIONS[fromState] ?? []).includes(toState);
}

export interface FinancialLedgerEventInput {
  transactionId: string;
  tenantId: string;
  eventType: FinancialEventType;
  direction?: "credit" | "debit";
  amountAtomic: string;
  currency?: string;
  asset?: string;
  network: string;
  txHash?: string | null;
  providerReference?: string | null;
  realSettlement: boolean;
  finality: SettlementFinality;
  lifecycleState?: FinancialLifecycleState;
  idempotencyKey?: string | null;
  signingKeyId?: string;
  evidenceVersion?: string;
  metadata?: Record<string, unknown>;
}

export interface FinancialLedgerEventRecord {
  id: string;
  seq: number;
  transaction_id: string;
  tenant_id: string;
  event_type: FinancialEventType;
  direction: "credit" | "debit";
  amount_atomic: string;
  currency: string;
  asset?: string;
  network: string;
  tx_hash: string | null;
  provider_reference?: string | null;
  real_settlement: number;
  finality: SettlementFinality;
  lifecycle_state?: FinancialLifecycleState;
  idempotency_key?: string | null;
  signing_key_id?: string;
  evidence_version?: string;
  prev_hash: string;
  event_hash: string;
  signature: string;
  signature_alg: string;
  metadata_json: string;
  created_at: string;
}

export async function computeFinancialLedgerEventHash(ev: {
  seq: number;
  tenant_id: string;
  transaction_id: string;
  event_type: string;
  direction: string;
  amount_atomic: string;
  currency: string;
  network: string;
  tx_hash: string | null;
  real_settlement: number;
  finality: string;
  prev_hash: string;
  created_at: string;
  metadata_json: string;
}): Promise<string> {
  const canonical = [
    String(ev.seq),
    ev.tenant_id,
    ev.transaction_id,
    ev.event_type,
    ev.direction,
    ev.amount_atomic,
    ev.currency,
    ev.network,
    ev.tx_hash ?? "",
    String(ev.real_settlement),
    ev.finality,
    ev.prev_hash,
    ev.created_at,
    ev.metadata_json
  ].join("|");
  return sha256Hex(`port4:fin-ledger:v1:${canonical}`);
}

export interface LedgerChainVerificationResult {
  valid: boolean;
  checkedCount: number;
  finalizedRealAtomic: string;
  refundedAtomic: string;
  violations: string[];
}

/**
 * Verifies an ordered sequence of `financial_ledger_events` for:
 * 1. Cross-tenant injection (`expectedTenantId`)
 * 2. Contiguous per-tenant sequence numbers (`1, 2, 3, ...`)
 * 3. Hash-chain continuity (`prev_hash` links prior `event_hash` or genesis)
 * 4. Payload hash integrity (`event_hash` recomputation)
 * 5. HMAC-SHA256 signature verification when `signingSecret` is supplied
 * 6. Valid non-negative integer `amount_atomic` (BigInt-safe, zero float overflow)
 */
export async function verifyFinancialLedgerChain(
  events: FinancialLedgerEventRecord[],
  options: { expectedTenantId?: string; signingSecret?: string } = {}
): Promise<LedgerChainVerificationResult> {
  const violations: string[] = [];
  let finalizedRealAtomic = 0n;
  let refundedAtomic = 0n;
  const stateByTenant = new Map<string, { lastSeq: number; lastHash: string }>();

  for (let i = 0; i < events.length; i++) {
    const ev = events[i];

    if (options.expectedTenantId && ev.tenant_id !== options.expectedTenantId) {
      violations.push(
        `cross_tenant_event_at_index_${i}: expected tenant '${options.expectedTenantId}', found '${ev.tenant_id}'`
      );
      continue;
    }

    if (!/^\d+$/.test(String(ev.amount_atomic))) {
      violations.push(`invalid_amount_atomic_at_tenant_${ev.tenant_id}_seq_${ev.seq}`);
      continue;
    }

    const prevState = stateByTenant.get(ev.tenant_id) ?? {
      lastSeq: 0,
      lastHash: GENESIS_AUDIT_HASH
    };

    const expectedSeq = prevState.lastSeq + 1;
    if (ev.seq !== expectedSeq) {
      const kind = ev.seq < expectedSeq ? "reordered_or_duplicate_seq" : "missing_seq_gap";
      violations.push(`${kind}_at_tenant_${ev.tenant_id}: expected seq ${expectedSeq}, got ${ev.seq}`);
    }

    if (ev.prev_hash !== prevState.lastHash) {
      violations.push(`prev_hash_mismatch_at_tenant_${ev.tenant_id}_seq_${ev.seq}`);
    }

    const recomputed = await computeFinancialLedgerEventHash(ev);
    if (recomputed !== ev.event_hash) {
      violations.push(`event_hash_modified_at_tenant_${ev.tenant_id}_seq_${ev.seq}`);
    }

    if (options.signingSecret) {
      const expectedSig = await hmacSha256Hex(options.signingSecret, ev.event_hash);
      const sigOk = await timingSafeEqualString(expectedSig, ev.signature || "");
      if (!sigOk) {
        violations.push(`signature_invalid_at_tenant_${ev.tenant_id}_seq_${ev.seq}`);
      }
    }

    stateByTenant.set(ev.tenant_id, { lastSeq: ev.seq, lastHash: ev.event_hash });

    const amt = BigInt(ev.amount_atomic);
    if (
      ev.real_settlement === 1 &&
      (ev.finality === "confirmed" || ev.finality === "finalized" || ev.finality === "settled") &&
      ev.direction === "credit"
    ) {
      finalizedRealAtomic += amt;
    }
    if (ev.event_type === "refund_settled") {
      refundedAtomic += amt;
    }
  }

  return {
    valid: violations.length === 0,
    checkedCount: events.length,
    finalizedRealAtomic: finalizedRealAtomic.toString(),
    refundedAtomic: refundedAtomic.toString(),
    violations
  };
}

function isSeqUniqueConflictError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  if (!msg.includes("UNIQUE constraint failed")) return false;
  return (
    msg.includes("financial_ledger_events.tenant_id, financial_ledger_events.seq") ||
    msg.includes("uq_fle_tenant_seq")
  );
}

/**
 * Concurrency-safe and idempotent ledger event append:
 * - Returns existing event if `(tenant_id, idempotency_key)` was already recorded.
 * - Retries ONLY genuine `(tenant_id, seq)` UNIQUE conflicts up to 8 times.
 * - Immediately rethrows all unrelated D1 / schema / idempotency errors.
 */
export async function appendFinancialLedgerEvent(
  db: D1Database,
  signingSecret: string,
  input: FinancialLedgerEventInput
): Promise<FinancialLedgerEventRecord> {
  if (!/^\d+$/.test(input.amountAtomic)) {
    throw new Error("amountAtomic must be a non-negative integer string.");
  }

  const normalizedIdem = input.idempotencyKey?.trim() || null;
  if (normalizedIdem) {
    const existing = await db
      .prepare(
        `SELECT id, seq, transaction_id, tenant_id, event_type, direction, amount_atomic,
                currency, asset, network, tx_hash, provider_reference, real_settlement, finality,
                lifecycle_state, idempotency_key, signing_key_id, evidence_version,
                prev_hash, event_hash, signature, signature_alg, metadata_json, created_at
         FROM financial_ledger_events
         WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1`
      )
      .bind(input.tenantId, normalizedIdem)
      .first<FinancialLedgerEventRecord>();
    if (existing) {
      return existing;
    }
  }

  const direction = input.direction ?? "credit";
  const currency = (input.currency ?? input.asset ?? "USDC").trim().toUpperCase();
  const asset = (input.asset ?? currency).trim().toUpperCase();
  const lifecycleState: FinancialLifecycleState =
    input.lifecycleState ??
    (input.finality === "confirmed" || input.finality === "finalized"
      ? "settled"
      : input.finality === "simulated"
        ? "settled"
        : (input.finality as FinancialLifecycleState));
  const signingKeyId = input.signingKeyId ?? "gateway-ledger-v1";
  const evidenceVersion = input.evidenceVersion ?? "v1";
  const metadataJson = JSON.stringify(input.metadata ?? {});

  for (let attempt = 0; attempt < 8; attempt++) {
    const lastRow = await db
      .prepare(
        `SELECT seq, event_hash FROM financial_ledger_events
         WHERE tenant_id = ?
         ORDER BY seq DESC LIMIT 1`
      )
      .bind(input.tenantId)
      .first<{ seq: number; event_hash: string }>();

    const seq = (lastRow?.seq ?? 0) + 1;
    const prevHash = lastRow?.event_hash ?? GENESIS_AUDIT_HASH;
    const id = `fle_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
    const createdAt = new Date().toISOString();

    const eventHash = await computeFinancialLedgerEventHash({
      seq,
      tenant_id: input.tenantId,
      transaction_id: input.transactionId,
      event_type: input.eventType,
      direction,
      amount_atomic: input.amountAtomic,
      currency,
      network: input.network,
      tx_hash: input.txHash ?? null,
      real_settlement: input.realSettlement ? 1 : 0,
      finality: input.finality,
      prev_hash: prevHash,
      created_at: createdAt,
      metadata_json: metadataJson
    });
    const signature = await hmacSha256Hex(signingSecret, eventHash);

    try {
      await db
        .prepare(
          `INSERT INTO financial_ledger_events
           (id, seq, transaction_id, tenant_id, event_type, direction, amount_atomic, currency, asset,
            network, tx_hash, provider_reference, real_settlement, finality, lifecycle_state,
            idempotency_key, signing_key_id, evidence_version, prev_hash, event_hash, signature,
            signature_alg, metadata_json, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'HMAC-SHA256', ?, ?)`
        )
        .bind(
          id,
          seq,
          input.transactionId,
          input.tenantId,
          input.eventType,
          direction,
          input.amountAtomic,
          currency,
          asset,
          input.network,
          input.txHash ?? null,
          input.providerReference ?? input.txHash ?? null,
          input.realSettlement ? 1 : 0,
          input.finality,
          lifecycleState,
          normalizedIdem,
          signingKeyId,
          evidenceVersion,
          prevHash,
          eventHash,
          signature,
          metadataJson,
          createdAt
        )
        .run();

      return {
        id,
        seq,
        transaction_id: input.transactionId,
        tenant_id: input.tenantId,
        event_type: input.eventType,
        direction,
        amount_atomic: input.amountAtomic,
        currency,
        asset,
        network: input.network,
        tx_hash: input.txHash ?? null,
        provider_reference: input.providerReference ?? input.txHash ?? null,
        real_settlement: input.realSettlement ? 1 : 0,
        finality: input.finality,
        lifecycle_state: lifecycleState,
        idempotency_key: normalizedIdem,
        signing_key_id: signingKeyId,
        evidence_version: evidenceVersion,
        prev_hash: prevHash,
        event_hash: eventHash,
        signature,
        signature_alg: "HMAC-SHA256",
        metadata_json: metadataJson,
        created_at: createdAt
      };
    } catch (err) {
      if (normalizedIdem && String(err).includes("uq_fle_tenant_idempotency")) {
        const raced = await db
          .prepare(
            "SELECT * FROM financial_ledger_events WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1"
          )
          .bind(input.tenantId, normalizedIdem)
          .first<FinancialLedgerEventRecord>();
        if (raced) return raced;
      }
      if (attempt < 7 && isSeqUniqueConflictError(err)) {
        continue;
      }
      throw err;
    }
  }
  throw new Error("Unable to append financial ledger event after concurrent seq retries.");
}

export interface ReconciliationReport {
  tenantId: string | null;
  checkedAt: string;
  transactions: {
    verifiedCount: number;
    simulatedCount: number;
    verifiedAtomic: string;
    simulatedAtomic: string;
    duplicateTxHashes: string[];
  };
  rollups: {
    totalCalls: number;
    sandboxCalls: number;
    grossAtomic: string;
  };
  ledgerEvents: {
    totalEvents: number;
    finalizedRealAtomic: string;
    refundedAtomic: string;
    chainIntact: boolean;
    chainViolations: string[];
    orphanedSettlements: string[];
  };
  refunds: {
    pendingCount: number;
    settledCount: number;
    settledAtomic: string;
  };
  disputes: {
    openCount: number;
    openAtomic: string;
  };
  discrepancies: string[];
  reconciled: boolean;
}

/**
 * Reconciles `transactions`, `usage_rollups`, `financial_ledger_events`, `refund_requests`,
 * and `financial_disputes` using pure BigInt aggregation (zero integer overflow / float arithmetic).
 */
export async function reconcileFinancialLedger(
  db: D1Database,
  tenantId?: string,
  signingSecret?: string
): Promise<ReconciliationReport> {
  const whereTenant = tenantId ? " WHERE tenant_id = ?" : "";
  const binds = tenantId ? [tenantId] : [];

  const [txRows, rollupRows, refundRows, disputeRows, ledgerRows] = await Promise.all([
    db
      .prepare(`SELECT id, status, amount_atomic, tx_hash FROM transactions${whereTenant}`)
      .bind(...binds)
      .all<{ id: string; status: string; amount_atomic: string; tx_hash: string | null }>(),
    db
      .prepare(
        `SELECT call_count, sandbox_call_count,
                CAST(gross_atomic AS TEXT) AS gross_atomic,
                gross_atomic_text
         FROM usage_rollups${whereTenant}`
      )
      .bind(...binds)
      .all<{
        call_count: number;
        sandbox_call_count: number;
        gross_atomic: string | null;
        gross_atomic_text: string | null;
      }>(),
    db
      .prepare(`SELECT status, amount_atomic FROM refund_requests${whereTenant}`)
      .bind(...binds)
      .all<{ status: string; amount_atomic: string }>(),
    db
      .prepare(`SELECT status, amount_atomic FROM financial_disputes${whereTenant}`)
      .bind(...binds)
      .all<{ status: string; amount_atomic: string }>()
      .catch(() => ({ results: [] as Array<{ status: string; amount_atomic: string }> })),
    db
      .prepare(
        `SELECT id, seq, transaction_id, tenant_id, event_type, direction, amount_atomic,
                currency, asset, network, tx_hash, provider_reference, real_settlement, finality,
                lifecycle_state, idempotency_key, signing_key_id, evidence_version,
                prev_hash, event_hash, signature, signature_alg, metadata_json, created_at
         FROM financial_ledger_events${whereTenant}
         ORDER BY tenant_id ASC, seq ASC`
      )
      .bind(...binds)
      .all<FinancialLedgerEventRecord>()
  ]);

  let verifiedCount = 0;
  let simulatedCount = 0;
  let verifiedAtomic = 0n;
  let simulatedAtomic = 0n;
  const realTxIds = new Set<string>();
  const txHashCounts = new Map<string, number>();

  for (const row of txRows.results ?? []) {
    const amt = BigInt(row.amount_atomic || "0");
    if (row.status === "settled") {
      verifiedCount++;
      verifiedAtomic += amt;
      realTxIds.add(row.id);
      if (row.tx_hash && row.tx_hash !== "free") {
        const key = row.tx_hash.toLowerCase();
        txHashCounts.set(key, (txHashCounts.get(key) ?? 0) + 1);
      }
    } else if (row.status === "sandbox_settled") {
      simulatedCount++;
      simulatedAtomic += amt;
    }
  }

  const duplicateTxHashes = [...txHashCounts.entries()]
    .filter(([, count]) => count > 1)
    .map(([hash]) => hash);

  let totalCalls = 0;
  let sandboxCalls = 0;
  const rollupAtomicStrings: string[] = [];
  for (const row of rollupRows.results ?? []) {
    totalCalls += Number(row.call_count ?? 0);
    sandboxCalls += Number(row.sandbox_call_count ?? 0);
    const exactStr = row.gross_atomic_text ?? row.gross_atomic ?? "0";
    if (/^\d+$/.test(exactStr)) {
      rollupAtomicStrings.push(exactStr);
    }
  }
  const rollupGrossAtomic = sumAtomicStrings(rollupAtomicStrings);

  let pendingRefunds = 0;
  let settledRefunds = 0;
  const refundAtomicStrings: string[] = [];
  for (const row of refundRows.results ?? []) {
    if (row.status === "pending" || row.status === "approved") pendingRefunds++;
    if (row.status === "settled") {
      settledRefunds++;
      refundAtomicStrings.push(row.amount_atomic || "0");
    }
  }
  const settledRefundAtomic = sumAtomicStrings(refundAtomicStrings);

  let openDisputes = 0;
  const openDisputeStrings: string[] = [];
  for (const row of disputeRows.results ?? []) {
    if (row.status === "open" || row.status === "under_review") {
      openDisputes++;
      openDisputeStrings.push(row.amount_atomic || "0");
    }
  }
  const openDisputeAtomic = sumAtomicStrings(openDisputeStrings);

  const events = ledgerRows.results ?? [];
  const chainCheck = await verifyFinancialLedgerChain(events, {
    expectedTenantId: tenantId,
    signingSecret
  });

  const ledgerSettledTxIds = new Set(
    events
      .filter((e) => e.real_settlement === 1 && e.direction === "credit")
      .map((e) => e.transaction_id)
  );
  const orphanedSettlements = [...realTxIds].filter(
    (id) => events.length > 0 && !ledgerSettledTxIds.has(id)
  );

  const totalTxAtomic = verifiedAtomic + simulatedAtomic;
  const discrepancies: string[] = [];
  if (!chainCheck.valid) {
    discrepancies.push(...chainCheck.violations);
  }
  if (rollupGrossAtomic > 0n && totalTxAtomic !== rollupGrossAtomic) {
    discrepancies.push(
      `transactions_vs_rollups_drift: transactions=${totalTxAtomic.toString()} atomic vs rollups=${rollupGrossAtomic.toString()} atomic`
    );
  }
  if (duplicateTxHashes.length > 0) {
    discrepancies.push(`duplicate_settlement_tx_hashes:${duplicateTxHashes.length}`);
  }
  if (orphanedSettlements.length > 0) {
    discrepancies.push(`transactions_missing_ledger_events:${orphanedSettlements.length}`);
  }
  if (settledRefundAtomic !== BigInt(chainCheck.refundedAtomic) && events.some((e) => e.event_type === "refund_settled")) {
    discrepancies.push(
      `refund_ledger_mismatch: refunds=${settledRefundAtomic.toString()} vs ledger=${chainCheck.refundedAtomic}`
    );
  }

  return {
    tenantId: tenantId ?? null,
    checkedAt: new Date().toISOString(),
    transactions: {
      verifiedCount,
      simulatedCount,
      verifiedAtomic: verifiedAtomic.toString(),
      simulatedAtomic: simulatedAtomic.toString(),
      duplicateTxHashes
    },
    rollups: {
      totalCalls,
      sandboxCalls,
      grossAtomic: rollupGrossAtomic.toString()
    },
    ledgerEvents: {
      totalEvents: events.length,
      finalizedRealAtomic: chainCheck.finalizedRealAtomic,
      refundedAtomic: chainCheck.refundedAtomic,
      chainIntact: chainCheck.valid,
      chainViolations: chainCheck.violations,
      orphanedSettlements
    },
    refunds: {
      pendingCount: pendingRefunds,
      settledCount: settledRefunds,
      settledAtomic: settledRefundAtomic.toString()
    },
    disputes: {
      openCount: openDisputes,
      openAtomic: openDisputeAtomic.toString()
    },
    discrepancies,
    reconciled: discrepancies.length === 0
  };
}
