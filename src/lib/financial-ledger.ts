/**
 * Port4 Immutable Financial Ledger, Settlement Finality & Reconciliation Engine
 *
 * Provides:
 * - Append-only hash-chained financial ledger events distinguishing real vs simulated settlement
 * - 8-state settlement finality tracking (`simulated | authorized | pending | confirmed | finalized | failed | reversed | refunded`)
 * - Pure BigInt atomic-unit aggregation (zero IEEE-754 floating-point arithmetic, zero 2^53 integer overflow)
 * - Strict chain verification detecting modified, missing/gapped, reordered, duplicate-seq, and cross-tenant events
 * - Automated reconciliation across `transactions`, `usage_rollups`, `financial_ledger_events`, and `refund_requests`
 */

import { hmacSha256Hex, sha256Hex, timingSafeEqualString } from "./crypto";
import { GENESIS_AUDIT_HASH } from "./audit-chain";

export type FinancialEventType =
  | "settlement_initiated"
  | "settlement_confirmed"
  | "settlement_finalized"
  | "sandbox_simulated"
  | "refund_requested"
  | "refund_settled"
  | "reconciliation_adjustment";

export type SettlementFinality =
  | "simulated"
  | "authorized"
  | "pending"
  | "confirmed"
  | "finalized"
  | "failed"
  | "reversed"
  | "refunded";

export interface FinancialLedgerEventInput {
  transactionId: string;
  tenantId: string;
  eventType: FinancialEventType;
  direction?: "credit" | "debit";
  amountAtomic: string;
  currency?: string;
  network: string;
  txHash?: string | null;
  realSettlement: boolean;
  finality: SettlementFinality;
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
  network: string;
  tx_hash: string | null;
  real_settlement: number;
  finality: SettlementFinality;
  prev_hash: string;
  event_hash: string;
  signature: string;
  signature_alg: string;
  metadata_json: string;
  created_at: string;
}

/**
 * Sums non-negative integer atomic-unit strings using arbitrary-precision BigInt.
 * Prevents IEEE-754 floating-point drift and 2^53 safe-integer overflow.
 */
export function sumAtomicStrings(values: Iterable<string | number | bigint | null | undefined>): bigint {
  let total = 0n;
  for (const val of values) {
    if (val === null || val === undefined) continue;
    const str = String(val).trim();
    if (!/^\d+$/.test(str)) {
      throw new Error(`Invalid non-negative atomic integer value: '${str}'`);
    }
    total += BigInt(str);
  }
  return total;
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
 * 1. Cross-tenant injection (if `expectedTenantId` is provided)
 * 2. Exact contiguous per-tenant sequence numbering (`1, 2, 3, ...` — detects missing, reordered, or duplicate seq)
 * 3. Cryptographic hash-chain continuity (`prev_hash` matches prior event's `event_hash` or genesis)
 * 4. Event payload integrity (`event_hash` matches recomputed SHA-256)
 * 5. HMAC-SHA256 signature authenticity (when `signingSecret` is provided)
 * 6. Valid non-negative integer `amount_atomic` (BigInt-safe, zero overflow)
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
      const kind =
        ev.seq < expectedSeq ? "reordered_or_duplicate_seq" : "missing_seq_gap";
      violations.push(
        `${kind}_at_tenant_${ev.tenant_id}: expected seq ${expectedSeq}, got ${ev.seq}`
      );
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
      (ev.finality === "confirmed" || ev.finality === "finalized") &&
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

export async function appendFinancialLedgerEvent(
  db: D1Database,
  signingSecret: string,
  input: FinancialLedgerEventInput
): Promise<FinancialLedgerEventRecord> {
  if (!/^\d+$/.test(input.amountAtomic)) {
    throw new Error("amountAtomic must be a non-negative integer string.");
  }

  for (let attempt = 0; attempt < 5; attempt++) {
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
    const direction = input.direction ?? "credit";
    const currency = input.currency ?? "USDC";
    const metadataJson = JSON.stringify(input.metadata ?? {});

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
           (id, seq, transaction_id, tenant_id, event_type, direction, amount_atomic, currency, network, tx_hash, real_settlement, finality, prev_hash, event_hash, signature, signature_alg, metadata_json, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'HMAC-SHA256', ?, ?)`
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
          input.network,
          input.txHash ?? null,
          input.realSettlement ? 1 : 0,
          input.finality,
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
        network: input.network,
        tx_hash: input.txHash ?? null,
        real_settlement: input.realSettlement ? 1 : 0,
        finality: input.finality,
        prev_hash: prevHash,
        event_hash: eventHash,
        signature,
        signature_alg: "HMAC-SHA256",
        metadata_json: metadataJson,
        created_at: createdAt
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      if (attempt < 4 && msg.includes("UNIQUE")) {
        continue;
      }
      throw err;
    }
  }
  throw new Error("Unable to append financial ledger event after concurrent retries.");
}

export interface ReconciliationReport {
  tenantId: string | null;
  checkedAt: string;
  transactions: {
    verifiedCount: number;
    simulatedCount: number;
    verifiedAtomic: string;
    simulatedAtomic: string;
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
  };
  refunds: {
    pendingCount: number;
    settledCount: number;
    settledAtomic: string;
  };
  discrepancies: string[];
  reconciled: boolean;
}

/**
 * Reconciles `transactions`, `usage_rollups`, `financial_ledger_events`, and `refund_requests`
 * using pure BigInt aggregation (overflow-safe) and strict hash-chain verification.
 */
export async function reconcileFinancialLedger(
  db: D1Database,
  tenantId?: string,
  signingSecret?: string
): Promise<ReconciliationReport> {
  const whereTenant = tenantId ? " WHERE tenant_id = ?" : "";
  const binds = tenantId ? [tenantId] : [];

  const [txRows, rollupRows, refundRows, ledgerRows] = await Promise.all([
    db
      .prepare(`SELECT status, amount_atomic FROM transactions${whereTenant}`)
      .bind(...binds)
      .all<{ status: string; amount_atomic: string }>(),
    db
      .prepare(`SELECT call_count, sandbox_call_count, CAST(gross_atomic AS TEXT) AS gross_atomic FROM usage_rollups${whereTenant}`)
      .bind(...binds)
      .all<{ call_count: number; sandbox_call_count: number; gross_atomic: string }>(),
    db
      .prepare(`SELECT status, amount_atomic FROM refund_requests${whereTenant}`)
      .bind(...binds)
      .all<{ status: string; amount_atomic: string }>(),
    db
      .prepare(
        `SELECT id, seq, transaction_id, tenant_id, event_type, direction, amount_atomic,
                currency, network, tx_hash, real_settlement, finality, prev_hash, event_hash,
                signature, signature_alg, metadata_json, created_at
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
  for (const row of txRows.results ?? []) {
    const amt = BigInt(row.amount_atomic || "0");
    if (row.status === "settled") {
      verifiedCount++;
      verifiedAtomic += amt;
    } else if (row.status === "sandbox_settled") {
      simulatedCount++;
      simulatedAtomic += amt;
    }
  }

  let totalCalls = 0;
  let sandboxCalls = 0;
  let rollupGrossAtomic = 0n;
  for (const row of rollupRows.results ?? []) {
    totalCalls += Number(row.call_count ?? 0);
    sandboxCalls += Number(row.sandbox_call_count ?? 0);
    rollupGrossAtomic += BigInt(row.gross_atomic || "0");
  }

  let pendingRefunds = 0;
  let settledRefunds = 0;
  let settledRefundAtomic = 0n;
  for (const row of refundRows.results ?? []) {
    if (row.status === "pending") pendingRefunds++;
    if (row.status === "settled") {
      settledRefunds++;
      settledRefundAtomic += BigInt(row.amount_atomic || "0");
    }
  }

  const events = ledgerRows.results ?? [];
  const chainCheck = await verifyFinancialLedgerChain(events, {
    expectedTenantId: tenantId,
    signingSecret
  });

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

  return {
    tenantId: tenantId ?? null,
    checkedAt: new Date().toISOString(),
    transactions: {
      verifiedCount,
      simulatedCount,
      verifiedAtomic: verifiedAtomic.toString(),
      simulatedAtomic: simulatedAtomic.toString()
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
      chainViolations: chainCheck.violations
    },
    refunds: {
      pendingCount: pendingRefunds,
      settledCount: settledRefunds,
      settledAtomic: settledRefundAtomic.toString()
    },
    discrepancies,
    reconciled: discrepancies.length === 0
  };
}
