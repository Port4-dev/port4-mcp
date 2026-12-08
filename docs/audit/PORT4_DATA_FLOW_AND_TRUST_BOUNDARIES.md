# Port4 MCP — Data Flow & Trust Boundaries Analysis

**Baseline Commit:** `a08f5a51151668ea708fe35f046911b66c661ba3` (`main`)

---

## 1. Complete End-to-End Request Lifecycle

```text
[1. Agent Enrollment]
  Control Plane POST /api/agents
    |-- Trust Boundary TB-1: Browser Origin/CSRF + Session JWT / Scoped p4_ API Key -> D1 user ownership
    |-- DEFECT BEFORE FIX (F-04): Public key activated immediately without Proof-of-Possession; allowedTools=["*"] default.
    v
[2. Identity & Key Verification + Transport Entry]
  Data Plane POST /mcp (or /mcp/:tenant, /mcp/tools/:toolName, /sandbox/mcp)
    |-- resolveTenantMiddleware() [TB-2: KV cache TENANT_ROUTING -> D1 fallback; CF-Connecting-IP local header guard]
    |-- edgeRateLimitMiddleware() [TB-3: Durable Object EdgeRateLimiter RPM + daily quota; fails closed 503]
    |-- mcpHeadersMiddleware()    [TB-4: DNS-rebinding Origin check, 64 KiB stream cap, Visa TAP RFC 9421 + DO nonce]
    |-- DEFECT BEFORE FIX (F-01): Visa TAP ML-DSA SPKI verification used raw Web Crypto -> fails in Workerd.
    v
[3. Enterprise OAuth & Payment Gate (`x402GateMiddleware`)]
    |-- verifyEnterpriseOAuthV2() [TB-5: Cloudflare Access JWKS JWT; RS256 blocked if POST_QUANTUM_ONLY=true]
    |-- Pre-settle JSON Schema Argument Validation [blocks malformed inputs before payment]
    |-- Payment Replay Guard DO (`PAYMENT_REPLAY_GUARD.claim()`) [TB-6: tenant/tool/network/asset/amount/payTo fencing]
    |-- x402 PQ Signature Verify OR Facilitator `/verify` + `/settle` OR Tempo RPC receipt check
    |-- DEFECT BEFORE FIX (F-01): x402 PQ verify bypassed post-quantum.ts, used JSON.stringify(auth), lacked nonce/asset/hybrid.
    |-- markSettled() persisted durably BEFORE upstream execution
    v
[4. Pre-Execution Authorization Boundary (`handleMcpRequest`)]
    |-- Argument Schema Validation (defense-in-depth)
    |-- Delegation Chain Verification (`verifyD1DelegationForCall`) + Atomic Pre-Debit (`debitD1DelegationChain`)
    |-- Agent Risk Scoring (`evaluateAgentRisk`)
    |-- Zero-Trust Policy Engine (`evaluateZeroTrustPolicy`)
    |-- DEFECTS BEFORE FIX (F-02/F-03/F-04):
    |     - policy D1 failure swallowed in empty catch{} -> FAIL OPEN!
    |     - isPostQuantumAuth hardcoded false!
    |     - standalone X-Port4-Agent-Id never verified against agent_identities!
    |     - debitD1DelegationChain used Number() / SQL CAST AS INTEGER!
    |     - Code Mode subcalls bypassed per-subtool policy evaluation!
    v
[5. Upstream Execution Plane]
    |-- Internal Sandbox Tools (`market-data.ts`, `dns-resolver.ts`, `ping`)
    |-- Direct REST/MCP Adapter [TB-7: KMS v3 secret decrypt (`REJECT_PLAINTEXT_SECRETS`), HMAC origin signing, fetchNoRedirects]
    |-- Dynamic Worker Code Mode [TB-8: `globalOutbound: null`, subcall count & BigInt budget cap]
    |-- Transient Failure Recovery: releases delegation budget + marks `upstream_failed` (no double settlement)
    v
[6. Settlement Persistence, Ledger & Archival Plane]
    |-- PaymentReplayGuard DO `.complete()` (caches response <= 64 KiB for idempotent retries)
    |-- METERING_EVENTS Queue -> consumeMeteringEvents() [TB-9: processed_metering_events dedupe -> D1 -> R2]
    |-- audit_evidence_chain & financial_ledger_events -> reconcileFinancialLedger()
    |-- DEFECTS BEFORE FIX (F-03/F-05):
    |     - financial_ledger_events lacked UNIQUE(tenant_id, seq) & idempotency_key!
    |     - metering.ts used float Number() math & did not append financial_ledger_events!
    |     - admin/api/refunds used CAST(... AS INTEGER) & .toFixed()!
    |     - kv-sync.ts still encrypted via enc:v2 JWT fallback!
```

---

## 2. Explicit Bypass & Financial Inconsistency Vectors Identified

1. **Vector B-1 (Policy DB Outage Fail-Open):** Transient D1 error or schema mismatch inside `handleMcpRequest` triggers `catch {}` at [mcp.ts:568-570](file:///D:/port4.dev/src/routes/mcp.ts#L568-L570), allowing disallowed/high-value/non-PQ requests to reach upstream paid APIs even under `POLICY_DEFAULT_DENY=true`.
2. **Vector B-2 (False-Negative PQ Context):** Even when an agent authenticates with genuine ML-DSA x402 payment or Visa TAP ML-DSA signature, `mcp.ts:536` passes `isPostQuantumAuth: false` to `evaluateZeroTrustPolicy`, blocking valid PQ agents whenever `requirePostQuantum: true`.
3. **Vector B-3 (Unverified Agent Spoofing without Delegation):** Supplying `X-Port4-Agent-Id` without `X-Port4-Delegation-Id` skips any `agent_identities` lookup in `mcp.ts`, allowing a revoked/suspended agent ID or unauthorized tool to bypass agent-level restrictions.
4. **Vector B-4 (Unchecked Code Mode Subcall Policy):** In `codemode`/`openapi_codemode`, policy checks only `mcp.toolName` (`"code"` or `"execute"`), not the sub-tools invoked via `codemode.<subtool>()` inside `dispatchTool`, letting an agent call a tool denied by tenant policy or delegation allowlist.
5. **Vector B-5 (Workerd PQ Verification Divergence):** Direct `crypto.subtle` ML-DSA calls in `x402-gate.ts`, `visa-tap.ts`, `cloudflare-access.ts`, and `facilitator.ts` pass on Node 24 CI (`test-conformance.mjs`, `test-pq-interop.mjs`) but fail in Cloudflare `workerd`.
6. **Vector B-6 (Silent Allow-All on Corrupted Policy):** `parseConditions()` (`policy-engine.ts:74-84`) converts corrupted JSON on an `effect: "allow"` rule into `{}`, matching every tool/network/agent and potentially authorizing unintended access.
7. **Vector B-7 (Concurrent Sequence Collision in Ledger):** Without `UNIQUE(tenant_id, seq)` on `financial_ledger_events`, two concurrent appends read the same `MAX(seq)` and both insert `seq = N + 1` cleanly, corrupting chain verification (`VerifyFinancialLedgerChain` detects `reordered_or_duplicate_seq`) instead of retrying cleanly.
8. **Vector B-8 (Integer Overflow & Float Drift in Revenue & Delegations):** Amounts exceeding `Number.MAX_SAFE_INTEGER` (or SQL `CAST AS INTEGER` sums over high-value/18-decimal assets) silently lose precision in `metering.ts`, `agent-identity.ts`, `api.ts`, `admin.ts`, and `enterprise.ts`.
9. **Vector B-9 (Unauthenticated Key Registration & HMAC Downgrade on Delegations):** Attackers/compromised admin tokens can register arbitrary public keys owned by third parties without PoP (`POST /agents`), grant default `["*"]` tools, and issue `HMAC-SHA256` delegations even when `POST_QUANTUM_ONLY=true`.
