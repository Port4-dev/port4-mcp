# Port4 MCP — Institutional Security, Cryptography & Operations Architecture

## 1. Architecture Overview

Port4 is a multi-tenant **Paid MCP (`2026-07-28`), x402 v2, Visa TAP (`RFC 9421`), and Tempo OUSD MPP** gateway running on the Cloudflare Developer Platform:

- **Control Plane:** Tenant lifecycle, scoped API keys, GitHub OAuth sessions (`revoked_sessions`), agent identities, hierarchical delegations, Zero-Trust policy rules, financial reconciliation, and refunds (D1 `DB`).
- **Data Plane:** Stateless MCP endpoints (`POST /mcp`, `POST /mcp/:tenant`, `POST /mcp/tools/:toolName`, `POST /mcp/:tenant/tools/:toolName`) backed by sub-5ms KV routing (`TENANT_ROUTING`), `EdgeRateLimiter` DO, `PaymentReplayGuard` DO, Delegation pre-debit, Risk Scoring, and Zero-Trust Policy Engine.
- **Execution Plane:** Direct REST/MCP/OpenAPI upstream adapters (with HMAC-SHA256 origin signing, SSRF & redirect protection, 256 KiB bounded reads) and isolated `@cloudflare/codemode` Worker Loader sandboxes (`globalOutbound: null`).
- **Metering & Evidence Plane:** Idempotent `METERING_EVENTS` queue (`port4-metering` + DLQ `port4-metering-dlq`), integer atomic-unit `usage_rollups`, append-only hash-chained `financial_ledger_events`, signed `audit_evidence_chain`, and optional R2 NDJSON archival (`LEDGER_ARCHIVE`).

## 2. Threat Model & Mitigations

| Threat | Mitigation |
| :--- | :--- |
| Payment replay / double-spend | 4-state `PaymentReplayGuard` Durable Object (`in_flight` -> `settlement_pending` -> `settled_pending_upstream` -> `completed`) with fencing lease tokens & cross-context binding |
| Delegation budget double-spend race | Atomic pre-debit reservation (`debitD1DelegationChain`) synchronously BEFORE upstream execution with rollback on transient 5xx (`refundD1DelegationChain`) |
| Policy bypass via alternate routes | Risk Engine & Zero-Trust Policy Engine enforced inside `handleMcpRequest`, covering all 4 `/mcp*` routes and `/sandbox/mcp` |
| Cross-tenant IDOR / data leakage | Strict tenant ownership checks on all control-plane routes; cross-context `contextsMatch()` check in `PaymentReplayGuard`; tenant-scoped delegation & agent verification |
| Cryptographic downgrade / key substitution | `POST_QUANTUM_ONLY` policy enforcement; domain-separated hybrid transcripts; `keyThumbprint` & `expectedDomain` checks; AES-GCM AAD binding in Hybrid KEM |
| Secret exposure at rest or in logs | KMS v3 key ring (`enc:v3:<kid>:...` HKDF-SHA256 + AES-256-GCM) with key rotation & `REJECT_PLAINTEXT_SECRETS=true`; secret-redacting `emitSecurityEvent` logger |
| Simulated payment spoofing | `POST /api/sandbox/verify-settlement` and `POST /api/finance/refunds` explicitly reject `sandbox_settled` / `port4-sandbox-demo` payloads |

## 3. Post-Quantum Cryptographic Architecture

| Algorithm / Suite | Standard | Status in Port4 | Notes |
| :--- | :--- | :--- | :--- |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | NIST FIPS 204 | **Implemented & Cross-Interop Verified** | Verified bidirectionally against OpenSSL 3.5 (`evidence/pq-interop-report.json`) |
| `ML-KEM-768`, `ML-KEM-1024` | NIST FIPS 203 | **Implemented & Cross-Interop Verified** | Verified bidirectionally against OpenSSL 3.5 (`evidence/pq-interop-report.json`) |
| `pq-hybrid-v1` (Ed25519+ML-DSA-65 / X25519+ML-KEM-768) | Hybrid | **Implemented & Verified** | Fails if EITHER classical OR PQ verification fails; domain-separated & AAD-bound |
| `pq-strict-v1` (ML-DSA-87 / ML-KEM-1024) | CNSA 2.0 Level 5 | **Implemented & Verified** | Allowed under `POST_QUANTUM_ONLY=true` |
| `SLH-DSA` | NIST FIPS 205 | **Unavailable** | Not supported in Cloudflare Workers Web Crypto; reported honestly as `slhDsa: false` |

> **Important:** Algorithmic interoperability with OpenSSL 3.5 does **not** constitute NIST CMVP FIPS 140-3 certification. Underlying EVM (`secp256k1`) and Solana (`Ed25519`) L1 signatures are not quantum-resistant; Port4 provides a quantum-resistant trust layer above settlement rails and an abstraction slot for future PQ-native chains.

## 4. Key Lifecycle & Rotation

1. Configure `ENCRYPTION_KEY_RING_JSON` as a Wrangler secret (never committed to Git):
   `{"activeKid":"k2","keys":{"k1":"<old-32+-char-key>","k2":"<new-32+-char-key>"}}`
2. New writes encrypt as `enc:v3:k2:<salt>:<iv>:<ciphertext>`.
3. Existing secrets (`enc:v1:`, `enc:v2:`, `enc:v3:k1:`) remain decryptable during rotation and are re-encrypted via `rotateEncryptedSecret()`.
4. Once all secrets are rotated to `k2`, remove `k1` from `ENCRYPTION_KEY_RING_JSON` and set `REJECT_PLAINTEXT_SECRETS=true`.

## 5. Payment Lifecycle & Finality Model

Port4 maintains 8 distinct financial states:
`simulated` | `authorized` | `pending` | `confirmed` | `finalized` | `failed` | `reversed` | `refunded`.

- Simulated sandbox runs are strictly isolated (`real_settlement = 0`, `status = 'sandbox_settled'`, `basescanUrl = null`).
- Refunds (`POST /api/finance/refunds` -> `POST /api/finance/refunds/:id/resolve`) require an existing `status = 'settled'` transaction, enforce cumulative BigInt refund caps, require separation of duties for non-admin requesters, require an on-chain `refundTxHash` for `settled` status, and append immutable hash-chained `financial_ledger_events`.

## 6. Deployment, Staging Isolation, Rollback & Disaster Recovery

- **Strict Environment Isolation:** `wrangler.jsonc` `env.staging` uses dedicated `port4-db-staging`, `TENANT_ROUTING_STAGING`, `port4-metering-staging`, and `port4-metering-dlq-staging`. Production and staging never share D1, KV, or Queues.
- **Controlled Promotion:** `.github/workflows/deploy.yml` requires `pre_deploy_verification` and GitHub Environment protection gates (`staging` -> `production`). Production is never auto-deployed on commit.
- **Database Migrations & Forward Recovery:** All D1 migrations (`0001`–`0012`) are strictly additive (`CREATE TABLE IF NOT EXISTS` / `ALTER TABLE ADD COLUMN`). Because D1/SQLite does not support automatic destructive down-migrations, rollbacks use Cloudflare Worker version rollback (`wrangler rollback`) paired with forward-compatible schema additions and D1 Time Travel (`wrangler d1 time-travel restore`) for point-in-time recovery.
- **Multi-Region Resilience Constraints:** Cloudflare Workers execute globally at the edge; `TENANT_ROUTING` KV is eventually consistent globally; Durable Objects (`EdgeRateLimiter`, `PaymentReplayGuard`) provide single-writer strong consistency per key; D1 provides primary-region strong consistency with optional read replication. Port4 does **not** claim active-active multi-region D1 write failover.

## 7. Required Cloudflare Secrets (Names Only)

- **Required:** `JWT_SECRET`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`
- **Recommended Institutional:** `ENCRYPTION_KEY_RING_JSON` (or `ENCRYPTION_MASTER_KEY`), `REJECT_PLAINTEXT_SECRETS`, `POST_QUANTUM_ONLY`, `CDP_API_KEY_ID`, `CDP_API_KEY_SECRET`, `X402_MAINNET_FACILITATOR_URL`, `PORT4_TREASURY_WALLET`, `PORT4_TREASURY_SOLANA_WALLET`
- **Optional:** `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRO_PRICE_ID`, `VISA_TAP_REGISTRY_URL`, `EMAIL_FORWARD_TO`
