-- Port4 Enterprise & Post-Quantum Transformation Migration
-- Adds:
-- 1. Immutable append-only financial_ledger_events (hash-chained + signed + finality)
-- 2. refund_requests workflow table
-- 3. agent_identities (verifiable machine identities with PQ + classical keys)
-- 4. agent_delegations (hierarchical spend/tool/expiry delegation chains)
-- 5. policy_rules (Zero-Trust policy engine rules)
-- 6. crypto_keys (KMS / PQ key lifecycle & rotation registry)
-- 7. audit_evidence_chain (tamper-evident hash-chained signed audit trail)

CREATE TABLE IF NOT EXISTS financial_ledger_events (
  id TEXT PRIMARY KEY,
  seq INTEGER NOT NULL,
  transaction_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  direction TEXT NOT NULL DEFAULT 'credit',
  amount_atomic TEXT NOT NULL,
  currency TEXT NOT NULL DEFAULT 'USDC',
  network TEXT NOT NULL,
  tx_hash TEXT,
  real_settlement INTEGER NOT NULL DEFAULT 0,
  finality TEXT NOT NULL DEFAULT 'pending',
  prev_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL,
  signature TEXT NOT NULL,
  signature_alg TEXT NOT NULL DEFAULT 'HMAC-SHA256',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_fle_tenant_seq ON financial_ledger_events(tenant_id, seq);
CREATE INDEX IF NOT EXISTS idx_fle_tx_id ON financial_ledger_events(transaction_id);
CREATE INDEX IF NOT EXISTS idx_fle_finality ON financial_ledger_events(finality, real_settlement);

CREATE TABLE IF NOT EXISTS refund_requests (
  id TEXT PRIMARY KEY,
  transaction_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  requested_by TEXT NOT NULL,
  recipient_wallet TEXT NOT NULL,
  amount_atomic TEXT NOT NULL,
  network TEXT NOT NULL,
  reason TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  refund_tx_hash TEXT,
  resolution_note TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  resolved_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_refunds_tenant_status ON refund_requests(tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_refunds_tx ON refund_requests(transaction_id);

CREATE TABLE IF NOT EXISTS agent_identities (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  key_algorithm TEXT NOT NULL DEFAULT 'ML-DSA-65',
  public_key_jwk TEXT NOT NULL,
  pq_public_key_jwk TEXT,
  key_thumbprint TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  risk_score INTEGER NOT NULL DEFAULT 0,
  max_daily_spend_atomic TEXT NOT NULL DEFAULT '100000000',
  max_per_call_atomic TEXT NOT NULL DEFAULT '10000000',
  allowed_tools_json TEXT NOT NULL DEFAULT '["*"]',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_agent_identities_tenant ON agent_identities(tenant_id, status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_identities_thumbprint ON agent_identities(tenant_id, key_thumbprint);

CREATE TABLE IF NOT EXISTS agent_delegations (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  parent_agent_id TEXT NOT NULL,
  delegate_agent_id TEXT NOT NULL,
  parent_delegation_id TEXT,
  allowed_tools_json TEXT NOT NULL DEFAULT '["*"]',
  max_spend_atomic TEXT NOT NULL,
  spent_atomic TEXT NOT NULL DEFAULT '0',
  max_per_call_atomic TEXT NOT NULL,
  depth INTEGER NOT NULL DEFAULT 1,
  expires_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  delegation_signature TEXT NOT NULL,
  signature_alg TEXT NOT NULL DEFAULT 'HMAC-SHA256',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_delegations_tenant_delegate ON agent_delegations(tenant_id, delegate_agent_id, status);
CREATE INDEX IF NOT EXISTS idx_delegations_parent ON agent_delegations(parent_agent_id, status);

CREATE TABLE IF NOT EXISTS policy_rules (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  name TEXT NOT NULL,
  effect TEXT NOT NULL,
  priority INTEGER NOT NULL DEFAULT 100,
  conditions_json TEXT NOT NULL DEFAULT '{}',
  is_active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_policy_rules_tenant ON policy_rules(tenant_id, is_active, priority);

CREATE TABLE IF NOT EXISTS crypto_keys (
  kid TEXT PRIMARY KEY,
  purpose TEXT NOT NULL,
  algorithm TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  public_key_jwk TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  rotated_at TEXT,
  revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_evidence_chain (
  id TEXT PRIMARY KEY,
  seq INTEGER NOT NULL UNIQUE,
  event_type TEXT NOT NULL,
  actor TEXT NOT NULL,
  tenant_id TEXT,
  payload_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL,
  signature TEXT NOT NULL,
  signature_alg TEXT NOT NULL,
  key_id TEXT NOT NULL,
  occurred_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_evidence_tenant ON audit_evidence_chain(tenant_id, seq);
