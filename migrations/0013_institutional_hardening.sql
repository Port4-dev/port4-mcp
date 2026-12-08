-- Port4 Institutional-Grade Hardening Migration (P0 + P1 Schema Additions)
-- Strictly additive & backward-compatible with existing migrations 0001-0012.

-- 1. Concurrency-Safe Financial Ledger Sequencing, Idempotency & 12-State Lifecycle
CREATE UNIQUE INDEX IF NOT EXISTS uq_fle_tenant_seq ON financial_ledger_events(tenant_id, seq);
ALTER TABLE financial_ledger_events ADD COLUMN idempotency_key TEXT;
ALTER TABLE financial_ledger_events ADD COLUMN asset TEXT NOT NULL DEFAULT 'USDC';
ALTER TABLE financial_ledger_events ADD COLUMN lifecycle_state TEXT NOT NULL DEFAULT 'pending';
ALTER TABLE financial_ledger_events ADD COLUMN provider_reference TEXT;
ALTER TABLE financial_ledger_events ADD COLUMN signing_key_id TEXT NOT NULL DEFAULT 'gateway-ledger-v1';
ALTER TABLE financial_ledger_events ADD COLUMN evidence_version TEXT NOT NULL DEFAULT 'v1';
CREATE UNIQUE INDEX IF NOT EXISTS uq_fle_tenant_idempotency
  ON financial_ledger_events(tenant_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

-- Exact arbitrary-precision decimal-string columns alongside legacy integer columns
ALTER TABLE usage_rollups ADD COLUMN gross_atomic_text TEXT;
ALTER TABLE processed_metering_events ADD COLUMN amount_atomic_text TEXT;

-- 2. Refund Idempotency, Dual-Approval, Disputes & Manual Financial Adjustments
ALTER TABLE refund_requests ADD COLUMN idempotency_key TEXT;
ALTER TABLE refund_requests ADD COLUMN approved_by TEXT;
ALTER TABLE refund_requests ADD COLUMN approved_at TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_refunds_tenant_idem
  ON refund_requests(tenant_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS financial_disputes (
  id TEXT PRIMARY KEY,
  transaction_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  opened_by TEXT NOT NULL,
  amount_atomic TEXT NOT NULL,
  asset TEXT NOT NULL DEFAULT 'USDC',
  network TEXT NOT NULL,
  reason TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  resolution_note TEXT,
  resolved_by TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  resolved_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_disputes_tenant_status ON financial_disputes(tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_disputes_tx ON financial_disputes(transaction_id);

CREATE TABLE IF NOT EXISTS financial_adjustments (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  transaction_id TEXT,
  direction TEXT NOT NULL,
  amount_atomic TEXT NOT NULL,
  asset TEXT NOT NULL DEFAULT 'USDC',
  network TEXT NOT NULL,
  reason TEXT NOT NULL,
  requested_by TEXT NOT NULL,
  approved_by TEXT,
  status TEXT NOT NULL DEFAULT 'pending_approval',
  idempotency_key TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  approved_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_adjustments_tenant_idem
  ON financial_adjustments(tenant_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_adjustments_tenant_status ON financial_adjustments(tenant_id, status);

-- 3. Fail-Closed Zero-Trust Policy Posture, Kill Switches, Versioning & Dual Approvals
ALTER TABLE tenants ADD COLUMN default_policy_effect TEXT NOT NULL DEFAULT 'allow';
ALTER TABLE tenants ADD COLUMN execution_suspended INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tenants ADD COLUMN suspended_reason TEXT;
ALTER TABLE tenants ADD COLUMN policy_version INTEGER NOT NULL DEFAULT 1;

ALTER TABLE policy_rules ADD COLUMN version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE policy_rules ADD COLUMN updated_by TEXT;

CREATE TABLE IF NOT EXISTS policy_rule_history (
  id TEXT PRIMARY KEY,
  policy_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  action TEXT NOT NULL,
  name TEXT NOT NULL,
  effect TEXT NOT NULL,
  priority INTEGER NOT NULL,
  conditions_json TEXT NOT NULL,
  is_active INTEGER NOT NULL,
  changed_by TEXT NOT NULL,
  changed_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_policy_history_tenant ON policy_rule_history(tenant_id, policy_id, version);

CREATE TABLE IF NOT EXISTS approval_requests (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  amount_atomic TEXT NOT NULL,
  asset TEXT NOT NULL DEFAULT 'USDC',
  network TEXT NOT NULL,
  agent_id TEXT,
  requested_by TEXT NOT NULL,
  approved_by TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  approved_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_tenant_status ON approval_requests(tenant_id, status);

-- 4. Agent Proof-of-Possession Enrollment Challenges, Key Lifecycle & Binding Nonces
CREATE TABLE IF NOT EXISTS agent_enrollment_challenges (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  challenge_nonce TEXT NOT NULL UNIQUE,
  expected_alg TEXT NOT NULL,
  public_key_jwk TEXT NOT NULL,
  pq_public_key_jwk TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_agent_challenges_agent ON agent_enrollment_challenges(agent_id, tenant_id, status);

ALTER TABLE agent_identities ADD COLUMN expires_at TEXT;
ALTER TABLE agent_identities ADD COLUMN rotated_at TEXT;
ALTER TABLE agent_identities ADD COLUMN pending_public_key_jwk TEXT;
ALTER TABLE agent_identities ADD COLUMN pending_pq_public_key_jwk TEXT;
ALTER TABLE agent_identities ADD COLUMN key_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE agent_identities ADD COLUMN pop_verified_at TEXT;
ALTER TABLE agent_identities ADD COLUMN daily_spent_atomic TEXT NOT NULL DEFAULT '0';
ALTER TABLE agent_identities ADD COLUMN daily_spend_day TEXT;

ALTER TABLE agent_delegations ADD COLUMN nonce TEXT;
ALTER TABLE agent_delegations ADD COLUMN allowed_networks_json TEXT;
ALTER TABLE agent_delegations ADD COLUMN allowed_assets_json TEXT;
ALTER TABLE agent_delegations ADD COLUMN parent_key_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE agent_delegations ADD COLUMN version INTEGER NOT NULL DEFAULT 1;

-- 5. Enterprise Identity (OIDC/SAML/SCIM), CMK, Archival & Provider Reconciliation
CREATE TABLE IF NOT EXISTS enterprise_identity_providers (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  protocol TEXT NOT NULL,
  name TEXT NOT NULL,
  issuer TEXT NOT NULL,
  client_id TEXT,
  jwks_uri TEXT,
  sso_url TEXT,
  certificate_pem TEXT,
  attribute_mapping_json TEXT NOT NULL DEFAULT '{}',
  group_role_mapping_json TEXT NOT NULL DEFAULT '{}',
  require_mfa INTEGER NOT NULL DEFAULT 1,
  jit_provisioning INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'active',
  cert_expires_at TEXT,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_enterprise_idp_tenant ON enterprise_identity_providers(tenant_id, status);

CREATE TABLE IF NOT EXISTS scim_tokens (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  token_prefix TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_scim_tokens_tenant ON scim_tokens(tenant_id, revoked_at);

CREATE TABLE IF NOT EXISTS scim_users (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  external_id TEXT,
  user_name TEXT NOT NULL,
  email TEXT NOT NULL,
  display_name TEXT NOT NULL DEFAULT '',
  roles_json TEXT NOT NULL DEFAULT '[]',
  groups_json TEXT NOT NULL DEFAULT '[]',
  active INTEGER NOT NULL DEFAULT 1,
  deprovisioned_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_scim_users_tenant_username ON scim_users(tenant_id, user_name);
CREATE INDEX IF NOT EXISTS idx_scim_users_tenant_active ON scim_users(tenant_id, active);

CREATE TABLE IF NOT EXISTS tenant_cmk_configs (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  key_mode TEXT NOT NULL,
  key_arn_or_ref TEXT,
  kms_endpoint TEXT,
  wrapped_dek TEXT,
  kid TEXT NOT NULL,
  hsm_backed INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  created_by TEXT NOT NULL,
  rotated_at TEXT,
  revoked_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_cmk_tenant_status ON tenant_cmk_configs(tenant_id, status);

CREATE TABLE IF NOT EXISTS evidence_archives (
  id TEXT PRIMARY KEY,
  tenant_id TEXT,
  object_key TEXT NOT NULL,
  package_sha256 TEXT NOT NULL,
  signing_key_id TEXT NOT NULL,
  signing_alg TEXT NOT NULL,
  event_count INTEGER NOT NULL DEFAULT 0,
  immutable_lock_enforced INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_evidence_archives_tenant ON evidence_archives(tenant_id, created_at);

CREATE TABLE IF NOT EXISTS provider_reconciliation_runs (
  id TEXT PRIMARY KEY,
  tenant_id TEXT,
  provider TEXT NOT NULL,
  checked_count INTEGER NOT NULL DEFAULT 0,
  matched_count INTEGER NOT NULL DEFAULT 0,
  orphaned_count INTEGER NOT NULL DEFAULT 0,
  discrepancy_count INTEGER NOT NULL DEFAULT 0,
  details_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'completed',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_reconciliation_runs_tenant ON provider_reconciliation_runs(tenant_id, created_at);
