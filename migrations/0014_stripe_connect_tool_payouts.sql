-- Stripe Connect destination accounts for Visa/card purchases of paid tools.
-- A connected account is scoped to a tenant so each tool provider controls its own payout destination.
CREATE TABLE IF NOT EXISTS stripe_connected_accounts (
  tenant_id TEXT PRIMARY KEY,
  stripe_account_id TEXT NOT NULL UNIQUE,
  country TEXT NOT NULL,
  charges_enabled INTEGER NOT NULL DEFAULT 0,
  payouts_enabled INTEGER NOT NULL DEFAULT 0,
  details_submitted INTEGER NOT NULL DEFAULT 0,
  disabled_reason TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS stripe_tool_checkouts (
  stripe_session_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  tool_id TEXT NOT NULL,
  stripe_account_id TEXT NOT NULL,
  gross_amount_cents INTEGER NOT NULL,
  platform_fee_cents INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'created',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  completed_at TEXT,
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  FOREIGN KEY (tool_id) REFERENCES tools(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_stripe_tool_checkouts_tenant_created
  ON stripe_tool_checkouts(tenant_id, created_at DESC);
