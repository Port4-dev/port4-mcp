import { Hono } from "hono";
import type { AppEnv, TenantRecord, ToolRecord, TransactionRecord, TenantStatus, UserPlan } from "../types";
import { requireAuth, requireScope } from "../middleware/auth";
import {
  invalidateTenantKv,
  sanitizeTenantRoutingRecord,
  syncTenantToKv,
  syncUserTenantsToKv
} from "../lib/kv-sync";
import {
  decryptSecretAtRest,
  encryptSecretAtRest,
  formatAtomicUsdc,
  hmacSha256Hex,
  isValidCustomAuthHeaderName,
  randomHex,
  sha256Hex,
  timingSafeEqualString,
  usdToAtomicUsdc
} from "../lib/crypto";
import { sumAtomicStrings } from "../lib/money";
import { normalizeAccessTeamDomain } from "../lib/cloudflare-access";
import { fetchNoRedirects } from "../lib/safe-fetch";
import { sendCardConnectedEmail } from "../lib/email";
import { parseOpenApiSpecToTools, parseOpenApiTextOrObject } from "../lib/openapi-import";
import {
  SUPPORTED_NETWORKS,
  getSupportedNetwork,
  isSupportedNetwork,
  isValidWalletForNetwork,
  normalizePayoutWallets,
  parsePayoutWalletsJson,
  type PayoutWalletEntry
} from "../lib/networks";
import { interpolateUpstreamPath } from "./mcp";
import { executeInternalSandboxTool } from "./sandbox";

const MCP_MODES = new Set(["direct", "codemode", "openapi_codemode"]);
const UPSTREAM_AUTH_TYPES = new Set(["none", "bearer", "api_key_header"]);

const RESERVED_SUBDOMAINS = new Set(["www", "api", "app", "admin", "auth", "status", "docs"]);
const SUBDOMAIN_RE = /^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/;
const TOOL_NAME_RE = /^[a-zA-Z0-9_-]{2,64}$/;
const HTTP_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);
const STRIPE_ACCOUNT_ID_RE = /^acct_[A-Za-z0-9]+$/;
const ISO_COUNTRY_RE = /^[A-Z]{2}$/;

interface StripeConnectedAccount {
  id?: string;
  charges_enabled?: boolean;
  payouts_enabled?: boolean;
  details_submitted?: boolean;
  requirements?: { disabled_reason?: string | null };
  error?: { message?: string };
}

function stripeUsdToCents(value: string): number | null {
  const normalized = value.replace(/^\$/, "").trim();
  const match = /^(\d+)(?:\.(\d{1,2}))?$/.exec(normalized);
  if (!match) return null;
  const cents = BigInt(match[1]) * 100n + BigInt((match[2] ?? "").padEnd(2, "0"));
  // Stripe permits up to eight digits for USD card charges; keep values in JS's safe range too.
  if (cents < 50n || cents > 99_999_999n) return null;
  return Number(cents);
}

function platformFeeCents(grossAmountCents: number, plan: UserPlan): number {
  const basisPoints = plan === "pro" ? 100 : 300;
  return Math.max(1, Math.ceil((grossAmountCents * basisPoints) / 10_000));
}

async function stripeApi<T>(
  secretKey: string,
  path: string,
  init: RequestInit = {}
): Promise<{ response: Response; body: T | { error?: { message?: string } } }> {
  const response = await fetch(`https://api.stripe.com/v1${path}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${secretKey}`,
      ...(init.body ? { "Content-Type": "application/x-www-form-urlencoded" } : {}),
      ...init.headers
    },
    signal: AbortSignal.timeout(10_000)
  });
  return { response, body: (await response.json()) as T | { error?: { message?: string } } };
}

function stripeErrorMessage(body: unknown): string {
  if (typeof body !== "object" || body === null || !("error" in body)) {
    return "Stripe could not complete this request.";
  }
  const error = (body as { error?: unknown }).error;
  if (typeof error !== "object" || error === null || !("message" in error)) {
    return "Stripe could not complete this request.";
  }
  const message = (error as { message?: unknown }).message;
  return typeof message === "string" && message ? message : "Stripe could not complete this request.";
}

function validateUpstreamBaseUrl(
  value: string,
  options?: { allowInternalSandbox?: boolean }
): string | null {
  if (value === "internal://sandbox") {
    return options?.allowInternalSandbox ? value : null;
  }
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) return null;
    const rawHost = url.hostname.toLowerCase();
    const hostname =
      rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost;
    if (
      hostname === "localhost" ||
      hostname.endsWith(".localhost") ||
      hostname.endsWith(".internal") ||
      hostname.endsWith(".local") ||
      hostname.endsWith(".arpa") ||
      hostname.endsWith(".home") ||
      hostname.endsWith(".lan") ||
      hostname === "0.0.0.0" ||
      hostname === "::" ||
      hostname === "::1" ||
      hostname.startsWith("0:") ||
      hostname.startsWith("fc") ||
      hostname.startsWith("fd") ||
      hostname.startsWith("fe80:") ||
      hostname.startsWith("::ffff:") ||
      /^127\./.test(hostname) ||
      /^10\./.test(hostname) ||
      /^192\.168\./.test(hostname) ||
      /^169\.254\./.test(hostname) ||
      /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[01-7])\./.test(hostname) ||
      /^198\.(1[89])\./.test(hostname) ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(hostname)
    ) {
      return null;
    }
    return url.toString().replace(/\/$/, "");
  } catch {
    return null;
  }
}

function validateToolDefinition(input: {
  name?: string;
  description?: string;
  http_method?: string;
  upstream_path?: string;
  price_usd?: string;
  input_schema_json?: string;
}): { value: Required<typeof input> & { price_atomic: string } } | { error: string } {
  const name = (input.name ?? "").trim();
  const description = (input.description ?? "").trim();
  const upstreamPath = (input.upstream_path ?? "").trim();
  const method = input.http_method ?? "POST";
  const priceUsd = (input.price_usd ?? "0.001").replace(/^\$/, "").trim();
  const schema = input.input_schema_json ?? '{"type":"object","properties":{}}';

  if (!TOOL_NAME_RE.test(name) || description.length > 1_024 || !upstreamPath.startsWith("/") || upstreamPath.startsWith("//") || upstreamPath.length > 512 || !HTTP_METHODS.has(method)) {
    return { error: "invalid_tool_definition" };
  }
  try {
    const parsed = JSON.parse(schema) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || schema.length > 32 * 1024) {
      return { error: "invalid_input_schema" };
    }
    return {
      value: {
        name,
        description,
        http_method: method,
        upstream_path: upstreamPath,
        price_usd: priceUsd,
        input_schema_json: schema,
        price_atomic: usdToAtomicUsdc(priceUsd, { allowZero: true })
      }
    };
  } catch {
    return { error: "invalid_price_or_input_schema" };
  }
}

export const apiRoutes = new Hono<AppEnv>();

// Public list of supported x402 v2 settlement networks (EVM + Solana)
apiRoutes.get("/networks", (c) => {
  return c.json({ networks: SUPPORTED_NETWORKS });
});

// Public Featured Registry for homepage directory
apiRoutes.get("/public/featured", async (c) => {
  const tenantsRes = await c.env.DB.prepare(
    `SELECT t.id, t.subdomain AS slug, t.name, t.network, t.call_count, u.login AS owner_login
     FROM tenants t
     LEFT JOIN users u ON u.id = t.user_id
     WHERE t.is_featured = 1 AND t.status = 'active' AND t.is_active = 1
     ORDER BY t.call_count DESC, t.created_at DESC
     LIMIT 12`
  ).all<{
    id: string;
    slug: string;
    name: string;
    network: string;
    call_count: number;
    owner_login: string | null;
  }>();

  const tenants = tenantsRes.results ?? [];
  if (tenants.length === 0) {
    return c.json({ featured: [] });
  }

  const toolsRes = await c.env.DB.prepare(
    `SELECT tl.id, tl.tenant_id, tl.name, tl.description, tl.price_usd
     FROM tools tl
     INNER JOIN tenants t ON t.id = tl.tenant_id
     WHERE t.is_featured = 1 AND t.status = 'active' AND tl.is_active = 1
     ORDER BY tl.name ASC`
  ).all<{ id: string; tenant_id: string; name: string; description: string; price_usd: string }>();

  const toolsByTenant = new Map<string, Array<{ id: string; name: string; description: string; price_usd: string }>>();
  for (const tool of toolsRes.results ?? []) {
    const list = toolsByTenant.get(tool.tenant_id) ?? [];
    list.push({ id: tool.id, name: tool.name, description: tool.description, price_usd: tool.price_usd });
    toolsByTenant.set(tool.tenant_id, list);
  }

  return c.json({
    featured: tenants.map((t) => ({
      ...t,
      endpoint_url: `https://${t.slug}.port4.dev/mcp`,
      tools: toolsByTenant.get(t.id) ?? []
    }))
  });
});

// Public read-only demo ledger for unauthenticated sandbox preview
apiRoutes.get("/public/ledger", async (c) => {
  const rows = await c.env.DB.prepare(
    `SELECT tx.id, tx.tenant_id, t.subdomain AS tenant_subdomain, tx.tool_name, tx.payer_wallet,
            tx.amount_atomic, tx.amount_usd, tx.network, tx.tx_hash, tx.status, tx.latency_ms, tx.created_at
     FROM transactions tx
     INNER JOIN tenants t ON t.id = tx.tenant_id
     WHERE t.subdomain = 'demo'
     ORDER BY tx.created_at DESC
     LIMIT 25`
  ).all<TransactionRecord>();

  return c.json({ transactions: rows.results ?? [] });
});

// Public billing plan comparison & Stripe availability
apiRoutes.get("/billing/plans", (c) => {
  const stripeConfigured = Boolean(
    c.env.STRIPE_SECRET_KEY?.trim() && c.env.STRIPE_PRO_PRICE_ID?.trim()
  );
  return c.json({
    stripeConfigured,
    plans: [
      {
        id: "free",
        name: "Developer (Free)",
        priceUsdMonth: "0",
        feePct: 3,
        maxRpm: 120,
        maxDailyQuota: 10_000
      },
      {
        id: "pro",
        name: "Pro",
        priceUsdMonth: "29",
        feePct: 1,
        maxRpm: 600,
        maxDailyQuota: 1_000_000
      }
    ]
  });
});

// Stripe Webhook for self-serve Pro plan upgrades/downgrades (authenticated via Stripe-Signature HMAC)
apiRoutes.post("/webhooks/stripe", async (c) => {
  const webhookSecret = c.env.STRIPE_WEBHOOK_SECRET?.trim();
  if (!webhookSecret) {
    return c.json({ error: "stripe_webhook_not_configured" }, 501);
  }
  const sigHeader = c.req.header("Stripe-Signature")?.trim();
  if (!sigHeader) {
    return c.json({ error: "missing_stripe_signature" }, 400);
  }

  const rawBody = await c.req.text();
  const pairs = new Map<string, string[]>();
  for (const part of sigHeader.split(",")) {
    const [k, v] = part.split("=");
    if (!k || !v) continue;
    const key = k.trim();
    const list = pairs.get(key) ?? [];
    list.push(v.trim());
    pairs.set(key, list);
  }
  const timestamp = pairs.get("t")?.[0];
  const signatures = pairs.get("v1") ?? [];
  if (!timestamp || !/^\d+$/.test(timestamp) || signatures.length === 0) {
    return c.json({ error: "invalid_stripe_signature" }, 400);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - Number(timestamp)) > 300) {
    return c.json({ error: "expired_stripe_signature" }, 400);
  }

  const expectedSig = await hmacSha256Hex(webhookSecret, `${timestamp}.${rawBody}`);
  let sigValid = false;
  for (const candidate of signatures) {
    if (await timingSafeEqualString(candidate.toLowerCase(), expectedSig.toLowerCase())) {
      sigValid = true;
      break;
    }
  }
  if (!sigValid) {
    return c.json({ error: "invalid_stripe_signature" }, 400);
  }

  let event: {
    id?: string;
    type?: string;
    data?: {
      object?: {
        id?: string;
        client_reference_id?: string | null;
        customer?: string | null;
        customer_email?: string | null;
        customer_details?: { email?: string | null } | null;
        card?: { brand?: string | null; last4?: string | null } | null;
        metadata?: { user_id?: string; kind?: string; tenant_id?: string; tool_id?: string };
        charges_enabled?: boolean;
        payouts_enabled?: boolean;
        details_submitted?: boolean;
        requirements?: { disabled_reason?: string | null } | null;
      };
    };
  };
  try {
    event = JSON.parse(rawBody) as typeof event;
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }

  const obj = event.data?.object;
  const userId = (obj?.client_reference_id || obj?.metadata?.user_id || "").trim();
  const customerId = typeof obj?.customer === "string" ? obj.customer : null;

  if (event.type === "account.updated" && STRIPE_ACCOUNT_ID_RE.test(obj?.id ?? "")) {
    await c.env.DB.prepare(
      `UPDATE stripe_connected_accounts
       SET charges_enabled = ?, payouts_enabled = ?, details_submitted = ?, disabled_reason = ?, updated_at = datetime('now')
       WHERE stripe_account_id = ?`
    )
      .bind(
        obj?.charges_enabled ? 1 : 0,
        obj?.payouts_enabled ? 1 : 0,
        obj?.details_submitted ? 1 : 0,
        obj?.requirements?.disabled_reason ?? null,
        obj?.id
      )
      .run();
  } else if (event.type === "checkout.session.completed" && obj?.metadata?.kind === "tool_card_checkout" && obj.id) {
    await c.env.DB.prepare(
      `UPDATE stripe_tool_checkouts
       SET status = 'completed', completed_at = COALESCE(completed_at, datetime('now'))
       WHERE stripe_session_id = ? AND status = 'created'`
    )
      .bind(obj.id)
      .run();
  } else if (event.type === "checkout.session.completed" && userId) {
    const auditId = `aud_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
    await c.env.DB.batch([
      c.env.DB.prepare(
        "UPDATE users SET plan = 'pro', billing_customer_id = COALESCE(?, billing_customer_id), plan_upgraded_at = datetime('now') WHERE id = ?"
      ).bind(customerId, userId),
      c.env.DB.prepare(
        `INSERT INTO audit_logs (id, actor_user_id, action, target_type, target_id, metadata_json)
         VALUES (?, ?, 'billing.plan_upgraded', 'user', ?, ?)`
      ).bind(auditId, userId, userId, JSON.stringify({ event_id: event.id, customer: customerId }))
    ]);
    await syncUserTenantsToKv(c.env, userId);

    const userRow = await c.env.DB.prepare("SELECT login, email FROM users WHERE id = ? LIMIT 1")
      .bind(userId)
      .first<{ login: string; email: string | null }>();
    const recipient = (
      userRow?.email ||
      obj?.customer_details?.email ||
      obj?.customer_email ||
      ""
    ).trim();
    if (recipient) {
      c.executionCtx.waitUntil(
        sendCardConnectedEmail(c.env, {
          to: recipient,
          login: userRow?.login ?? null,
          plan: "pro",
          cardBrand: obj?.card?.brand ?? null,
          cardLast4: obj?.card?.last4 ?? null,
          appUrl: c.env.APP_URL
        })
      );
    }
  } else if (
    event.type === "payment_method.attached" ||
    event.type === "setup_intent.succeeded"
  ) {
    const targetUser = userId
      ? await c.env.DB.prepare("SELECT id, login, email, plan FROM users WHERE id = ? LIMIT 1")
          .bind(userId)
          .first<{ id: string; login: string; email: string | null; plan: string }>()
      : customerId
        ? await c.env.DB.prepare(
            "SELECT id, login, email, plan FROM users WHERE billing_customer_id = ? LIMIT 1"
          )
            .bind(customerId)
            .first<{ id: string; login: string; email: string | null; plan: string }>()
        : null;
    if (targetUser) {
      const auditId = `aud_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
      await c.env.DB.prepare(
        `INSERT INTO audit_logs (id, actor_user_id, action, target_type, target_id, metadata_json)
         VALUES (?, ?, 'billing.card_connected', 'user', ?, ?)`
      )
        .bind(
          auditId,
          targetUser.id,
          targetUser.id,
          JSON.stringify({
            event_id: event.id,
            event_type: event.type,
            customer: customerId,
            card_brand: obj?.card?.brand ?? null,
            card_last4: obj?.card?.last4 ?? null
          })
        )
        .run();
      const recipient = (
        targetUser.email ||
        obj?.customer_details?.email ||
        obj?.customer_email ||
        ""
      ).trim();
      if (recipient) {
        c.executionCtx.waitUntil(
          sendCardConnectedEmail(c.env, {
            to: recipient,
            login: targetUser.login,
            plan: targetUser.plan,
            cardBrand: obj?.card?.brand ?? null,
            cardLast4: obj?.card?.last4 ?? null,
            appUrl: c.env.APP_URL
          })
        );
      }
    }
  } else if (event.type === "customer.subscription.deleted") {
    const targetUser = userId
      ? { id: userId }
      : customerId
        ? await c.env.DB.prepare("SELECT id FROM users WHERE billing_customer_id = ? LIMIT 1")
            .bind(customerId)
            .first<{ id: string }>()
        : null;
    if (targetUser) {
      const auditId = `aud_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
      await c.env.DB.batch([
        c.env.DB.prepare("UPDATE users SET plan = 'free' WHERE id = ?").bind(targetUser.id),
        c.env.DB.prepare(
          `INSERT INTO audit_logs (id, actor_user_id, action, target_type, target_id, metadata_json)
           VALUES (?, ?, 'billing.plan_downgraded', 'user', ?, ?)`
        ).bind(auditId, targetUser.id, targetUser.id, JSON.stringify({ event_id: event.id }))
      ]);
      await syncUserTenantsToKv(c.env, targetUser.id);
    }
  }

  return c.json({ received: true });
});

/**
 * Starts a card-only Checkout Session for one tool. The destination-charge
 * configuration transfers the provider share to that tenant's connected account
 * atomically when Stripe captures the payment.
 */
apiRoutes.post("/checkout/tenants/:subdomain/tools/:toolName", async (c) => {
  const stripeKey = c.env.STRIPE_SECRET_KEY?.trim();
  if (!stripeKey) return c.json({ error: "stripe_not_configured" }, 501);

  const subdomain = c.req.param("subdomain").trim().toLowerCase();
  const toolName = c.req.param("toolName").trim();
  if (!SUBDOMAIN_RE.test(subdomain) || !TOOL_NAME_RE.test(toolName)) {
    return c.json({ error: "invalid_checkout_target" }, 400);
  }

  const record = await c.env.DB.prepare(
    `SELECT t.id AS tenant_id, t.name AS tenant_name, t.status AS tenant_status,
            u.id AS provider_user_id, COALESCE(u.plan, 'free') AS provider_plan,
            tool.id AS tool_id, tool.name AS tool_name, tool.description AS tool_description,
            tool.price_usd, tool.is_active, ca.stripe_account_id
     FROM tenants t
     INNER JOIN users u ON u.id = t.user_id
     INNER JOIN tools tool ON tool.tenant_id = t.id
     LEFT JOIN stripe_connected_accounts ca ON ca.tenant_id = t.id
     WHERE t.subdomain = ? AND t.deleted_at IS NULL AND tool.name = ? LIMIT 1`
  )
    .bind(subdomain, toolName)
    .first<{
      tenant_id: string;
      tenant_name: string;
      tenant_status: TenantStatus;
      provider_user_id: string;
      provider_plan: UserPlan;
      tool_id: string;
      tool_name: string;
      tool_description: string;
      price_usd: string;
      is_active: number;
      stripe_account_id: string | null;
    }>();

  if (!record || record.tenant_status !== "active" || record.is_active !== 1) {
    return c.json({ error: "tool_not_available" }, 404);
  }
  if (!record.stripe_account_id || !STRIPE_ACCOUNT_ID_RE.test(record.stripe_account_id)) {
    return c.json({ error: "provider_card_payout_not_ready" }, 409);
  }

  const grossAmountCents = stripeUsdToCents(record.price_usd);
  if (grossAmountCents === null) {
    return c.json(
      {
        error: "card_price_not_supported",
        message: "Visa card checkout requires a USD price with no fractions of a cent, between $0.50 and $999,999.99."
      },
      422
    );
  }
  const applicationFeeCents = platformFeeCents(grossAmountCents, record.provider_plan);
  if (applicationFeeCents >= grossAmountCents) {
    return c.json({ error: "invalid_platform_fee" }, 422);
  }

  try {
    const accountResult = await stripeApi<StripeConnectedAccount>(
      stripeKey,
      `/accounts/${encodeURIComponent(record.stripe_account_id)}`
    );
    if (!accountResult.response.ok) {
      return c.json({ error: "provider_card_payout_not_ready" }, 409);
    }
    const account = accountResult.body as StripeConnectedAccount;
    await c.env.DB.prepare(
      `UPDATE stripe_connected_accounts
       SET charges_enabled = ?, payouts_enabled = ?, details_submitted = ?, disabled_reason = ?, updated_at = datetime('now')
       WHERE tenant_id = ? AND stripe_account_id = ?`
    )
      .bind(
        account.charges_enabled ? 1 : 0,
        account.payouts_enabled ? 1 : 0,
        account.details_submitted ? 1 : 0,
        account.requirements?.disabled_reason ?? null,
        record.tenant_id,
        record.stripe_account_id
      )
      .run();
    if (!account.charges_enabled || !account.payouts_enabled) {
      return c.json({ error: "provider_card_payout_not_ready" }, 409);
    }

    const origin = (c.env.APP_URL || "https://port4.dev").replace(/\/$/, "");
    const transferGroup = `p4_tool_${record.tenant_id}_${crypto.randomUUID().replace(/-/g, "")}`;
    const form = new URLSearchParams({
      mode: "payment",
      "payment_method_types[0]": "card",
      "line_items[0][price_data][currency]": "usd",
      "line_items[0][price_data][product_data][name]": `${record.tenant_name}: ${record.tool_name}`.slice(0, 250),
      "line_items[0][price_data][product_data][description]": record.tool_description.slice(0, 500),
      "line_items[0][price_data][unit_amount]": String(grossAmountCents),
      "line_items[0][quantity]": "1",
      "payment_intent_data[application_fee_amount]": String(applicationFeeCents),
      "payment_intent_data[transfer_data][destination]": record.stripe_account_id,
      "payment_intent_data[transfer_group]": transferGroup,
      "metadata[kind]": "tool_card_checkout",
      "metadata[tenant_id]": record.tenant_id,
      "metadata[tool_id]": record.tool_id,
      "payment_intent_data[metadata][kind]": "tool_card_checkout",
      "payment_intent_data[metadata][tenant_id]": record.tenant_id,
      "payment_intent_data[metadata][tool_id]": record.tool_id,
      success_url: `${origin}/dashboard?card_payment=success&session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${origin}/dashboard?card_payment=cancelled`
    });
    const sessionResult = await stripeApi<{ id?: string; url?: string }>(stripeKey, "/checkout/sessions", {
      method: "POST",
      body: form.toString()
    });
    if (!sessionResult.response.ok || !sessionResult.body || !(sessionResult.body as { url?: string }).url) {
      return c.json(
        { error: "stripe_checkout_failed", message: stripeErrorMessage(sessionResult.body) },
        502
      );
    }
    const session = sessionResult.body as { id: string; url: string };
    await c.env.DB.prepare(
      `INSERT INTO stripe_tool_checkouts
       (stripe_session_id, tenant_id, tool_id, stripe_account_id, gross_amount_cents, platform_fee_cents)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
      .bind(session.id, record.tenant_id, record.tool_id, record.stripe_account_id, grossAmountCents, applicationFeeCents)
      .run();
    return c.json({ ok: true, checkout_url: session.url, session_id: session.id });
  } catch {
    return c.json({ error: "stripe_unreachable", message: "Unable to reach Stripe API." }, 502);
  }
});

// All Control Plane routes below require a valid GitHub OAuth JWT session or Bearer API Key
apiRoutes.use("/tenants/*", requireAuth);
apiRoutes.use("/tenants", requireAuth);
apiRoutes.use("/ledger/*", requireAuth);
apiRoutes.use("/ledger", requireAuth);
apiRoutes.use("/keys/*", requireAuth);
apiRoutes.use("/keys", requireAuth);
apiRoutes.use("/billing/upgrade", requireAuth);

apiRoutes.post("/billing/upgrade", requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  if (user.plan === "pro") {
    return c.json({ ok: true, already_pro: true, plan: "pro", fee_rate_pct: 1 });
  }
  const stripeKey = c.env.STRIPE_SECRET_KEY?.trim();
  const priceId = c.env.STRIPE_PRO_PRICE_ID?.trim();
  if (!stripeKey || !priceId) {
    return c.json(
      {
        error: "stripe_not_configured",
        message: "Self-serve Stripe billing is not enabled on this deployment. Contact joronimo@port4.dev for a Pro plan upgrade.",
        contact: "joronimo@port4.dev"
      },
      501
    );
  }

  const origin = (c.env.APP_URL || "https://port4.dev").replace(/\/$/, "");
  const form = new URLSearchParams({
    mode: "subscription",
    "line_items[0][price]": priceId,
    "line_items[0][quantity]": "1",
    client_reference_id: user.id,
    "metadata[user_id]": user.id,
    success_url: `${origin}/dashboard?upgrade=success`,
    cancel_url: `${origin}/dashboard?upgrade=cancelled`
  });
  if (user.email) form.set("customer_email", user.email);

  try {
    const res = await fetch("https://api.stripe.com/v1/checkout/sessions", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${stripeKey}`,
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: form.toString(),
      signal: AbortSignal.timeout(10_000)
    });
    const session = (await res.json()) as { id?: string; url?: string; error?: { message?: string } };
    if (!res.ok || !session.url) {
      return c.json(
        {
          error: "stripe_checkout_failed",
          message: session.error?.message || "Unable to initialize Stripe Checkout session."
        },
        502
      );
    }
    return c.json({ ok: true, session_id: session.id, checkout_url: session.url });
  } catch {
    return c.json({ error: "stripe_unreachable", message: "Unable to reach Stripe API." }, 502);
  }
});

/** Create or resume Stripe Express onboarding for the provider who owns this endpoint. */
apiRoutes.post("/tenants/:id/stripe-connect/onboarding", requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const stripeKey = c.env.STRIPE_SECRET_KEY?.trim();
  if (!stripeKey) return c.json({ error: "stripe_not_configured" }, 501);

  let body: { country?: string };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }
  const country = (body.country ?? "").trim().toUpperCase();
  if (!ISO_COUNTRY_RE.test(country)) {
    return c.json({ error: "invalid_country", message: "Use a two-letter ISO 3166-1 country code." }, 400);
  }

  const tenant = await c.env.DB.prepare(
    "SELECT id, name FROM tenants WHERE id = ? AND user_id = ? AND deleted_at IS NULL LIMIT 1"
  )
    .bind(c.req.param("id"), user.id)
    .first<{ id: string; name: string }>();
  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  const existing = await c.env.DB.prepare(
    "SELECT stripe_account_id FROM stripe_connected_accounts WHERE tenant_id = ? LIMIT 1"
  )
    .bind(tenant.id)
    .first<{ stripe_account_id: string }>();

  try {
    let accountId = existing?.stripe_account_id;
    if (!accountId) {
      const accountForm = new URLSearchParams({
        type: "express",
        country,
        "capabilities[card_payments][requested]": "true",
        "capabilities[transfers][requested]": "true",
        "metadata[tenant_id]": tenant.id,
        "metadata[provider_user_id]": user.id
      });
      if (user.email) accountForm.set("email", user.email);
      const accountResult = await stripeApi<StripeConnectedAccount>(stripeKey, "/accounts", {
        method: "POST",
        body: accountForm.toString()
      });
      if (!accountResult.response.ok || !accountResult.body || !STRIPE_ACCOUNT_ID_RE.test((accountResult.body as StripeConnectedAccount).id ?? "")) {
        return c.json(
          { error: "stripe_connect_account_failed", message: stripeErrorMessage(accountResult.body) },
          502
        );
      }
      const account = accountResult.body as StripeConnectedAccount & { id: string };
      accountId = account.id;
      await c.env.DB.prepare(
        `INSERT INTO stripe_connected_accounts
         (tenant_id, stripe_account_id, country, charges_enabled, payouts_enabled, details_submitted, disabled_reason)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
        .bind(
          tenant.id,
          accountId,
          country,
          account.charges_enabled ? 1 : 0,
          account.payouts_enabled ? 1 : 0,
          account.details_submitted ? 1 : 0,
          account.requirements?.disabled_reason ?? null
        )
        .run();
    }

    const origin = (c.env.APP_URL || "https://port4.dev").replace(/\/$/, "");
    const accountLinkForm = new URLSearchParams({
      account: accountId,
      type: "account_onboarding",
      refresh_url: `${origin}/dashboard?stripe_connect=refresh&tenant=${encodeURIComponent(tenant.id)}`,
      return_url: `${origin}/dashboard?stripe_connect=return&tenant=${encodeURIComponent(tenant.id)}`
    });
    const linkResult = await stripeApi<{ url?: string }>(stripeKey, "/account_links", {
      method: "POST",
      body: accountLinkForm.toString()
    });
    if (!linkResult.response.ok || !(linkResult.body as { url?: string }).url) {
      return c.json(
        { error: "stripe_connect_link_failed", message: stripeErrorMessage(linkResult.body) },
        502
      );
    }
    return c.json({ ok: true, onboarding_url: (linkResult.body as { url: string }).url, account_id: accountId });
  } catch {
    return c.json({ error: "stripe_unreachable", message: "Unable to reach Stripe API." }, 502);
  }
});

/** Return the last verified provider payout readiness for this endpoint. */
apiRoutes.get("/tenants/:id/stripe-connect", requireScope("tenant:read"), async (c) => {
  const user = c.get("user")!;
  const tenant = await c.env.DB.prepare(
    "SELECT id FROM tenants WHERE id = ? AND user_id = ? AND deleted_at IS NULL LIMIT 1"
  )
    .bind(c.req.param("id"), user.id)
    .first<{ id: string }>();
  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);
  const linked = await c.env.DB.prepare(
    `SELECT stripe_account_id, country, charges_enabled, payouts_enabled, details_submitted, disabled_reason
     FROM stripe_connected_accounts WHERE tenant_id = ? LIMIT 1`
  )
    .bind(tenant.id)
    .first<{
      stripe_account_id: string;
      country: string;
      charges_enabled: number;
      payouts_enabled: number;
      details_submitted: number;
      disabled_reason: string | null;
    }>();
  if (!linked) return c.json({ connected: false });
  return c.json({
    connected: true,
    account_id: linked.stripe_account_id,
    country: linked.country,
    charges_enabled: linked.charges_enabled === 1,
    payouts_enabled: linked.payouts_enabled === 1,
    details_submitted: linked.details_submitted === 1,
    disabled_reason: linked.disabled_reason
  });
});

apiRoutes.get("/tenants", requireScope("tenant:read"), async (c) => {
  const user = c.get("user")!;
  const tenantsRes = await c.env.DB.prepare(
    `SELECT id, user_id, subdomain, name, upstream_base_url, payout_wallet, payout_wallets_json,
            network, auth_mode, is_active, status, call_count,
            COALESCE(rate_limit_rpm, 120) AS rate_limit_rpm,
            COALESCE(daily_quota, 10000) AS daily_quota,
            webhook_url,
            COALESCE(mcp_mode, 'direct') AS mcp_mode,
            COALESCE(codemode_price_usd, '0.01') AS codemode_price_usd,
            COALESCE(codemode_max_subcalls, 10) AS codemode_max_subcalls,
            COALESCE(upstream_verified, 0) AS upstream_verified,
            COALESCE(require_upstream_verified, 0) AS require_upstream_verified,
            COALESCE(require_visa_tap, 0) AS require_visa_tap,
            COALESCE(allow_tap_simulated, 0) AS allow_tap_simulated,
            COALESCE(upstream_auth_type, 'none') AS upstream_auth_type,
            upstream_auth_header, upstream_auth_secret,
            cf_access_team_domain, cf_access_aud,
            created_at, updated_at
     FROM tenants
     WHERE user_id = ? AND deleted_at IS NULL AND status != 'archived'
     ORDER BY created_at DESC`
  )
    .bind(user.id)
    .all<TenantRecord>();

  const tenants = tenantsRes.results ?? [];
  if (tenants.length === 0) {
    return c.json({ tenants: [] });
  }

  const toolsRes = await c.env.DB.prepare(
    `SELECT tl.id, tl.tenant_id, tl.name, tl.description, tl.http_method, tl.upstream_path,
            tl.input_schema_json, tl.price_usd, tl.price_atomic, tl.is_active,
            COALESCE(tl.source_type, 'rest') AS source_type, tl.remote_tool_name, tl.created_at
     FROM tools tl
     INNER JOIN tenants t ON t.id = tl.tenant_id
     WHERE t.user_id = ? AND t.deleted_at IS NULL
     ORDER BY tl.created_at DESC`
  )
    .bind(user.id)
    .all<ToolRecord>();

  const toolsByTenant = new Map<string, ToolRecord[]>();
  for (const tool of toolsRes.results ?? []) {
    const list = toolsByTenant.get(tool.tenant_id) ?? [];
    list.push(tool);
    toolsByTenant.set(tool.tenant_id, list);
  }

  return c.json({
    tenants: tenants.map((t) => ({
      ...t,
      upstream_auth_secret: undefined,
      has_upstream_auth_secret: Boolean(t.upstream_auth_secret),
      payout_wallets: parsePayoutWalletsJson(t.payout_wallets_json, t.network, t.payout_wallet),
      endpoint_url: `https://${t.subdomain}.port4.dev/mcp`,
      tools: toolsByTenant.get(t.id) ?? []
    }))
  });
});

apiRoutes.post("/tenants", requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  let body: {
    subdomain?: string;
    name?: string;
    upstream_base_url?: string;
    payout_wallet?: string;
    payout_wallets?: PayoutWalletEntry[];
    network?: string;
    auth_mode?: "x402" | "x402+oauth_v2";
    mcp_mode?: "direct" | "codemode" | "openapi_codemode";
    codemode_price_usd?: string;
    codemode_max_subcalls?: number;
    upstream_auth_type?: "none" | "bearer" | "api_key_header";
    upstream_auth_header?: string;
    upstream_auth_secret?: string;
    require_upstream_verified?: boolean | number;
    require_visa_tap?: boolean | number;
    allow_tap_simulated?: boolean | number;
    cf_access_team_domain?: string;
    cf_access_aud?: string;
    webhook_url?: string | null;
    rate_limit_rpm?: number;
    daily_quota?: number;
    initial_tool?: {
      name: string;
      description: string;
      http_method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
      upstream_path: string;
      price_usd: string;
      input_schema_json?: string;
    };
  };

  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }

  const subdomain = (body.subdomain ?? "").trim().toLowerCase();
  if (!SUBDOMAIN_RE.test(subdomain) || RESERVED_SUBDOMAINS.has(subdomain)) {
    return c.json(
      {
        error: "invalid_subdomain",
        message: "Subdomain must be 3–32 lowercase alphanumeric/hyphen chars and not reserved."
      },
      400
    );
  }

  const name = (body.name ?? subdomain).trim();
  if (!name || name.length > 128) {
    return c.json({ error: "invalid_name" }, 400);
  }
  const upstreamBaseUrl = validateUpstreamBaseUrl((body.upstream_base_url ?? "").trim());
  if (!upstreamBaseUrl) {
    return c.json(
      { error: "invalid_upstream_url", message: "Upstream URL must be a public HTTPS origin without credentials." },
      400
    );
  }

  const network = (body.network || c.env.X402_NETWORK).trim();
  if (!isSupportedNetwork(network)) {
    return c.json(
      { error: "invalid_network", message: `Unsupported settlement network '${network}'.` },
      400
    );
  }

  const payoutWallet = (body.payout_wallet ?? "").trim();
  if (!isValidWalletForNetwork(network, payoutWallet)) {
    return c.json(
      {
        error: "invalid_payout_wallet",
        message: network.startsWith("solana:")
          ? "Payout wallet must be a valid Solana Base58 address."
          : "Payout wallet must be a valid 0x EVM address."
      },
      400
    );
  }

  if (body.payout_wallets !== undefined) {
    if (!Array.isArray(body.payout_wallets) || body.payout_wallets.length > 10) {
      return c.json({ error: "invalid_payout_wallets", message: "Up to 10 payout wallets are allowed." }, 400);
    }
    for (const entry of body.payout_wallets) {
      if (!entry || typeof entry.network !== "string" || typeof entry.address !== "string" || !isValidWalletForNetwork(entry.network, entry.address)) {
        return c.json(
          { error: "invalid_payout_wallets", message: `Invalid wallet address for network '${entry?.network ?? "unknown"}'.` },
          400
        );
      }
    }
  }

  const normalizedWallets = normalizePayoutWallets(network, payoutWallet, body.payout_wallets);
  const payoutWalletsJson = JSON.stringify(normalizedWallets);

  const mcpMode = body.mcp_mode && MCP_MODES.has(body.mcp_mode) ? body.mcp_mode : "direct";
  const codemodePriceUsd = (body.codemode_price_usd ?? "0.01").replace(/^\$/, "").trim();
  try {
    usdToAtomicUsdc(codemodePriceUsd);
  } catch {
    return c.json({ error: "invalid_codemode_price", message: "Code Mode price must be a valid USD decimal." }, 400);
  }
  const codemodeMaxSubcalls = Math.min(50, Math.max(1, Math.floor(Number(body.codemode_max_subcalls ?? 10) || 10)));

  let cfAccessTeamDomain: string | null = null;
  let cfAccessAud: string | null = null;
  let authMode: "x402" | "x402+oauth_v2" = "x402";

  if (body.auth_mode === "x402+oauth_v2") {
    const normalizedDomain = body.cf_access_team_domain
      ? normalizeAccessTeamDomain(body.cf_access_team_domain)
      : null;
    const trimmedAud = (body.cf_access_aud ?? "").trim();
    if (!normalizedDomain || trimmedAud.length < 16 || trimmedAud.length > 128) {
      return c.json(
        {
          error: "invalid_cloudflare_access_config",
          message:
            "Cloudflare One Access requires a valid <team>.cloudflareaccess.com domain and AUD tag."
        },
        400
      );
    }
    cfAccessTeamDomain = normalizedDomain;
    cfAccessAud = trimmedAud;
    authMode = "x402+oauth_v2";
  }

  const upstreamAuthType =
    body.upstream_auth_type && UPSTREAM_AUTH_TYPES.has(body.upstream_auth_type)
      ? body.upstream_auth_type
      : "none";
  let upstreamAuthHeader: string | null = null;
  let encryptedUpstreamSecret: string | null = null;

  if (upstreamAuthType === "api_key_header") {
    const rawHeader = (body.upstream_auth_header ?? "").trim();
    if (!isValidCustomAuthHeaderName(rawHeader)) {
      return c.json(
        {
          error: "invalid_upstream_auth_header",
          message: "Custom auth header must be 2-64 alphanumeric/hyphen chars and not a reserved header."
        },
        400
      );
    }
    upstreamAuthHeader = rawHeader;
  }

  if (upstreamAuthType !== "none" && body.upstream_auth_secret && body.upstream_auth_secret.trim()) {
    encryptedUpstreamSecret = await encryptSecretAtRest(
      body.upstream_auth_secret.trim().slice(0, 512),
      c.env.JWT_SECRET
    );
  }

  const tenantId = `ten_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const upstreamSigningSecret = `p4_whsec_${randomHex(24)}`;
  const verificationToken = `port4-verify=${randomHex(16)}`;
  const planMaxRpm = user.plan === "pro" ? 600 : 120;
  const planMaxQuota = user.plan === "pro" ? 1_000_000 : 10_000;
  const rateLimitRpm =
    typeof body.rate_limit_rpm === "number" && Number.isFinite(body.rate_limit_rpm)
      ? Math.min(planMaxRpm, Math.max(1, Math.floor(body.rate_limit_rpm)))
      : planMaxRpm;
  const dailyQuota =
    typeof body.daily_quota === "number" && Number.isFinite(body.daily_quota)
      ? Math.min(planMaxQuota, Math.max(1, Math.floor(body.daily_quota)))
      : planMaxQuota;

  let webhookUrl: string | null = null;
  if (body.webhook_url && body.webhook_url.trim()) {
    const validatedWebhook = validateUpstreamBaseUrl(body.webhook_url.trim());
    if (!validatedWebhook) {
      return c.json(
        { error: "invalid_webhook_url", message: "Webhook URL must be a public HTTPS URL." },
        400
      );
    }
    webhookUrl = validatedWebhook;
  }

  const requireUpstreamVerified =
    body.require_upstream_verified === true || body.require_upstream_verified === 1 ? 1 : 0;
  const requireVisaTap =
    body.require_visa_tap === true || body.require_visa_tap === 1 ? 1 : 0;
  const allowTapSimulated =
    body.allow_tap_simulated === true || body.allow_tap_simulated === 1 ? 1 : 0;

  try {
    await c.env.DB.prepare(
      `INSERT INTO tenants
       (id, user_id, subdomain, name, upstream_base_url, payout_wallet, payout_wallets_json, network, auth_mode, is_active, upstream_signing_secret, verification_token, rate_limit_rpm, daily_quota, mcp_mode, codemode_price_usd, codemode_max_subcalls, require_upstream_verified, require_visa_tap, allow_tap_simulated, upstream_auth_type, upstream_auth_header, upstream_auth_secret, cf_access_team_domain, cf_access_aud, webhook_url)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        tenantId,
        user.id,
        subdomain,
        name,
        upstreamBaseUrl,
        payoutWallet,
        payoutWalletsJson,
        network,
        authMode,
        upstreamSigningSecret,
        verificationToken,
        rateLimitRpm,
        dailyQuota,
        mcpMode,
        codemodePriceUsd,
        codemodeMaxSubcalls,
        requireUpstreamVerified,
        requireVisaTap,
        allowTapSimulated,
        upstreamAuthType,
        upstreamAuthHeader,
        encryptedUpstreamSecret,
        cfAccessTeamDomain,
        cfAccessAud,
        webhookUrl
      )
      .run();
  } catch {
    return c.json({ error: "subdomain_taken", message: `Subdomain '${subdomain}' is already registered.` }, 409);
  }

  if (body.initial_tool) {
    const validatedTool = validateToolDefinition(body.initial_tool);
    if ("error" in validatedTool) {
      await c.env.DB.prepare("DELETE FROM tenants WHERE id = ? AND user_id = ?").bind(tenantId, user.id).run();
      return c.json({ error: validatedTool.error }, 400);
    }
    const toolId = `tool_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
    await c.env.DB.prepare(
      `INSERT INTO tools (id, tenant_id, name, description, http_method, upstream_path, input_schema_json, price_usd, price_atomic)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        toolId,
        tenantId,
        validatedTool.value.name,
        validatedTool.value.description || `Paid MCP tool for ${name}`,
        validatedTool.value.http_method,
        validatedTool.value.upstream_path,
        validatedTool.value.input_schema_json,
        validatedTool.value.price_usd,
        validatedTool.value.price_atomic
      )
      .run();
  }

  const synced = await syncTenantToKv(c.env, subdomain);
  return c.json(
    {
      tenant: synced ? sanitizeTenantRoutingRecord(synced) : null,
      endpoint_url: `https://${subdomain}.port4.dev/mcp`,
      upstream_signing_secret: upstreamSigningSecret,
      verification: {
        token: verificationToken,
        well_known_url: `${upstreamBaseUrl}/.well-known/port4-verification.txt`
      }
    },
    201
  );
});

/**
 * Verify tenant upstream domain ownership via `/.well-known/port4-verification.txt`
 */
apiRoutes.post("/tenants/:id/verify-upstream", requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.param("id");
  const tenant = await c.env.DB.prepare(
    "SELECT id, subdomain, upstream_base_url, verification_token FROM tenants WHERE id = ? AND user_id = ? AND deleted_at IS NULL LIMIT 1"
  )
    .bind(tenantId, user.id)
    .first<{ id: string; subdomain: string; upstream_base_url: string; verification_token: string | null }>();

  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);
  if (!tenant.verification_token || tenant.upstream_base_url === "internal://sandbox") {
    return c.json({ error: "verification_not_applicable" }, 400);
  }

  try {
    const verifyUrl = `${tenant.upstream_base_url}/.well-known/port4-verification.txt`;
    const res = await fetchNoRedirects(verifyUrl, {
      method: "GET",
      signal: AbortSignal.timeout(8_000)
    });
    if (!res.ok) {
      return c.json({ verified: false, error: "verification_file_not_found", status: res.status }, 422);
    }
    const text = (await res.text()).trim();
    const matched = await timingSafeEqualString(text, tenant.verification_token);
    if (!matched) {
      return c.json({ verified: false, error: "verification_token_mismatch" }, 422);
    }
    await c.env.DB.prepare("UPDATE tenants SET upstream_verified = 1, updated_at = datetime('now') WHERE id = ?")
      .bind(tenant.id)
      .run();
    await syncTenantToKv(c.env, tenant.subdomain);
    return c.json({ verified: true, subdomain: tenant.subdomain });
  } catch {
    return c.json({ verified: false, error: "upstream_unreachable" }, 502);
  }
});

/**
 * Rotate per-tenant HMAC upstream signing secret
 */
apiRoutes.post("/tenants/:id/rotate-secret", requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.param("id");
  const tenant = await c.env.DB.prepare(
    "SELECT id, subdomain FROM tenants WHERE id = ? AND user_id = ? AND deleted_at IS NULL LIMIT 1"
  )
    .bind(tenantId, user.id)
    .first<{ id: string; subdomain: string }>();

  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  const newSecret = `p4_whsec_${randomHex(24)}`;
  const auditId = `aud_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
  await c.env.DB.batch([
    c.env.DB.prepare(
      "UPDATE tenants SET upstream_signing_secret = ?, updated_at = datetime('now') WHERE id = ?"
    ).bind(newSecret, tenant.id),
    c.env.DB.prepare(
      `INSERT INTO audit_logs (id, actor_user_id, action, target_type, target_id, metadata_json)
       VALUES (?, ?, 'tenant.secret_rotated', 'tenant', ?, ?)`
    ).bind(auditId, user.id, tenant.id, JSON.stringify({ subdomain: tenant.subdomain }))
  ]);
  await syncTenantToKv(c.env, tenant.subdomain);
  return c.json({ ok: true, upstream_signing_secret: newSecret });
});

/**
 * In-place endpoint update (name, upstream_base_url, payout_wallet, network, quotas, webhook_url)
 */
apiRoutes.patch("/tenants/:id", requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.param("id");
  const existing = await c.env.DB.prepare(
    `SELECT id, subdomain, name, upstream_base_url, payout_wallet, payout_wallets_json, network,
            auth_mode, COALESCE(mcp_mode, 'direct') AS mcp_mode,
            COALESCE(codemode_price_usd, '0.01') AS codemode_price_usd,
            COALESCE(codemode_max_subcalls, 10) AS codemode_max_subcalls,
            COALESCE(rate_limit_rpm, 120) AS rate_limit_rpm,
            COALESCE(daily_quota, 10000) AS daily_quota,
            webhook_url,
            COALESCE(require_upstream_verified, 0) AS require_upstream_verified,
            COALESCE(require_visa_tap, 0) AS require_visa_tap,
            COALESCE(allow_tap_simulated, 0) AS allow_tap_simulated,
            COALESCE(upstream_auth_type, 'none') AS upstream_auth_type,
            upstream_auth_header, upstream_auth_secret,
            cf_access_team_domain, cf_access_aud
     FROM tenants WHERE id = ? AND user_id = ? AND deleted_at IS NULL LIMIT 1`
  )
    .bind(tenantId, user.id)
    .first<{
      id: string;
      subdomain: string;
      name: string;
      upstream_base_url: string;
      payout_wallet: string;
      payout_wallets_json: string | null;
      network: string;
      auth_mode: "x402" | "x402+oauth_v2";
      mcp_mode: "direct" | "codemode" | "openapi_codemode";
      codemode_price_usd: string;
      codemode_max_subcalls: number;
      rate_limit_rpm: number;
      daily_quota: number;
      webhook_url: string | null;
      require_upstream_verified: number;
      require_visa_tap: number;
      allow_tap_simulated: number;
      upstream_auth_type: "none" | "bearer" | "api_key_header";
      upstream_auth_header: string | null;
      upstream_auth_secret: string | null;
      cf_access_team_domain: string | null;
      cf_access_aud: string | null;
    }>();

  if (!existing) return c.json({ error: "tenant_not_found" }, 404);

  let body: {
    name?: string;
    upstream_base_url?: string;
    payout_wallet?: string;
    payout_wallets?: PayoutWalletEntry[];
    network?: string;
    auth_mode?: "x402" | "x402+oauth_v2";
    mcp_mode?: "direct" | "codemode" | "openapi_codemode";
    codemode_price_usd?: string;
    codemode_max_subcalls?: number;
    rate_limit_rpm?: number;
    daily_quota?: number;
    webhook_url?: string | null;
    require_upstream_verified?: boolean | number;
    require_visa_tap?: boolean | number;
    allow_tap_simulated?: boolean | number;
    upstream_auth_type?: "none" | "bearer" | "api_key_header";
    upstream_auth_header?: string | null;
    upstream_auth_secret?: string | null;
    cf_access_team_domain?: string | null;
    cf_access_aud?: string | null;
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }

  const nextName = body.name !== undefined ? body.name.trim() : existing.name;
  if (!nextName || nextName.length > 128) return c.json({ error: "invalid_name" }, 400);

  let nextUpstream = existing.upstream_base_url;
  if (body.upstream_base_url !== undefined) {
    const validated = validateUpstreamBaseUrl(body.upstream_base_url.trim(), {
      allowInternalSandbox: existing.subdomain === "demo"
    });
    if (!validated) {
      return c.json(
        { error: "invalid_upstream_url", message: "Upstream URL must be a public HTTPS origin." },
        400
      );
    }
    nextUpstream = validated;
  }

  let nextNetwork = existing.network;
  if (body.network !== undefined) {
    if (!isSupportedNetwork(body.network.trim())) {
      return c.json(
        { error: "invalid_network", message: `Unsupported settlement network '${body.network}'.` },
        400
      );
    }
    nextNetwork = body.network.trim();
  }

  let nextWallet = existing.payout_wallet;
  if (body.payout_wallet !== undefined) {
    nextWallet = body.payout_wallet.trim();
  }
  if (!isValidWalletForNetwork(nextNetwork, nextWallet)) {
    return c.json(
      {
        error: "invalid_payout_wallet",
        message: nextNetwork.startsWith("solana:")
          ? "Payout wallet must be a valid Solana Base58 address."
          : "Payout wallet must be a valid 0x EVM address."
      },
      400
    );
  }

  let nextPayoutWallets: PayoutWalletEntry[];
  if (body.payout_wallets !== undefined) {
    if (!Array.isArray(body.payout_wallets) || body.payout_wallets.length > 10) {
      return c.json({ error: "invalid_payout_wallets", message: "Up to 10 payout wallets are allowed." }, 400);
    }
    for (const entry of body.payout_wallets) {
      if (!entry || typeof entry.network !== "string" || typeof entry.address !== "string" || !isValidWalletForNetwork(entry.network, entry.address)) {
        return c.json(
          { error: "invalid_payout_wallets", message: `Invalid wallet address for network '${entry?.network ?? "unknown"}'.` },
          400
        );
      }
    }
    nextPayoutWallets = normalizePayoutWallets(nextNetwork, nextWallet, body.payout_wallets);
  } else {
    const existingExtras = parsePayoutWalletsJson(
      existing.payout_wallets_json,
      existing.network,
      existing.payout_wallet
    ).filter((w) => w.network !== existing.network && w.network !== nextNetwork);
    nextPayoutWallets = normalizePayoutWallets(nextNetwork, nextWallet, existingExtras);
  }

  let nextMcpMode = existing.mcp_mode;
  if (body.mcp_mode !== undefined) {
    if (!MCP_MODES.has(body.mcp_mode)) {
      return c.json({ error: "invalid_mcp_mode", message: "Supported modes: direct, codemode, openapi_codemode." }, 400);
    }
    nextMcpMode = body.mcp_mode;
  }

  let nextCodePrice = existing.codemode_price_usd;
  if (body.codemode_price_usd !== undefined) {
    const cleaned = body.codemode_price_usd.replace(/^\$/, "").trim();
    try {
      usdToAtomicUsdc(cleaned);
    } catch {
      return c.json({ error: "invalid_codemode_price" }, 400);
    }
    nextCodePrice = cleaned;
  }

  const nextMaxSubcalls =
    body.codemode_max_subcalls !== undefined
      ? Math.min(50, Math.max(1, Math.floor(Number(body.codemode_max_subcalls) || 10)))
      : existing.codemode_max_subcalls;

  let nextAuthMode = existing.auth_mode;
  let nextAccessDomain = existing.cf_access_team_domain;
  let nextAccessAud = existing.cf_access_aud;

  if (body.auth_mode !== undefined) {
    nextAuthMode = body.auth_mode === "x402+oauth_v2" ? "x402+oauth_v2" : "x402";
  }
  if (body.cf_access_team_domain !== undefined) {
    nextAccessDomain = body.cf_access_team_domain
      ? normalizeAccessTeamDomain(body.cf_access_team_domain)
      : null;
    if (body.cf_access_team_domain && !nextAccessDomain) {
      return c.json({ error: "invalid_cf_access_team_domain", message: "Use <team>.cloudflareaccess.com" }, 400);
    }
  }
  if (body.cf_access_aud !== undefined) {
    nextAccessAud = body.cf_access_aud ? body.cf_access_aud.trim() : null;
  }
  if (nextAuthMode === "x402+oauth_v2" && (!nextAccessDomain || !nextAccessAud || nextAccessAud.length < 16)) {
    return c.json(
      {
        error: "invalid_cloudflare_access_config",
        message: "Cloudflare Access requires both <team>.cloudflareaccess.com and an AUD tag."
      },
      400
    );
  }

  let nextUpstreamAuthType = existing.upstream_auth_type;
  if (body.upstream_auth_type !== undefined) {
    if (!UPSTREAM_AUTH_TYPES.has(body.upstream_auth_type)) {
      return c.json({ error: "invalid_upstream_auth_type" }, 400);
    }
    nextUpstreamAuthType = body.upstream_auth_type;
  }

  let nextUpstreamAuthHeader =
    body.upstream_auth_header !== undefined
      ? body.upstream_auth_header
        ? body.upstream_auth_header.trim()
        : null
      : existing.upstream_auth_header;

  if (nextUpstreamAuthType === "api_key_header") {
    if (!nextUpstreamAuthHeader || !isValidCustomAuthHeaderName(nextUpstreamAuthHeader)) {
      return c.json(
        {
          error: "invalid_upstream_auth_header",
          message: "Custom auth header must be 2-64 alphanumeric/hyphen chars and not a reserved header."
        },
        400
      );
    }
  } else if (nextUpstreamAuthType === "none") {
    nextUpstreamAuthHeader = null;
  }

  let nextUpstreamAuthSecret = existing.upstream_auth_secret;
  if (nextUpstreamAuthType === "none") {
    nextUpstreamAuthSecret = null;
  } else if (body.upstream_auth_secret !== undefined) {
    const trimmedSecret = body.upstream_auth_secret ? body.upstream_auth_secret.trim() : "";
    if (trimmedSecret.length > 0) {
      nextUpstreamAuthSecret = await encryptSecretAtRest(
        trimmedSecret.slice(0, 512),
        c.env.JWT_SECRET
      );
    }
  }

  const nextRequireVerified =
    body.require_upstream_verified !== undefined
      ? body.require_upstream_verified === true || body.require_upstream_verified === 1
        ? 1
        : 0
      : existing.require_upstream_verified;

  const nextRequireVisaTap =
    body.require_visa_tap !== undefined
      ? body.require_visa_tap === true || body.require_visa_tap === 1
        ? 1
        : 0
      : existing.require_visa_tap;

  const nextAllowTapSimulated =
    body.allow_tap_simulated !== undefined
      ? body.allow_tap_simulated === true || body.allow_tap_simulated === 1
        ? 1
        : 0
      : existing.allow_tap_simulated;

  const planMaxRpm = user.plan === "pro" ? 600 : 120;
  const planMaxQuota = user.plan === "pro" ? 1_000_000 : 10_000;
  const nextRpm =
    body.rate_limit_rpm !== undefined && Number.isFinite(Number(body.rate_limit_rpm))
      ? Math.min(planMaxRpm, Math.max(1, Math.floor(Number(body.rate_limit_rpm))))
      : existing.rate_limit_rpm;
  const nextDailyQuota =
    body.daily_quota !== undefined && Number.isFinite(Number(body.daily_quota))
      ? Math.min(planMaxQuota, Math.max(1, Math.floor(Number(body.daily_quota))))
      : existing.daily_quota;

  let nextWebhookUrl = existing.webhook_url;
  if (body.webhook_url !== undefined) {
    if (!body.webhook_url || !body.webhook_url.trim()) {
      nextWebhookUrl = null;
    } else {
      const validatedWebhook = validateUpstreamBaseUrl(body.webhook_url.trim());
      if (!validatedWebhook) {
        return c.json(
          { error: "invalid_webhook_url", message: "Webhook URL must be a public HTTPS URL." },
          400
        );
      }
      nextWebhookUrl = validatedWebhook;
    }
  }

  const nextPayoutWalletsJson = JSON.stringify(nextPayoutWallets);
  const payoutChanged =
    nextWallet !== existing.payout_wallet ||
    nextPayoutWalletsJson !== (existing.payout_wallets_json ?? "");

  const patchStatements: D1PreparedStatement[] = [
    c.env.DB.prepare(
      `UPDATE tenants
       SET name = ?, upstream_base_url = ?, payout_wallet = ?, payout_wallets_json = ?, network = ?,
           auth_mode = ?, mcp_mode = ?, codemode_price_usd = ?, codemode_max_subcalls = ?,
           rate_limit_rpm = ?, daily_quota = ?, webhook_url = ?,
           require_upstream_verified = ?, require_visa_tap = ?, allow_tap_simulated = ?,
           upstream_auth_type = ?, upstream_auth_header = ?, upstream_auth_secret = ?,
           cf_access_team_domain = ?, cf_access_aud = ?, updated_at = datetime('now')
       WHERE id = ?`
    ).bind(
      nextName,
      nextUpstream,
      nextWallet,
      nextPayoutWalletsJson,
      nextNetwork,
      nextAuthMode,
      nextMcpMode,
      nextCodePrice,
      nextMaxSubcalls,
      nextRpm,
      nextDailyQuota,
      nextWebhookUrl,
      nextRequireVerified,
      nextRequireVisaTap,
      nextAllowTapSimulated,
      nextUpstreamAuthType,
      nextUpstreamAuthHeader,
      nextUpstreamAuthSecret,
      nextAccessDomain,
      nextAccessAud,
      existing.id
    )
  ];

  if (payoutChanged) {
    const auditId = `aud_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
    patchStatements.push(
      c.env.DB.prepare(
        `INSERT INTO audit_logs (id, actor_user_id, action, target_type, target_id, metadata_json)
         VALUES (?, ?, 'tenant.payout_updated', 'tenant', ?, ?)`
      ).bind(
        auditId,
        user.id,
        existing.id,
        JSON.stringify({ subdomain: existing.subdomain, network: nextNetwork, payout_wallet: nextWallet })
      )
    );
  }

  await c.env.DB.batch(patchStatements);

  const synced = await syncTenantToKv(c.env, existing.subdomain);
  return c.json({
    ok: true,
    tenant: synced ? sanitizeTenantRoutingRecord(synced) : null
  });
});

/**
 * Import an OpenAPI 3.x JSON or YAML spec (inline `spec` or public HTTPS `spec_url`) into Port4 tools,
 * and optionally enable Code Mode (`codemode` or `openapi_codemode`) in one click.
 */
apiRoutes.post("/tenants/:id/import-openapi", requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.param("id");
  const tenant = await c.env.DB.prepare(
    "SELECT id, subdomain FROM tenants WHERE id = ? AND user_id = ? AND deleted_at IS NULL LIMIT 1"
  )
    .bind(tenantId, user.id)
    .first<{ id: string; subdomain: string }>();

  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  const MAX_OPENAPI_BYTES = 256 * 1024;
  const rawBodyText = await c.req.text();
  if (new TextEncoder().encode(rawBodyText).byteLength > MAX_OPENAPI_BYTES) {
    return c.json(
      {
        error: "payload_too_large",
        message: "OpenAPI import payload must not exceed 256 KiB."
      },
      413
    );
  }

  let body: {
    spec?: unknown;
    spec_url?: string;
    default_price_usd?: string;
    mcp_mode?: "direct" | "codemode" | "openapi_codemode";
  };
  try {
    body = JSON.parse(rawBodyText) as typeof body;
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }

  let rawSpec: unknown = body.spec;
  if (!rawSpec && body.spec_url) {
    const validatedUrl = validateUpstreamBaseUrl(body.spec_url.trim());
    if (!validatedUrl || validatedUrl === "internal://sandbox") {
      return c.json({ error: "invalid_spec_url", message: "OpenAPI spec URL must be a public HTTPS URL." }, 400);
    }
    try {
      const res = await fetchNoRedirects(validatedUrl, {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(10_000)
      });
      if (!res.ok) {
        return c.json({ error: "spec_fetch_failed", status: res.status }, 502);
      }
      const rawText = await res.text();
      if (new TextEncoder().encode(rawText).byteLength > MAX_OPENAPI_BYTES) {
        return c.json(
          {
            error: "payload_too_large",
            message: "Remote OpenAPI specification exceeds the 256 KiB limit."
          },
          413
        );
      }
      rawSpec = parseOpenApiTextOrObject(rawText);
    } catch {
      return c.json({ error: "spec_fetch_failed", message: "Unable to fetch or parse OpenAPI spec from URL." }, 502);
    }
  }

  let imported;
  try {
    imported = parseOpenApiSpecToTools(rawSpec, 100);
  } catch (err) {
    return c.json(
      { error: "invalid_openapi_spec", message: err instanceof Error ? err.message : "Invalid OpenAPI JSON." },
      400
    );
  }

  if (imported.length === 0) {
    return c.json({ error: "no_operations_found", message: "No GET/POST/PUT/DELETE paths found in OpenAPI spec." }, 400);
  }

  const defaultPrice = (body.default_price_usd ?? "0.005").replace(/^\$/, "").trim();
  let priceAtomic: string;
  try {
    priceAtomic = usdToAtomicUsdc(defaultPrice, { allowZero: true });
  } catch {
    return c.json({ error: "invalid_price" }, 400);
  }

  const existingTools = await c.env.DB.prepare("SELECT name FROM tools WHERE tenant_id = ?")
    .bind(tenant.id)
    .all<{ name: string }>();
  const existingNames = new Set((existingTools.results ?? []).map((t) => t.name));

  let added = 0;
  const statements: D1PreparedStatement[] = [];
  for (const item of imported) {
    if (existingNames.has(item.name)) continue;
    existingNames.add(item.name);
    const toolId = `tool_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
    statements.push(
      c.env.DB.prepare(
        `INSERT INTO tools (id, tenant_id, name, description, http_method, upstream_path, input_schema_json, price_usd, price_atomic)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(
        toolId,
        tenant.id,
        item.name,
        item.description,
        item.http_method,
        item.upstream_path,
        item.input_schema_json,
        defaultPrice,
        priceAtomic
      )
    );
    added += 1;
  }

  if (body.mcp_mode && MCP_MODES.has(body.mcp_mode)) {
    statements.push(
      c.env.DB.prepare("UPDATE tenants SET mcp_mode = ?, updated_at = datetime('now') WHERE id = ?")
        .bind(body.mcp_mode, tenant.id)
    );
  }

  if (statements.length > 0) {
    await c.env.DB.batch(statements);
  }

  await syncTenantToKv(c.env, tenant.subdomain);
  return c.json({
    ok: true,
    imported_count: added,
    total_spec_operations: imported.length,
    mcp_mode: body.mcp_mode ?? undefined
  });
});

/**
 * In-place tool editor (name, description, http_method, upstream_path, price_usd, input_schema_json)
 */
apiRoutes.patch("/tenants/:id/tools/:toolId", requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.param("id");
  const toolId = c.req.param("toolId");

  const tenant = await c.env.DB.prepare(
    "SELECT id, subdomain FROM tenants WHERE id = ? AND user_id = ? AND deleted_at IS NULL LIMIT 1"
  )
    .bind(tenantId, user.id)
    .first<{ id: string; subdomain: string }>();

  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  const existingTool = await c.env.DB.prepare(
    "SELECT id, name, description, http_method, upstream_path, input_schema_json, price_usd FROM tools WHERE id = ? AND tenant_id = ? LIMIT 1"
  )
    .bind(toolId, tenantId)
    .first<ToolRecord>();

  if (!existingTool) return c.json({ error: "tool_not_found" }, 404);

  let body: {
    name?: string;
    description?: string;
    http_method?: string;
    upstream_path?: string;
    price_usd?: string;
    input_schema_json?: string;
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }

  const validated = validateToolDefinition({
    name: body.name ?? existingTool.name,
    description: body.description ?? existingTool.description,
    http_method: body.http_method ?? existingTool.http_method,
    upstream_path: body.upstream_path ?? existingTool.upstream_path,
    price_usd: body.price_usd ?? existingTool.price_usd,
    input_schema_json: body.input_schema_json ?? existingTool.input_schema_json
  });
  if ("error" in validated) return c.json({ error: validated.error }, 400);

  await c.env.DB.prepare(
    `UPDATE tools
     SET name = ?, description = ?, http_method = ?, upstream_path = ?, input_schema_json = ?, price_usd = ?, price_atomic = ?
     WHERE id = ? AND tenant_id = ?`
  )
    .bind(
      validated.value.name,
      validated.value.description,
      validated.value.http_method,
      validated.value.upstream_path,
      validated.value.input_schema_json,
      validated.value.price_usd,
      validated.value.price_atomic,
      toolId,
      tenantId
    )
    .run();

  const synced = await syncTenantToKv(c.env, tenant.subdomain);
  return c.json({
    ok: true,
    tenant: synced ? sanitizeTenantRoutingRecord(synced) : null
  });
});

/**
 * Authenticated Owner Live `tools/call` Sandbox:
 * Fires a signed test call to the tenant's upstream and returns HTTP status, latency, and JSON response.
 */
apiRoutes.post("/tenants/:id/test-call", requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.param("id");
  const tenant = await c.env.DB.prepare(
    `SELECT id, subdomain, upstream_base_url, upstream_signing_secret,
            COALESCE(upstream_auth_type, 'none') AS upstream_auth_type,
            upstream_auth_header, upstream_auth_secret
     FROM tenants WHERE id = ? AND user_id = ? AND deleted_at IS NULL LIMIT 1`
  )
    .bind(tenantId, user.id)
    .first<{
      id: string;
      subdomain: string;
      upstream_base_url: string;
      upstream_signing_secret: string | null;
      upstream_auth_type: "none" | "bearer" | "api_key_header";
      upstream_auth_header: string | null;
      upstream_auth_secret: string | null;
    }>();

  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);

  let body: { tool_name?: string; arguments?: Record<string, unknown> };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }

  const tool = await c.env.DB.prepare(
    `SELECT id, name, http_method, upstream_path,
            COALESCE(source_type, 'rest') AS source_type, remote_tool_name
     FROM tools WHERE tenant_id = ? AND name = ? AND is_active = 1 LIMIT 1`
  )
    .bind(tenant.id, (body.tool_name ?? "").trim())
    .first<
      Pick<
        ToolRecord,
        "id" | "name" | "http_method" | "upstream_path" | "source_type" | "remote_tool_name"
      >
    >();

  if (!tool) return c.json({ error: "tool_not_found" }, 404);

  const startedAt = Date.now();
  const args = body.arguments && typeof body.arguments === "object" ? body.arguments : {};

  if (tenant.upstream_base_url === "internal://sandbox" || tool.source_type === "internal") {
    const colo = (c.req.raw.cf as { colo?: string } | undefined)?.colo ?? "EDGE";
    return c.json({
      ok: true,
      status: 200,
      latency_ms: Math.max(1, Date.now() - startedAt),
      url: `internal://sandbox${tool.upstream_path}`,
      response: executeInternalSandboxTool(tool.name, args, colo)
    });
  }

  const isRemoteMcp = tool.source_type === "mcp";
  const remoteToolName = tool.remote_tool_name || tool.name;
  const { resolvedPath, remainingArgs } = isRemoteMcp
    ? { resolvedPath: tool.upstream_path, remainingArgs: args }
    : interpolateUpstreamPath(tool.upstream_path, args);
  const targetUrl = new URL(resolvedPath, `${tenant.upstream_base_url}/`);
  const requestId = `test_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "X-Port4-Tenant": tenant.subdomain,
    "X-Port4-Tool": tool.name,
    "X-Port4-Payer": "owner-test-sandbox",
    "X-Port4-Request-Id": requestId,
    "Idempotency-Key": requestId,
    "X-Port4-Test": "true"
  };

  if (tenant.upstream_auth_secret && tenant.upstream_auth_type !== "none") {
    const decryptedSecret = await decryptSecretAtRest(tenant.upstream_auth_secret, c.env.JWT_SECRET);
    if (tenant.upstream_auth_type === "bearer") {
      headers["Authorization"] = `Bearer ${decryptedSecret}`;
    } else if (
      tenant.upstream_auth_type === "api_key_header" &&
      tenant.upstream_auth_header &&
      isValidCustomAuthHeaderName(tenant.upstream_auth_header)
    ) {
      headers[tenant.upstream_auth_header.trim()] = decryptedSecret;
    }
  }

  let serializedBody = "";
  let httpMethod: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" = tool.http_method;
  if (isRemoteMcp) {
    httpMethod = "POST";
    headers["MCP-Protocol-Version"] = "2026-07-28";
    headers["Mcp-Method"] = "tools/call";
    headers["Mcp-Name"] = remoteToolName;
    serializedBody = JSON.stringify({
      jsonrpc: "2.0",
      id: requestId,
      method: "tools/call",
      params: {
        name: remoteToolName,
        arguments: remainingArgs
      }
    });
  } else if (httpMethod === "GET" || httpMethod === "DELETE") {
    for (const [k, v] of Object.entries(remainingArgs)) {
      if (v !== undefined && v !== null) targetUrl.searchParams.set(k, String(v));
    }
  } else {
    serializedBody = JSON.stringify(remainingArgs);
  }

  if (tenant.upstream_signing_secret) {
    const timestamp = String(Math.floor(Date.now() / 1000));
    const bodyHash = await sha256Hex(serializedBody);
    const sig = await hmacSha256Hex(
      tenant.upstream_signing_secret,
      `${timestamp}.${tenant.subdomain}.${tool.name}.${requestId}.${bodyHash}`
    );
    headers["X-Port4-Timestamp"] = timestamp;
    headers["X-Port4-Signature"] = `v1=${sig}`;
  }

  try {
    const res = await fetchNoRedirects(targetUrl.toString(), {
      method: httpMethod,
      headers,
      signal: AbortSignal.timeout(12_000),
      ...(httpMethod === "GET" || httpMethod === "DELETE" ? {} : { body: serializedBody })
    });
    const text = (await res.text()).slice(0, 16_384);
    let parsed: unknown = text;
    try {
      const jsonObj = JSON.parse(text) as Record<string, unknown>;
      parsed =
        isRemoteMcp && jsonObj && jsonObj.jsonrpc === "2.0" && jsonObj.result !== undefined
          ? jsonObj.result
          : jsonObj;
    } catch {
      // keep raw text
    }
    return c.json({
      ok: res.ok,
      status: res.status,
      latency_ms: Math.max(1, Date.now() - startedAt),
      url: targetUrl.toString(),
      method: httpMethod,
      response: parsed
    });
  } catch (err) {
    return c.json(
      {
        ok: false,
        status: 502,
        latency_ms: Math.max(1, Date.now() - startedAt),
        url: targetUrl.toString(),
        error: err instanceof Error ? err.message : "Upstream unreachable"
      },
      502
    );
  }
});

/**
 * Native MCP-to-MCP Sync: imports tools/list (name, description, inputSchema) from an existing MCP server
 */
apiRoutes.post("/tenants/:id/sync-mcp", requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.param("id");
  const tenant = await c.env.DB.prepare(
    `SELECT id, subdomain, upstream_base_url,
            COALESCE(upstream_auth_type, 'none') AS upstream_auth_type,
            upstream_auth_header, upstream_auth_secret
     FROM tenants WHERE id = ? AND user_id = ? AND deleted_at IS NULL LIMIT 1`
  )
    .bind(tenantId, user.id)
    .first<{
      id: string;
      subdomain: string;
      upstream_base_url: string;
      upstream_auth_type: "none" | "bearer" | "api_key_header";
      upstream_auth_header: string | null;
      upstream_auth_secret: string | null;
    }>();

  if (!tenant) return c.json({ error: "tenant_not_found" }, 404);
  if (tenant.upstream_base_url === "internal://sandbox") {
    return c.json({ error: "not_applicable_to_sandbox" }, 400);
  }

  let defaultPriceUsd = "0.005";
  let mcpPath = "/mcp";
  try {
    const body = (await c.req.json()) as { default_price_usd?: string; mcp_path?: string };
    if (body.default_price_usd) defaultPriceUsd = body.default_price_usd.replace(/^\$/, "").trim();
    if (body.mcp_path !== undefined) {
      const candidate = String(body.mcp_path).trim();
      if (
        !candidate.startsWith("/") ||
        candidate.startsWith("//") ||
        candidate.includes("?") ||
        candidate.includes("#") ||
        candidate.includes("\\") ||
        candidate.split("/").some((seg) => seg === "." || seg === "..")
      ) {
        return c.json(
          {
            error: "invalid_mcp_path",
            message: "mcp_path must be a normalized relative path starting with '/'."
          },
          400
        );
      }
      mcpPath = candidate;
    }
  } catch {
    // defaults
  }

  let priceAtomic: string;
  try {
    priceAtomic = usdToAtomicUsdc(defaultPriceUsd);
  } catch {
    return c.json({ error: "invalid_price" }, 400);
  }

  const syncHeaders: Record<string, string> = {
    "Content-Type": "application/json",
    "MCP-Protocol-Version": "2026-07-28",
    "Mcp-Method": "tools/list"
  };

  if (tenant.upstream_auth_secret && tenant.upstream_auth_type !== "none") {
    const decryptedSecret = await decryptSecretAtRest(tenant.upstream_auth_secret, c.env.JWT_SECRET);
    if (tenant.upstream_auth_type === "bearer") {
      syncHeaders["Authorization"] = `Bearer ${decryptedSecret}`;
    } else if (
      tenant.upstream_auth_type === "api_key_header" &&
      tenant.upstream_auth_header &&
      isValidCustomAuthHeaderName(tenant.upstream_auth_header)
    ) {
      syncHeaders[tenant.upstream_auth_header.trim()] = decryptedSecret;
    }
  }

  const targetUrl = new URL(mcpPath, `${tenant.upstream_base_url}/`);
  try {
    const res = await fetchNoRedirects(targetUrl.toString(), {
      method: "POST",
      headers: syncHeaders,
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      signal: AbortSignal.timeout(10_000)
    });
    if (!res.ok) {
      return c.json({ error: "upstream_mcp_error", status: res.status }, 502);
    }
    const json = (await res.json()) as {
      result?: { tools?: Array<{ name?: string; description?: string; inputSchema?: Record<string, unknown> }> };
    };
    const tools = json.result?.tools ?? [];
    let imported = 0;

    const existingToolsRes = await c.env.DB.prepare(
      "SELECT id, name FROM tools WHERE tenant_id = ?"
    )
      .bind(tenant.id)
      .all<{ id: string; name: string }>();
    const existingByName = new Map<string, string>(
      (existingToolsRes.results ?? []).map((row) => [row.name, row.id])
    );

    for (const t of tools.slice(0, 50)) {
      if (!t.name || !TOOL_NAME_RE.test(t.name)) continue;
      const schemaStr = JSON.stringify(t.inputSchema ?? { type: "object", properties: {} });
      const desc = (t.description ?? `MCP tool ${t.name}`).slice(0, 1024);
      const existingId = existingByName.get(t.name);

      if (existingId) {
        // Update description, schema, and remote MCP adapter binding while preserving custom tool price
        await c.env.DB.prepare(
          `UPDATE tools
           SET description = ?, upstream_path = ?, input_schema_json = ?, source_type = 'mcp', remote_tool_name = ?
           WHERE id = ? AND tenant_id = ?`
        )
          .bind(desc, mcpPath, schemaStr, t.name, existingId, tenant.id)
          .run();
      } else {
        const toolId = `tool_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
        await c.env.DB.prepare(
          `INSERT INTO tools
           (id, tenant_id, name, description, http_method, upstream_path, input_schema_json, price_usd, price_atomic, source_type, remote_tool_name)
           VALUES (?, ?, ?, ?, 'POST', ?, ?, ?, ?, 'mcp', ?)`
        )
          .bind(toolId, tenant.id, t.name, desc, mcpPath, schemaStr, defaultPriceUsd, priceAtomic, t.name)
          .run();
      }
      imported += 1;
    }
    await syncTenantToKv(c.env, tenant.subdomain);
    return c.json({ ok: true, imported, source_type: "mcp" });
  } catch {
    return c.json({ error: "upstream_mcp_unreachable" }, 502);
  }
});

apiRoutes.delete("/tenants/:id", requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.param("id");

  const existing = await c.env.DB.prepare(
    "SELECT id, subdomain FROM tenants WHERE id = ? AND user_id = ? AND deleted_at IS NULL LIMIT 1"
  )
    .bind(tenantId, user.id)
    .first<{ id: string; subdomain: string }>();

  if (!existing) {
    return c.json({ error: "not_found" }, 404);
  }
  if (existing.subdomain === "demo") {
    return c.json({ error: "cannot_delete_demo_tenant" }, 400);
  }

  // Soft-archive tenant so immutable financial history in `transactions` and `usage_rollups` is NEVER cascade-deleted
  const archivedSlug = `${existing.subdomain}__archived_${existing.id.slice(-6)}`;
  const auditId = `aud_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;

  await c.env.DB.batch([
    c.env.DB.prepare(
      `UPDATE tenants
       SET status = 'archived', is_active = 0, deleted_at = datetime('now'), subdomain = ?, updated_at = datetime('now')
       WHERE id = ? AND user_id = ?`
    ).bind(archivedSlug, tenantId, user.id),
    c.env.DB.prepare("UPDATE tools SET is_active = 0 WHERE tenant_id = ?").bind(tenantId),
    c.env.DB.prepare(
      `INSERT INTO audit_logs (id, actor_user_id, action, target_type, target_id, metadata_json)
       VALUES (?, ?, 'tenant.archived', 'tenant', ?, ?)`
    ).bind(auditId, user.id, tenantId, JSON.stringify({ original_subdomain: existing.subdomain }))
  ]);

  await invalidateTenantKv(c.env, existing.subdomain);
  return c.json({ ok: true, archived: true });
});

apiRoutes.post("/tenants/:id/tools", requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.param("id");

  const tenant = await c.env.DB.prepare(
    "SELECT id, subdomain FROM tenants WHERE id = ? AND user_id = ? AND deleted_at IS NULL LIMIT 1"
  )
    .bind(tenantId, user.id)
    .first<{ id: string; subdomain: string }>();

  if (!tenant) {
    return c.json({ error: "tenant_not_found" }, 404);
  }

  let body: {
    name?: string;
    description?: string;
    http_method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
    upstream_path?: string;
    price_usd?: string;
    input_schema_json?: string;
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }

  const validatedTool = validateToolDefinition(body);
  if ("error" in validatedTool) return c.json({ error: validatedTool.error }, 400);
  const toolId = `tool_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;

  await c.env.DB.prepare(
    `INSERT INTO tools (id, tenant_id, name, description, http_method, upstream_path, input_schema_json, price_usd, price_atomic)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      toolId,
      tenantId,
      validatedTool.value.name,
      validatedTool.value.description || `Paid MCP tool ${validatedTool.value.name}`,
      validatedTool.value.http_method,
      validatedTool.value.upstream_path,
      validatedTool.value.input_schema_json,
      validatedTool.value.price_usd,
      validatedTool.value.price_atomic
    )
    .run();

  const synced = await syncTenantToKv(c.env, tenant.subdomain);
  return c.json(
    { tool_id: toolId, tenant: synced ? sanitizeTenantRoutingRecord(synced) : null },
    201
  );
});

apiRoutes.delete("/tenants/:id/tools/:toolId", requireScope("tenant:write"), async (c) => {
  const user = c.get("user")!;
  const tenantId = c.req.param("id");
  const toolId = c.req.param("toolId");

  const tenant = await c.env.DB.prepare(
    "SELECT id, subdomain FROM tenants WHERE id = ? AND user_id = ? AND deleted_at IS NULL LIMIT 1"
  )
    .bind(tenantId, user.id)
    .first<{ id: string; subdomain: string }>();

  if (!tenant) {
    return c.json({ error: "tenant_not_found" }, 404);
  }

  await c.env.DB.prepare("DELETE FROM tools WHERE id = ? AND tenant_id = ?")
    .bind(toolId, tenantId)
    .run();

  await syncTenantToKv(c.env, tenant.subdomain);
  return c.json({ ok: true });
});

function escapeCsvCell(value: unknown): string {
  const raw = String(value ?? "");
  const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

function buildLedgerWhere(
  userId: string,
  query: { tenant?: string; tool?: string; status?: string; from?: string; to?: string }
): { whereSql: string; params: unknown[] } {
  const clauses = ["t.user_id = ?"];
  const params: unknown[] = [userId];

  const tenant = query.tenant?.trim().toLowerCase();
  if (tenant) {
    clauses.push("LOWER(t.subdomain) = ?");
    params.push(tenant);
  }
  const tool = query.tool?.trim().toLowerCase();
  if (tool) {
    clauses.push("LOWER(tx.tool_name) LIKE ?");
    params.push(`%${tool}%`);
  }
  const status = query.status?.trim();
  if (status === "settled" || status === "sandbox_settled" || status === "failed") {
    clauses.push("tx.status = ?");
    params.push(status);
  }
  const from = query.from?.trim();
  if (from && /^\d{4}-\d{2}-\d{2}/.test(from)) {
    clauses.push("tx.created_at >= ?");
    params.push(from.slice(0, 19));
  }
  const to = query.to?.trim();
  if (to && /^\d{4}-\d{2}-\d{2}/.test(to)) {
    const bound = to.length === 10 ? `${to} 23:59:59` : to.slice(0, 19);
    clauses.push("tx.created_at <= ?");
    params.push(bound);
  }

  return { whereSql: clauses.join(" AND "), params };
}

apiRoutes.get("/ledger", requireScope("ledger:read"), async (c) => {
  const user = c.get("user")!;
  const limit = Math.min(200, Math.max(1, Number(c.req.query("limit") ?? "50") || 50));
  const offset = Math.max(0, Number(c.req.query("offset") ?? "0") || 0);
  const { whereSql, params } = buildLedgerWhere(user.id, {
    tenant: c.req.query("tenant"),
    tool: c.req.query("tool"),
    status: c.req.query("status"),
    from: c.req.query("from"),
    to: c.req.query("to")
  });

  const [rollupRows, txCountRow, txRes, seriesTxRes] = await Promise.all([
    c.env.DB.prepare(
      `SELECT r.call_count, r.gross_atomic_text, CAST(r.gross_atomic AS TEXT) AS gross_atomic, r.total_latency_ms
       FROM usage_rollups r
       INNER JOIN tenants t ON t.id = r.tenant_id
       WHERE t.user_id = ?`
    )
      .bind(user.id)
      .all<{
        call_count: number;
        gross_atomic_text: string | null;
        gross_atomic: string | null;
        total_latency_ms: number;
      }>(),
    c.env.DB.prepare(
      `SELECT COUNT(*) AS total
       FROM transactions tx
       INNER JOIN tenants t ON t.id = tx.tenant_id
       WHERE ${whereSql}`
    )
      .bind(...params)
      .first<{ total: number }>(),
    c.env.DB.prepare(
      `SELECT tx.id, tx.tenant_id, t.subdomain AS tenant_subdomain, tx.tool_name, tx.payer_wallet,
              tx.amount_atomic, tx.amount_usd, tx.network, tx.tx_hash, tx.status, tx.latency_ms,
              tx.tap_agent_id, tx.created_at
       FROM transactions tx
       INNER JOIN tenants t ON t.id = tx.tenant_id
       WHERE ${whereSql}
       ORDER BY tx.created_at DESC
       LIMIT ? OFFSET ?`
    )
      .bind(...params, limit, offset)
      .all<TransactionRecord>(),
    c.env.DB.prepare(
      `SELECT substr(tx.created_at, 1, 10) AS day_utc,
              t.subdomain AS tenant_subdomain,
              tx.amount_atomic
       FROM transactions tx
       INNER JOIN tenants t ON t.id = tx.tenant_id
       WHERE t.user_id = ?
       ORDER BY tx.created_at DESC
       LIMIT 5000`
    )
      .bind(user.id)
      .all<{ day_utc: string; tenant_subdomain: string; amount_atomic: string }>()
  ]);

  const rawTransactions = txRes.results ?? [];
  const transactions = rawTransactions.map((tx) => {
    const net = getSupportedNetwork(tx.network);
    const explorerUrl =
      tx.status === "sandbox_settled" || !net
        ? null
        : `${net.explorerTxPrefix}${tx.tx_hash}`;
    return {
      ...tx,
      explorer_url: explorerUrl
    };
  });

  const filteredTotal = Number(txCountRow?.total ?? transactions.length);
  let rollupCalls = 0;
  let rollupLatencyMs = 0;
  const rollupAtomicStrings: string[] = [];
  for (const r of rollupRows.results ?? []) {
    rollupCalls += Number(r.call_count ?? 0);
    rollupLatencyMs += Number(r.total_latency_ms ?? 0);
    const exact = r.gross_atomic_text ?? r.gross_atomic ?? "0";
    if (/^\d+$/.test(exact)) rollupAtomicStrings.push(exact);
  }
  const rollupAtomic = sumAtomicStrings(rollupAtomicStrings);
  const txAtomic = sumAtomicStrings(
    rawTransactions.map((tx) => (/^\d+$/.test(String(tx.amount_atomic || "")) ? String(tx.amount_atomic) : "0"))
  );
  const totalCalls = Math.max(rollupCalls, filteredTotal);
  const resolvedAtomic = rollupAtomic > 0n ? rollupAtomic : txAtomic;
  const totalUsd = formatAtomicUsdc(resolvedAtomic, 4);
  const avgLatencyMs =
    rollupCalls > 0
      ? Math.round(rollupLatencyMs / rollupCalls)
      : transactions.length > 0
        ? Math.round(transactions.reduce((sum, tx) => sum + tx.latency_ms, 0) / transactions.length)
        : 0;

  const dailyMap = new Map<string, { calls: number; atomic: bigint }>();
  const tenantMap = new Map<string, { calls: number; atomic: bigint }>();
  for (const s of seriesTxRes.results ?? []) {
    const amt = /^\d+$/.test(String(s.amount_atomic || "")) ? BigInt(s.amount_atomic) : 0n;
    const dPrev = dailyMap.get(s.day_utc) ?? { calls: 0, atomic: 0n };
    dPrev.calls += 1;
    dPrev.atomic += amt;
    dailyMap.set(s.day_utc, dPrev);

    const tPrev = tenantMap.get(s.tenant_subdomain) ?? { calls: 0, atomic: 0n };
    tPrev.calls += 1;
    tPrev.atomic += amt;
    tenantMap.set(s.tenant_subdomain, tPrev);
  }

  return c.json({
    summary: {
      total_calls: totalCalls,
      total_atomic: resolvedAtomic.toString(),
      total_usd: totalUsd,
      avg_latency_ms: avgLatencyMs
    },
    pagination: {
      limit,
      offset,
      total: filteredTotal,
      has_more: offset + transactions.length < filteredTotal
    },
    daily_series: [...dailyMap.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .slice(-14)
      .map(([day_utc, d]) => ({
        day_utc,
        calls: d.calls,
        usd: formatAtomicUsdc(d.atomic, 4)
      })),
    by_tenant: [...tenantMap.entries()]
      .sort(([, a], [, b]) => (a.atomic > b.atomic ? -1 : a.atomic < b.atomic ? 1 : 0))
      .map(([tenant_subdomain, b]) => ({
        tenant_subdomain,
        calls: b.calls,
        usd: formatAtomicUsdc(b.atomic, 4)
      })),
    transactions
  });
});

apiRoutes.get("/ledger/export", requireScope("ledger:read"), async (c) => {
  const user = c.get("user")!;
  const format = (c.req.query("format") ?? "csv").trim().toLowerCase();
  const { whereSql, params } = buildLedgerWhere(user.id, {
    tenant: c.req.query("tenant"),
    tool: c.req.query("tool"),
    status: c.req.query("status"),
    from: c.req.query("from"),
    to: c.req.query("to")
  });

  const rowsRes = await c.env.DB.prepare(
    `SELECT tx.id, t.subdomain AS tenant_subdomain, tx.tool_name, tx.payer_wallet,
            tx.amount_atomic, tx.amount_usd, tx.network, tx.tx_hash, tx.status, tx.latency_ms,
            tx.tap_agent_id, tx.created_at
     FROM transactions tx
     INNER JOIN tenants t ON t.id = tx.tenant_id
     WHERE ${whereSql}
     ORDER BY tx.created_at DESC
     LIMIT 1000`
  )
    .bind(...params)
    .all<TransactionRecord>();

  const rows = rowsRes.results ?? [];
  if (format === "json") {
    c.header("Content-Disposition", 'attachment; filename="port4-ledger.json"');
    return c.json({ exported_at: new Date().toISOString(), count: rows.length, transactions: rows });
  }

  const header = [
    "id",
    "tenant_subdomain",
    "tool_name",
    "payer_wallet",
    "amount_usd",
    "amount_atomic",
    "network",
    "tx_hash",
    "status",
    "latency_ms",
    "tap_agent_id",
    "created_at"
  ].join(",");
  const lines = rows.map((r) =>
    [
      escapeCsvCell(r.id),
      escapeCsvCell(r.tenant_subdomain),
      escapeCsvCell(r.tool_name),
      escapeCsvCell(r.payer_wallet),
      escapeCsvCell(r.amount_usd),
      escapeCsvCell(r.amount_atomic),
      escapeCsvCell(r.network),
      escapeCsvCell(r.tx_hash),
      escapeCsvCell(r.status),
      escapeCsvCell(r.latency_ms),
      escapeCsvCell(r.tap_agent_id ?? ""),
      escapeCsvCell(r.created_at)
    ].join(",")
  );

  c.header("Content-Type", "text/csv; charset=utf-8");
  c.header("Content-Disposition", 'attachment; filename="port4-ledger.csv"');
  return c.body([header, ...lines].join("\n"), 200);
});

apiRoutes.get("/keys", requireScope("keys:write"), async (c) => {
  const user = c.get("user")!;
  const res = await c.env.DB.prepare(
    `SELECT id, name, key_prefix, COALESCE(scopes, 'tenant:read,tenant:write') AS scopes,
            expires_at, created_at, last_used_at
     FROM api_keys
     WHERE user_id = ? AND revoked_at IS NULL
     ORDER BY created_at DESC`
  )
    .bind(user.id)
    .all();

  return c.json({ keys: res.results ?? [] });
});

apiRoutes.post("/keys", requireScope("keys:write"), async (c) => {
  const user = c.get("user")!;
  let name = "CLI Deploy Key";
  let scopes = "tenant:read,tenant:write,ledger:read";
  let expiresAt: string | null = null;
  try {
    const body = (await c.req.json()) as {
      name?: string;
      scopes?: string[];
      expires_in_days?: number;
    };
    if (body.name && body.name.trim()) {
      name = body.name.trim().slice(0, 64);
    }
    if (Array.isArray(body.scopes) && body.scopes.length > 0) {
      const allowedScopes = new Set(["tenant:read", "tenant:write", "ledger:read"]);
      const filtered = body.scopes.filter((s) => allowedScopes.has(s));
      if (filtered.length > 0) scopes = filtered.join(",");
    }
    if (typeof body.expires_in_days === "number" && body.expires_in_days >= 1 && body.expires_in_days <= 365) {
      expiresAt = new Date(Date.now() + body.expires_in_days * 86_400_000)
        .toISOString()
        .replace("T", " ")
        .slice(0, 19);
    }
  } catch {
    // Use default name
  }

  const rawSecret = `p4_live_${randomHex(24)}`;
  const keyPrefix = rawSecret.slice(0, 14);
  const keyHash = await sha256Hex(rawSecret);
  const id = `key_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;

  const auditId = `aud_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
  await c.env.DB.batch([
    c.env.DB.prepare(
      "INSERT INTO api_keys (id, user_id, name, key_prefix, key_hash, scopes, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
    ).bind(id, user.id, name, keyPrefix, keyHash, scopes, expiresAt),
    c.env.DB.prepare(
      `INSERT INTO audit_logs (id, actor_user_id, action, target_type, target_id, metadata_json)
       VALUES (?, ?, 'api_key.created', 'api_key', ?, ?)`
    ).bind(auditId, user.id, id, JSON.stringify({ name, key_prefix: keyPrefix, scopes }))
  ]);

  return c.json(
    {
      id,
      name,
      key_prefix: keyPrefix,
      scopes,
      expires_at: expiresAt,
      secret: rawSecret // Returned once at creation
    },
    201
  );
});

apiRoutes.delete("/keys/:id", async (c) => {
  const user = c.get("user")!;
  const id = c.req.param("id");
  if (user.auth_via === "api_key") {
    const scopes = user.api_key_scopes ?? [];
    const isAdminKey = scopes.includes("admin:all");
    const isSelfRevoke = user.api_key_id === id && scopes.includes("tenant:write");
    if (!isAdminKey && !isSelfRevoke) {
      return c.json(
        {
          error: "insufficient_api_key_scope",
          required_scope: "keys:write",
          message: "Interactive session or admin:all scope required to revoke other API keys."
        },
        403
      );
    }
  }
  const auditId = `aud_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
  await c.env.DB.batch([
    c.env.DB.prepare(
      "UPDATE api_keys SET revoked_at = datetime('now') WHERE id = ? AND user_id = ?"
    ).bind(id, user.id),
    c.env.DB.prepare(
      `INSERT INTO audit_logs (id, actor_user_id, action, target_type, target_id, metadata_json)
       VALUES (?, ?, 'api_key.revoked', 'api_key', ?, ?)`
    ).bind(auditId, user.id, id, JSON.stringify({ key_id: id }))
  ]);
  return c.json({ ok: true, revoked: true });
});
