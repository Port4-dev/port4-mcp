#!/usr/bin/env node

/**
 * Read-only production readiness verification for Port4.
 *
 * Use `--require-stripe` before enabling Visa/card checkout. It deliberately
 * checks only public capability signals; it never reads or prints secrets.
 */
const args = new Set(process.argv.slice(2));
const requireStripe = args.has("--require-stripe");
const rawOrigin = process.env.PORT4_PRODUCTION_URL || "https://port4.dev";

let origin;
try {
  origin = new URL(rawOrigin).origin;
} catch {
  console.error(`Invalid PORT4_PRODUCTION_URL: ${rawOrigin}`);
  process.exit(2);
}

async function getJson(path) {
  const response = await fetch(`${origin}${path}`, {
    headers: { Accept: "application/json" },
    signal: AbortSignal.timeout(15_000)
  });
  let body;
  try {
    body = await response.json();
  } catch {
    throw new Error(`${path} returned non-JSON HTTP ${response.status}`);
  }
  if (!response.ok) throw new Error(`${path} returned HTTP ${response.status}`);
  return body;
}

try {
  const [health, billing] = await Promise.all([getJson("/health"), getJson("/api/billing/plans")]);
  if (health?.ok !== true || health?.service !== "port4-gateway") {
    throw new Error("Production health response did not identify a healthy Port4 gateway.");
  }
  if (typeof billing?.stripeConfigured !== "boolean") {
    throw new Error("Billing capability response is malformed.");
  }
  if (requireStripe && billing.stripeConfigured !== true) {
    throw new Error(
      "Stripe is not configured. Set STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, and STRIPE_PRO_PRICE_ID before enabling Visa/card checkout."
    );
  }

  console.log(
    JSON.stringify({
      ok: true,
      origin,
      environment: health.environment,
      stripeConfigured: billing.stripeConfigured,
      checkedAt: new Date().toISOString()
    })
  );
} catch (error) {
  console.error(error instanceof Error ? error.message : "Production readiness verification failed.");
  process.exit(1);
}
