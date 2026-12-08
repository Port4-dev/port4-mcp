import { Hono } from "hono";
import type {
  AppEnv,
  MeteringEvent,
  X402PaymentRequired,
  X402PaymentSignaturePayload
} from "../types";
import type { RateLimitConsumeResult } from "../durable-objects";
import {
  decodeBase64Json,
  encodeBase64Json,
  formatAtomicUsdc,
  hmacSha256Hex,
  randomHex,
  sha256Hex
} from "../lib/crypto";
import { fetchLiveMarketQuote } from "../lib/market-data";
import { resolveEdgeDns } from "../lib/dns-resolver";
import { fetchFacilitatorVerify, resolveFacilitatorConfig } from "../lib/facilitator";
import { getSupportedNetwork } from "../lib/networks";
import { buildPaymentRequired, getSandboxSigningSecret } from "../middleware/x402-gate";
import { resolveTenant } from "../lib/kv-sync";
import { writeGatewayAnalytics } from "../lib/metering";
import { requireAdmin } from "./auth";
import { controlPlaneCsrfMiddleware } from "../middleware/security";

/**
 * Executes internal Port4 edge tools using real live upstream providers:
 * - `ping`: genuine edge liveness & Cloudflare colo telemetry
 * - `market_quote`: multi-provider live exchange/oracle quotes (Coinbase, Kraken, CoinGecko)
 *   with freshness & discrepancy circuit breaker — NEVER returns fabricated fallback prices
 * - `edge_dns_lookup`: live DNS-over-HTTPS (Cloudflare DoH + Google DoH failover) with DNSSEC status
 */
export async function executeInternalSandboxTool(
  toolName: string,
  args: Record<string, unknown>,
  colo: string,
  options?: { fetchImpl?: typeof fetch }
): Promise<Record<string, unknown>> {
  const now = new Date().toISOString();

  if (toolName === "ping") {
    return {
      ok: true,
      pong: true,
      message: typeof args.message === "string" ? args.message : "Port4 x402 edge ok",
      cloudflare_colo: colo,
      timestamp: now
    };
  }

  if (toolName === "market_quote") {
    const rawSymbol = typeof args.symbol === "string" ? args.symbol : "ETH-USD";
    const quote = await fetchLiveMarketQuote(rawSymbol, {
      colo,
      fetchImpl: options?.fetchImpl
    });
    return quote as unknown as Record<string, unknown>;
  }

  if (toolName === "edge_dns_lookup") {
    const domain = typeof args.domain === "string" ? args.domain : "port4.dev";
    const dnsResult = await resolveEdgeDns(domain, {
      types: args.types,
      colo,
      fetchImpl: options?.fetchImpl
    });
    return dnsResult as unknown as Record<string, unknown>;
  }

  return {
    ok: true,
    tool: toolName,
    echo: args,
    cloudflare_colo: colo,
    timestamp: now
  };
}

async function deriveDemoPayerAddress(privateKey: string | undefined): Promise<string> {
  if (!privateKey || privateKey.trim().length < 16) {
    return "0xA1B2c3D4e5F60718293a4b5C6d7E8f9012345678";
  }
  // Simulated demo fingerprint only — NOT an ECDSA secp256k1 address derivation
  const hash = await sha256Hex(`port4:demo-payer:${privateKey.trim()}`);
  return `0x${hash.slice(0, 40)}`;
}

export const sandboxRoutes = new Hono<AppEnv>();

/**
 * Interactive Demonstration Runner (`POST /api/sandbox/run`):
 * Demonstrates the HTTP 402 -> Signed Authorization -> 200 OK protocol flow using a
 * clearly labelled SIMULATED off-chain HMAC payment receipt (no on-chain funds move)
 * paired with LIVE edge tool execution (real market data / real DoH DNS).
 *
 * For real blockchain settlement verification, use `POST /api/sandbox/verify-settlement`
 * or connect a real wallet against `POST /mcp/:tenant`.
 */
sandboxRoutes.post("/run", async (c) => {
  const startedAt = Date.now();
  const sourceIp = c.req.header("CF-Connecting-IP") ?? "local";
  try {
    const rlKey = await sha256Hex(`sandbox-run:${sourceIp}`);
    const rlStub = c.env.EDGE_RATE_LIMITER.get(c.env.EDGE_RATE_LIMITER.idFromName(rlKey));
    const rpcStub = rlStub as unknown as {
      consume?: (input: {
        limit: number;
        windowSeconds: number;
        dailyQuota: number;
      }) => Promise<RateLimitConsumeResult>;
    };
    const rlResult =
      typeof rpcStub.consume === "function"
        ? await rpcStub.consume({ limit: 30, windowSeconds: 60, dailyQuota: 300 })
        : ((await (
            await rlStub.fetch("https://rate-limit/consume", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ limit: 30, windowSeconds: 60, dailyQuota: 300 })
            })
          ).json()) as RateLimitConsumeResult);
    if (!rlResult.allowed) {
      c.header("Retry-After", String(rlResult.resetSeconds || 60));
      return c.json(
        {
          error: rlResult.reason ?? "rate_limit_exceeded",
          message: "Sandbox rate limit exceeded. Try again shortly."
        },
        429
      );
    }
  } catch {
    // Allow sandbox to continue if DO is unavailable in isolated unit tests
  }

  let body: { tool?: string; arguments?: Record<string, unknown> } = {};
  try {
    body = (await c.req.json()) as { tool?: string; arguments?: Record<string, unknown> };
  } catch {
    // Use default demo tool
  }

  const tenant = await resolveTenant(c.env, "demo");
  if (!tenant) {
    return c.json({ error: "demo_tenant_unavailable" }, 503);
  }

  const requestedTool = body.tool || "market_quote";
  const tool = tenant.tools.find((t) => t.name === requestedTool) ?? tenant.tools[0];
  if (!tool) {
    return c.json({ error: "demo_tool_not_found" }, 404);
  }

  const args =
    body.arguments && typeof body.arguments === "object"
      ? body.arguments
      : tool.name === "market_quote"
        ? { symbol: "ETH-USD" }
        : tool.name === "edge_dns_lookup"
          ? { domain: "port4.dev" }
          : { message: "hello port4" };

  // Step 1: Build HTTP 402 Payment Required challenge
  const { paymentRequired, isPlatformFee } = buildPaymentRequired(c, tenant, tool);
  const requirement = paymentRequired.accepts[0];
  const paymentRequiredHeader = encodeBase64Json(paymentRequired);

  // Step 2: Simulated off-chain HMAC demonstration proof (NOT an on-chain wallet signature)
  const payer = await deriveDemoPayerAddress(c.env.DEMO_PAYER_PRIVATE_KEY);
  const nowSec = Math.floor(Date.now() / 1000);
  const nonce = `0x${randomHex(32)}`;
  const canonical = `${requirement.network}|${payer}|${requirement.payTo}|${requirement.amount}|${nonce}`;
  const mac = await hmacSha256Hex(getSandboxSigningSecret(c.env), canonical);
  const signature = `0x${mac}`;

  // Step 3: Execute LIVE edge tool & generate simulated off-chain demonstration receipt
  const txHash = `0x${await sha256Hex(`port4:sandbox-sim:${canonical}:${signature}`)}`;
  const colo = (c.req.raw.cf as { colo?: string } | undefined)?.colo ?? "EDGE";
  const toolOutput = await executeInternalSandboxTool(tool.name, args, colo);
  const latencyMs = Math.max(1, Date.now() - startedAt);
  const txId = `tx_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const occurredAt = new Date().toISOString();
  const hourBucket = `${occurredAt.slice(0, 13)}:00:00.000Z`;

  const meteringEvent: MeteringEvent = {
    id: txId,
    tenantId: tenant.id,
    tenantSubdomain: tenant.subdomain,
    toolName: tool.name,
    payerWallet: payer,
    amountAtomic: tool.price_atomic,
    amountUsd: tool.price_usd,
    network: requirement.network,
    txHash,
    latencyMs,
    status: "sandbox_settled",
    isPlatformFee,
    tapAgentId: null,
    occurredAt
  };

  writeGatewayAnalytics(c.env, meteringEvent);

  if (c.env.METERING_EVENTS) {
    c.executionCtx.waitUntil(c.env.METERING_EVENTS.send(meteringEvent));
  } else {
    c.executionCtx.waitUntil(
      (async () => {
        const existingRollup = await c.env.DB.prepare(
          `SELECT gross_atomic_text, CAST(gross_atomic AS TEXT) AS gross_atomic
           FROM usage_rollups
           WHERE tenant_id = ? AND tool_name = ? AND network = ? AND hour_start = ? LIMIT 1`
        )
          .bind(tenant.id, tool.name, requirement.network, hourBucket)
          .first<{ gross_atomic_text: string | null; gross_atomic: string | null }>()
          .catch(() => null);
        const prevStr = existingRollup?.gross_atomic_text ?? existingRollup?.gross_atomic ?? "0";
        const prevAtomic = /^\d+$/.test(prevStr) ? BigInt(prevStr) : 0n;
        const deltaAtomic = /^\d+$/.test(tool.price_atomic) ? BigInt(tool.price_atomic) : 0n;
        const nextAtomic = prevAtomic + deltaAtomic;
        const nextAtomicText = nextAtomic.toString();
        const deltaBounded =
          deltaAtomic <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(deltaAtomic) : 0;
        const nextUsdNum = Number(formatAtomicUsdc(nextAtomic, 6));

        await c.env.DB.batch([
          c.env.DB.prepare(
            `INSERT INTO transactions
             (id, tenant_id, tool_name, payer_wallet, amount_atomic, amount_usd, network, tx_hash, status, latency_ms, is_platform_fee, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'sandbox_settled', ?, ?, ?)`
          ).bind(
            txId,
            tenant.id,
            tool.name,
            payer,
            tool.price_atomic,
            tool.price_usd,
            requirement.network,
            txHash,
            latencyMs,
            isPlatformFee ? 1 : 0,
            occurredAt
          ),
          c.env.DB.prepare(
            `INSERT INTO usage_rollups
             (tenant_id, tool_name, network, hour_start, call_count, gross_usd, gross_atomic, gross_atomic_text, total_latency_ms, sandbox_call_count, platform_fee_call_count)
             VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, 1, ?)
             ON CONFLICT(tenant_id, tool_name, network, hour_start) DO UPDATE SET
               call_count = call_count + 1,
               gross_usd = excluded.gross_usd,
               gross_atomic = gross_atomic + excluded.gross_atomic,
               gross_atomic_text = excluded.gross_atomic_text,
               total_latency_ms = total_latency_ms + excluded.total_latency_ms,
               sandbox_call_count = sandbox_call_count + 1,
               platform_fee_call_count = platform_fee_call_count + excluded.platform_fee_call_count`
          ).bind(
            tenant.id,
            tool.name,
            requirement.network,
            hourBucket,
            nextUsdNum,
            deltaBounded,
            nextAtomicText,
            latencyMs,
            isPlatformFee ? 1 : 0
          ),
          c.env.DB.prepare(
            "UPDATE tenants SET call_count = call_count + 1, settled_call_sequence = COALESCE(settled_call_sequence, 0) + 1 WHERE id = ?"
          ).bind(tenant.id)
        ]);
      })()
    );
  }

  return c.json({
    ok: true,
    simulated: true,
    realSettlement: false,
    paymentMode: "simulated_demo",
    disclaimer:
      "Simulated off-chain HMAC demonstration payment. No blockchain transaction occurred and no real funds moved. Tool output is fetched live.",
    tool: tool.name,
    network: requirement.network,
    amountUsd: `$${tool.price_usd}`,
    payer,
    payTo: requirement.payTo,
    isPlatformFee,
    txHash,
    basescanUrl: null,
    latencyMs,
    step1_402: {
      status: 402,
      paymentRequiredHeader,
      decoded: paymentRequired
    },
    step2_signed: {
      mode: "simulated_hmac_demo",
      scheme: "exact",
      network: requirement.network,
      payer,
      payTo: requirement.payTo,
      valueAtomic: requirement.amount,
      nonce
    },
    step3_200: {
      status: 200,
      liveToolExecution: true,
      result: toolOutput
    }
  });
});

/**
 * Production Payment Verification Flow (`POST /api/sandbox/verify-settlement`):
 * Independently verifies a real wallet-signed x402 payment header against the configured
 * blockchain facilitator `/verify` endpoint. Explicitly REJECTS simulated sandbox payloads.
 */
sandboxRoutes.post("/verify-settlement", async (c) => {
  let body: {
    paymentSignatureHeader?: string;
    paymentRequiredHeader?: string;
  };
  try {
    body = (await c.req.json()) as {
      paymentSignatureHeader?: string;
      paymentRequiredHeader?: string;
    };
  } catch {
    return c.json({ ok: false, error: "invalid_json" }, 400);
  }

  if (!body.paymentSignatureHeader || !body.paymentRequiredHeader) {
    return c.json(
      {
        ok: false,
        error: "missing_payment_headers",
        message: "Both paymentSignatureHeader and paymentRequiredHeader are required."
      },
      400
    );
  }

  let signaturePayload: X402PaymentSignaturePayload;
  let paymentRequired: X402PaymentRequired;
  try {
    signaturePayload = decodeBase64Json<X402PaymentSignaturePayload>(body.paymentSignatureHeader);
    paymentRequired = decodeBase64Json<X402PaymentRequired>(body.paymentRequiredHeader);
  } catch {
    return c.json({ ok: false, error: "malformed_base64_payment_headers" }, 400);
  }

  if (signaturePayload.payload?.mode === "port4-sandbox-demo") {
    return c.json(
      {
        ok: false,
        realSettlement: false,
        error: "simulated_payload_rejected",
        message:
          "Simulated HMAC sandbox payloads are rejected by production verification. Provide a real wallet-signed x402 authorization."
      },
      400
    );
  }

  const requirement = paymentRequired.accepts?.find(
    (a) => a.network === signaturePayload.network
  );
  if (!requirement) {
    return c.json(
      {
        ok: false,
        error: "network_not_in_accepts",
        message: `Network '${signaturePayload.network}' is not in the 402 accepts[] requirements.`
      },
      400
    );
  }

  const facilitator = resolveFacilitatorConfig(c.env, requirement.network);
  if (!facilitator.baseUrl) {
    return c.json(
      {
        ok: false,
        error: "facilitator_not_configured",
        message: `No live facilitator configured for network ${requirement.network}.`
      },
      503
    );
  }

  try {
    const verifyRes = await fetchFacilitatorVerify(facilitator, {
      x402Version: 2,
      paymentPayload: signaturePayload,
      paymentRequirements: requirement
    });

    const netMeta = getSupportedNetwork(requirement.network);
    const bodyJson = (await verifyRes.json().catch(() => ({}))) as {
      isValid?: boolean;
      valid?: boolean;
      invalidReason?: string;
      payer?: string;
    };

    const isValid = verifyRes.ok && (bodyJson.isValid === true || bodyJson.valid === true);
    return c.json(
      {
        ok: isValid,
        realSettlement: false,
        verifiedByFacilitator: isValid,
        simulated: false,
        network: requirement.network,
        networkName: netMeta?.label ?? requirement.network,
        facilitatorUrl: facilitator.baseUrl,
        payer: bodyJson.payer ?? signaturePayload.payload?.authorization?.from ?? null,
        invalidReason: isValid ? null : (bodyJson.invalidReason ?? `facilitator_http_${verifyRes.status}`),
        verifiedAt: new Date().toISOString()
      },
      isValid ? 200 : 402
    );
  } catch (err) {
    return c.json(
      {
        ok: false,
        simulated: false,
        error: "facilitator_unreachable",
        message: err instanceof Error ? err.message : "Facilitator verification failed."
      },
      502
    );
  }
});

sandboxRoutes.post("/sign", controlPlaneCsrfMiddleware, requireAdmin, async (c) => {
  let body: { paymentRequiredHeader?: string; payerWallet?: string };
  try {
    body = (await c.req.json()) as { paymentRequiredHeader?: string; payerWallet?: string };
  } catch {
    return c.json({ error: "invalid_json" }, 400);
  }

  if (!body.paymentRequiredHeader) {
    return c.json({ error: "missing_paymentRequiredHeader" }, 400);
  }

  let challenge: X402PaymentRequired;
  try {
    challenge = decodeBase64Json<X402PaymentRequired>(body.paymentRequiredHeader);
  } catch {
    return c.json({ error: "invalid_paymentRequiredHeader" }, 400);
  }

  const req = challenge.accepts?.[0];
  if (!req) {
    return c.json({ error: "empty_accepts" }, 400);
  }

  const payer =
    body.payerWallet && /^0x[a-fA-F0-9]{40}$/.test(body.payerWallet)
      ? body.payerWallet
      : await deriveDemoPayerAddress(c.env.DEMO_PAYER_PRIVATE_KEY);

  const nowSec = Math.floor(Date.now() / 1000);
  const nonce = `0x${randomHex(32)}`;
  const canonical = `${req.network}|${payer}|${req.payTo}|${req.amount}|${nonce}`;
  const mac = await hmacSha256Hex(getSandboxSigningSecret(c.env), canonical);

  const signaturePayload: X402PaymentSignaturePayload = {
    x402Version: 2,
    scheme: "exact",
    network: req.network,
    payload: {
      mode: "port4-sandbox-demo",
      signature: `0x${mac}`,
      authorization: {
        from: payer,
        to: req.payTo,
        value: req.amount,
        validAfter: String(nowSec - 10),
        validBefore: String(nowSec + req.maxTimeoutSeconds),
        nonce
      }
    }
  };

  return c.json({
    simulated: true,
    paymentSignatureHeader: encodeBase64Json(signaturePayload),
    decoded: signaturePayload
  });
});
