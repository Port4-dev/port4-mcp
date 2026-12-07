import { Hono } from "hono";
import { cors } from "hono/cors";
import type { Context, MiddlewareHandler } from "hono";
import type { AppBindings, AppEnv } from "./types";
import { resolveTenant } from "./lib/kv-sync";
import { authRoutes } from "./routes/auth";
import { adminRoutes } from "./routes/admin";
import { mcpHeadersMiddleware } from "./middleware/mcp-headers";
import { x402GateMiddleware } from "./middleware/x402-gate";
import { handleMcpRequest } from "./routes/mcp";
import { apiRoutes } from "./routes/api";
import { enterpriseRoutes } from "./routes/enterprise";
import { sandboxRoutes } from "./routes/sandbox";
import {
  controlPlaneCsrfMiddleware,
  isTrustedBrowserOrigin,
  securityHeadersMiddleware
} from "./middleware/security";
import { edgeRateLimitMiddleware } from "./middleware/rate-limit";
import { consumeMeteringEvents } from "./lib/metering";
import { buildTenantOpenApiDocument } from "./lib/mpp-tempo";
import { handleInboundEmail } from "./lib/email";
import { buildHealthReport } from "./lib/health";
export { EdgeRateLimiter, PaymentReplayGuard } from "./durable-objects";

const app = new Hono<AppEnv>();

app.use("*", securityHeadersMiddleware);

app.use(
  "/api/*",
  cors({
    origin: (origin, c) => (isTrustedBrowserOrigin(origin, c.env.APP_URL) ? origin : "https://port4.dev"),
    allowHeaders: ["Content-Type", "Authorization"],
    allowMethods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    credentials: true
  })
);

const MCP_CORS_ALLOW_HEADERS = [
  "Content-Type",
  "Authorization",
  "Cf-Access-Jwt-Assertion",
  "CF-Access-Client-Id",
  "CF-Access-Client-Secret",
  "MCP-Protocol-Version",
  "Mcp-Method",
  "Mcp-Name",
  "Mcp-Session-Id",
  "PAYMENT-SIGNATURE",
  "Signature",
  "Signature-Input",
  "Content-Digest",
  "Signature-Agent",
  "Idempotency-Key",
  "X-Port4-Tenant",
  "X-Port4-Agent-Id",
  "X-Port4-Delegation-Id"
];

const MCP_CORS_EXPOSE_HEADERS = [
  "PAYMENT-REQUIRED",
  "PAYMENT-RESPONSE",
  "WWW-Authenticate",
  "Payment-Receipt",
  "X-Port4-Tenant",
  "X-Port4-Mcp-Mode",
  "X-Port4-Tap-Agent",
  "X-Port4-Settlement-Tx",
  "X-Port4-Idempotent-Replay",
  "Retry-After",
  "MCP-Protocol-Version"
];

app.use(
  "/mcp*",
  cors({
    origin: "*",
    allowHeaders: MCP_CORS_ALLOW_HEADERS,
    exposeHeaders: MCP_CORS_EXPOSE_HEADERS,
    allowMethods: ["GET", "POST", "OPTIONS"],
    credentials: false
  })
);

app.use(
  "/sandbox/*",
  cors({
    origin: "*",
    allowHeaders: MCP_CORS_ALLOW_HEADERS,
    exposeHeaders: MCP_CORS_EXPOSE_HEADERS,
    allowMethods: ["GET", "POST", "OPTIONS"],
    credentials: false
  })
);

function extractTenantSubdomain(c: Context<AppEnv>): string | null {
  let urlHostname = "";
  try {
    urlHostname = new URL(c.req.url).hostname.toLowerCase();
  } catch {
    // ignore
  }

  const hostCandidates = [urlHostname];

  for (const rawHost of hostCandidates) {
    if (!rawHost) continue;
    const host = rawHost.toLowerCase().split(",")[0].trim().split(":")[0];
    if (host.endsWith(".port4.dev")) {
      const sub = host.slice(0, -".port4.dev".length);
      if (sub && sub !== "www" && sub !== "staging") {
        return sub;
      }
    }
    if (host.endsWith(".localhost")) {
      const sub = host.slice(0, -".localhost".length);
      if (sub && sub !== "www") {
        return sub;
      }
    }
  }
  return null;
}

const resolveTenantMiddleware = (forcedSubdomain?: string): MiddlewareHandler<AppEnv> => {
  return async (c, next) => {
    const cfIp = c.req.header("CF-Connecting-IP");
    const isLocalDev =
      !cfIp || cfIp === "127.0.0.1" || cfIp === "::1" || cfIp === "::ffff:127.0.0.1";
    const rawExplicit = isLocalDev
      ? c.req.header("X-Port4-Tenant")?.trim().toLowerCase()
      : undefined;
    const explicitHeader = rawExplicit && rawExplicit.length > 0 ? rawExplicit : null;
    const subdomain =
      forcedSubdomain ?? explicitHeader ?? extractTenantSubdomain(c) ?? (isLocalDev ? "demo" : null);
    if (!subdomain) {
      return c.json(
        {
          error: "missing_tenant_subdomain",
          message:
            "Invoke via https://{tenant}.port4.dev/mcp or pass X-Port4-Tenant header in local dev."
        },
        400
      );
    }

    const tenant = await resolveTenant(c.env, subdomain);
    if (!tenant) {
      return c.json(
        {
          error: "tenant_not_found_or_suspended",
          message: `No active Port4 gateway found for '${subdomain}'.`
        },
        404
      );
    }

    c.set("tenantSubdomain", subdomain);
    c.set("tenant", tenant);
    await next();
  };
};

// Health checks (/health and /api/health) — honest capability reporting (operational/configured/implemented/degraded/unavailable)
const healthHandler = async (c: Context<AppEnv>) => {
  const report = await buildHealthReport(c.env);
  return c.json(report, report.ok ? 200 : 503);
};

app.get("/health", healthHandler);
app.get("/api/health", healthHandler);

function resolvePublicOrigin(c: Context<AppEnv>): string {
  try {
    const reqUrl = new URL(c.req.url);
    const hostname = reqUrl.hostname.toLowerCase();
    if (hostname === "port4.dev" || hostname.endsWith(".port4.dev")) {
      return `https://${hostname}`;
    }
    if (
      hostname === "localhost" ||
      hostname.endsWith(".localhost") ||
      hostname === "127.0.0.1" ||
      hostname === "[::1]"
    ) {
      return reqUrl.origin;
    }
  } catch {
    // Fallback to APP_URL below
  }
  return (c.env.APP_URL || "https://port4.dev").replace(/\/$/, "");
}

// Auto-generated OpenAPI 3.1.0 with Visa CLI `x-payment-info` (for `discover` on Tempo OUSD)
app.get("/openapi.json", resolveTenantMiddleware(), (c) => {
  const tenant = c.get("tenant")!;
  const publicOrigin = resolvePublicOrigin(c);
  c.header("Cache-Control", "public, max-age=300");
  return c.json(buildTenantOpenApiDocument(tenant, publicOrigin));
});

app.get("/mcp/:tenant/openapi.json", async (c) => {
  const slug = c.req.param("tenant").trim().toLowerCase();
  const tenant = await resolveTenant(c.env, slug);
  if (!tenant) {
    return c.json(
      {
        error: "tenant_not_found_or_suspended",
        message: `No active Port4 gateway found for '${slug}'.`
      },
      404
    );
  }
  const publicOrigin = resolvePublicOrigin(c);
  c.header("Cache-Control", "public, max-age=300");
  return c.json(buildTenantOpenApiDocument(tenant, publicOrigin));
});

// Data Plane: Stateless Paid MCP Endpoint (subdomain OR /mcp/:tenant path fallback)
app.post(
  "/mcp",
  resolveTenantMiddleware(),
  edgeRateLimitMiddleware,
  mcpHeadersMiddleware,
  x402GateMiddleware,
  handleMcpRequest
);

app.post(
  "/mcp/:tenant",
  async (c, next) => {
    const slug = c.req.param("tenant").trim().toLowerCase();
    const tenant = await resolveTenant(c.env, slug);
    if (!tenant) {
      return c.json(
        {
          error: "tenant_not_found_or_suspended",
          message: `No active Port4 gateway found for '${slug}'.`
        },
        404
      );
    }
    c.set("tenantSubdomain", slug);
    c.set("tenant", tenant);
    await next();
  },
  edgeRateLimitMiddleware,
  mcpHeadersMiddleware,
  x402GateMiddleware,
  handleMcpRequest
);

const mcpMethodNotAllowed = (c: Context<AppEnv>) => {
  c.header("Allow", "POST, OPTIONS");
  return c.json(
    {
      error: "method_not_allowed",
      message: "Stateless MCP 2026-07-28 uses HTTP POST with JSON-RPC 2.0."
    },
    405
  );
};

/**
 * Adapts direct OpenAPI tool invocations (`POST /mcp/tools/:toolName` or `POST /mcp/:tenant/tools/:toolName`)
 * into Stateless MCP 2026-07-28 JSON-RPC 2.0 when callers send raw argument JSON instead of an MCP envelope.
 * Leaves signed Visa TAP or JSON-RPC 2.0 requests untouched so Content-Digest verifies byte-for-byte.
 */
const openApiToolPathAdapter: MiddlewareHandler<AppEnv> = async (c, next) => {
  const toolName = c.req.param("toolName");
  const hasTap = Boolean(c.req.header("Signature-Input") || c.req.header("Signature"));
  if (!toolName || hasTap) {
    await next();
    return;
  }
  const cloned = c.req.raw.clone();
  const rawText = await cloned.text().catch(() => "");
  let parsed: unknown = {};
  if (rawText.trim().length > 0) {
    try {
      parsed = JSON.parse(rawText);
    } catch {
      await next();
      return;
    }
  }
  if (
    parsed &&
    typeof parsed === "object" &&
    !Array.isArray(parsed) &&
    (parsed as Record<string, unknown>).jsonrpc === "2.0"
  ) {
    await next();
    return;
  }

  const envelope = JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: {
      name: decodeURIComponent(toolName),
      arguments:
        parsed && typeof parsed === "object" && !Array.isArray(parsed)
          ? (parsed as Record<string, unknown>)
          : {}
    }
  });
  const headers = new Headers(c.req.raw.headers);
  headers.set("Content-Type", "application/json");
  headers.delete("Content-Length");
  const rewrittenReq = new Request(c.req.raw.url, {
    method: "POST",
    headers,
    body: envelope
  });
  Object.defineProperty(c.req, "raw", { value: rewrittenReq, configurable: true });
  await next();
};

app.post(
  "/mcp/tools/:toolName",
  resolveTenantMiddleware(),
  edgeRateLimitMiddleware,
  openApiToolPathAdapter,
  mcpHeadersMiddleware,
  x402GateMiddleware,
  handleMcpRequest
);

app.post(
  "/mcp/:tenant/tools/:toolName",
  async (c, next) => {
    const slug = c.req.param("tenant").trim().toLowerCase();
    const tenant = await resolveTenant(c.env, slug);
    if (!tenant) {
      return c.json(
        {
          error: "tenant_not_found_or_suspended",
          message: `No active Port4 gateway found for '${slug}'.`
        },
        404
      );
    }
    c.set("tenantSubdomain", slug);
    c.set("tenant", tenant);
    await next();
  },
  edgeRateLimitMiddleware,
  openApiToolPathAdapter,
  mcpHeadersMiddleware,
  x402GateMiddleware,
  handleMcpRequest
);

app.get("/mcp", mcpMethodNotAllowed);
app.get("/mcp/:tenant", mcpMethodNotAllowed);
app.get("/mcp/tools/:toolName", mcpMethodNotAllowed);
app.get("/mcp/:tenant/tools/:toolName", mcpMethodNotAllowed);
app.get("/sandbox/mcp", mcpMethodNotAllowed);

// Sandbox Data Plane alias
app.post(
  "/sandbox/mcp",
  resolveTenantMiddleware("demo"),
  edgeRateLimitMiddleware,
  mcpHeadersMiddleware,
  x402GateMiddleware,
  handleMcpRequest
);

app.route("/sandbox", sandboxRoutes);
app.route("/api/sandbox", sandboxRoutes);

// Control Plane: Auth, Super-Admin, & Developer API
app.use("/api/*", controlPlaneCsrfMiddleware);
app.route("/auth", authRoutes);
app.route("/api/auth", authRoutes);
app.route("/api/admin", adminRoutes);
app.route("/api", enterpriseRoutes);
app.route("/api", apiRoutes);

app.all("/api/*", (c) =>
  c.json(
    {
      error: "not_found",
      message: "Lost on Port5 — this API endpoint doesn't exist."
    },
    404
  )
);

// Root Domain Fallback: Workers Static Assets SPA
app.all("*", async (c) => {
  const subdomain = extractTenantSubdomain(c);
  if (subdomain) {
    return c.json(
      {
        service: "port4-gateway",
        tenant: subdomain,
        mcp_endpoint: `https://${subdomain}.port4.dev/mcp`,
        protocol: "MCP 2026-07-28 + x402 v2"
      },
      200
    );
  }
  return c.env.ASSETS.fetch(c.req.raw);
});

app.onError((err, c) => {
  const errorName = err instanceof Error ? err.name : "Error";
  const message = err instanceof Error ? err.message : "Unknown error";
  console.error(
    JSON.stringify({
      level: "error",
      event: "unhandled_worker_error",
      error: errorName,
      errorName,
      method: c.req.method,
      path: c.req.path,
      tenant: c.get("tenantSubdomain") ?? null,
      message
    })
  );
  return c.json({ error: "internal_server_error" }, 500);
});

export default {
  fetch(request: Request, env: AppBindings, ctx: ExecutionContext): Response | Promise<Response> {
    return app.fetch(request, env, ctx);
  },
  queue(batch: MessageBatch<unknown>, env: AppBindings): Promise<void> {
    return consumeMeteringEvents(batch, env);
  },
  email(message: ForwardableEmailMessage, env: AppBindings): Promise<void> {
    return handleInboundEmail(message, env);
  },
  async scheduled(_controller: ScheduledController, env: AppBindings): Promise<void> {
    await env.DB.prepare(
      `DELETE FROM revoked_sessions
       WHERE (expires_at IS NOT NULL AND expires_at <= datetime('now'))
          OR (expires_at IS NULL AND revoked_at <= datetime('now', '-8 days'))`
    ).run();
  }
} satisfies ExportedHandler<AppBindings>;
