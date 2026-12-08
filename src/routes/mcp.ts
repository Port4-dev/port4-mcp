import type { Context } from "hono";
import type {
  AppEnv,
  MeteringEvent,
  TenantRoutingRecord,
  ToolRecord,
  X402SettlementReceipt
} from "../types";
import { executeInternalSandboxTool } from "./sandbox";
import {
  decryptSecretWithKeyRing,
  hmacSha256Hex,
  isValidCustomAuthHeaderName,
  resolveEncryptionKeyRing,
  sha256Hex
} from "../lib/crypto";
import {
  type AgentIdentityRecord,
  debitD1DelegationChain,
  isToolAllowed,
  parseAllowedTools,
  refundD1DelegationChain,
  verifyD1DelegationForCall
} from "../lib/agent-identity";
import { verifyMlDsa, verifyEd25519, isMlDsaAlgorithm, type MlDsaAlgorithm } from "../lib/post-quantum";
import { evaluateZeroTrustPolicy, type PolicyRuleRecord } from "../lib/policy-engine";
import { evaluateAgentRisk } from "../lib/risk-engine";
import { emitSecurityEvent } from "../lib/security-events";
import { writeGatewayAnalytics } from "../lib/metering";
import { resolveUsdcAsset } from "../middleware/x402-gate";
import {
  buildCodeModeMcpTools,
  executeCodeModePlan,
  searchTenantTools
} from "../lib/codemode";
import { validateToolArguments } from "../lib/schema-validator";
import { dispatchTenantWebhook } from "../lib/webhooks";
import { fetchNoRedirects } from "../lib/safe-fetch";

export class UpstreamHttpError extends Error {
  readonly status: number;

  constructor(status: number, message?: string) {
    super(message ?? `Upstream service returned HTTP ${status}.`);
    this.name = "UpstreamHttpError";
    this.status = status;
  }
}

export function interpolateUpstreamPath(
  pathTemplate: string,
  args: Record<string, unknown>
): { resolvedPath: string; remainingArgs: Record<string, unknown> } {
  const usedKeys = new Set<string>();
  const resolvedPath = pathTemplate
    .replace(/\{([a-zA-Z0-9_]+)\}/g, (match, key: string) => {
      if (args[key] !== undefined && args[key] !== null) {
        usedKeys.add(key);
        return encodeURIComponent(String(args[key]));
      }
      return match;
    })
    .replace(/:([a-zA-Z0-9_]+)/g, (match, key: string) => {
      if (args[key] !== undefined && args[key] !== null) {
        usedKeys.add(key);
        return encodeURIComponent(String(args[key]));
      }
      return match;
    });

  const remainingArgs: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(args)) {
    if (!usedKeys.has(k)) {
      remainingArgs[k] = v;
    }
  }
  return { resolvedPath, remainingArgs };
}

const MAX_UPSTREAM_BYTES = 256 * 1024; // 256 KB safety cap to protect 128 MB isolate memory

async function readBoundedText(response: Response, maxBytes = MAX_UPSTREAM_BYTES): Promise<string> {
  if (!response.body) {
    return "";
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let total = 0;
  let result = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        const allowed = value.byteLength - (total - maxBytes);
        if (allowed > 0) {
          result += decoder.decode(value.subarray(0, allowed), { stream: false });
        }
        await reader.cancel();
        break;
      }
      result += decoder.decode(value, { stream: true });
    }
    result += decoder.decode();
  } finally {
    reader.releaseLock();
  }
  return result;
}

function safeParseSchema(raw: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === "object") {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Fallback to open object schema
  }
  return { type: "object", properties: {} };
}

/**
 * Multi-Protocol Upstream Execution Adapter:
 * - `internal`: Port4 internal edge oracle / demo tools
 * - `mcp`: Remote MCP 2026-07-28 JSON-RPC 2.0 `tools/call` adapter
 * - `rest` / `openapi`: HTTP REST path/query/body interpolation adapter
 * Injects configurable upstream authentication headers + Port4 HMAC-SHA256 signature.
 */
async function dispatchUpstreamTool(params: {
  env: AppEnv["Bindings"];
  tenant: TenantRoutingRecord;
  tool: ToolRecord;
  args: Record<string, unknown>;
  receipt: X402SettlementReceipt;
  colo: string;
  requestId: string;
  idempotencyKey: string;
  tapVerified?: {
    keyId: string;
    jkt: string;
    agentId: string | null;
    agentName: string;
  };
}): Promise<unknown> {
  const { env, tenant, tool, args, receipt, colo, requestId, idempotencyKey, tapVerified } =
    params;

  if (tenant.upstream_base_url === "internal://sandbox" || tool.source_type === "internal") {
    return await executeInternalSandboxTool(tool.name, args, colo);
  }

  if (tenant.require_upstream_verified === 1 && tenant.upstream_verified !== 1) {
    throw new UpstreamHttpError(403, "Upstream domain ownership is not verified for this tenant.");
  }

  const isRemoteMcp = tool.source_type === "mcp";
  const remoteToolName = tool.remote_tool_name || tool.name;

  const { resolvedPath, remainingArgs } = isRemoteMcp
    ? { resolvedPath: tool.upstream_path, remainingArgs: args }
    : interpolateUpstreamPath(tool.upstream_path, args);

  const targetUrl = new URL(resolvedPath, `${tenant.upstream_base_url}/`);

  const upstreamHeaders: Record<string, string> = {
    "Content-Type": "application/json",
    "X-Port4-Tenant": tenant.subdomain,
    "X-Port4-Tool": tool.name,
    "X-Port4-Payer": receipt.payer,
    "X-Port4-Tx": receipt.transaction,
    "X-Port4-Request-Id": requestId,
    "Idempotency-Key": idempotencyKey
  };

  if (tapVerified) {
    upstreamHeaders["X-Port4-Tap-Verified"] = "true";
    upstreamHeaders["X-Port4-Tap-Key-Id"] = tapVerified.keyId;
    if (tapVerified.agentId) {
      upstreamHeaders["X-Port4-Tap-Agent-Id"] = tapVerified.agentId;
    }
  }

  // Decrypt and inject upstream credentials if configured by the tenant owner (KMS v3 key ring + optional plaintext rejection)
  if (tenant.upstream_auth_secret && tenant.upstream_auth_type !== "none") {
    const keyRing = resolveEncryptionKeyRing(env);
    const decryptedSecret = await decryptSecretWithKeyRing(tenant.upstream_auth_secret, keyRing, {
      rejectPlaintext: env.REJECT_PLAINTEXT_SECRETS === "true"
    });
    if (tenant.upstream_auth_type === "bearer") {
      upstreamHeaders["Authorization"] = `Bearer ${decryptedSecret}`;
    } else if (
      tenant.upstream_auth_type === "api_key_header" &&
      tenant.upstream_auth_header &&
      isValidCustomAuthHeaderName(tenant.upstream_auth_header)
    ) {
      upstreamHeaders[tenant.upstream_auth_header.trim()] = decryptedSecret;
    }
  }

  let serializedBody = "";
  let httpMethod: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" = tool.http_method;

  if (isRemoteMcp) {
    httpMethod = "POST";
    upstreamHeaders["MCP-Protocol-Version"] = "2026-07-28";
    upstreamHeaders["Mcp-Method"] = "tools/call";
    upstreamHeaders["Mcp-Name"] = remoteToolName;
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
      if (v !== undefined && v !== null) {
        targetUrl.searchParams.set(k, String(v));
      }
    }
  } else {
    serializedBody = JSON.stringify(remainingArgs);
  }

  // Cryptographically sign outgoing upstream request so tenant origins can verify Port4 authenticity
  if (tenant.upstream_signing_secret) {
    const timestamp = String(Math.floor(Date.now() / 1000));
    const bodyHash = await sha256Hex(serializedBody);
    const signatureInput = `${timestamp}.${tenant.subdomain}.${tool.name}.${receipt.transaction}.${bodyHash}`;
    const sig = await hmacSha256Hex(tenant.upstream_signing_secret, signatureInput);
    upstreamHeaders["X-Port4-Timestamp"] = timestamp;
    upstreamHeaders["X-Port4-Signature"] = `v1=${sig}`;
  }

  const fetchInit: RequestInit = {
    method: httpMethod,
    headers: upstreamHeaders,
    ...(httpMethod === "GET" || httpMethod === "DELETE" ? {} : { body: serializedBody })
  };

  const upstreamRes = await fetchNoRedirects(targetUrl.toString(), {
    ...fetchInit,
    signal: AbortSignal.timeout(15_000)
  });
  const contentType = upstreamRes.headers.get("content-type") ?? "";
  const rawText = await readBoundedText(upstreamRes);
  if (!upstreamRes.ok) {
    console.error(
      JSON.stringify({
        event: "upstream_non_success",
        tenant: tenant.subdomain,
        tool: tool.name,
        status: upstreamRes.status
      })
    );
    throw new UpstreamHttpError(upstreamRes.status);
  }
  if (contentType.includes("application/json")) {
    try {
      const parsed = JSON.parse(rawText) as Record<string, unknown>;
      // Unwrap remote MCP JSON-RPC result if source_type === 'mcp'
      if (isRemoteMcp && parsed && parsed.jsonrpc === "2.0" && parsed.result !== undefined) {
        return parsed.result;
      }
      return parsed;
    } catch {
      return { status: upstreamRes.status, body: rawText.slice(0, 4096) };
    }
  }
  return {
    status: upstreamRes.status,
    body: rawText.slice(0, 4096)
  };
}

interface BoundaryCheckOutcome {
  ok: true;
  riskScore: number;
  isPostQuantumAuth: boolean;
}

interface BoundaryCheckFailure {
  ok: false;
  httpStatus: 403 | 404 | 503;
  rpcCode: number;
  message: string;
}

async function verifyStandaloneAgentIdentity(params: {
  db: D1Database;
  tenantId: string;
  agentId: string;
  toolName: string;
  amountAtomic: string;
  signatureHeader?: string;
  timestampHeader?: string;
  nonceHeader?: string;
  requestUrl: string;
}): Promise<
  | { ok: true; agent: AgentIdentityRecord; verifiedPqSig: boolean }
  | { ok: false; status: 403; reason: string }
> {
  const agent = await params.db
    .prepare("SELECT * FROM agent_identities WHERE id = ? AND tenant_id = ? LIMIT 1")
    .bind(params.agentId, params.tenantId)
    .first<AgentIdentityRecord>();

  if (!agent) {
    return { ok: false, status: 403, reason: "agent_not_found" };
  }
  if (agent.status !== "active") {
    return { ok: false, status: 403, reason: `agent_status_${agent.status}` };
  }
  const expiresAt = (agent as AgentIdentityRecord & { expires_at?: string | null }).expires_at;
  if (expiresAt) {
    const expMs = Date.parse(expiresAt);
    if (!Number.isFinite(expMs) || expMs <= Date.now()) {
      return { ok: false, status: 403, reason: "agent_expired" };
    }
  }
  const allowedTools = parseAllowedTools(agent.allowed_tools_json);
  if (!isToolAllowed(allowedTools, params.toolName)) {
    return { ok: false, status: 403, reason: "agent_tool_not_permitted" };
  }
  const amt = BigInt(/^\d+$/.test(params.amountAtomic) ? params.amountAtomic : "0");
  if (amt > BigInt(agent.max_per_call_atomic || "0")) {
    return { ok: false, status: 403, reason: "agent_per_call_limit_exceeded" };
  }

  let verifiedPqSig = false;
  if (params.signatureHeader) {
    const ts = Number(params.timestampHeader ?? "NaN");
    const nowSec = Math.floor(Date.now() / 1000);
    if (!Number.isSafeInteger(ts) || Math.abs(nowSec - ts) > 300 || !params.nonceHeader) {
      return { ok: false, status: 403, reason: "agent_signature_timestamp_or_nonce_invalid" };
    }
    const canonical = `port4:agent-req:v1:${params.tenantId}:${agent.id}:${params.toolName}:${ts}:${params.nonceHeader}`;
    try {
      const pubJwk = JSON.parse(agent.pq_public_key_jwk || agent.public_key_jwk) as JsonWebKey;
      if (isMlDsaAlgorithm(agent.key_algorithm)) {
        const valid = await verifyMlDsa(
          agent.key_algorithm as MlDsaAlgorithm,
          pubJwk,
          canonical,
          params.signatureHeader
        );
        if (!valid) return { ok: false, status: 403, reason: "agent_signature_invalid" };
        verifiedPqSig = true;
      } else if (agent.key_algorithm === "hybrid-ed25519-ml-dsa-65" && agent.pq_public_key_jwk) {
        const pqJwk = JSON.parse(agent.pq_public_key_jwk) as JsonWebKey;
        const valid = await verifyMlDsa("ML-DSA-65", pqJwk, canonical, params.signatureHeader);
        if (!valid) return { ok: false, status: 403, reason: "agent_pq_signature_invalid" };
        verifiedPqSig = true;
      } else if (agent.key_algorithm === "Ed25519") {
        const valid = await verifyEd25519(pubJwk, canonical, params.signatureHeader);
        if (!valid) return { ok: false, status: 403, reason: "agent_signature_invalid" };
      } else {
        return { ok: false, status: 403, reason: "unsupported_agent_algorithm" };
      }
    } catch {
      return { ok: false, status: 403, reason: "agent_signature_verification_error" };
    }
  }

  return { ok: true, agent, verifiedPqSig };
}

/**
 * Enforces emergency kill switches, Risk Engine, and Fail-Closed Zero-Trust Policy Engine
 * at the final execution boundary (for free tools, paid tools, and Code Mode sub-tools).
 * NEVER fails open if D1 or policy configuration is unavailable or corrupted.
 */
async function enforceExecutionPolicyBoundary(params: {
  c: Context<AppEnv>;
  tenant: TenantRoutingRecord;
  toolName: string;
  amountAtomic: string;
  network: string;
  asset: string;
  isSimulatedPayment: boolean;
  agentIdHeader: string | null;
  verifiedAgent: AgentIdentityRecord | null;
  verifiedAgentPq: boolean;
  delegationDepth: number;
  payerActor: string;
  consumeApproval?: boolean;
}): Promise<BoundaryCheckOutcome | BoundaryCheckFailure> {
  const { c, tenant, toolName, amountAtomic, network, asset, isSimulatedPayment, agentIdHeader } = params;

  if (c.env.EMERGENCY_SUSPEND_ALL === "true") {
    emitSecurityEvent({
      event: "policy.denied",
      severity: "critical",
      tenantId: tenant.id,
      tenantSubdomain: tenant.subdomain,
      actor: agentIdHeader ?? params.payerActor,
      reason: "global_execution_suspended",
      metadata: { tool: toolName }
    });
    return {
      ok: false,
      httpStatus: 503,
      rpcCode: -32005,
      message: "Gateway execution temporarily suspended by emergency kill switch."
    };
  }

  let tenantPolicyRow: {
    default_policy_effect?: string | null;
    execution_suspended?: number | null;
    suspended_reason?: string | null;
  } | null;
  let activeRules: PolicyRuleRecord[] = [];
  let approvalVerified = false;
  let validApprovalId: string | null = null;

  try {
    tenantPolicyRow = await c.env.DB.prepare(
      `SELECT default_policy_effect, execution_suspended, suspended_reason
       FROM tenants
       WHERE id = ? AND is_active = 1 AND status = 'active' AND deleted_at IS NULL
       LIMIT 1`
    )
      .bind(tenant.id)
      .first<{
        default_policy_effect?: string | null;
        execution_suspended?: number | null;
        suspended_reason?: string | null;
      }>();

    if (!tenantPolicyRow) {
      return {
        ok: false,
        httpStatus: 404,
        rpcCode: -32003,
        message: "Tenant is inactive or deleted."
      };
    }

    if (Number(tenantPolicyRow.execution_suspended ?? 0) === 1) {
      emitSecurityEvent({
        event: "policy.denied",
        severity: "critical",
        tenantId: tenant.id,
        tenantSubdomain: tenant.subdomain,
        actor: agentIdHeader ?? params.payerActor,
        reason: "tenant_execution_suspended",
        metadata: { tool: toolName }
      });
      return {
        ok: false,
        httpStatus: 403,
        rpcCode: -32003,
        message: `Execution suspended for tenant '${tenant.subdomain}': ${tenantPolicyRow.suspended_reason || "emergency lock active"}.`
      };
    }

    const rulesRes = await c.env.DB.prepare(
      "SELECT id, tenant_id, name, effect, priority, conditions_json, is_active FROM policy_rules WHERE tenant_id = ? AND is_active = 1 ORDER BY priority ASC"
    )
      .bind(tenant.id)
      .all<PolicyRuleRecord>();
    activeRules = rulesRes.results ?? [];

    const approvalId = c.req.header("X-Port4-Approval-Id")?.trim();
    if (approvalId) {
      const appRow = await c.env.DB.prepare(
        `SELECT id, tool_name, amount_atomic, network, agent_id, status, expires_at, consumed_at
         FROM approval_requests
         WHERE id = ? AND tenant_id = ? LIMIT 1`
      )
        .bind(approvalId, tenant.id)
        .first<{
          id: string;
          tool_name: string;
          amount_atomic: string;
          network: string;
          agent_id: string | null;
          status: string;
          expires_at: string;
          consumed_at: string | null;
        }>();
      if (
        appRow &&
        appRow.status === "approved" &&
        !appRow.consumed_at &&
        Date.parse(appRow.expires_at) > Date.now() &&
        (appRow.tool_name === "*" || appRow.tool_name === toolName) &&
        appRow.network === network &&
        BigInt(appRow.amount_atomic || "0") >= BigInt(amountAtomic || "0") &&
        (!appRow.agent_id || appRow.agent_id === agentIdHeader)
      ) {
        approvalVerified = true;
        validApprovalId = appRow.id;
      }
    }
  } catch (err) {
    emitSecurityEvent({
      event: "policy.denied",
      severity: "critical",
      tenantId: tenant.id,
      tenantSubdomain: tenant.subdomain,
      actor: agentIdHeader ?? params.payerActor,
      reason: "policy_store_unavailable",
      metadata: {
        tool: toolName,
        error: err instanceof Error ? err.message : "db_error"
      }
    });
    return {
      ok: false,
      httpStatus: 503,
      rpcCode: -32005,
      message: "Zero-trust policy store unavailable (fail-closed)."
    };
  }

  const pqContext = c.get("pqAuthContext");
  const tapVerified = c.get("tapVerified");
  const isPostQuantumAuth = Boolean(
    pqContext?.verified || tapVerified?.isPostQuantum || params.verifiedAgentPq
  );

  const agentExtra = params.verifiedAgent as
    | (AgentIdentityRecord & { daily_spent_atomic?: string })
    | null;

  const riskEval = evaluateAgentRisk({
    amountAtomic,
    agentMaxPerCallAtomic: agentExtra?.max_per_call_atomic,
    agentDailySpentAtomic: agentExtra?.daily_spent_atomic,
    agentMaxDailySpendAtomic: agentExtra?.max_daily_spend_atomic,
    delegationDepth: params.delegationDepth,
    isSimulatedPayment,
    upstreamVerified: tenant.upstream_verified === 1,
    tapVerified: Boolean(tapVerified),
    postQuantumAuthenticated: isPostQuantumAuth,
    requirePostQuantum: c.env.POST_QUANTUM_ONLY === "true"
  });

  if (riskEval.decision === "block") {
    emitSecurityEvent({
      event: "risk.blocked",
      severity: "critical",
      tenantId: tenant.id,
      tenantSubdomain: tenant.subdomain,
      actor: agentIdHeader ?? params.payerActor,
      reason: `risk_score_${riskEval.score}`,
      metadata: { tool: toolName, factors: riskEval.factors.map((f) => f.code) }
    });
    return {
      ok: false,
      httpStatus: 403,
      rpcCode: -32004,
      message: `Request blocked by Port4 Risk Engine (score=${riskEval.score}).`
    };
  }

  const defaultDeny =
    tenantPolicyRow.default_policy_effect === "deny" || c.env.POLICY_DEFAULT_DENY === "true";

  const countryCode = (c.req.raw.cf as { country?: string } | undefined)?.country ?? null;
  const authMethod = pqContext?.method ?? (tapVerified ? "tap" : "x402");

  const policyDecision = evaluateZeroTrustPolicy(
    activeRules,
    {
      tenantId: tenant.id,
      toolName,
      amountAtomic,
      network,
      asset,
      agentId: agentIdHeader,
      principal: params.verifiedAgent?.user_id ?? null,
      authMethod,
      delegationDepth: params.delegationDepth,
      riskScore: riskEval.score,
      isPostQuantumAuth,
      tapVerified: Boolean(tapVerified),
      isSimulatedPayment,
      countryCode,
      approvalVerified
    },
    { defaultEffect: defaultDeny ? "deny" : "allow" }
  );

  if (!policyDecision.allowed) {
    emitSecurityEvent({
      event: "policy.denied",
      severity: "high",
      tenantId: tenant.id,
      tenantSubdomain: tenant.subdomain,
      actor: agentIdHeader ?? params.payerActor,
      reason: policyDecision.reason,
      metadata: {
        tool: toolName,
        ruleId: policyDecision.matchedRuleId,
        decisionType: policyDecision.decisionType
      }
    });
    return {
      ok: false,
      httpStatus: 403,
      rpcCode: -32003,
      message: `Zero-trust policy denied: ${policyDecision.reason}`
    };
  }

  if (validApprovalId && params.consumeApproval !== false) {
    const consumeRes = await c.env.DB.prepare(
      `UPDATE approval_requests SET consumed_at = ?
       WHERE id = ? AND status = 'approved' AND consumed_at IS NULL`
    )
      .bind(new Date().toISOString(), validApprovalId)
      .run()
      .catch(() => null);
    if (!consumeRes || (consumeRes.meta?.changes ?? 0) === 0) {
      return {
        ok: false,
        httpStatus: 403,
        rpcCode: -32003,
        message: "Approval token already consumed or unavailable (fail-closed)."
      };
    }
  }

  return { ok: true, riskScore: riskEval.score, isPostQuantumAuth };
}

export async function handleMcpRequest(c: Context<AppEnv>): Promise<Response> {
  const mcp = c.get("mcp");
  const tenant = c.get("tenant");

  if (!mcp || !tenant) {
    return c.json({ error: "gateway_context_missing" }, 500);
  }

  // 0. Stateless liveness check (`ping`)
  if (mcp.method === "ping") {
    c.header("Cache-Control", "no-store");
    c.header("X-Port4-Tenant", tenant.subdomain);
    c.header("MCP-Protocol-Version", mcp.protocolVersion);
    return c.json({
      jsonrpc: "2.0",
      id: mcp.rpcId,
      result: {}
    });
  }

  // 1. Edge-cached stateless tool discovery (Direct MCP or Code Mode)
  if (mcp.method === "tools/list") {
    const resolvedAsset = resolveUsdcAsset(tenant.network, c.env.X402_USDC_ASSET);
    const allTools =
      tenant.mcp_mode !== "direct"
        ? buildCodeModeMcpTools(tenant, resolvedAsset)
        : tenant.tools.map((tool) => ({
            name: tool.name,
            description: tool.description,
            inputSchema: safeParseSchema(tool.input_schema_json),
            _meta:
              tool.price_atomic === "0"
                ? { free: true }
                : {
                    x402: {
                      scheme: "exact",
                      network: tenant.network,
                      asset: resolvedAsset,
                      priceUsd: `$${tool.price_usd}`,
                      amountAtomic: tool.price_atomic,
                      payTo: tenant.payout_wallet
                    }
                  }
          }));

    const PAGE_SIZE = 50;
    const rawCursor = mcp.cursor ? Number.parseInt(mcp.cursor, 10) : 0;
    const offset = Number.isInteger(rawCursor) && rawCursor > 0 ? rawCursor : 0;
    const pagedTools =
      allTools.length > PAGE_SIZE || offset > 0
        ? allTools.slice(offset, offset + PAGE_SIZE)
        : allTools;
    const nextCursor =
      offset + pagedTools.length < allTools.length ? String(offset + pagedTools.length) : undefined;

    c.header("Cache-Control", "public, max-age=300");
    c.header("X-Port4-Tenant", tenant.subdomain);
    c.header("X-Port4-Mcp-Mode", tenant.mcp_mode);
    c.header("MCP-Protocol-Version", mcp.protocolVersion);

    return c.json({
      jsonrpc: "2.0",
      id: mcp.rpcId,
      result: {
        tools: pagedTools,
        ...(nextCursor ? { nextCursor } : {})
      }
    });
  }

  // 2. Tool invocation (free `search`, free `$0` direct tools, or x402-settled `code`/`execute`/direct)
  if (mcp.method === "tools/call") {
    // 2a. Free progressive discovery (`search`) in OpenAPI Code Mode
    if (tenant.mcp_mode === "openapi_codemode" && mcp.toolName === "search") {
      const searchBoundary = await enforceExecutionPolicyBoundary({
        c,
        tenant,
        toolName: "search",
        amountAtomic: "0",
        network: tenant.network,
        asset: resolveUsdcAsset(tenant.network, c.env.X402_USDC_ASSET),
        isSimulatedPayment: false,
        agentIdHeader: c.req.header("X-Port4-Agent-Id")?.trim() || null,
        verifiedAgent: null,
        verifiedAgentPq: false,
        delegationDepth: 0,
        payerActor: "discovery",
        consumeApproval: false
      });
      if (!searchBoundary.ok) {
        return c.json(
          {
            jsonrpc: "2.0",
            id: mcp.rpcId,
            error: { code: searchBoundary.rpcCode, message: searchBoundary.message }
          },
          searchBoundary.httpStatus
        );
      }
      const query = typeof mcp.arguments.query === "string" ? mcp.arguments.query : "";
      const limit = typeof mcp.arguments.limit === "number" ? mcp.arguments.limit : 12;
      const searchResult = searchTenantTools(tenant, query, limit);
      c.header("Cache-Control", "public, max-age=60");
      c.header("X-Port4-Tenant", tenant.subdomain);
      c.header("X-Port4-Mcp-Mode", tenant.mcp_mode);
      c.header("MCP-Protocol-Version", mcp.protocolVersion);
      return c.json({
        jsonrpc: "2.0",
        id: mcp.rpcId,
        result: {
          content: [{ type: "text", text: JSON.stringify(searchResult, null, 2) }],
          isError: false
        }
      });
    }

    const tool = c.get("selectedTool");
    const receipt = c.get("x402Receipt");
    const startedAt = c.get("requestStartedAt") ?? Date.now();
    const isFreeDirectTool = Boolean(tool && tool.price_atomic === "0" && tenant.mcp_mode === "direct");

    if (!tool || (!receipt && !isFreeDirectTool)) {
      return c.json(
        {
          jsonrpc: "2.0",
          id: mcp.rpcId,
          error: { code: -32603, message: "Missing settled tool context." }
        },
        500
      );
    }

    const effectiveReceipt: X402SettlementReceipt = receipt ?? {
      success: true,
      transaction: "free",
      network: tenant.network,
      payer: "free",
      errorReason: null,
      mode: "sandbox",
      isPlatformFee: false,
      payTo: tenant.payout_wallet
    };

    const paymentFingerprint = c.get("paymentFingerprint");
    const leaseToken = c.get("paymentLeaseToken") ?? "";
    const tapVerified = c.get("tapVerified");

    // Validate tool arguments against JSON Schema BEFORE upstream execution (defense-in-depth)
    const argCheck = validateToolArguments(tool.input_schema_json, mcp.arguments);
    if (!argCheck.ok) {
      return c.json(
        {
          jsonrpc: "2.0",
          id: mcp.rpcId,
          error: { code: -32602, message: `Invalid tool arguments: ${argCheck.error}` }
        },
        400
      );
    }

    // Enforce standalone X-Port4-Agent-Id identity (if provided) and hierarchical Agent Delegation chain
    const delegationIdHeader = c.req.header("X-Port4-Delegation-Id")?.trim();
    const agentIdHeader = c.req.header("X-Port4-Agent-Id")?.trim() || null;
    let activeDelegationChainIds: string[] = [];
    let delegationDepth = 0;
    let verifiedAgent: AgentIdentityRecord | null = null;
    let verifiedAgentPq = false;

    if (agentIdHeader) {
      try {
        const agentCheck = await verifyStandaloneAgentIdentity({
          db: c.env.DB,
          tenantId: tenant.id,
          agentId: agentIdHeader,
          toolName: tool.name,
          amountAtomic: tool.price_atomic,
          signatureHeader: c.req.header("X-Port4-Agent-Signature")?.trim(),
          timestampHeader: c.req.header("X-Port4-Agent-Timestamp")?.trim(),
          nonceHeader: c.req.header("X-Port4-Agent-Nonce")?.trim(),
          requestUrl: c.req.url
        });
        if (!agentCheck.ok) {
          emitSecurityEvent({
            event: "policy.denied",
            severity: "high",
            tenantId: tenant.id,
            tenantSubdomain: tenant.subdomain,
            actor: agentIdHeader,
            reason: agentCheck.reason,
            metadata: { tool: tool.name }
          });
          return c.json(
            {
              jsonrpc: "2.0",
              id: mcp.rpcId,
              error: { code: -32003, message: `Agent identity denied: ${agentCheck.reason}` }
            },
            agentCheck.status
          );
        }
        verifiedAgent = agentCheck.agent;
        verifiedAgentPq = agentCheck.verifiedPqSig;
        if (verifiedAgentPq) {
          c.set("pqAuthContext", {
            verified: true,
            method: "pq_agent_key",
            alg: verifiedAgent.key_algorithm,
            keyThumbprint: verifiedAgent.key_thumbprint
          });
        }
      } catch {
        return c.json(
          {
            jsonrpc: "2.0",
            id: mcp.rpcId,
            error: { code: -32005, message: "Agent identity store unavailable (fail-closed)." }
          },
          503
        );
      }
    }

    if (delegationIdHeader) {
      let delCheck: Awaited<ReturnType<typeof verifyD1DelegationForCall>>;
      try {
        delCheck = await verifyD1DelegationForCall({
          db: c.env.DB,
          tenantId: tenant.id,
          delegationId: delegationIdHeader,
          expectedDelegateAgentId: agentIdHeader,
          toolName: tool.name,
          amountAtomic: tool.price_atomic,
          signingSecret: c.env.JWT_SECRET,
          postQuantumOnly: c.env.POST_QUANTUM_ONLY === "true",
          network: effectiveReceipt.network,
          asset: resolveUsdcAsset(effectiveReceipt.network, c.env.X402_USDC_ASSET)
        });
      } catch {
        return c.json(
          {
            jsonrpc: "2.0",
            id: mcp.rpcId,
            error: { code: -32005, message: "Delegation verification store unavailable (fail-closed)." }
          },
          503
        );
      }
      if (!delCheck.ok) {
        emitSecurityEvent({
          event: "delegation.denied",
          severity: "high",
          tenantId: tenant.id,
          tenantSubdomain: tenant.subdomain,
          actor: agentIdHeader ?? effectiveReceipt.payer,
          reason: delCheck.reason ?? "delegation_invalid",
          metadata: { tool: tool.name, delegationId: delegationIdHeader }
        });
        return c.json(
          {
            jsonrpc: "2.0",
            id: mcp.rpcId,
            error: {
              code: -32003,
              message: `Agent delegation denied: ${delCheck.reason ?? "delegation_invalid"}`
            }
          },
          403
        );
      }
      const reserved = await debitD1DelegationChain(
        c.env.DB,
        delCheck.chainIds,
        tool.price_atomic
      );
      if (!reserved) {
        emitSecurityEvent({
          event: "delegation.denied",
          severity: "high",
          tenantId: tenant.id,
          tenantSubdomain: tenant.subdomain,
          actor: agentIdHeader ?? effectiveReceipt.payer,
          reason: "delegation_concurrent_budget_exhausted",
          metadata: { tool: tool.name, delegationId: delegationIdHeader }
        });
        return c.json(
          {
            jsonrpc: "2.0",
            id: mcp.rpcId,
            error: {
              code: -32003,
              message: "Agent delegation denied: delegation_budget_exhausted"
            }
          },
          403
        );
      }
      activeDelegationChainIds = delCheck.chainIds;
      delegationDepth = delCheck.effectiveDepth;
    }

    const effectiveAsset =
      c.get("paymentContext")?.asset ??
      resolveUsdcAsset(effectiveReceipt.network, c.env.X402_USDC_ASSET);

    const boundaryOutcome = await enforceExecutionPolicyBoundary({
      c,
      tenant,
      toolName: tool.name,
      amountAtomic: tool.price_atomic,
      network: effectiveReceipt.network,
      asset: effectiveAsset,
      isSimulatedPayment: effectiveReceipt.mode === "sandbox",
      agentIdHeader,
      verifiedAgent,
      verifiedAgentPq,
      delegationDepth,
      payerActor: effectiveReceipt.payer,
      consumeApproval: true
    });

    if (!boundaryOutcome.ok) {
      if (activeDelegationChainIds.length > 0) {
        await refundD1DelegationChain(c.env.DB, activeDelegationChainIds, tool.price_atomic);
      }
      return c.json(
        {
          jsonrpc: "2.0",
          id: mcp.rpcId,
          error: {
            code: boundaryOutcome.rpcCode,
            message: boundaryOutcome.message
          }
        },
        boundaryOutcome.httpStatus
      );
    }

    const colo = (c.req.raw.cf as { colo?: string } | undefined)?.colo ?? "LOCAL";
    const requestId = `req_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const idempotencyKey = paymentFingerprint ?? effectiveReceipt.transaction;
    let upstreamResult: unknown;
    let isToolError = false;

    const isCodeModeExec =
      (tenant.mcp_mode === "codemode" && mcp.toolName === "code") ||
      (tenant.mcp_mode === "openapi_codemode" && mcp.toolName === "execute");

    if (isCodeModeExec) {
      const code = typeof mcp.arguments.code === "string" ? mcp.arguments.code : "";
      const execOutcome = await executeCodeModePlan({
        env: c.env,
        tenant,
        code,
        authorizedAtomicBudget: tool.price_atomic,
        dispatchTool: async (subTool, subArgs, subcallIndex) => {
          const subPolicy = await enforceExecutionPolicyBoundary({
            c,
            tenant,
            toolName: subTool.name,
            amountAtomic: subTool.price_atomic,
            network: effectiveReceipt.network,
            asset: effectiveAsset,
            isSimulatedPayment: effectiveReceipt.mode === "sandbox",
            agentIdHeader,
            verifiedAgent,
            verifiedAgentPq,
            delegationDepth,
            payerActor: effectiveReceipt.payer,
            consumeApproval: false
          });
          if (!subPolicy.ok) {
            throw new Error(subPolicy.message);
          }
          return dispatchUpstreamTool({
            env: c.env,
            tenant,
            tool: subTool,
            args: subArgs,
            receipt: effectiveReceipt,
            colo,
            requestId: `${requestId}_s${subcallIndex}`,
            idempotencyKey: `${idempotencyKey}:${subTool.name}:${subcallIndex}`,
            tapVerified
          });
        }
      });

      if (!execOutcome.ok) {
        isToolError = true;
        upstreamResult = {
          error: execOutcome.error,
          logs: execOutcome.logs ?? [],
          subcalls: execOutcome.subcalls,
          consumedAtomic: execOutcome.consumedAtomic,
          breakdown: execOutcome.breakdown
        };
      } else {
        upstreamResult = {
          result: execOutcome.result,
          ...(execOutcome.logs && execOutcome.logs.length > 0 ? { logs: execOutcome.logs } : {}),
          _codemode: {
            subcalls: execOutcome.subcalls,
            consumedAtomic: execOutcome.consumedAtomic,
            authorizedAtomic: tool.price_atomic,
            breakdown: execOutcome.breakdown,
            mode: tenant.mcp_mode
          }
        };
      }
    } else {
      try {
        upstreamResult = await dispatchUpstreamTool({
          env: c.env,
          tenant,
          tool,
          args: mcp.arguments,
          receipt: effectiveReceipt,
          colo,
          requestId,
          idempotencyKey,
          tapVerified
        });
      } catch (err) {
        console.error(
          JSON.stringify({
            event: "upstream_fetch_failed",
            tenant: tenant.subdomain,
            tool: tool.name,
            error: err instanceof Error ? err.message : "unknown"
          })
        );

        const isDeterministic4xx =
          err instanceof UpstreamHttpError &&
          err.status >= 400 &&
          err.status < 500 &&
          err.status !== 408 &&
          err.status !== 429;

        if (isDeterministic4xx) {
          isToolError = true;
          upstreamResult = {
            error: "upstream_client_error",
            status: err.status,
            message: err.message
          };
        } else {
          if (tenant.webhook_url) {
            c.executionCtx.waitUntil(
              dispatchTenantWebhook(tenant, "upstream.error", {
                tool: tool.name,
                status: err instanceof UpstreamHttpError ? err.status : 502,
                message: err instanceof Error ? err.message : "Upstream unavailable"
              })
            );
          }
          // Release pre-reserved delegation budget on transient upstream failure
          if (activeDelegationChainIds.length > 0) {
            await refundD1DelegationChain(c.env.DB, activeDelegationChainIds, tool.price_atomic);
          }
          // Transient 5xx / 429 / 408 / network timeout: clear in-flight lease age so caller can immediately retry upstream without re-settling
          if (paymentFingerprint && leaseToken) {
            const replayStub = c.env.PAYMENT_REPLAY_GUARD.get(
              c.env.PAYMENT_REPLAY_GUARD.idFromName(paymentFingerprint)
            );
            await replayStub
              .fetch("https://payment-replay/mark_upstream_failed", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                  operation: "mark_upstream_failed",
                  leaseToken
                })
              })
              .catch(() => {});
          }
          return c.json(
            {
              jsonrpc: "2.0",
              id: mcp.rpcId,
              error: { code: -32000, message: "Upstream service is unavailable." }
            },
            502
          );
        }
      }
    }

    const latencyMs = Math.max(1, Date.now() - startedAt);
    if (isFreeDirectTool) {
      c.header("Cache-Control", "no-store");
      c.header("X-Port4-Tenant", tenant.subdomain);
      c.header("MCP-Protocol-Version", mcp.protocolVersion);
      return c.json({
        jsonrpc: "2.0",
        id: mcp.rpcId,
        result: {
          content: [{ type: "text", text: JSON.stringify(upstreamResult, null, 2) }],
          isError: isToolError,
          _meta: { free: true, latencyMs }
        }
      });
    }

    // Deterministic event ID per payment authorization prevents duplicate financial rows across retries
    const txId = paymentFingerprint
      ? `tx_${paymentFingerprint.slice(0, 24)}`
      : `tx_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const status = effectiveReceipt.mode === "sandbox" ? "sandbox_settled" : "settled";

    const responsePayload = {
      jsonrpc: "2.0" as const,
      id: mcp.rpcId,
      result: {
        content: [
          {
            type: "text" as const,
            text: JSON.stringify(upstreamResult, null, 2)
          }
        ],
        isError: isToolError,
        _meta: {
          x402: {
            txHash: effectiveReceipt.transaction,
            network: effectiveReceipt.network,
            payer: effectiveReceipt.payer,
            amountUsd: `$${tool.price_usd}`,
            latencyMs,
            mode: effectiveReceipt.mode
          }
        }
      }
    };

    const serializedResponse = JSON.stringify(responsePayload);

    // 1. Synchronously persist completed state in PaymentReplayGuard DO BEFORE returning 200 OK
    //    so a concurrent/immediate retry never re-executes a side-effecting upstream call.
    if (paymentFingerprint && leaseToken) {
      const replayStub = c.env.PAYMENT_REPLAY_GUARD.get(
        c.env.PAYMENT_REPLAY_GUARD.idFromName(paymentFingerprint)
      );
      await replayStub.fetch("https://payment-replay/complete", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          operation: "complete",
          leaseToken,
          receipt: effectiveReceipt,
          responseBody: serializedResponse
        })
      });
    }

    // 2. Enqueue authoritative idempotent metering event (delegation budget was already atomically reserved pre-execution)
    const meteringEvent: MeteringEvent = {
      id: txId,
      tenantId: tenant.id,
      tenantSubdomain: tenant.subdomain,
      toolName: tool.name,
      payerWallet: effectiveReceipt.payer,
      amountAtomic: tool.price_atomic,
      amountUsd: tool.price_usd,
      network: effectiveReceipt.network,
      txHash: effectiveReceipt.transaction,
      latencyMs,
      status,
      isPlatformFee: effectiveReceipt.isPlatformFee,
      tapAgentId: tapVerified?.agentId ?? null,
      occurredAt: new Date().toISOString()
    };

    writeGatewayAnalytics(c.env, meteringEvent);

    if (c.env.METERING_EVENTS) {
      c.executionCtx.waitUntil(c.env.METERING_EVENTS.send(meteringEvent));
    }

    console.log(
      JSON.stringify({
        event: "x402_mcp_settled",
        tenant: tenant.subdomain,
        tool: tool.name,
        amountUsd: tool.price_usd,
        network: effectiveReceipt.network,
        txHash: effectiveReceipt.transaction,
        latencyMs,
        isPlatformFee: effectiveReceipt.isPlatformFee,
        mode: effectiveReceipt.mode
      })
    );

    c.header("Cache-Control", "no-store");
    c.header("MCP-Protocol-Version", mcp.protocolVersion);
    c.header("Content-Type", "application/json");

    return c.body(serializedResponse, 200);
  }

  return c.json(
    {
      jsonrpc: "2.0",
      id: mcp.rpcId,
      error: {
        code: -32601,
        message: `Method '${mcp.method}' not supported. Supported stateless methods: tools/list, tools/call, ping.`
      }
    },
    400
  );
}
