/**
 * Port4 Structured Security Operations & Telemetry Logger
 *
 * Emits machine-parseable JSON security events for Cloudflare Workers Logs / SIEM
 * while redacting any accidental secret, bearer token, private key, or signature material.
 */

export type SecurityEventType =
  | "auth.failure"
  | "auth.rate_limited"
  | "policy.denied"
  | "delegation.denied"
  | "delegation.revoked"
  | "risk.blocked"
  | "risk.throttled"
  | "crypto.verification_failed"
  | "crypto.downgrade_blocked"
  | "payment.replay_blocked"
  | "payment.simulated_rejected"
  | "refund.requested"
  | "refund.resolved"
  | "audit.integrity_failed";

export type SecuritySeverity = "info" | "warn" | "high" | "critical";

const SENSITIVE_KEY_RE =
  /secret|password|token|private|authorization|cookie|signature|key_ring|jwt/i;

function sanitizeValue(key: string, value: unknown): unknown {
  if (SENSITIVE_KEY_RE.test(key)) {
    return "[REDACTED]";
  }
  if (typeof value === "string") {
    if (value.startsWith("Bearer ") || value.startsWith("p4_") || value.startsWith("enc:v")) {
      return "[REDACTED]";
    }
    return value.length > 256 ? `${value.slice(0, 256)}...[truncated]` : value;
  }
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((item, idx) => sanitizeValue(String(idx), item));
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = sanitizeValue(k, v);
    }
    return out;
  }
  return value;
}

export function emitSecurityEvent(params: {
  event: SecurityEventType;
  severity: SecuritySeverity;
  tenantId?: string | null;
  tenantSubdomain?: string | null;
  actor?: string | null;
  reason?: string;
  metadata?: Record<string, unknown>;
}): void {
  const sanitizedMeta = params.metadata
    ? (sanitizeValue("metadata", params.metadata) as Record<string, unknown>)
    : undefined;

  const record = {
    schema: "port4.security.v1",
    ts: new Date().toISOString(),
    event: params.event,
    severity: params.severity,
    tenantId: params.tenantId ?? null,
    tenantSubdomain: params.tenantSubdomain ?? null,
    actor: params.actor ?? null,
    reason: params.reason ?? null,
    ...(sanitizedMeta ? { metadata: sanitizedMeta } : {})
  };

  if (params.severity === "critical" || params.severity === "high") {
    console.error(JSON.stringify(record));
  } else if (params.severity === "warn") {
    console.warn(JSON.stringify(record));
  } else {
    console.log(JSON.stringify(record));
  }
}
