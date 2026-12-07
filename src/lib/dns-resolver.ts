/**
 * Port4 Live Edge DNS Resolution Engine (DNS-over-HTTPS)
 *
 * Replaces hardcoded DNS lookup responses with real DNS-over-HTTPS resolution:
 * - Primary: Cloudflare DoH (https://cloudflare-dns.com/dns-query)
 * - Failover: Google Public DNS DoH (https://dns.google/resolve)
 * - Supports A, AAAA, CNAME, MX, TXT, NS, CAA record types
 * - Reports DNSSEC Authenticated Data (AD) status, TTLs, RCODE, and resolver attribution
 * - Zero hardcoded/fabricated DNS records
 */

import { fetchNoRedirects } from "./safe-fetch";

export type SupportedDnsRecordType = "A" | "AAAA" | "CNAME" | "MX" | "TXT" | "NS" | "CAA";

export const SUPPORTED_DNS_RECORD_TYPES: readonly SupportedDnsRecordType[] = [
  "A",
  "AAAA",
  "CNAME",
  "MX",
  "TXT",
  "NS",
  "CAA"
] as const;

const DNS_TYPE_CODES: Record<number, SupportedDnsRecordType> = {
  1: "A",
  2: "NS",
  5: "CNAME",
  15: "MX",
  16: "TXT",
  28: "AAAA",
  257: "CAA"
};

const RCODE_NAMES: Record<number, string> = {
  0: "NOERROR",
  1: "FORMERR",
  2: "SERVFAIL",
  3: "NXDOMAIN",
  4: "NOTIMP",
  5: "REFUSED"
};

const DOMAIN_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

const RESERVED_DOMAINS = new Set([
  "localhost",
  "local",
  "internal",
  "localdomain",
  "home.arpa"
]);

export interface DnsResolvedRecord {
  name: string;
  type: SupportedDnsRecordType | string;
  value: string;
  ttl: number;
}

export type DnsLookupResult =
  | {
      ok: true;
      domain: string;
      status: string;
      rcode: number;
      dnssec_validated: boolean;
      checking_disabled: boolean;
      queried_types: SupportedDnsRecordType[];
      records: DnsResolvedRecord[];
      resolver: "cloudflare-doh" | "google-doh";
      protocol: "DoH";
      latency_ms: number;
      cloudflare_colo: string;
      timestamp: string;
    }
  | {
      ok: false;
      error: "invalid_domain" | "unsupported_record_type" | "dns_resolution_failed";
      message: string;
      domain: string;
      resolver_errors?: Array<{ resolver: string; reason: string }>;
      cloudflare_colo: string;
      timestamp: string;
    };

export interface DnsLookupOptions {
  types?: unknown;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  colo?: string;
}

interface DohJsonResponse {
  Status?: number;
  TC?: boolean;
  RD?: boolean;
  RA?: boolean;
  AD?: boolean;
  CD?: boolean;
  Answer?: Array<{
    name?: string;
    type?: number;
    TTL?: number;
    data?: string;
  }>;
}

export function normalizeAndValidateDomain(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const cleaned = raw.trim().toLowerCase().replace(/\.$/, "");
  if (!DOMAIN_RE.test(cleaned)) return null;
  const labels = cleaned.split(".");
  const tld = labels[labels.length - 1];
  if (RESERVED_DOMAINS.has(cleaned) || RESERVED_DOMAINS.has(tld)) {
    return null;
  }
  return cleaned;
}

function parseRecordTypes(rawTypes: unknown): SupportedDnsRecordType[] | null {
  if (rawTypes === undefined || rawTypes === null) {
    return ["A", "AAAA", "TXT"];
  }
  const list = Array.isArray(rawTypes)
    ? rawTypes
    : typeof rawTypes === "string"
      ? rawTypes.split(",").map((s) => s.trim())
      : null;
  if (!list || list.length === 0) return null;

  const out: SupportedDnsRecordType[] = [];
  const allowed = new Set<string>(SUPPORTED_DNS_RECORD_TYPES);
  for (const item of list) {
    if (typeof item !== "string") return null;
    const upper = item.trim().toUpperCase();
    if (!allowed.has(upper)) return null;
    const typed = upper as SupportedDnsRecordType;
    if (!out.includes(typed)) out.push(typed);
  }
  return out;
}

async function queryDohEndpoint(
  resolver: "cloudflare-doh" | "google-doh",
  domain: string,
  recordType: SupportedDnsRecordType,
  fetchImpl: typeof fetch,
  timeoutMs: number
): Promise<DohJsonResponse> {
  const baseUrl =
    resolver === "cloudflare-doh"
      ? "https://cloudflare-dns.com/dns-query"
      : "https://dns.google/resolve";
  const url = `${baseUrl}?name=${encodeURIComponent(domain)}&type=${encodeURIComponent(recordType)}&do=1`;

  const res = await fetchNoRedirects(
    url,
    {
      method: "GET",
      headers: {
        Accept: "application/dns-json",
        "User-Agent": "Port4-EdgeDNS/1.0"
      },
      signal: AbortSignal.timeout(timeoutMs)
    },
    fetchImpl
  );

  if (!res.ok) {
    await res.body?.cancel().catch(() => {});
    throw new Error(`http_${res.status}`);
  }
  return (await res.json()) as DohJsonResponse;
}

/**
 * Resolves live DNS records over DNS-over-HTTPS (Cloudflare DoH primary, Google DoH failover)
 * with DNSSEC validation metadata and TTL attribution.
 */
export async function resolveEdgeDns(
  rawDomain: unknown,
  options: DnsLookupOptions = {}
): Promise<DnsLookupResult> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 4000;
  const colo = options.colo ?? "EDGE";
  const nowIso = new Date().toISOString();
  const startedAt = Date.now();

  const domain = normalizeAndValidateDomain(rawDomain);
  if (!domain) {
    return {
      ok: false,
      error: "invalid_domain",
      message: "Domain must be a valid public RFC 1035 hostname (e.g. port4.dev).",
      domain: typeof rawDomain === "string" ? rawDomain : "(empty)",
      cloudflare_colo: colo,
      timestamp: nowIso
    };
  }

  const queriedTypes = parseRecordTypes(options.types);
  if (!queriedTypes) {
    return {
      ok: false,
      error: "unsupported_record_type",
      message: `Supported DNS record types: ${SUPPORTED_DNS_RECORD_TYPES.join(", ")}.`,
      domain,
      cloudflare_colo: colo,
      timestamp: nowIso
    };
  }

  const resolvers: Array<"cloudflare-doh" | "google-doh"> = ["cloudflare-doh", "google-doh"];
  const resolverErrors: Array<{ resolver: string; reason: string }> = [];

  for (const resolver of resolvers) {
    try {
      const responses = await Promise.all(
        queriedTypes.map((type) =>
          queryDohEndpoint(resolver, domain, type, fetchImpl, timeoutMs)
        )
      );

      const records: DnsResolvedRecord[] = [];
      let worstRcode = 0;
      let allAd = responses.length > 0;
      let anyCd = false;

      for (const resp of responses) {
        const rcode = typeof resp.Status === "number" ? resp.Status : 2;
        if (rcode !== 0 && worstRcode === 0) {
          worstRcode = rcode;
        }
        if (resp.AD !== true) {
          allAd = false;
        }
        if (resp.CD === true) {
          anyCd = true;
        }
        if (Array.isArray(resp.Answer)) {
          for (const ans of resp.Answer) {
            if (typeof ans.data !== "string" || typeof ans.type !== "number") continue;
            const mappedType = DNS_TYPE_CODES[ans.type] ?? `TYPE${ans.type}`;
            records.push({
              name: typeof ans.name === "string" ? ans.name.replace(/\.$/, "") : domain,
              type: mappedType,
              value: ans.data.replace(/^"|"$/g, ""),
              ttl: typeof ans.TTL === "number" && ans.TTL >= 0 ? ans.TTL : 0
            });
          }
        }
      }

      return {
        ok: true,
        domain,
        status: RCODE_NAMES[worstRcode] ?? `RCODE_${worstRcode}`,
        rcode: worstRcode,
        dnssec_validated: allAd,
        checking_disabled: anyCd,
        queried_types: queriedTypes,
        records,
        resolver,
        protocol: "DoH",
        latency_ms: Math.max(1, Date.now() - startedAt),
        cloudflare_colo: colo,
        timestamp: nowIso
      };
    } catch (err) {
      resolverErrors.push({
        resolver,
        reason: err instanceof Error ? err.message : "doh_error"
      });
    }
  }

  return {
    ok: false,
    error: "dns_resolution_failed",
    message: `Unable to resolve DNS records for ${domain} across all configured DoH resolvers.`,
    domain,
    resolver_errors: resolverErrors,
    cloudflare_colo: colo,
    timestamp: nowIso
  };
}
