/**
 * Port4 Live Multi-Provider Market Data Engine
 *
 * Replaces demo/hardcoded market quotes with an independent multi-provider
 * aggregation pipeline featuring:
 * - Parallel queries to independent public exchange/oracle feeds (Coinbase Exchange, Kraken, CoinGecko)
 * - Explicit source attribution and per-provider timestamps
 * - Price freshness validation (rejects stale quotes)
 * - Cross-provider discrepancy detection with automatic circuit breaker
 * - Zero fabricated fallback prices: returns explicit errors on failure or unknown symbols
 */

import { fetchNoRedirects } from "./safe-fetch";

export interface ProviderQuote {
  provider: "coinbase" | "kraken" | "coingecko";
  priceUsd: number;
  change24hPct: number | null;
  volume24hUsd: number | null;
  timestamp: string;
  ageSeconds: number;
  latencyMs: number;
}

export interface ProviderFailure {
  provider: "coinbase" | "kraken" | "coingecko";
  reason: string;
  latencyMs: number;
}

export type MarketQuoteResult =
  | {
      ok: true;
      symbol: string;
      price_usd: number;
      change_24h_pct: number | null;
      volume_24h_usd: number | null;
      consensus_method: "median" | "single_verified_provider";
      provider_count: number;
      spread_pct: number;
      freshness_max_age_sec: number;
      sources: ProviderQuote[];
      provider_errors: ProviderFailure[];
      cloudflare_colo: string;
      timestamp: string;
    }
  | {
      ok: false;
      error:
        | "invalid_symbol"
        | "market_data_unavailable"
        | "market_data_discrepancy_circuit_breaker"
        | "market_data_stale";
      message: string;
      symbol: string;
      spread_pct?: number;
      threshold_pct?: number;
      sources: ProviderQuote[];
      provider_errors: ProviderFailure[];
      cloudflare_colo: string;
      timestamp: string;
    };

export interface MarketQuoteOptions {
  fetchImpl?: typeof fetch;
  nowMs?: number;
  maxAgeSeconds?: number;
  maxDiscrepancyPct?: number;
  timeoutMs?: number;
  colo?: string;
}

const SYMBOL_RE = /^([A-Z0-9]{2,10})-([A-Z]{3,6})$/;

const COINGECKO_IDS: Record<string, string> = {
  BTC: "bitcoin",
  ETH: "ethereum",
  SOL: "solana",
  USDC: "usd-coin",
  USDT: "tether",
  AVAX: "avalanche-2",
  ARB: "arbitrum",
  OP: "optimism",
  POL: "polygon-ecosystem-token",
  MATIC: "polygon-ecosystem-token",
  LINK: "chainlink",
  UNI: "uniswap",
  AAVE: "aave",
  SUI: "sui",
  DOGE: "dogecoin"
};

const KRAKEN_BASE_MAP: Record<string, string> = {
  BTC: "XBT",
  DOGE: "XDG"
};

function roundTo(n: number, decimals: number): number {
  const factor = 10 ** decimals;
  return Math.round(n * factor) / factor;
}

async function fetchCoinbaseQuote(
  symbol: string,
  fetchImpl: typeof fetch,
  nowMs: number,
  timeoutMs: number
): Promise<{ quote?: ProviderQuote; failure?: ProviderFailure }> {
  const started = Date.now();
  try {
    const res = await fetchNoRedirects(
      `https://api.exchange.coinbase.com/products/${encodeURIComponent(symbol)}/ticker`,
      {
        method: "GET",
        headers: {
          Accept: "application/json",
          "User-Agent": "Port4-MarketData/1.0"
        },
        signal: AbortSignal.timeout(timeoutMs)
      },
      fetchImpl
    );
    const latencyMs = Math.max(1, Date.now() - started);
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      return {
        failure: {
          provider: "coinbase",
          reason: `http_${res.status}`,
          latencyMs
        }
      };
    }
    const json = (await res.json()) as {
      price?: string;
      volume?: string;
      time?: string;
    };
    const price = Number(json.price);
    if (!Number.isFinite(price) || price <= 0) {
      return {
        failure: {
          provider: "coinbase",
          reason: "invalid_price_payload",
          latencyMs
        }
      };
    }
    const quoteMs = json.time ? Date.parse(json.time) : nowMs;
    const validMs = Number.isFinite(quoteMs) ? quoteMs : nowMs;
    const ageSeconds = Math.max(0, Math.round((nowMs - validMs) / 1000));
    const baseVolume = json.volume ? Number(json.volume) : NaN;
    const volume24hUsd =
      Number.isFinite(baseVolume) && baseVolume >= 0 ? roundTo(baseVolume * price, 2) : null;

    return {
      quote: {
        provider: "coinbase",
        priceUsd: price,
        change24hPct: null,
        volume24hUsd,
        timestamp: new Date(validMs).toISOString(),
        ageSeconds,
        latencyMs
      }
    };
  } catch (err) {
    return {
      failure: {
        provider: "coinbase",
        reason: err instanceof Error ? err.message : "fetch_error",
        latencyMs: Math.max(1, Date.now() - started)
      }
    };
  }
}

async function fetchKrakenQuote(
  base: string,
  quote: string,
  fetchImpl: typeof fetch,
  nowMs: number,
  timeoutMs: number
): Promise<{ quote?: ProviderQuote; failure?: ProviderFailure }> {
  const started = Date.now();
  const krakenBase = KRAKEN_BASE_MAP[base] ?? base;
  const pair = `${krakenBase}${quote}`;
  try {
    const res = await fetchNoRedirects(
      `https://api.kraken.com/0/public/Ticker?pair=${encodeURIComponent(pair)}`,
      {
        method: "GET",
        headers: {
          Accept: "application/json",
          "User-Agent": "Port4-MarketData/1.0"
        },
        signal: AbortSignal.timeout(timeoutMs)
      },
      fetchImpl
    );
    const latencyMs = Math.max(1, Date.now() - started);
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      return {
        failure: {
          provider: "kraken",
          reason: `http_${res.status}`,
          latencyMs
        }
      };
    }
    const json = (await res.json()) as {
      error?: string[];
      result?: Record<string, { c?: [string, string]; o?: string; v?: [string, string] }>;
    };
    if (Array.isArray(json.error) && json.error.length > 0) {
      return {
        failure: {
          provider: "kraken",
          reason: json.error.join("; "),
          latencyMs
        }
      };
    }
    const firstKey = json.result ? Object.keys(json.result)[0] : undefined;
    const ticker = firstKey ? json.result?.[firstKey] : undefined;
    const price = ticker?.c?.[0] ? Number(ticker.c[0]) : NaN;
    if (!Number.isFinite(price) || price <= 0) {
      return {
        failure: {
          provider: "kraken",
          reason: "invalid_price_payload",
          latencyMs
        }
      };
    }
    const openPrice = ticker?.o ? Number(ticker.o) : NaN;
    const change24hPct =
      Number.isFinite(openPrice) && openPrice > 0
        ? roundTo(((price - openPrice) / openPrice) * 100, 4)
        : null;
    const volBase = ticker?.v?.[1] ? Number(ticker.v[1]) : NaN;
    const volume24hUsd =
      Number.isFinite(volBase) && volBase >= 0 ? roundTo(volBase * price, 2) : null;

    return {
      quote: {
        provider: "kraken",
        priceUsd: price,
        change24hPct,
        volume24hUsd,
        timestamp: new Date(nowMs).toISOString(),
        ageSeconds: 0,
        latencyMs
      }
    };
  } catch (err) {
    return {
      failure: {
        provider: "kraken",
        reason: err instanceof Error ? err.message : "fetch_error",
        latencyMs: Math.max(1, Date.now() - started)
      }
    };
  }
}

async function fetchCoinGeckoQuote(
  base: string,
  quote: string,
  fetchImpl: typeof fetch,
  nowMs: number,
  timeoutMs: number
): Promise<{ quote?: ProviderQuote; failure?: ProviderFailure }> {
  const started = Date.now();
  const id = COINGECKO_IDS[base];
  if (!id || quote !== "USD") {
    return {
      failure: {
        provider: "coingecko",
        reason: "unsupported_pair_mapping",
        latencyMs: 0
      }
    };
  }
  try {
    const res = await fetchNoRedirects(
      `https://api.coingecko.com/api/v3/simple/price?ids=${encodeURIComponent(id)}&vs_currencies=usd&include_24hr_change=true&include_24hr_vol=true&include_last_updated_at=true`,
      {
        method: "GET",
        headers: {
          Accept: "application/json",
          "User-Agent": "Port4-MarketData/1.0"
        },
        signal: AbortSignal.timeout(timeoutMs)
      },
      fetchImpl
    );
    const latencyMs = Math.max(1, Date.now() - started);
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      return {
        failure: {
          provider: "coingecko",
          reason: `http_${res.status}`,
          latencyMs
        }
      };
    }
    const json = (await res.json()) as Record<
      string,
      {
        usd?: number;
        usd_24h_change?: number;
        usd_24h_vol?: number;
        last_updated_at?: number;
      }
    >;
    const entry = json[id];
    const price = typeof entry?.usd === "number" ? entry.usd : NaN;
    if (!Number.isFinite(price) || price <= 0) {
      return {
        failure: {
          provider: "coingecko",
          reason: "invalid_price_payload",
          latencyMs
        }
      };
    }
    const updatedMs =
      typeof entry?.last_updated_at === "number" && entry.last_updated_at > 0
        ? entry.last_updated_at * 1000
        : nowMs;
    const ageSeconds = Math.max(0, Math.round((nowMs - updatedMs) / 1000));
    const change24hPct =
      typeof entry?.usd_24h_change === "number" && Number.isFinite(entry.usd_24h_change)
        ? roundTo(entry.usd_24h_change, 4)
        : null;
    const volume24hUsd =
      typeof entry?.usd_24h_vol === "number" && Number.isFinite(entry.usd_24h_vol)
        ? roundTo(entry.usd_24h_vol, 2)
        : null;

    return {
      quote: {
        provider: "coingecko",
        priceUsd: price,
        change24hPct,
        volume24hUsd,
        timestamp: new Date(updatedMs).toISOString(),
        ageSeconds,
        latencyMs
      }
    };
  } catch (err) {
    return {
      failure: {
        provider: "coingecko",
        reason: err instanceof Error ? err.message : "fetch_error",
        latencyMs: Math.max(1, Date.now() - started)
      }
    };
  }
}

function computeMedian(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) {
    return sorted[mid];
  }
  return (sorted[mid - 1] + sorted[mid]) / 2;
}

/**
 * Fetches a live market quote from multiple independent market-data providers,
 * enforces freshness and cross-provider discrepancy circuit breakers, and NEVER
 * returns fabricated or hardcoded fallback prices.
 */
export async function fetchLiveMarketQuote(
  rawSymbol: unknown,
  options: MarketQuoteOptions = {}
): Promise<MarketQuoteResult> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const nowMs = options.nowMs ?? Date.now();
  const maxAgeSeconds = options.maxAgeSeconds ?? 300;
  const maxDiscrepancyPct = options.maxDiscrepancyPct ?? 2.5;
  const timeoutMs = options.timeoutMs ?? 4000;
  const colo = options.colo ?? "EDGE";
  const nowIso = new Date(nowMs).toISOString();

  const symbol = typeof rawSymbol === "string" ? rawSymbol.trim().toUpperCase() : "";
  const match = SYMBOL_RE.exec(symbol);
  if (!match) {
    return {
      ok: false,
      error: "invalid_symbol",
      message:
        "Symbol must be a valid BASE-QUOTE trading pair (e.g. ETH-USD, BTC-USD, SOL-USD).",
      symbol: symbol || "(empty)",
      sources: [],
      provider_errors: [],
      cloudflare_colo: colo,
      timestamp: nowIso
    };
  }

  const [, base, quote] = match;

  const settled = await Promise.all([
    fetchCoinbaseQuote(symbol, fetchImpl, nowMs, timeoutMs),
    fetchKrakenQuote(base, quote, fetchImpl, nowMs, timeoutMs),
    fetchCoinGeckoQuote(base, quote, fetchImpl, nowMs, timeoutMs)
  ]);

  const allQuotes: ProviderQuote[] = [];
  const providerErrors: ProviderFailure[] = [];

  for (const item of settled) {
    if (item.quote) {
      allQuotes.push(item.quote);
    }
    if (item.failure) {
      providerErrors.push(item.failure);
    }
  }

  if (allQuotes.length === 0) {
    return {
      ok: false,
      error: "market_data_unavailable",
      message: `No live market-data provider returned a valid quote for ${symbol}.`,
      symbol,
      sources: [],
      provider_errors: providerErrors,
      cloudflare_colo: colo,
      timestamp: nowIso
    };
  }

  // Freshness validation
  const freshQuotes = allQuotes.filter((q) => q.ageSeconds <= maxAgeSeconds);
  const staleQuotes = allQuotes.filter((q) => q.ageSeconds > maxAgeSeconds);
  for (const stale of staleQuotes) {
    providerErrors.push({
      provider: stale.provider,
      reason: `stale_quote_${stale.ageSeconds}s_exceeds_${maxAgeSeconds}s`,
      latencyMs: stale.latencyMs
    });
  }

  if (freshQuotes.length === 0) {
    return {
      ok: false,
      error: "market_data_stale",
      message: `All returned quotes for ${symbol} exceeded the ${maxAgeSeconds}s freshness window.`,
      symbol,
      sources: [],
      provider_errors: providerErrors,
      cloudflare_colo: colo,
      timestamp: nowIso
    };
  }

  // Cross-provider discrepancy check & circuit breaker
  const prices = freshQuotes.map((q) => q.priceUsd);
  const medianPrice = computeMedian(prices);
  const minPrice = Math.min(...prices);
  const maxPrice = Math.max(...prices);
  const spreadPct =
    medianPrice > 0 ? roundTo(((maxPrice - minPrice) / medianPrice) * 100, 4) : 0;

  if (freshQuotes.length >= 2 && spreadPct > maxDiscrepancyPct) {
    return {
      ok: false,
      error: "market_data_discrepancy_circuit_breaker",
      message: `Cross-provider price spread (${spreadPct}%) for ${symbol} exceeded circuit breaker threshold (${maxDiscrepancyPct}%).`,
      symbol,
      spread_pct: spreadPct,
      threshold_pct: maxDiscrepancyPct,
      sources: freshQuotes,
      provider_errors: providerErrors,
      cloudflare_colo: colo,
      timestamp: nowIso
    };
  }

  const changes = freshQuotes
    .map((q) => q.change24hPct)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v));
  const volumes = freshQuotes
    .map((q) => q.volume24hUsd)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v));

  return {
    ok: true,
    symbol,
    price_usd: roundTo(medianPrice, 6),
    change_24h_pct: changes.length > 0 ? roundTo(computeMedian(changes), 4) : null,
    volume_24h_usd: volumes.length > 0 ? roundTo(computeMedian(volumes), 2) : null,
    consensus_method: freshQuotes.length >= 2 ? "median" : "single_verified_provider",
    provider_count: freshQuotes.length,
    spread_pct: spreadPct,
    freshness_max_age_sec: maxAgeSeconds,
    sources: freshQuotes,
    provider_errors: providerErrors,
    cloudflare_colo: colo,
    timestamp: nowIso
  };
}
