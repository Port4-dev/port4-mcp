/**
 * Port4 Exact Arbitrary-Precision Monetary Math (Zero IEEE-754 Float Arithmetic)
 *
 * All financial values are validated as non-negative integer atomic strings (`bigint` internally)
 * paired with explicit asset/currency metadata. Floating-point `Number()` or `.toFixed()`
 * conversions are prohibited across payment validation, delegation limits, ledger aggregation,
 * rollups, and refunds.
 */

export interface AssetSpec {
  symbol: string;
  decimals: number;
  maxAtomic: bigint;
  description: string;
}

export const ASSET_SPECS: Record<string, AssetSpec> = {
  USDC: {
    symbol: "USDC",
    decimals: 6,
    maxAtomic: 1_000_000_000_000_000n, // $1B USD in 6-decimal atomic units
    description: "USD Coin (6 decimals)"
  },
  OUSD: {
    symbol: "OUSD",
    decimals: 6,
    maxAtomic: 1_000_000_000_000_000n,
    description: "Tempo OpenUSD stablecoin (6 decimals)"
  },
  USD: {
    symbol: "USD",
    decimals: 6,
    maxAtomic: 1_000_000_000_000_000n,
    description: "USD ledger accounting unit (micro-USD, 6 decimals)"
  },
  ETH: {
    symbol: "ETH",
    decimals: 18,
    maxAtomic: 100_000_000n * 10n ** 18n, // 100M ETH in wei
    description: "Ether native token (18 decimals / wei)"
  },
  SOL: {
    symbol: "SOL",
    decimals: 9,
    maxAtomic: 1_000_000_000n * 10n ** 9n, // 1B SOL in lamports
    description: "Solana native token (9 decimals / lamports)"
  }
};

const NON_NEG_INT_RE = /^\d+$/;

export function getAssetSpec(assetSymbol = "USDC"): AssetSpec {
  const upper = assetSymbol.trim().toUpperCase();
  return ASSET_SPECS[upper] ?? {
    symbol: upper || "USDC",
    decimals: 6,
    maxAtomic: 10n ** 30n,
    description: `${upper || "Custom"} asset (default 6 decimals)`
  };
}

/**
 * Parses and validates a non-negative decimal integer string into exact BigInt atomic units.
 * Rejects negative numbers, floats, scientific notation, whitespace-only strings, and overflow.
 */
export function parseNonNegativeAtomic(
  value: string | bigint | number,
  assetSymbol = "USDC",
  options: { allowZero?: boolean } = { allowZero: true }
): bigint {
  if (typeof value === "number") {
    throw new Error("Floating-point JS number is prohibited for financial atomic parsing; pass string or bigint.");
  }
  const str = typeof value === "bigint" ? value.toString() : String(value).trim();
  if (!NON_NEG_INT_RE.test(str)) {
    throw new Error(`Invalid atomic integer amount: '${str}'.`);
  }
  const parsed = BigInt(str);
  if (!options.allowZero && parsed === 0n) {
    throw new Error("Atomic amount must be strictly positive.");
  }
  const spec = getAssetSpec(assetSymbol);
  if (parsed > spec.maxAtomic) {
    throw new Error(
      `Atomic amount ${parsed.toString()} exceeds maximum bound ${spec.maxAtomic.toString()} for ${spec.symbol}.`
    );
  }
  return parsed;
}

export function addAtomic(a: string | bigint, b: string | bigint, assetSymbol = "USDC"): bigint {
  const va = parseNonNegativeAtomic(a, assetSymbol);
  const vb = parseNonNegativeAtomic(b, assetSymbol);
  const sum = va + vb;
  const spec = getAssetSpec(assetSymbol);
  if (sum > spec.maxAtomic) {
    throw new Error(`Addition overflow for ${spec.symbol}: ${sum.toString()} > ${spec.maxAtomic.toString()}.`);
  }
  return sum;
}

export function subAtomic(a: string | bigint, b: string | bigint, assetSymbol = "USDC"): bigint {
  const va = parseNonNegativeAtomic(a, assetSymbol);
  const vb = parseNonNegativeAtomic(b, assetSymbol);
  if (vb > va) {
    throw new Error(`Subtraction underflow: ${va.toString()} - ${vb.toString()}.`);
  }
  return va - vb;
}

export function compareAtomic(a: string | bigint, b: string | bigint): -1 | 0 | 1 {
  const va = typeof a === "bigint" ? a : BigInt(String(a).trim());
  const vb = typeof b === "bigint" ? b : BigInt(String(b).trim());
  return va < vb ? -1 : va > vb ? 1 : 0;
}

/**
 * Exact sum of arbitrary-length atomic integer strings (overflow-safe well beyond Number.MAX_SAFE_INTEGER and int64).
 */
export function sumAtomicStrings(values: Iterable<string | bigint | null | undefined>): bigint {
  let total = 0n;
  for (const val of values) {
    if (val === null || val === undefined) continue;
    const str = typeof val === "bigint" ? val.toString() : String(val).trim();
    if (!NON_NEG_INT_RE.test(str)) {
      throw new Error(`Invalid non-negative atomic integer value: '${str}'.`);
    }
    total += BigInt(str);
  }
  return total;
}

/**
 * Converts a decimal string (e.g. "12.345678") to exact integer atomic units for any configured asset.
 */
export function decimalToAtomic(
  decimalStr: string,
  assetSymbol = "USDC",
  options: { allowZero?: boolean } = {}
): string {
  const spec = getAssetSpec(assetSymbol);
  const cleaned = decimalStr.replace(/^\$/, "").trim();
  const re = new RegExp(`^\\d+(?:\\.\\d{1,${spec.decimals}})?$`);
  if (!re.test(cleaned)) {
    throw new Error(
      `Amount must be a non-negative ${spec.symbol} decimal with at most ${spec.decimals} fractional digits.`
    );
  }
  const [whole, fraction = ""] = cleaned.split(".");
  const scale = 10n ** BigInt(spec.decimals);
  const atomic = BigInt(whole) * scale + BigInt(fraction.padEnd(spec.decimals, "0"));
  if (!options.allowZero && atomic <= 0n) {
    throw new Error(`${spec.symbol} amount must be greater than zero.`);
  }
  if (atomic > spec.maxAtomic) {
    throw new Error(`${spec.symbol} amount exceeds asset ceiling.`);
  }
  return atomic.toString();
}

/**
 * Formats an exact atomic integer string/bigint using exact BigInt division & modulo.
 */
export function formatAtomicAmount(
  atomic: string | bigint,
  decimals = 6,
  displayDecimals = Math.min(4, decimals)
): string {
  const raw = typeof atomic === "bigint" ? atomic : BigInt(String(atomic || "0").trim());
  const neg = raw < 0n;
  const abs = neg ? -raw : raw;
  const scale = 10n ** BigInt(decimals);
  const whole = abs / scale;
  if (displayDecimals <= 0) {
    return `${neg ? "-" : ""}${whole.toString()}`;
  }
  const frac = (abs % scale)
    .toString()
    .padStart(decimals, "0")
    .slice(0, Math.min(decimals, displayDecimals));
  return `${neg ? "-" : ""}${whole.toString()}.${frac}`;
}
