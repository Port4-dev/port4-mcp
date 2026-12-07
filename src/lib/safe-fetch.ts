/**
 * SSRF-safe outbound fetch for Cloudflare Workers.
 * Uses `redirect: "manual"` (universally supported in workerd and edge Workers)
 * and explicitly rejects any 3xx redirect response so redirects can never bypass
 * hostname validation or reach internal targets.
 */
export async function fetchNoRedirects(
  input: RequestInfo | URL,
  init: RequestInit = {},
  fetchImpl: typeof fetch = fetch
): Promise<Response> {
  const res = await fetchImpl(input, {
    ...init,
    redirect: "manual"
  });
  if (res.status >= 300 && res.status < 400) {
    await res.body?.cancel().catch(() => {});
    throw new TypeError(`Outbound redirect blocked (HTTP ${res.status}).`);
  }
  return res;
}
