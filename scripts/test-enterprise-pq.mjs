/**
 * Port4 Enterprise & Post-Quantum Verification Suite
 *
 * Tests real cryptographic vectors (FIPS 203 ML-KEM, FIPS 204 ML-DSA, Hybrid Ed25519+ML-DSA,
 * Hybrid X25519+ML-KEM, HKDF KMS v3 key rotation & plaintext rejection, tamper-evident audit chain),
 * real multi-provider market-data engine (freshness, circuit breaker, zero fabricated fallback),
 * real DoH DNS resolver (DNSSEC, failover, zero hardcoded records), hierarchical Agent Delegation,
 * Zero-Trust Policy Engine, Risk Scoring, and Staging/Production isolation in wrangler.jsonc.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { execFileSync } from "node:child_process";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, "..");

// Transpile TypeScript modules to a temporary ESM build directory via esbuild (bundled with wrangler/vite)
const BUILD_DIR = path.join(ROOT, ".wrangler", "tmp", "enterprise-pq-test");
fs.rmSync(BUILD_DIR, { recursive: true, force: true });
fs.mkdirSync(BUILD_DIR, { recursive: true });

const ESBUILD_BIN = path.join(ROOT, "node_modules", "esbuild", "bin", "esbuild");
const entries = [
  "src/lib/market-data.ts",
  "src/lib/dns-resolver.ts",
  "src/lib/crypto.ts",
  "src/lib/post-quantum.ts",
  "src/lib/audit-chain.ts",
  "src/lib/agent-identity.ts",
  "src/lib/policy-engine.ts",
  "src/lib/risk-engine.ts",
  "src/lib/health.ts"
];

execFileSync(
  process.execPath,
  [
    ESBUILD_BIN,
    ...entries.map((e) => path.join(ROOT, e)),
    "--bundle",
    "--format=esm",
    "--platform=neutral",
    "--target=es2022",
    `--outdir=${BUILD_DIR}`
  ],
  { cwd: ROOT, stdio: "pipe" }
);

const loadMod = (name) => import(pathToFileURL(path.join(BUILD_DIR, `${name}.js`)).href);

const marketData = await loadMod("market-data");
const dnsResolver = await loadMod("dns-resolver");
const cryptoMod = await loadMod("crypto");
const pqMod = await loadMod("post-quantum");
const auditMod = await loadMod("audit-chain");
const agentMod = await loadMod("agent-identity");
const policyMod = await loadMod("policy-engine");
const riskMod = await loadMod("risk-engine");
const healthMod = await loadMod("health");

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed++;
    console.error(`  FAIL  ${name}`);
    console.error(`        ${err instanceof Error ? err.stack || err.message : String(err)}`);
  }
}

console.log("Port4 Enterprise & Post-Quantum Cryptographic Verification Suite\n");

// ---------------------------------------------------------------------------
// 1. Multi-Provider Live Market Data Engine (Zero Fabricated Prices)
// ---------------------------------------------------------------------------
await test("MarketData: aggregates multi-provider median with source attribution", async () => {
  const nowMs = Date.UTC(2026, 11, 7, 12, 0, 0);
  const mockFetch = async (url) => {
    const s = String(url);
    if (s.includes("coinbase.com")) {
      return Response.json({ price: "3500.00", volume: "10000", time: new Date(nowMs - 5000).toISOString() });
    }
    if (s.includes("kraken.com")) {
      return Response.json({ error: [], result: { XETHZUSD: { c: ["3505.00", "1"], o: "3400.00", v: ["500", "8000"] } } });
    }
    if (s.includes("coingecko.com")) {
      return Response.json({ ethereum: { usd: 3502.5, usd_24h_change: 3.1, usd_24h_vol: 15000000000, last_updated_at: Math.floor((nowMs - 10000) / 1000) } });
    }
    return new Response("not found", { status: 404 });
  };

  const res = await marketData.fetchLiveMarketQuote("ETH-USD", { fetchImpl: mockFetch, nowMs, colo: "AMS" });
  assert.equal(res.ok, true);
  assert.equal(res.symbol, "ETH-USD");
  assert.equal(res.price_usd, 3502.5);
  assert.equal(res.provider_count, 3);
  assert.equal(res.consensus_method, "median");
  assert.equal(res.sources.length, 3);
  assert.ok(res.spread_pct < 0.2);
});

await test("MarketData: trips discrepancy circuit breaker when providers diverge > 2.5%", async () => {
  const nowMs = Date.UTC(2026, 11, 7, 12, 0, 0);
  const mockFetch = async (url) => {
    const s = String(url);
    if (s.includes("coinbase.com")) {
      return Response.json({ price: "3500.00", volume: "100", time: new Date(nowMs).toISOString() });
    }
    if (s.includes("kraken.com")) {
      return Response.json({ error: [], result: { XETHZUSD: { c: ["3900.00", "1"], o: "3500.00", v: ["1", "10"] } } });
    }
    return new Response("err", { status: 503 });
  };

  const res = await marketData.fetchLiveMarketQuote("ETH-USD", { fetchImpl: mockFetch, nowMs });
  assert.equal(res.ok, false);
  assert.equal(res.error, "market_data_discrepancy_circuit_breaker");
  assert.ok(res.spread_pct > 2.5);
});

await test("MarketData: returns explicit error on outage/unknown symbol (NEVER fabricated $100)", async () => {
  const mockFetch = async () => new Response("unavailable", { status: 503 });
  const res = await marketData.fetchLiveMarketQuote("FOOBAR-USD", { fetchImpl: mockFetch });
  assert.equal(res.ok, false);
  assert.equal(res.error, "market_data_unavailable");
  assert.equal("price_usd" in res, false);
});

await test("MarketData: rejects stale quotes exceeding freshness window", async () => {
  const nowMs = Date.UTC(2026, 11, 7, 12, 0, 0);
  const staleIso = new Date(nowMs - 600_000).toISOString();
  const mockFetch = async (url) => {
    if (String(url).includes("coinbase.com")) {
      return Response.json({ price: "3500.00", volume: "100", time: staleIso });
    }
    return new Response("err", { status: 503 });
  };
  const res = await marketData.fetchLiveMarketQuote("ETH-USD", { fetchImpl: mockFetch, nowMs, maxAgeSeconds: 120 });
  assert.equal(res.ok, false);
  assert.equal(res.error, "market_data_stale");
});

// ---------------------------------------------------------------------------
// 2. Real Edge DNS-over-HTTPS Resolver (Zero Hardcoded Records)
// ---------------------------------------------------------------------------
await test("EdgeDNS: resolves DoH records with DNSSEC AD flag and automatic Google DoH failover", async () => {
  let cfCalls = 0;
  const mockFetch = async (url) => {
    const s = String(url);
    if (s.includes("cloudflare-dns.com")) {
      cfCalls++;
      return new Response("upstream timeout", { status: 504 });
    }
    if (s.includes("dns.google")) {
      return Response.json({
        Status: 0,
        AD: true,
        CD: false,
        Answer: [{ name: "port4.dev.", type: 1, TTL: 300, data: "1.2.3.4" }]
      });
    }
    return new Response("err", { status: 500 });
  };

  const res = await dnsResolver.resolveEdgeDns("port4.dev", { types: ["A", "MX"], fetchImpl: mockFetch, colo: "FRA" });
  assert.equal(res.ok, true);
  assert.ok(cfCalls > 0);
  assert.equal(res.resolver, "google-doh");
  assert.equal(res.protocol, "DoH");
  assert.equal(res.dnssec_validated, true);
  assert.equal(res.status, "NOERROR");
  assert.equal(res.records[0].value, "1.2.3.4");
});

await test("EdgeDNS: blocks private/reserved domains and fails explicitly when all DoH resolvers fail", async () => {
  const invalid = await dnsResolver.resolveEdgeDns("metadata.internal");
  assert.equal(invalid.ok, false);
  assert.equal(invalid.error, "invalid_domain");

  const failedRes = await dnsResolver.resolveEdgeDns("example.com", {
    fetchImpl: async () => new Response("down", { status: 503 })
  });
  assert.equal(failedRes.ok, false);
  assert.equal(failedRes.error, "dns_resolution_failed");
});

// ---------------------------------------------------------------------------
// 3. Enterprise KMS Encryption (enc:v3), Key Rotation & Plaintext Rejection
// ---------------------------------------------------------------------------
await test("KMS Crypto: versioned enc:v3 key ring, rotation k1->k2, and strict plaintext rejection", async () => {
  const key1 = "k1_enterprise_master_secret_32bytes_min_aaaa";
  const key2 = "k2_enterprise_master_secret_32bytes_min_bbbb";
  const ringV1 = cryptoMod.resolveEncryptionKeyRing({
    ENCRYPTION_KEY_RING_JSON: JSON.stringify({ activeKid: "k1", keys: { k1: key1 } }),
    JWT_SECRET: "jwt_secret_completely_separate_from_kms_keys_999"
  });
  assert.equal(ringV1.dedicatedKeyConfigured, true);
  assert.equal(ringV1.activeKid, "k1");

  const secret = "sk_live_super_secret_upstream_token";
  const ct1 = await cryptoMod.encryptSecretWithKeyRing(secret, ringV1);
  assert.ok(ct1.startsWith("enc:v3:k1:"));

  const pt1 = await cryptoMod.decryptSecretWithKeyRing(ct1, ringV1, { rejectPlaintext: true });
  assert.equal(pt1, secret);

  // Rotate to k2
  const ringV2 = cryptoMod.resolveEncryptionKeyRing({
    ENCRYPTION_KEY_RING_JSON: JSON.stringify({ activeKid: "k2", keys: { k1: key1, k2: key2 } }),
    JWT_SECRET: "jwt_secret_completely_separate_from_kms_keys_999"
  });
  const rotated = await cryptoMod.rotateEncryptedSecret(ct1, ringV2, { rejectPlaintext: true });
  assert.equal(rotated.rotated, true);
  assert.equal(rotated.previousKid, "k1");
  assert.equal(rotated.activeKid, "k2");
  assert.ok(rotated.ciphertext.startsWith("enc:v3:k2:"));

  // Revoke k1: old ciphertext must fail, rotated ciphertext must succeed
  const ringRevoked = cryptoMod.resolveEncryptionKeyRing({
    ENCRYPTION_KEY_RING_JSON: JSON.stringify({ activeKid: "k2", keys: { k2: key2 } }),
    JWT_SECRET: "jwt_secret_completely_separate_from_kms_keys_999"
  });
  await assert.rejects(
    () => cryptoMod.decryptSecretWithKeyRing(ct1, ringRevoked, { rejectPlaintext: true }),
    /not found in active key ring/
  );
  assert.equal(
    await cryptoMod.decryptSecretWithKeyRing(rotated.ciphertext, ringRevoked, { rejectPlaintext: true }),
    secret
  );

  // Plaintext rejection policy
  await assert.rejects(
    () => cryptoMod.decryptSecretWithKeyRing("legacy-plaintext-token", ringRevoked, { rejectPlaintext: true }),
    /Plaintext secrets are rejected/
  );
});

// ---------------------------------------------------------------------------
// 4. Post-Quantum Cryptography (FIPS 204 ML-DSA & FIPS 203 ML-KEM + Hybrid)
// ---------------------------------------------------------------------------
await test("PQ Crypto: real NIST FIPS 204 ML-DSA-65 and ML-DSA-87 sign/verify + tamper detection", async () => {
  for (const alg of ["ML-DSA-65", "ML-DSA-87"]) {
    const { keyPair, exported } = await pqMod.generateMlDsaKeyPair(alg);
    assert.ok(exported.thumbprint.length >= 40);
    const msg = `port4:pq-vector:${alg}:2026`;
    const sig = await pqMod.signMlDsa(alg, keyPair.privateKey, msg);
    assert.equal(await pqMod.verifyMlDsa(alg, exported.publicKeyJwk, msg, sig), true);
    assert.equal(await pqMod.verifyMlDsa(alg, exported.publicKeyJwk, msg + "!", sig), false);
  }
});

await test("PQ Crypto: Hybrid Ed25519 + ML-DSA-65 requires BOTH classical and PQ signatures to pass", async () => {
  const hybridKp = await pqMod.generateHybridSigningKeyPair("ML-DSA-65");
  const payload = JSON.stringify({ action: "settle", amountAtomic: "1000000" });
  const env = await pqMod.signHybrid(hybridKp, payload, "port4-commerce");

  const valid = await pqMod.verifyHybrid(hybridKp.publicBundle, payload, env);
  assert.equal(valid.ok, true);
  assert.equal(valid.classicalValid, true);
  assert.equal(valid.pqValid, true);

  // Tamper classical signature only -> must fail overall
  const badClassical = await pqMod.verifyHybrid(hybridKp.publicBundle, payload, {
    ...env,
    classicalSig: "AAAA" + env.classicalSig.slice(4)
  });
  assert.equal(badClassical.ok, false);
  assert.equal(badClassical.classicalValid, false);
  assert.equal(badClassical.pqValid, true);

  // Tamper PQ signature only -> must fail overall
  const badPq = await pqMod.verifyHybrid(hybridKp.publicBundle, payload, {
    ...env,
    pqSig: "BBBB" + env.pqSig.slice(4)
  });
  assert.equal(badPq.ok, false);
  assert.equal(badPq.classicalValid, true);
  assert.equal(badPq.pqValid, false);
});

await test("PQ Crypto: Hybrid X25519 + ML-KEM-768 and ML-KEM-1024 seal/open round-trip", async () => {
  for (const kemAlg of ["ML-KEM-768", "ML-KEM-1024"]) {
    const recipient = await pqMod.generateHybridKemKeyPair(kemAlg);
    const plaintext = `Port4 quantum-resistant agent secret (${kemAlg})`;
    const sealed = await pqMod.hybridSealMessage(recipient.publicBundle, plaintext);
    assert.equal(sealed.version, "hybrid-kem-v1");
    assert.equal(sealed.kemAlg, kemAlg);

    const opened = await pqMod.hybridOpenMessage(recipient, sealed);
    assert.equal(opened, plaintext);

    // Wrong recipient must fail decapsulation/AEAD
    const wrongRecipient = await pqMod.generateHybridKemKeyPair(kemAlg);
    await assert.rejects(() => pqMod.hybridOpenMessage(wrongRecipient, sealed));
  }
});

await test("PQ Crypto: Cryptographic agility suite negotiation enforces POST_QUANTUM_ONLY", async () => {
  const rejected = pqMod.negotiateCryptoSuite(["classical-compat-v1"], { postQuantumOnly: true });
  assert.equal(rejected, null);

  const selected = pqMod.negotiateCryptoSuite(["classical-compat-v1", "pq-hybrid-v1"], {
    postQuantumOnly: true
  });
  assert.equal(selected?.id, "pq-hybrid-v1");
  assert.equal(selected?.postQuantum, true);
});

// ---------------------------------------------------------------------------
// 5. Tamper-Evident Signed Audit Evidence Chain
// ---------------------------------------------------------------------------
await test("AuditChain: ML-DSA-65 signed hash chain verifies intact and detects single-byte mutation", async () => {
  const { keyPair, exported } = await pqMod.generateMlDsaKeyPair("ML-DSA-65");
  const e1 = await auditMod.createSignedAuditEntry({
    seq: 1,
    eventType: "agent.registered",
    actor: "admin",
    tenantId: "ten_1",
    payload: { agentId: "agt_1" },
    signer: { alg: "ML-DSA-65", keyId: exported.thumbprint, privateKey: keyPair.privateKey }
  });
  const e2 = await auditMod.createSignedAuditEntry({
    seq: 2,
    eventType: "delegation.created",
    actor: "admin",
    tenantId: "ten_1",
    payload: { maxSpendAtomic: "10000000" },
    prevHash: e1.eventHash,
    signer: { alg: "ML-DSA-65", keyId: exported.thumbprint, privateKey: keyPair.privateKey }
  });

  const ok = await auditMod.verifyAuditChain([e1, e2], {
    alg: "ML-DSA-65",
    publicKey: exported.publicKeyJwk
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.checkedCount, 2);

  // Tamper payload in entry 1
  const tampered = [{ ...e1, payloadJson: JSON.stringify({ agentId: "agt_evil" }) }, e2];
  const bad = await auditMod.verifyAuditChain(tampered, {
    alg: "ML-DSA-65",
    publicKey: exported.publicKeyJwk
  });
  assert.equal(bad.valid, false);
  assert.equal(bad.brokenAtSeq, 1);
});

// ---------------------------------------------------------------------------
// 6. Hierarchical Agent Delegation ($100 -> $10 Sub-Agent Enforcement)
// ---------------------------------------------------------------------------
await test("AgentDelegation: enforces tool allowlist, budget, expiry, signature & parent revocation", async () => {
  const secret = "test_delegation_signing_secret_32bytes_minimum";
  const nowMs = Date.UTC(2026, 11, 7, 12, 0, 0);
  const futureIso = new Date(nowMs + 3600_000).toISOString();

  const agentA = {
    id: "agt_parent",
    tenant_id: "ten_1",
    user_id: "usr_1",
    name: "Enterprise Primary Agent",
    description: "",
    key_algorithm: "ML-DSA-65",
    public_key_jwk: "{}",
    pq_public_key_jwk: null,
    key_thumbprint: "tp_a",
    status: "active",
    risk_score: 0,
    max_daily_spend_atomic: "100000000", // $100
    max_per_call_atomic: "10000000",
    allowed_tools_json: JSON.stringify(["market_quote", "edge_dns_lookup"]),
    created_at: new Date(nowMs).toISOString(),
    revoked_at: null
  };
  const agentB = {
    ...agentA,
    id: "agt_sub",
    name: "Sub-Agent B",
    key_thumbprint: "tp_b"
  };

  const delFields = {
    id: "del_1",
    tenantId: "ten_1",
    parentAgentId: "agt_parent",
    delegateAgentId: "agt_sub",
    parentDelegationId: null,
    allowedToolsJson: JSON.stringify(["market_quote"]),
    maxSpendAtomic: "10000000", // $10
    maxPerCallAtomic: "2000000", // $2
    depth: 1,
    expiresAt: futureIso
  };
  const sig = await agentMod.signDelegationHmac(secret, delFields);

  const delRecord = {
    id: delFields.id,
    tenant_id: delFields.tenantId,
    parent_agent_id: delFields.parentAgentId,
    delegate_agent_id: delFields.delegateAgentId,
    parent_delegation_id: null,
    allowed_tools_json: delFields.allowedToolsJson,
    max_spend_atomic: delFields.maxSpendAtomic,
    spent_atomic: "8500000", // $8.50 already spent
    max_per_call_atomic: delFields.maxPerCallAtomic,
    depth: 1,
    expires_at: futureIso,
    status: "active",
    delegation_signature: sig,
    signature_alg: "HMAC-SHA256",
    created_at: new Date(nowMs).toISOString(),
    revoked_at: null
  };

  const agents = new Map([
    [agentA.id, agentA],
    [agentB.id, agentB]
  ]);

  // Allowed call ($1.00 on market_quote)
  const okRes = await agentMod.evaluateDelegationChain({
    chain: [delRecord],
    agentsById: agents,
    toolName: "market_quote",
    amountAtomic: "1000000",
    signingSecret: secret,
    nowMs
  });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.remainingSpendAtomic, "500000");

  // Denied: unauthorized tool
  const badTool = await agentMod.evaluateDelegationChain({
    chain: [delRecord],
    agentsById: agents,
    toolName: "edge_dns_lookup",
    amountAtomic: "1000000",
    signingSecret: secret,
    nowMs
  });
  assert.equal(badTool.ok, false);
  assert.equal(badTool.reason, "tool_not_permitted_by_delegation");

  // Denied: budget exhausted ($2.00 + $8.50 > $10.00)
  const overBudget = await agentMod.evaluateDelegationChain({
    chain: [delRecord],
    agentsById: agents,
    toolName: "market_quote",
    amountAtomic: "2000000",
    signingSecret: secret,
    nowMs
  });
  assert.equal(overBudget.ok, false);
  assert.equal(overBudget.reason, "delegation_budget_exhausted");

  // Denied: expired
  const expired = await agentMod.evaluateDelegationChain({
    chain: [delRecord],
    agentsById: agents,
    toolName: "market_quote",
    amountAtomic: "1000000",
    signingSecret: secret,
    nowMs: nowMs + 7200_000
  });
  assert.equal(expired.ok, false);
  assert.equal(expired.reason, "delegation_expired");

  // Denied: parent revoked
  const revokedParentAgents = new Map([
    [agentA.id, { ...agentA, status: "revoked" }],
    [agentB.id, agentB]
  ]);
  const parentRevoked = await agentMod.evaluateDelegationChain({
    chain: [delRecord],
    agentsById: revokedParentAgents,
    toolName: "market_quote",
    amountAtomic: "1000000",
    signingSecret: secret,
    nowMs
  });
  assert.equal(parentRevoked.ok, false);
  assert.equal(parentRevoked.reason, "parent_agent_inactive_or_revoked");
});

// ---------------------------------------------------------------------------
// 7. Zero-Trust Policy Engine & Agent Risk Scoring
// ---------------------------------------------------------------------------
await test("Policy & Risk: evaluates deny-overrides, PQ requirement, and risk blocking", async () => {
  const rules = [
    {
      id: "pol_1",
      tenant_id: "ten_1",
      name: "Block simulated payments in prod",
      effect: "deny",
      priority: 10,
      conditions_json: JSON.stringify({ blockSimulated: true }),
      is_active: 1
    },
    {
      id: "pol_2",
      tenant_id: "ten_1",
      name: "Require PQ for high-value tools",
      effect: "deny",
      priority: 20,
      conditions_json: JSON.stringify({ requirePostQuantum: true, minAmountAtomic: "1000000" }),
      is_active: 1
    }
  ];

  const simDenied = policyMod.evaluateZeroTrustPolicy(rules, {
    tenantId: "ten_1",
    toolName: "market_quote",
    amountAtomic: "1000",
    network: "eip155:8453",
    isSimulatedPayment: true
  });
  assert.equal(simDenied.allowed, false);
  assert.equal(simDenied.matchedRuleId, "pol_1");

  const pqAllowed = policyMod.evaluateZeroTrustPolicy(rules, {
    tenantId: "ten_1",
    toolName: "market_quote",
    amountAtomic: "5000000",
    network: "eip155:8453",
    isPostQuantumAuth: true,
    isSimulatedPayment: false
  });
  assert.equal(pqAllowed.allowed, true);

  const riskHigh = riskMod.evaluateAgentRisk({
    amountAtomic: "20000000",
    agentMaxPerCallAtomic: "10000000",
    recentReplayAttempts: 3,
    requirePostQuantum: true,
    postQuantumAuthenticated: false
  });
  assert.equal(riskHigh.level, "critical");
  assert.equal(riskHigh.decision, "block");
  assert.ok(riskHigh.score >= 75);
});

// ---------------------------------------------------------------------------
// 8. Honest Health Reporting & Strict Staging/Production Isolation
// ---------------------------------------------------------------------------
await test("Health & Wrangler: honest capability states and strict staging/prod isolation", async () => {
  const report = await healthMod.buildHealthReport({
    X402_NETWORK: "eip155:84532",
    ENVIRONMENT: "staging",
    JWT_SECRET: "0123456789abcdef0123456789abcdef"
  });
  assert.equal(report.capabilities.kmsEncryption.status, "degraded");
  assert.equal(report.capabilities.tempoMpp.status, "implemented");
  assert.equal(report.capabilities.postQuantumCrypto.status, "operational");

  // Verify wrangler.jsonc staging does NOT share D1, KV, or Queue with production
  const rawWrangler = fs.readFileSync(path.join(ROOT, "wrangler.jsonc"), "utf8");
  const stripped = rawWrangler.replace(/^\s*\/\/.*$/gm, "");
  const cfg = JSON.parse(stripped);
  const prodDb = cfg.d1_databases[0];
  const stgDb = cfg.env.staging.d1_databases[0];
  assert.notEqual(stgDb.database_id, prodDb.database_id, "Staging D1 database_id must not equal production");
  assert.notEqual(stgDb.database_name, prodDb.database_name, "Staging D1 database_name must not equal production");

  const prodKv = cfg.kv_namespaces[0];
  const stgKv = cfg.env.staging.kv_namespaces[0];
  assert.notEqual(stgKv.id, prodKv.id, "Staging KV namespace id must not equal production");

  const prodQueue = cfg.queues.producers[0].queue;
  const stgQueue = cfg.env.staging.queues.producers[0].queue;
  assert.notEqual(stgQueue, prodQueue, "Staging Queue must not equal production");
  assert.notEqual(
    cfg.env.staging.queues.consumers[0].dead_letter_queue,
    cfg.queues.consumers[0].dead_letter_queue,
    "Staging DLQ must not equal production"
  );
});

fs.rmSync(BUILD_DIR, { recursive: true, force: true });

console.log(`\nEnterprise & PQ Suite Results: PASSED=${passed} FAILED=${failed}`);
if (failed > 0) {
  process.exit(1);
}
