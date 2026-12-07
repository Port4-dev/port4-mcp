# Security Policy — Port4 MCP Gateway

## Reporting a Vulnerability

Port4 takes security vulnerabilities in its payment rails, post-quantum cryptography, multi-tenant isolation, and agent delegation engine seriously.

**Do not open a public GitHub issue for security vulnerabilities.**

Instead, report vulnerabilities privately via:
- **Email:** `security@port4.dev` (or `joronimo@port4.dev`)
- **GitHub Security Advisories:** Private vulnerability reporting on `Port4-dev/port4-mcp`

Please include:
1. Affected component(s), endpoint(s), or cryptographic primitive(s).
2. Clear reproduction steps or proof-of-concept.
3. Assessment of impact (e.g., cross-tenant leakage, replay/double-spend, policy bypass, key substitution).

## Response Targets

- **Initial acknowledgment:** within 24 hours.
- **Triage & severity classification (CRITICAL / HIGH / MEDIUM / LOW):** within 72 hours.
- **Remediation & coordinated disclosure:** prioritized by severity, with automated regression tests added before release.

## Scope & Honest Cryptographic Disclosures

- **Post-Quantum Cryptography:** Port4 implements NIST FIPS 203 (ML-KEM-768/1024) and NIST FIPS 204 (ML-DSA-44/65/87) plus Hybrid Ed25519+ML-DSA and X25519+ML-KEM via Web Crypto, cross-validated against OpenSSL 3.5 (`evidence/pq-interop-report.json`). Port4 does **not** claim NIST CMVP FIPS 140-3 laboratory certification.
- **SLH-DSA (NIST FIPS 205):** Currently **unavailable** in the Cloudflare Workers Web Crypto runtime and reported honestly as `slhDsa: false`.
- **Blockchain Settlement Layers:** Port4's post-quantum trust layer protects identity, API authorization, key exchange, and audit evidence. Underlying Ethereum/Base (`secp256k1`) and Solana (`Ed25519`) L1 transaction signatures remain classical until those networks adopt native PQ signatures.
- **Simulated Sandbox Mode:** `/api/sandbox/run` uses simulated off-chain HMAC receipts (`simulated: true`, `realSettlement: false`). Production verification (`/api/sandbox/verify-settlement` and live `/mcp/:tenant`) rejects simulated payloads.
