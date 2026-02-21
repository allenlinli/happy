# Happy Coder Security Audit Report

**Date:** 2026-02-21
**Scope:** Source code + shallow dependency audit
**Audited by:** 5 parallel security agents (security-auditor, penetration-tester, code-reviewer, Trivy, gitleaks)

---

## Executive Summary

- **4 CRITICAL**, **9 HIGH**, **13 MEDIUM**, **8 LOW**, **1 INFO** findings
- **13 dependency CVEs** (1 critical, 12 high)
- **87 gitleaks findings** (mostly false positives in test fixtures/docs; ~5 require review)

**Top risk areas:**
1. **Authentication protocol** — client-controlled challenge enables replay attacks
2. **CORS misconfiguration** — wildcard origin + credentials on Socket.IO enables cross-site WebSocket hijacking
3. **No rate limiting** — all endpoints unprotected against brute-force/DoS
4. **Server-side key management** — single master secret, no rotation, no startup validation

---

## Critical Findings

### SEC-001: Challenge-Response Auth Allows Replay Attacks

**Severity:** CRITICAL | **Category:** Crypto/Auth
**Location:** `packages/happy-server/sources/app/api/routes/authRoutes.ts:9-39`

The `/v1/auth` endpoint accepts a client-generated challenge. The server never issues the challenge — the client creates it, signs it, and sends both. No nonce tracking, no expiry, no deduplication. An intercepted `{publicKey, challenge, signature}` tuple can be replayed indefinitely to obtain fresh auth tokens.

**Impact:** Permanent authentication replay from a single captured request.
**Remediation:** Server-issued challenges with time-bound, single-use nonces. Two-step flow: server issues challenge, client signs, server verifies and deletes.

---

### SEC-002: Socket.IO CORS Wildcard with credentials true

**Severity:** CRITICAL | **Category:** Config
**Location:** `packages/happy-server/sources/app/api/socket.ts:18-23`

Socket.IO configured with origin wildcard plus credentials true. Socket.IO internally reflects the requesting origin, effectively allowing any website to make credentialed WebSocket connections.

**Impact:** Cross-site WebSocket hijacking — any malicious page can receive real-time session/message updates for logged-in users.
**Remediation:** Replace wildcard origin with explicit allowlist of trusted origins.

---

### SEC-003: Remote Command Execution via RPC Bash Handler (By Design)

**Severity:** CRITICAL | **Category:** Injection
**Location:** `packages/happy-cli/src/modules/common/registerCommonHandlers.ts:151-231`

The bash RPC handler passes client-supplied command strings directly to a shell for execution. This is the intended functionality (remote Claude Code control), but represents maximum impact if auth is compromised.

**Impact:** Full system command execution on the host machine.
**Remediation:** Audit logging for all executed commands. Consider command allowlisting or sandboxing. Ensure RPC channel relies on verified E2E encryption (ties back to SEC-001).

---

### SEC-004: Critical Dependency CVE — fast-xml-parser Entity Encoding Bypass

**Severity:** CRITICAL | **Category:** Dependencies
**Location:** yarn.lock — fast-xml-parser 4.5.3

CVE-2026-25896: Entity encoding bypass via regex injection. Fixed in 5.3.5.

**Impact:** XML injection attacks if this parser processes untrusted XML input.
**Remediation:** Update fast-xml-parser to 5.3.5 or later.

---

## High Findings

### SEC-005: SSRF via Client-Supplied RevenueCat API Key

**Severity:** HIGH | **Category:** SSRF
**Location:** `packages/happy-server/sources/app/api/routes/voiceRoutes.ts:44-53`

Client sends revenueCatPublicKey in request body; server uses it as Authorization Bearer for RevenueCat API calls. Attacker can supply any valid key to bypass subscription validation and obtain unlimited ElevenLabs voice tokens.

**Remediation:** Store RevenueCat API key server-side as env var. Never accept auth credentials from clients.

---

### SEC-006: No Rate Limiting on Any Endpoint

**Severity:** HIGH | **Category:** Config
**Location:** `packages/happy-server/sources/app/api/api.ts`

Zero rate limiting across the entire server. Auth endpoints are fully exposed to brute-force.

**Remediation:** Install @fastify/rate-limit. Aggressive limits on auth (5-10 req/min/IP), moderate globally.

---

### SEC-007: Wildcard CORS on HTTP API

**Severity:** HIGH | **Category:** Config
**Location:** `packages/happy-server/sources/app/api/api.ts:39-43`

Origin wildcard and allowedHeaders wildcard on the HTTP API. Any website can make cross-origin requests.

**Remediation:** Restrict to specific origins like app.happy.engineering.

---

### SEC-008: No HTTP Security Headers

**Severity:** HIGH | **Category:** Config
**Location:** `packages/happy-server/sources/app/api/api.ts`, `Dockerfile.webapp` (nginx)

No @fastify/helmet, no security headers on API or webapp. Missing HSTS, CSP, X-Frame-Options, X-Content-Type-Options.

**Remediation:** Install @fastify/helmet for API. Add add_header directives to nginx config.

---

### SEC-009: Unbounded Token Cache — Memory DoS

**Severity:** HIGH | **Category:** Config/Auth
**Location:** `packages/happy-server/sources/app/auth/auth.ts:69-107`

Token cache grows forever with no TTL, no max size, no eviction. Stolen tokens valid indefinitely.

**Remediation:** Use the existing LRU at sources/utils/lru.ts. Add TTL (24h) and max size (50K entries).

---

### SEC-010: HANDY_MASTER_SECRET in Git-Tracked .env.dev

**Severity:** HIGH | **Category:** Secrets
**Location:** `packages/happy-server/.env.dev:2`

Master secret placeholder committed to git. .gitignore excludes .env but not .env.dev.

**Remediation:** Add .env.dev to .gitignore. Use .env.dev.example with placeholder.

---

### SEC-011: No Startup Validation of HANDY_MASTER_SECRET

**Severity:** HIGH | **Category:** Crypto
**Location:** `packages/happy-server/sources/modules/encrypt.ts:7`, `packages/happy-server/sources/app/auth/auth.ts:30,41`

Uses TypeScript non-null assertion on the env var. If unset, undefined is passed to key derivation — could produce predictable keys.

**Remediation:** Fail loudly at startup if secret is missing or shorter than 32 characters.

---

### SEC-012: Docker Containers Run as Root

**Severity:** HIGH | **Category:** Config
**Location:** `Dockerfile:39-57`, `Dockerfile.server:37-56`

No USER directive in runtime stages. Node.js runs as root inside containers.

**Remediation:** Add non-root user and USER directive to runtime stages.

---

### SEC-013: .dockerignore Missing .env Files

**Severity:** HIGH | **Category:** Config
**Location:** `.dockerignore:1-7`

Does not exclude .env files, .pem, or .key files. Secrets may be sent to Docker build context and baked into image layers.

**Remediation:** Add .env patterns, .pem, and .key to .dockerignore.

---

## Medium Findings

### SEC-014: SSRF via Unvalidated agentId in ElevenLabs URL

**Severity:** MEDIUM | **Category:** SSRF
**Location:** `packages/happy-server/sources/app/api/routes/voiceRoutes.ts:83-84`

agentId string interpolated into URL without format validation. Query parameter injection possible.

**Remediation:** Validate with strict regex. Use URLSearchParams for query construction.

---

### SEC-015: Terminal Auth Request Has No Server-Side Expiry

**Severity:** MEDIUM | **Category:** Auth
**Location:** `packages/happy-server/sources/app/api/routes/authRoutes.ts:60-87`

terminalAuthRequest records persist indefinitely. Client has 2-min timeout but server enforces nothing.

**Remediation:** Add createdAt check. Reject requests older than 5 minutes. Periodic cleanup job.

---

### SEC-016: CLI Credential File World-Readable (0o644)

**Severity:** MEDIUM | **Category:** Crypto
**Location:** `packages/happy-cli/src/persistence.ts:477-495`

writeFile without mode option. Default umask creates 0o644. Compare: happy-agent correctly uses 0o600.

**Remediation:** Add mode 0o600 to both writeFile calls.

---

### SEC-017: Auth Polling Race — Token Retrievable by Any Party with Public Key

**Severity:** MEDIUM | **Category:** Auth
**Location:** `packages/happy-server/sources/app/api/routes/authRoutes.ts:60-87`, `packages/happy-agent/src/auth.ts:53`

Anyone with the public key (visible in QR codes, logs) can poll the auth endpoint and retrieve the plaintext token before the legitimate client.

**Remediation:** Delete/mark record as consumed after first retrieval. Add unique polling secret.

---

### SEC-018: Single Master Secret for All Cryptographic Purposes

**Severity:** MEDIUM | **Category:** Crypto
**Location:** `packages/happy-server/sources/modules/encrypt.ts:7`, `packages/happy-server/sources/app/auth/auth.ts:30,41`

HANDY_MASTER_SECRET used for encryption, persistent tokens, and ephemeral tokens. Single compromise breaks all three.

**Remediation:** Separate secrets per purpose, or document single-point-of-failure risk.

---

### SEC-019: No Key Rotation Mechanism

**Severity:** MEDIUM | **Category:** Crypto
**Location:** `packages/happy-server/sources/modules/encrypt.ts:1-26`

No key versioning, no migration path. Rotating the master secret invalidates all tokens and makes encrypted data unrecoverable.

**Remediation:** Add key versioning. Store version alongside encrypted data. Support decryption with old keys.

---

### SEC-020: Unauthenticated Debug Logging Endpoint

**Severity:** MEDIUM | **Category:** Config
**Location:** `packages/happy-server/sources/app/api/routes/devRoutes.ts:7-53`

When DANGEROUSLY_LOG_TO_SERVER_FOR_AI_AUTO_DEBUGGING is set, unauthenticated POST endpoint accepts arbitrary log messages. Log injection and disk exhaustion possible.

**Remediation:** Add preHandler authenticate. Guard against production environments.

---

### SEC-021: 100MB Body Size Limit

**Severity:** MEDIUM | **Category:** Config
**Location:** `packages/happy-server/sources/app/api/api.ts:37`

Combined with no rate limiting, enables memory exhaustion attacks.

**Remediation:** Reduce default to 1-5MB. Increase per-route where needed.

---

### SEC-022: Metrics Server Exposed on 0.0.0.0:9090 Without Auth

**Severity:** MEDIUM | **Category:** Config
**Location:** `packages/happy-server/sources/monitoring/metrics.ts:48`

Prometheus metrics publicly accessible. Exposes internal operational data.

**Remediation:** Bind to 127.0.0.1 or private network interface.

---

### SEC-023: Redis Connection Without TLS

**Severity:** MEDIUM | **Category:** Config
**Location:** `packages/happy-server/sources/storage/redis.ts:1-3`

Redis client uses unencrypted connection. Eager module-level init crashes in standalone mode.

**Remediation:** Use lazy initialization. Support rediss:// URLs for TLS.

---

### SEC-024: Nginx Webapp Missing Security Headers

**Severity:** MEDIUM | **Category:** Config
**Location:** `Dockerfile.webapp:50-92`

SPA served without CSP, X-Frame-Options, X-Content-Type-Options, HSTS.

**Remediation:** Add add_header directives to nginx config block.

---

### SEC-025: Docker Base Images Not Pinned to Digest

**Severity:** MEDIUM | **Category:** Config
**Location:** `Dockerfile:5`, `Dockerfile.server:2,37`, `Dockerfile.webapp:2,42`

All images use mutable tags (node:20, nginx:alpine). Supply chain risk.

**Remediation:** Pin to SHA256 digests.

---

### SEC-026: GitHub Actions Not Pinned to SHA

**Severity:** MEDIUM | **Category:** Config
**Location:** `.github/workflows/cli-smoke-test.yml:25-26`, `.github/workflows/typecheck.yml:20-24`

Actions referenced by v4 tags. Supply chain attack vector.

**Remediation:** Pin to full SHA digests with version comments.

---

## Low Findings

### SEC-027: 404 Handler Logs Full Request Headers (Including Auth Tokens)

**Location:** `packages/happy-server/sources/app/api/utils/enableErrorHandlers.ts:48`
**Remediation:** Remove/mask Authorization header from logs.

### SEC-028: Auth Decorator Logs First 43 Characters of Token

**Location:** `packages/happy-server/sources/app/api/utils/enableAuthentication.ts:9`
**Remediation:** Log only presence/absence of header.

### SEC-029: GitHub OAuth State Token Logged in Plaintext

**Location:** `packages/happy-server/sources/app/api/routes/connectRoutes.ts:101`
**Remediation:** Log truncated/hashed version only.

### SEC-030: Auth Debug Query Leaks Cross-User Public Keys

**Location:** `packages/happy-server/sources/app/api/routes/authRoutes.ts:151-156`
**Remediation:** Remove debug query or restrict to dev environments.

### SEC-031: WebSocket Auth Has No Session/Machine Binding

**Location:** `packages/happy-server/sources/app/api/socket.ts:37-74`
**Remediation:** Validate claimed sessionId/machineId belong to authenticated userId.

### SEC-032: File Serving Missing Content-Type and nosniff

**Location:** `packages/happy-server/sources/app/api/api.ts:60-74`
**Remediation:** Set Content-Type by extension. Add X-Content-Type-Options nosniff.

### SEC-033: Internal User ID Sent to External RevenueCat API

**Location:** `packages/happy-server/sources/app/api/routes/voiceRoutes.ts:45`
**Remediation:** Use hashed/anonymized identifier for external APIs.

### SEC-034: No Explicit Permissions Block in GitHub Workflows

**Location:** `.github/workflows/*.yml`
**Remediation:** Add permissions contents read to each workflow.

---

## Informational

### SEC-035: Version Endpoint Accepts Unvalidated Semver String

**Location:** `packages/happy-server/sources/app/api/routes/versionRoutes.ts:7-45`
**Remediation:** Add semver regex validation to Zod schema.

---

## Dependency CVEs (Trivy)

| CVE | Package | Installed | Fixed | Severity |
|-----|---------|-----------|-------|----------|
| CVE-2026-25896 | fast-xml-parser | 4.5.3 | 5.3.5 | CRITICAL |
| CVE-2026-25547 | @isaacs/brace-expansion | 5.0.0 | 5.0.1 | HIGH |
| CVE-2026-25536 | @modelcontextprotocol/sdk | 1.25.3 | 1.26.0 | HIGH |
| CVE-2026-25639 | axios | 1.13.4 | 1.13.5 | HIGH |
| CVE-2026-26278 | fast-xml-parser | 4.5.3 | 5.3.6 | HIGH |
| CVE-2026-26996 | minimatch | 10.1.1, 3.1.2, 9.0.5 | 10.2.1 | HIGH |
| CVE-2020-15138 | prismjs | 1.17.1 | 1.21.0 | HIGH |
| CVE-2021-23341 | prismjs | 1.17.1 | 1.23.0 | HIGH |
| CVE-2021-32723 | prismjs | 1.17.1 | 1.24.0 | HIGH |
| CVE-2022-23647 | prismjs | 1.17.1 | 1.27.0 | HIGH |
| CVE-2026-26960 | tar | 7.5.7 | 7.5.8 | HIGH |

---

## Secrets Scan (gitleaks)

**87 total findings** across 21 files. Breakdown:
- generic-api-key: 61 (mostly test fixtures, docs, example sessions)
- jwt: 16 (test data, example session logs)
- gcp-api-key: 10 (google-services.json — Firebase config, public by design)

**Files requiring manual review:**
- `expo-app/sources/trash/test-clawdbot-auth.ts` — may contain real test credentials
- `scripts/test-specific-key.mjs`, `scripts/test-web-auth.mjs`, `scripts/test-web-client-exact-flow.mjs` — test scripts with potential real keys
- `packages/happy-cli/.env.dev`, `packages/happy-cli/.env.dev-local-server` — development env files in git

**Recommendation:** Review the 5 flagged files manually. Baseline confirmed false positives with .gitleaks.toml.

---

## Positive Observations

1. **Prisma ORM** used consistently — no raw SQL injection vectors found
2. **Zod input validation** on all HTTP route handlers
3. **Resource authorization** checks (accountId: userId) consistently applied
4. **No dynamic code execution** — no dangerous patterns in application code
5. **E2E encryption design is sound** — server stores opaque encrypted blobs
6. **Nonce generation correct** — random nonces of proper length for both NaCl and AES-GCM
7. **Key derivation uses HMAC-SHA512 tree** with proper domain separation
8. **GitHub webhook signature verification** implemented correctly
9. **Error handler hides 5xx stack traces** from clients
10. **Optimistic concurrency** via version checking on mutations

---

## Priority Remediation Roadmap

### Week 1 (Critical/Urgent)
1. SEC-001: Fix auth protocol — server-issued challenges
2. SEC-002: Restrict Socket.IO CORS origins
3. SEC-005/SEC-007: Fix RevenueCat SSRF + restrict HTTP CORS
4. SEC-006: Add rate limiting (@fastify/rate-limit)
5. SEC-010: Remove .env.dev from git, add to .gitignore

### Week 2 (High)
6. SEC-008: Install @fastify/helmet for security headers
7. SEC-009/SEC-011: Bound token cache + validate master secret at startup
8. SEC-012/SEC-013: Docker non-root user + fix .dockerignore
9. SEC-004 + dep CVEs: Update vulnerable packages

### Week 3 (Medium)
10. SEC-015-019: Auth expiry, credential permissions, key rotation design
11. SEC-020-026: Debug endpoint auth, body limits, metrics binding, image pinning
12. Gitleaks: Review flagged files, set up pre-commit hook, baseline false positives

### Ongoing
13. SEC-027-034: Remove sensitive data from logs
14. Set up CI integration for Trivy + gitleaks

---

## Methodology

| Agent | Domain | Tool Count | Duration |
|-------|--------|------------|----------|
| security-auditor | OWASP Top 10 | 58 tools | ~3 min |
| penetration-tester | Crypto and Auth | 64 tools | ~3 min |
| code-reviewer | Server and Infra | 49 tools | ~3 min |
| Trivy v0.69.1 | Dependency CVEs | filesystem scan | ~30s |
| gitleaks v8.30.0 | Secrets leakage | full repo detect | ~10s |

All agents ran in parallel. Total wall-clock time: ~3.5 minutes.
