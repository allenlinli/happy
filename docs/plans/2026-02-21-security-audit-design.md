# Security Audit Design: Happy Coder

**Date:** 2026-02-21
**Scope:** Broad full-spectrum audit, source code + shallow dependency scan
**Output:** Prioritized findings report (no code changes)

## Project Context

Happy Coder is a monorepo (yarn workspaces, TypeScript) providing mobile/web/CLI clients for Claude Code & Codex with E2E encryption.

- **happy-app**: React Native/Expo + Tauri desktop client
- **happy-cli**: CLI wrapper for Claude Code/Codex
- **happy-agent**: Remote agent control
- **happy-server**: Fastify 5 backend (Prisma, PostgreSQL, Redis, Socket.IO)
- **happy-wire**: Shared protocol/encryption layer

## Approach: Parallel Agent Swarm

Five specialized agents run concurrently, each targeting a security domain.

### Agent 1: OWASP Top 10 Review (`security-auditor`)

- Injection (SQL, command, template)
- XSS and output encoding
- SSRF and open redirects
- Broken access control
- Security misconfiguration
- Scope: all `packages/*/src/**/*.ts`

### Agent 2: Crypto & Auth Deep Dive (`penetration-tester`)

- E2E encryption protocol correctness (TweetNaCl, AES-256-GCM, privacy-kit)
- Key derivation and management (`HANDY_MASTER_SECRET`)
- Nonce/IV reuse risks
- Challenge-response authentication
- Session and token management
- Scope: `happy-wire/`, `happy-server/` auth + crypto modules

### Agent 3: Server & Infra Hardening (`code-reviewer`)

- CORS configuration
- HTTP security headers
- Rate limiting
- Input validation and error handling
- Docker image security (base images, USER, secrets in layers)
- CI/CD workflow security
- Scope: `happy-server/`, `Dockerfile*`, `.github/workflows/`

### Agent 4: Dependency CVEs (`scanning-with-trivy`)

- Known vulnerabilities in npm packages
- Docker image CVEs
- Scope: `yarn.lock`, `Dockerfile*`

### Agent 5: Secrets Leakage (`scanning-secrets`)

- Hardcoded credentials or API keys
- `.env` file exposure
- Git history secrets
- Scope: entire repository

## Findings Format

```
Finding ID: SEC-NNN
Severity: CRITICAL | HIGH | MEDIUM | LOW | INFO
Category: Crypto | Injection | Config | Secrets | Dependencies
Location: file:line
Description: What's wrong
Impact: What could happen
Remediation: How to fix
```

## Out of Scope

- Production infrastructure/live servers
- Active exploitation against live endpoints
- Deep transitive dependency analysis
- License compliance
