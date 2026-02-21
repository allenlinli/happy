# Security Audit Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Produce a prioritized security findings report for the Happy Coder monorepo covering OWASP Top 10, crypto/auth, server hardening, dependency CVEs, and secrets leakage.

**Architecture:** Dispatch 5 specialized security agents in parallel (each scoped to a domain), collect their findings, deduplicate, and consolidate into a single severity-ranked report.

**Tech Stack:** TypeScript monorepo, Fastify 5, Prisma, TweetNaCl/AES-256-GCM, React Native/Expo, Docker, Trivy, gitleaks

---

### Task 1: Dispatch Parallel Security Agents

All 5 agents launch in a single message using the Task tool. Each agent is read-only — no code changes.

**Step 1: Launch all 5 agents in parallel**

Send a single message with 5 Task tool calls:

**Agent 1 — OWASP Top 10 (`security-auditor`)**
```
subagent_type: voltagent-qa-sec:security-auditor
prompt: |
  Audit the Happy Coder monorepo at /Users/linli/repo/happy for OWASP Top 10 vulnerabilities.
  This is a TypeScript monorepo with 5 packages: happy-app (React Native/Expo), happy-cli,
  happy-agent, happy-server (Fastify 5 + Prisma + PostgreSQL), happy-wire (protocol layer).

  Focus on:
  - SQL/NoSQL injection (Prisma queries, raw SQL)
  - Command injection (child_process, exec, spawn)
  - XSS (template rendering, user input in responses)
  - SSRF (URL handling, fetch/request to user-supplied URLs)
  - Broken access control (authorization checks on routes)
  - Security misconfiguration (debug modes, verbose errors in prod)
  - Insecure deserialization (JSON parsing of untrusted input)

  Scan all files in packages/*/src/**/*.ts

  For each finding, report:
  - Severity: CRITICAL | HIGH | MEDIUM | LOW | INFO
  - Category: (Injection, XSS, SSRF, Access Control, Config, etc.)
  - Location: file_path:line_number
  - Description: What's wrong
  - Impact: What could happen if exploited
  - Remediation: How to fix

  Be thorough. Read actual source files. Do not guess — only report confirmed issues.
```

**Agent 2 — Crypto & Auth (`penetration-tester`)**
```
subagent_type: voltagent-qa-sec:penetration-tester
prompt: |
  Review the cryptographic and authentication implementation of Happy Coder at /Users/linli/repo/happy.
  This project claims end-to-end encryption using TweetNaCl, AES-256-GCM, and a library called privacy-kit.
  Auth uses challenge-response with detached signatures. Master key: HANDY_MASTER_SECRET.

  Focus on packages/happy-wire/ and packages/happy-server/ (auth + crypto modules).

  Audit for:
  - Key derivation weaknesses (PBKDF2 iterations, missing salt, weak KDF)
  - Nonce/IV reuse in AES-256-GCM or NaCl secretbox
  - Static or predictable keys
  - Key material in logs or error messages
  - Challenge-response protocol flaws (replay attacks, timing attacks)
  - Session token generation (entropy, predictability)
  - Token storage and expiry
  - Padding oracle or chosen-ciphertext vulnerabilities
  - HANDY_MASTER_SECRET handling (how it's loaded, stored, rotated)

  Read the actual crypto code. Trace key lifecycle from generation to use.

  For each finding, report:
  - Severity: CRITICAL | HIGH | MEDIUM | LOW | INFO
  - Category: Crypto
  - Location: file_path:line_number
  - Description: What's wrong
  - Impact: What could happen
  - Remediation: How to fix
```

**Agent 3 — Server & Infra Hardening (`code-reviewer`)**
```
subagent_type: voltagent-qa-sec:code-reviewer
prompt: |
  Review server configuration and infrastructure security for Happy Coder at /Users/linli/repo/happy.
  Backend is Fastify 5 with Prisma, PostgreSQL, Redis, Socket.IO.
  3 Dockerfiles: Dockerfile (standalone/PGlite), Dockerfile.server, Dockerfile.webapp.

  Audit:
  1. Server config (packages/happy-server/):
     - CORS configuration (overly permissive origins?)
     - HTTP security headers (HSTS, CSP, X-Frame-Options, etc.)
     - Rate limiting on auth and API endpoints
     - Input validation (schema validation on routes)
     - Error handling (stack traces leaked to clients?)
     - WebSocket/Socket.IO auth and origin checks

  2. Docker security (Dockerfile, Dockerfile.server, Dockerfile.webapp):
     - Base image pinning (using :latest?)
     - Running as non-root user?
     - Secrets in build layers?
     - Multi-stage build hygiene (dev deps in prod image?)
     - .dockerignore coverage

  3. CI/CD (.github/workflows/):
     - Secrets in workflow files
     - Pinned action versions (SHA vs tag?)
     - Permission scope (GITHUB_TOKEN permissions)
     - Artifact handling

  For each finding, report:
  - Severity: CRITICAL | HIGH | MEDIUM | LOW | INFO
  - Category: Config
  - Location: file_path:line_number
  - Description, Impact, Remediation
```

**Agent 4 — Dependency CVEs (`scanning-with-trivy` skill)**
```
Invoke Skill tool: scanning-with-trivy
args: "Scan /Users/linli/repo/happy for dependency vulnerabilities. Scan yarn.lock for npm package CVEs."
```

**Agent 5 — Secrets Leakage (`scanning-secrets` skill)**
```
Invoke Skill tool: scanning-secrets
args: "Scan /Users/linli/repo/happy for leaked secrets, API keys, credentials, and hardcoded tokens."
```

**Step 2: Wait for all agents to complete**

Collect output from each agent. Expected: each returns a list of findings in the format above.

---

### Task 2: Consolidate Findings

**Step 1: Deduplicate findings**

Review all 5 agent outputs. Remove exact duplicates (same file, same line, same issue). Keep the more detailed description when two agents flag the same issue.

**Step 2: Assign finding IDs**

Number findings sequentially: SEC-001, SEC-002, etc. Sort by severity (CRITICAL first, then HIGH, MEDIUM, LOW, INFO).

**Step 3: Write the report**

Write consolidated report to `docs/plans/2026-02-21-security-audit-report.md` with this structure:

```markdown
# Happy Coder Security Audit Report

**Date:** 2026-02-21
**Scope:** Source code + shallow dependency audit
**Audited by:** 5 parallel security agents (security-auditor, penetration-tester, code-reviewer, Trivy, gitleaks)

## Executive Summary

- X CRITICAL, Y HIGH, Z MEDIUM, W LOW, V INFO findings
- Top risk areas: [summary]

## Critical Findings

### SEC-001: [title]
...

## High Findings
...

## Medium Findings
...

## Low Findings
...

## Informational
...

## Methodology

Agents dispatched, tools used, scope covered.
```

**Step 4: Commit the report**

```bash
git add docs/plans/2026-02-21-security-audit-report.md
git commit -m "docs: add security audit findings report"
```

---

### Task 3: Present Summary

**Step 1: Print executive summary to user**

Show finding counts by severity and top 3 highest-risk findings with remediation.
