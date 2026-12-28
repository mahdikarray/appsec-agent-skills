---
name: owasp-node-sec-audit
description: Audit Node.js and TypeScript applications for core OWASP risks including command injection, eval/vm execution, disabled TLS verification, Math.random tokens, path traversal, prototype pollution, timing-unsafe comparisons, and ReDoS. Use during PR reviews, security hardening passes, and pre-release audits.
---

# OWASP Node.js & TypeScript Security Audit

Catch high-impact runtime and API vulnerabilities common in production Node.js, Express, Fastify, NestJS, and Next.js codebases.

## Rules Covered

| Rule ID | Severity | CWE | Check |
| :--- | :--- | :--- | :--- |
| `NODE-001` | Critical | CWE-78 | Dynamic template string passed to `exec()` / `execSync()` |
| `NODE-002` | Critical | CWE-95 | `eval()`, `new Function()`, or `vm.runIn*Context()` |
| `NODE-003` | High | CWE-295 | `rejectUnauthorized: false` disabling TLS certificate verification |
| `NODE-004` | High | CWE-338 | `Math.random()` used for tokens, secrets, nonces, OTPs, session IDs, or API keys |
| `NODE-005` | High | CWE-22 | `path.join()` / `path.resolve()` with unvalidated `req.params`/`req.query`/`req.body` |
| `NODE-006` | High | CWE-1321 | Direct `__proto__` access or `Object.assign({}, req.body)` prototype-pollution patterns |
| `NODE-007` | Medium | CWE-208 | Non-constant-time `===` / `!==` comparison on secrets, signatures, or HMAC values |
| `NODE-008` | Medium | CWE-1333 | Dynamic `new RegExp()` constructed from untrusted input |

## Audit Workflow

1. **Command & code execution:** Replace `exec`/`execSync` with `execFile`/`spawn(..., { shell: false })` and an explicit argument array. Remove `eval`, `new Function`, and `vm` sandboxing of untrusted code.
2. **Filesystem & object boundaries:**
   - Resolve `baseDir` and `targetPath` with `path.resolve()`, reject null bytes, and assert `targetPath.startsWith(baseDir + path.sep)` before reading or writing.
   - Reject `__proto__`, `constructor`, and `prototype` keys during object merges/lookups, or validate payloads with a strict schema (Zod/TypeBox/JSON Schema).
3. **Cryptography & transport:**
   - Use `node:crypto` (`randomBytes`, `randomUUID`, `randomInt`) for all security-sensitive identifiers.
   - Use `crypto.timingSafeEqual()` after verifying equal byte lengths when comparing HMACs, webhook signatures, or API tokens.
   - Never ship `rejectUnauthorized: false` or `NODE_TLS_REJECT_UNAUTHORIZED=0` outside isolated local test harnesses.
4. **Availability & error hygiene:** Replace dynamic regexes with fixed string checks or escaped/bounded patterns, and avoid returning raw stack traces or secret-bearing error objects to clients.
5. **Run the deterministic verifier:**
   ```bash
   npx appsec-agent-skills scan <path> --skill owasp-node-sec-audit --fail-on high
   ```

## False-Positive Notes

- Use `// appsec-ignore: NODE-00X` only after documenting the compensating control (for example, strict schema allowlisting or canonical path containment immediately preceding the line).
