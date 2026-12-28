---
name: cors-csrf-cookie-audit
description: Audit CORS middleware, Origin validation, SameSite/HttpOnly/Secure cookie flags, and CSRF protections in Node.js, Express, Fastify, and Next.js apps. Use when reviewing API configuration, session cookies, OAuth callbacks, or cross-origin endpoints.
---

# CORS, CSRF & Cookie-Security Audit

Verify that cross-origin browser requests cannot exfiltrate authenticated data or perform unauthorized state-changing actions.

## Rules Covered

| Rule ID | Severity | CWE | Check |
| :--- | :--- | :--- | :--- |
| `CORS-001` | Critical | CWE-942 | CORS reflects any `Origin` (`origin: true` or echoing `req.headers.origin`) with `credentials: true` |
| `CORS-002` | High | CWE-942 | Wildcard `Access-Control-Allow-Origin: *` paired with `Allow-Credentials: true` |
| `CORS-003` | High | CWE-614 | Session/auth cookies explicitly set `httpOnly: false` or `secure: false` |
| `CORS-004` | Medium | CWE-352 | Cookies use `sameSite: "none"` without `secure: true` |

## Audit Workflow

1. **Inspect CORS policy strictly.**
   - Never combine `credentials: true` with `origin: true`, reflected `req.headers.origin`, or weak regex/substring checks (e.g., `origin.includes("example.com")` allows `https://example.com.evil.test`).
   - Match against an exact `Set` of trusted origins (scheme + host + port) and always send `Vary: Origin`.
2. **Audit cookie attributes.**
   - Auth/session cookies must set `httpOnly: true`, `secure: true` (in production HTTPS), `sameSite: "lax"` (or `"strict"`), narrow `path`, and avoid oversized `domain` scopes unless explicitly required.
   - Prefer `__Host-` prefixed cookies when supported so browsers enforce `Secure`, `Path=/`, and host-only scoping.
3. **Verify CSRF defense on cookie-authenticated mutations.**
   - Reject state-changing `GET` endpoints.
   - Enforce `Origin` / `Sec-Fetch-Site` verification and/or synchronizer/double-submit CSRF tokens for cookie-auth `POST`/`PUT`/`PATCH`/`DELETE` handlers, especially if `sameSite: "none"` is used.
4. **Run the deterministic verifier:**
   ```bash
   npx appsec-agent-skills scan <path> --skill cors-csrf-cookie-audit --fail-on high
   ```

## Remediation Patterns

```ts
const ALLOWED_ORIGINS = new Set(['https://app.example.com']);

app.use(
  cors({
    origin(origin, callback) {
      callback(null, Boolean(origin && ALLOWED_ORIGINS.has(origin)));
    },
    credentials: true,
  })
);
```

## False-Positive Notes

- Non-session preference cookies (e.g., theme or locale) read intentionally by client JS can suppress `CORS-003` with `// appsec-ignore: CORS-003`.
