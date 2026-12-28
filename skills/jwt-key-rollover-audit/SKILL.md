---
name: jwt-key-rollover-audit
description: Audit JWT authentication middleware, OAuth/OIDC verification, and signing key rotation for algorithm confusion, alg:none, jwt.decode misuse, weak secret fallbacks, disabled expiration checks, and untrusted kid/jku/x5u headers. Use when reviewing Node.js/TypeScript auth code or API gateways.
---

# JWT Verification & Key-Rollover Audit

Ensure cryptographic verification, claim binding, and key rotation fail closed under every edge case.

## Rules Covered

| Rule ID | Severity | CWE | Check |
| :--- | :--- | :--- | :--- |
| `JWT-001` | Critical | CWE-347 | `algorithms` allowlist permits `"none"` |
| `JWT-002` | Critical | CWE-347 | `jwt.verify()` called without an explicit `algorithms` allowlist |
| `JWT-003` | High | CWE-347 | `jwt.decode()` used (risk of trusting unverified payload claims) |
| `JWT-004` | High | CWE-798 | Weak hardcoded fallback for `JWT_SECRET`, `JWT_KEY`, or `JWT_SIGNING_KEY` |
| `JWT-005` | High | CWE-347 | `ignoreExpiration: true` disables token expiry enforcement |

## Audit Workflow

1. **Pin algorithms explicitly.** Reject `alg: "none"` and never omit `algorithms` in `jwt.verify()` or `jose.jwtVerify()`. Never mix symmetric (`HS256`) and asymmetric (`RS256`/`ES256`/`EdDSA`) algorithms in the same key resolver.
2. **Enforce core claims.** Validate `issuer`, `audience`, `exp`, and `nbf` (with a small bounded `clockTolerance`, e.g. 5–30 s). Never set `ignoreExpiration: true` on auth paths.
3. **Audit `kid`, `jku`, and `x5u` headers.**
   - Look up `kid` strictly in an in-memory map / JWKS keyed by exact match (`Object.hasOwn(keys, kid)` or `Map.get(kid)`). Never pass `kid` into filesystem paths, SQL queries, or template URLs.
   - Ignore attacker-supplied `jku`, `x5u`, and embedded `jwk` headers unless pinned to a static trusted HTTPS origin.
4. **Verify key rollover lifecycle.**
   - Publish the new public key (`kid: v2`) in JWKS before switching signing traffic.
   - Support bounded JWKS caching with a cooldown on unknown `kid` refreshes (prevents cache-busting DoS).
   - Remove retired keys only after `maxTokenTTL + maxClockSkew` has elapsed.
5. **Run the deterministic verifier:**
   ```bash
   npx appsec-agent-skills scan <path> --skill jwt-key-rollover-audit --fail-on high
   ```

## Remediation Patterns

```ts
import { jwtVerify } from 'jose';

const { payload } = await jwtVerify(token, jwks, {
  algorithms: ['EdDSA'],
  issuer: env.JWT_ISSUER,
  audience: env.JWT_AUDIENCE,
  clockTolerance: 15,
});
```

## False-Positive Notes

- Calling `jwt.decode()` strictly for non-security display/logging *after* cryptographic verification can be annotated with `// appsec-ignore: JWT-003`.
