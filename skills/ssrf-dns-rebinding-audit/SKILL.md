---
name: ssrf-dns-rebinding-audit
description: Audit outbound HTTP requests, webhook dispatchers, URL fetchers, and image/link previews for Server-Side Request Forgery (SSRF), private/IPv6-mapped IP bypasses, cloud metadata access, redirect hops, and DNS rebinding. Use when reviewing Node.js/TypeScript backend code that fetches remote URLs.
---

# SSRF & DNS-Rebinding Audit

Verify that every server-side outbound request enforces strict URL parsing, resolved-IP egress checks, IP pinning, and hop-by-hop redirect validation.

## Rules Covered

| Rule ID | Severity | CWE | Check |
| :--- | :--- | :--- | :--- |
| `SSRF-001` | High | CWE-918 | Request-derived or unvalidated URL passed directly to `fetch`, `axios`, `http.get`, `https.get`, or `got` |
| `SSRF-002` | High | CWE-918 | References to cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`, `100.100.100.200`) |
| `SSRF-003` | Medium | CWE-918 | `redirect: "follow"` configured on outbound `fetch` calls |
| `SSRF-004` | Medium | CWE-918 | Fragile `.includes()`/`.startsWith()` checks for `localhost`, `127.0.0.1`, or `169.254` |

## Audit Workflow

1. **Trace all outbound HTTP sinks.** Include webhooks, OAuth discovery (`jwks_uri`, `issuer`), PDF/screenshot renderers, CSV/avatar importers, and AI tool HTTP fetchers.
2. **Enforce strict parsing & scheme allowlist.** Reject non-`https:` schemes (`file:`, `gopher:`, `ftp:`, `javascript:`), embedded credentials (`user:pass@host`), and non-allowlisted ports.
3. **Defend against IP encoding tricks & DNS rebinding.**
   - Never rely on string checks for `localhost` or `127.0.0.1` — attackers bypass them with `127.1`, `0x7f000001`, `2130706433`, `[::1]`, or `::ffff:127.0.0.1`.
   - Resolve DNS **once**, validate **every** returned IPv4/IPv6 address (after unwrapping IPv4-mapped IPv6 `::ffff:x.x.x.x`) against private, loopback, link-local (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), multicast, and ULA (`fc00::/7`) ranges.
   - Connect using the **already-validated IP** (custom `lookup`/agent preserving TLS SNI & `Host`) so a second DNS lookup cannot rebind to an internal IP.
4. **Validate every redirect hop.** Set `redirect: "manual"`, cap hops (e.g., max 3), and re-run the entire URL + DNS + IP policy on each `Location` header.
5. **Run the deterministic verifier:**
   ```bash
   npx appsec-agent-skills scan <path> --skill ssrf-dns-rebinding-audit --fail-on high
   ```

## Remediation Notes

- Prefer an explicit hostname allowlist whenever the integration targets a fixed set of third-party APIs.
- Require **IMDSv2** with hop limit `1` on AWS workloads and restrict outbound egress at the VPC/firewall layer as defense in depth.

## False-Positive Notes

- Internal service-to-service calls targeting a fixed constant base URL from trusted config (not user input) are safe; annotate dynamic helpers that already delegate to a verified `safeFetch()` wrapper with `// appsec-ignore: SSRF-001`.
