---
name: sql-tenant-rls-audit
description: Audit multi-tenant SQL schemas, PostgreSQL Row-Level Security (RLS) migrations, SECURITY DEFINER functions, and database query layers for cross-tenant data leaks and SQL injection. Use when reviewing Postgres/Supabase migrations, ORM raw queries, or multi-tenant SaaS backend code.
---

# Multi-Tenant SQL & Row-Level Security Audit

Verify that tenant isolation holds at both the application layer and the PostgreSQL engine layer, including table-owner and function-owner execution paths.

## Rules Covered

| Rule ID | Severity | CWE | Check |
| :--- | :--- | :--- | :--- |
| `RLS-001` | Critical | CWE-284 | `CREATE POLICY ... USING (true)` or `WITH CHECK (true)` |
| `RLS-002` | High | CWE-426 | `SECURITY DEFINER` function without fixed `SET search_path = ...` |
| `RLS-003` | High | CWE-862 | `ENABLE ROW LEVEL SECURITY` without `FORCE ROW LEVEL SECURITY` |
| `RLS-004` | Critical | CWE-89 | Template-literal SQL interpolation inside `query()`, `execute()`, `unsafe()`, or `raw()` |

## Audit Workflow

1. **Inventory every tenant-owned table.** Confirm each table has `ENABLE ROW LEVEL SECURITY` **and** `FORCE ROW LEVEL SECURITY`, plus explicit policies for `SELECT`, `INSERT`, `UPDATE`, and `DELETE`.
2. **Inspect policy predicates.** Reject `USING (true)` and `WITH CHECK (true)` on tenant tables. Confirm `current_setting('app.tenant_id', true)` uses `NULLIF(..., '')` so unset sessions return zero rows instead of failing open or leaking data.
3. **Check `SECURITY DEFINER` and connection roles.**
   - Every `SECURITY DEFINER` function must pin `SET search_path = pg_catalog, public` (or a dedicated schema) and re-check tenant ownership manually.
   - Verify the runtime DB role is **not** a superuser and does **not** hold `BYPASSRLS`.
4. **Verify query parameterization.** Ensure raw SQL never interpolates user input via `${...}` template strings, and confirm `UPDATE`/`DELETE` queries scope both resource ID and `tenant_id`.
5. **Run the deterministic verifier:**
   ```bash
   npx appsec-agent-skills scan <path> --skill sql-tenant-rls-audit --fail-on high
   ```

## Remediation Patterns

```sql
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices FORCE ROW LEVEL SECURITY;

CREATE POLICY invoices_tenant_isolation ON invoices
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
```

- Always set tenant context with `SET LOCAL app.tenant_id = $1` inside a transaction so pooled connections never bleed tenant state between requests.
- Write negative integration tests: authenticate as Tenant A and assert `SELECT`, `UPDATE`, and `DELETE` against Tenant B's ID return zero rows.

## False-Positive Notes

- Public lookup/catalog tables intentionally shared across all tenants can use `-- appsec-ignore: RLS-001` with a comment documenting why the table contains no tenant data.
