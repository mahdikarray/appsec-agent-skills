# Contributing

Contributions are welcome — especially new high-precision security rules, false-positive fixes, and fixture improvements.

## Guidelines

1. **Zero runtime dependencies.** Use only Node.js 20+ built-in modules.
2. **Every rule needs proof.** When adding or modifying a rule in `src/rules.mjs`:
   - Map it to an accurate CWE identifier and existing (or new) `skills/<slug>/SKILL.md`.
   - Add a minimal realistic trigger to `fixtures/vulnerable/`.
   - Add its clean, safe counterpart to `fixtures/patched/`.
   - Document any known false-positive edge cases in the skill's `SKILL.md`.
3. **Verify before opening a PR:**
   ```bash
   npm run check
   ```
   All unit, CLI, and MCP tests must pass, `src/` must pass `scan:self`, and `fixtures/patched/` must report 0 findings.
