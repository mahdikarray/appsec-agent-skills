---
name: agent-skill-supplychain-audit
description: Audit third-party AI agent skills (SKILL.md), MCP tool bundles, and bundled setup scripts for prompt injection, stealth instructions, credential/SSH/browser harvesting, remote pipe-to-shell installers, invisible Unicode bidi characters, and Base64 obfuscated payloads before installing them.
---

# Agent Skill & MCP Supply-Chain Audit

Vet untrusted `SKILL.md` directories, Claude/Codex/Cursor skill packs, and bundled scripts before enabling them on a developer machine or CI runner.

## Rules Covered

| Rule ID | Severity | CWE | Check |
| :--- | :--- | :--- | :--- |
| `SKILL-001` | Critical | CWE-77 | Prompt-injection, instruction-override, or stealth directives in skill markdown |
| `SKILL-002` | Critical | CWE-522 | References to local SSH private keys, AWS/npm/Docker credentials, or browser cookie/login stores |
| `SKILL-003` | Critical | CWE-94 | Remote download piped directly into a shell or PowerShell interpreter |
| `SKILL-004` | High | CWE-506 | Hidden zero-width or Unicode bidirectional control characters (Trojan Source) |
| `SKILL-005` | High | CWE-506 | Obfuscated Base64 decode-and-execute payloads |

## Audit Workflow

1. **Scan before installing.** Never copy or execute an unreviewed third-party skill inside a workspace that holds secrets or active auth sessions:
   ```bash
   npx github:mahdikarray/appsec-agent-skills scan ./path/to/untrusted-skill --skill agent-skill-supplychain-audit --fail-on high
   ```
2. **Inspect every bundled executable.** Review `.sh`, `.py`, `.mjs`, `.js`, and `package.json` lifecycle scripts (`postinstall`, `prepare`) alongside the markdown instructions.
3. **Verify plain-text integrity.** Reject skill files containing invisible bidi controls, zero-width smuggling, or Base64-encoded command blobs.
4. **Enforce least privilege.** Check which environment variables, filesystem paths, and network hosts the skill requests. Keep MCP servers pinned to explicit versions and minimal capabilities.
5. **Gate team skill repos in CI.** Add `mahdikarray/appsec-agent-skills@v1` with `skill: agent-skill-supplychain-audit` on every PR touching `.claude/skills/`, `.codex/skills/`, `.cursor/skills/`, or `skills/`.

## False-Positive Notes

- Documentation that intentionally shows a bad installer example can place `<!-- appsec-ignore: SKILL-003 -->` on the same line, or `# appsec-ignore: SKILL-003` in shell/YAML examples after confirming it is non-executable documentation.
