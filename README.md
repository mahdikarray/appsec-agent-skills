<p align="center">
  <img src="./assets/banner.svg" alt="appsec-agent-skills banner" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/mahdikarray/appsec-agent-skills/actions/workflows/ci.yml"><img src="https://github.com/mahdikarray/appsec-agent-skills/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/marketplace/actions/appsec-agent-skills-scan"><img src="https://img.shields.io/badge/GitHub%20Marketplace-Action-2088FF?logo=githubactions&logoColor=white" alt="GitHub Marketplace" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue.svg" alt="License: Apache-2.0" /></a>
  <img src="https://img.shields.io/badge/Node-%3E%3D20-339933?logo=node.js&logoColor=white" alt="Node >= 20" />
  <img src="https://img.shields.io/badge/Dependencies-0-10b981" alt="Zero Runtime Dependencies" />
  <img src="https://img.shields.io/badge/MCP-Stdio%20Server-6366f1" alt="MCP Stdio Server" />
  <img src="https://img.shields.io/badge/SARIF-2.1.0-0ea5e9" alt="SARIF 2.1.0" />
</p>

**Installable security-audit Agent Skills (`SKILL.md`) backed by a zero-dependency deterministic static scanner, stdio MCP server, and reusable GitHub Action.**

Most prompt-only AI security checklists cannot prove whether a vulnerability was actually caught or fixed. `appsec-agent-skills` pairs **7 concise, actionable `SKILL.md` playbooks** with **34 deterministic, CWE-mapped rules**, **vulnerable vs. patched regression fixtures**, and **SARIF 2.1.0** output — so AI coding agents and CI pipelines enforce the exact same security bar.

---

## Quick Start (10 seconds)

### Install Agent Skills into Claude Code, Codex, Cursor, Gemini CLI, or Antigravity

```bash
# Clone or run directly via GitHub shorthand
npx github:mahdikarray/appsec-agent-skills install --target claude

# Or install into Codex / Cursor / Gemini / Antigravity / all at once
npx github:mahdikarray/appsec-agent-skills install --target all

# Install a single skill
npx github:mahdikarray/appsec-agent-skills install --target cursor --skill ssrf-dns-rebinding-audit
```

| Target Flag | Destination Directory |
| :--- | :--- |
| `--target claude` | `.claude/skills/<slug>/SKILL.md` |
| `--target codex` | `.codex/skills/<slug>/SKILL.md` |
| `--target cursor` | `.cursor/skills/<slug>/SKILL.md` |
| `--target gemini` | `.gemini/skills/<slug>/SKILL.md` |
| `--target antigravity` | `.agent/skills/<slug>/SKILL.md` |
| `--target all` | All 5 directories above |
| `--target ./custom/dir` | Any custom directory |

### Scan a Repo Locally (Text, JSON, or SARIF 2.1.0)

```bash
# Human-readable report (fails with exit code 1 on high/critical findings)
npx github:mahdikarray/appsec-agent-skills scan ./src --fail-on high

# Filter by skill domain
npx github:mahdikarray/appsec-agent-skills scan ./migrations --skill sql-tenant-rls-audit

# Export SARIF 2.1.0 for GitHub Code Scanning
npx github:mahdikarray/appsec-agent-skills scan . --format sarif --out appsec-results.sarif --fail-on none
```

### Use as a Zero-Dependency Stdio MCP Server

Add to your MCP client config (Claude Code, Cursor, Codex, etc.):

```json
{
  "mcpServers": {
    "appsec-agent-skills": {
      "command": "npx",
      "args": ["-y", "github:mahdikarray/appsec-agent-skills", "mcp"]
    }
  }
}
```

Exposed MCP **tools**:
- `list_security_skills` — lists all 6 skills, rule counts, and CWE coverage
- `get_security_skill` — fetches the full `SKILL.md` checklist and structured rule definitions
- `scan_code_snippet` — scans inline code, SQL, or IAM policy text without touching disk
- `scan_directory` — scans a local file or directory path

Exposed MCP **resources**: `appsec://skills/<slug>` (`text/markdown`).

### Add to GitHub Actions (with optional Code Scanning upload)

```yaml
name: AppSec Audit
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  appsec:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mahdikarray/appsec-agent-skills@v1
        with:
          path: .
          format: sarif
          output-file: appsec-results.sarif
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: appsec-results.sarif
```

---

## Included Skills & Rule Matrix

| Skill Slug | Rules | CWE Coverage | Focus Area |
| :--- | :---: | :--- | :--- |
| [`iam-escalation-audit`](./skills/iam-escalation-audit/SKILL.md) | 4 | `CWE-269`, `CWE-284` | Wildcard actions/resources, `iam:PassRole`, open `sts:AssumeRole` trust policies, IAM policy mutations |
| [`sql-tenant-rls-audit`](./skills/sql-tenant-rls-audit/SKILL.md) | 4 | `CWE-284`, `CWE-426`, `CWE-862`, `CWE-89` | `USING (true)` RLS bypasses, `SECURITY DEFINER` missing `search_path`, missing `FORCE ROW LEVEL SECURITY`, SQL template interpolation |
| [`ssrf-dns-rebinding-audit`](./skills/ssrf-dns-rebinding-audit/SKILL.md) | 4 | `CWE-918` | Dynamic outbound URLs, cloud metadata endpoints (`169.254.169.254`), `redirect: "follow"`, weak substring localhost checks |
| [`jwt-key-rollover-audit`](./skills/jwt-key-rollover-audit/SKILL.md) | 5 | `CWE-347`, `CWE-798` | `alg: "none"`, `jwt.verify()` missing `algorithms`, `jwt.decode()` misuse, weak secret fallbacks, `ignoreExpiration: true` |
| [`cors-csrf-cookie-audit`](./skills/cors-csrf-cookie-audit/SKILL.md) | 4 | `CWE-942`, `CWE-614`, `CWE-352` | Reflected `Origin` with `credentials: true`, wildcard + credentials, disabled `httpOnly`/`secure`, `SameSite=None` without `Secure` |
| [`owasp-node-sec-audit`](./skills/owasp-node-sec-audit/SKILL.md) | 8 | `CWE-78`, `CWE-95`, `CWE-295`, `CWE-338`, `CWE-22`, `CWE-1321`, `CWE-208`, `CWE-1333` | Shell injection, `eval`/`new Function`/`vm`, `rejectUnauthorized: false`, `Math.random` tokens, path traversal, prototype pollution, timing-unsafe secret checks, dynamic `RegExp` |
| [`agent-skill-supplychain-audit`](./skills/agent-skill-supplychain-audit/SKILL.md) | 5 | `CWE-77`, `CWE-522`, `CWE-94`, `CWE-506` | Prompt-injection/stealth directives in `SKILL.md`, credential/SSH/browser harvesting, pipe-to-shell installers, invisible bidi/zero-width chars, Base64 decode-and-execute |

---

## How It Works

```mermaid
flowchart LR
  Dev["Developer / CI / AI Agent"] --> CLI["CLI (src/cli.mjs)"]
  Dev --> MCP["Stdio MCP Server (src/mcp-server.mjs)"]
  Dev --> GHA["GitHub Action (action.yml)"]
  CLI --> Skills["7 SKILL.md Playbooks"]
  CLI --> Engine["Scanner Engine (src/scanner.mjs + src/rules.mjs)"]
  MCP --> Skills
  MCP --> Engine
  GHA --> Engine
  Engine --> Out["Text · JSON · SARIF 2.1.0"]
```

### Inline Suppressions

After documenting a compensating control, suppress a specific rule cleanly:

```js
const value = eval(trustedConstant); // appsec-ignore: NODE-002

// appsec-ignore-next-line: SSRF-001
return validatedInternalFetch(url);
```

SQL (`-- appsec-ignore: RLS-001`) and YAML/Terraform (`# appsec-ignore: IAM-001`) comments are supported as well. Comments are stripped while preserving exact line and column offsets.

---

## Sample Output

```text
[CRITICAL] JWT-002 (CWE-347) fixtures/vulnerable/jwt.mjs:5:3
  jwt.verify() missing explicit algorithms allowlist
  > jwt.verify(token, signingSecret);
  Fix: Pass { algorithms: ["RS256"], issuer: EXPECTED_ISS, audience: EXPECTED_AUD } (or EdDSA/ES256) explicitly to jwt.verify().
```

---

## Local Development & Verification

```bash
git clone https://github.com/mahdikarray/appsec-agent-skills.git
cd appsec-agent-skills

# Runs unit tests (all 29 rules vs vulnerable & patched fixtures), CLI tests,
# real stdio MCP integration test, self-scan, and clean-fixture check.
npm run check
```

Zero `npm install` step required — runs strictly on Node.js 20+ built-ins.

---

## Limitations

This scanner performs fast, deterministic static pattern checks with zero external dependencies. It is designed to **pair** with human/AI code review (`SKILL.md`), runtime tests, and dedicated SAST/DAST/IaC scanners (CodeQL, Semgrep, Checkov) rather than replace full data-flow or taint analysis.

---

## License

[Apache-2.0](./LICENSE) © [Mahdi Karray](https://github.com/mahdikarray)
