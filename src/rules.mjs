const JS_TS_EXTS = ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx'];
const SQL_EXTS = ['.sql'];
const IAM_EXTS = ['.json', '.yaml', '.yml', '.tf', '.js', '.mjs', '.cjs', '.ts'];
const SKILL_EXTS = ['.md', '.sh', '.bash', '.py', '.js', '.mjs', '.cjs', '.ts', '.yaml', '.yml'];

export const SEVERITY_RANK = Object.freeze({
  medium: 1,
  high: 2,
  critical: 3,
});

function offsetToLineCol(text, index) {
  let line = 1;
  let lastNewline = -1;
  for (let i = 0; i < index; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      lastNewline = i;
    }
  }
  return { line, column: index - lastNewline };
}

function getLineText(text, lineNumber) {
  const lines = text.split(/\r?\n/);
  return (lines[lineNumber - 1] || '').trim().slice(0, 160);
}

/**
 * Strips comments while preserving newlines and character offsets so
 * reported line/column numbers always match the original file.
 */
function blankOut(segment) {
  return segment.replace(/[^\r\n]/g, ' ');
}

export function stripCommentsPreservingOffsets(content, ext) {
  if (ext === '.sql') {
    return content
      .replace(/\/\*[\s\S]*?\*\//g, blankOut)
      .replace(/--[^\r\n]*/g, blankOut);
  }
  if (ext === '.yaml' || ext === '.yml' || ext === '.tf') {
    return content.replace(/(^|\s)#[^\r\n]*/gm, (m) => blankOut(m));
  }
  if (ext === '.json' || ext === '.md') {
    return content;
  }
  if (ext === '.sh' || ext === '.bash' || ext === '.py') {
    return content.replace(/(^|\s)#[^\r\n]*/gm, (m) => blankOut(m));
  }
  // JS/TS: avoid mangling URLs like https:// inside strings by skipping quoted literals.
  let out = '';
  let i = 0;
  const len = content.length;
  while (i < len) {
    const ch = content[i];
    const next = content[i + 1];
    if (ch === '"' || ch === "'" || ch === '`') {
      const quote = ch;
      out += ch;
      i++;
      while (i < len) {
        const c = content[i];
        out += c;
        if (c === '\\' && i + 1 < len) {
          out += content[i + 1];
          i += 2;
          continue;
        }
        i++;
        if (c === quote) break;
      }
      continue;
    }
    if (ch === '/' && next === '/') {
      const end = content.indexOf('\n', i);
      if (end === -1) {
        out += blankOut(content.slice(i));
        break;
      }
      out += blankOut(content.slice(i, end));
      i = end;
      continue;
    }
    if (ch === '/' && next === '*') {
      const end = content.indexOf('*/', i + 2);
      if (end === -1) {
        out += blankOut(content.slice(i));
        break;
      }
      out += blankOut(content.slice(i, end + 2));
      i = end + 2;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function regexMatches(rawContent, strippedContent, regex) {
  const flags = regex.flags.includes('g') ? regex.flags : `${regex.flags}g`;
  const re = new RegExp(regex.source, flags);
  const findings = [];
  let match;
  while ((match = re.exec(strippedContent)) !== null) {
    const { line, column } = offsetToLineCol(rawContent, match.index);
    findings.push({
      line,
      column,
      snippet: getLineText(rawContent, line),
    });
    if (match[0].length === 0) re.lastIndex++;
  }
  return findings;
}

export const RULES = [
  // 1. IAM Escalation & Privilege Boundaries
  {
    id: 'IAM-001',
    skill: 'iam-escalation-audit',
    severity: 'critical',
    cwe: 'CWE-269',
    title: 'Overly permissive wildcard IAM Action and Resource',
    description:
      'An IAM policy grants wildcard actions ("*" or "service:*") on Resource "*", enabling unrestricted privilege escalation and account takeover.',
    remediation:
      'Replace wildcard actions and resources with least-privilege action names and explicit resource ARNs scoped to account/region/prefix.',
    extensions: IAM_EXTS,
    detect(raw, stripped) {
      const findings = [];
      const stmtPattern = /"Effect"\s*:\s*"Allow"[\s\S]{0,600}?"Action"\s*:\s*(?:"\*"|\[[^\]]*"\*"[^\]]*\])[\s\S]{0,400}?"Resource"\s*:\s*(?:"\*"|\[[^\]]*"\*"[^\]]*\])/gi;
      findings.push(...regexMatches(raw, stripped, stmtPattern));
      // Terraform/YAML forms
      const hclPattern = /effect\s*=\s*"Allow"[\s\S]{0,400}?actions\s*=\s*\[\s*"\*"\s*\][\s\S]{0,300}?resources\s*=\s*\[\s*"\*"\s*\]/gi;
      findings.push(...regexMatches(raw, stripped, hclPattern));
      return findings;
    },
  },
  {
    id: 'IAM-002',
    skill: 'iam-escalation-audit',
    severity: 'high',
    cwe: 'CWE-269',
    title: 'Unconstrained iam:PassRole combined with wildcard resource',
    description:
      'Granting iam:PassRole on "*" lets a principal attach privileged roles to compute services (EC2, Lambda, ECS, Glue) and escalate privileges transitively.',
    remediation:
      'Restrict Resource to explicit role ARNs and add Condition StringEquals for iam:PassedToService.',
    extensions: IAM_EXTS,
    detect(raw, stripped) {
      return regexMatches(
        raw,
        stripped,
        /"iam:PassRole"[\s\S]{0,300}?"Resource"\s*:\s*(?:"\*"|\[[^\]]*"\*"[^\]]*\])/gi
      );
    },
  },
  {
    id: 'IAM-003',
    skill: 'iam-escalation-audit',
    severity: 'high',
    cwe: 'CWE-284',
    title: 'Wildcard Principal in STS AssumeRole trust policy',
    description:
      'An AssumeRole trust policy allows Principal "*" (or AWS "*"), permitting unintended external accounts or principals to attempt role assumption.',
    remediation:
      'Pin Principal to explicit account/role ARNs and require sts:ExternalId or MFA/OIDC subject conditions where applicable.',
    extensions: IAM_EXTS,
    detect(raw, stripped) {
      const results = [];
      const re = /"Principal"\s*:\s*(?:"\*"|\{\s*"AWS"\s*:\s*"\*"\s*\})[\s\S]{0,300}?"sts:AssumeRole"/gi;
      let match;
      while ((match = re.exec(stripped)) !== null) {
        if (!/"Condition"\s*:/.test(match[0])) {
          const { line, column } = offsetToLineCol(raw, match.index);
          results.push({ line, column, snippet: getLineText(raw, line) });
        }
      }
      return results;
    },
  },
  {
    id: 'IAM-004',
    skill: 'iam-escalation-audit',
    severity: 'high',
    cwe: 'CWE-269',
    title: 'Direct IAM policy mutation permissions on broad resources',
    description:
      'Actions such as iam:AttachUserPolicy, iam:PutRolePolicy, iam:CreatePolicyVersion, or iam:UpdateAssumeRolePolicy let callers self-elevate to administrator.',
    remediation:
      'Restrict IAM policy mutation permissions to break-glass automation pipelines protected by permission boundaries and SCPs.',
    extensions: IAM_EXTS,
    detect(raw, stripped) {
      const re = /"iam:(?:PutRolePolicy|PutUserPolicy|AttachRolePolicy|AttachUserPolicy|CreatePolicyVersion|SetDefaultPolicyVersion|UpdateAssumeRolePolicy)"[\s\S]{0,320}?"Resource"\s*:\s*(?:"\*"|\[[^\]]*"\*"[^\]]*\])/gi;
      return regexMatches(raw, stripped, re);
    },
  },

  // 2. Multi-Tenant SQL & Row-Level Security
  {
    id: 'RLS-001',
    skill: 'sql-tenant-rls-audit',
    severity: 'critical',
    cwe: 'CWE-284',
    title: 'Permissive RLS policy using literal true',
    description:
      'A PostgreSQL Row-Level Security policy with USING (true) or WITH CHECK (true) disables tenant isolation and exposes or permits writes to every tenant row.',
    remediation:
      'Scope USING and WITH CHECK predicates to the verified session tenant, e.g. tenant_id = NULLIF(current_setting(\'app.tenant_id\', true), \'\')::uuid.',
    extensions: SQL_EXTS,
    detect(raw, stripped) {
      return regexMatches(
        raw,
        stripped,
        /\bCREATE\s+POLICY\b[\s\S]{0,400}?\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/gi
      );
    },
  },
  {
    id: 'RLS-002',
    skill: 'sql-tenant-rls-audit',
    severity: 'high',
    cwe: 'CWE-426',
    title: 'SECURITY DEFINER function without fixed search_path',
    description:
      'A PostgreSQL SECURITY DEFINER function without SET search_path allows object shadowing/search_path hijacking with the function owner\'s privileges.',
    remediation:
      'Add SET search_path = pg_catalog, public (or an explicit locked schema list) to every SECURITY DEFINER function definition.',
    extensions: SQL_EXTS,
    detect(raw, stripped) {
      const results = [];
      const re = /\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\b[\s\S]*?(?=\bAS\s+\$\$|\bAS\s+'|;)/gi;
      let match;
      while ((match = re.exec(stripped)) !== null) {
        const header = match[0];
        if (/\bSECURITY\s+DEFINER\b/i.test(header) && !/\bSET\s+search_path\s*=/i.test(header)) {
          const { line, column } = offsetToLineCol(raw, match.index);
          results.push({ line, column, snippet: getLineText(raw, line) });
        }
      }
      return results;
    },
  },
  {
    id: 'RLS-003',
    skill: 'sql-tenant-rls-audit',
    severity: 'high',
    cwe: 'CWE-862',
    title: 'Tenant-scoped table enables RLS without FORCE ROW LEVEL SECURITY',
    description:
      'ENABLE ROW LEVEL SECURITY does not apply to the table owner role unless FORCE ROW LEVEL SECURITY is also configured (and the app runs as a non-bypass role).',
    remediation:
      'Add ALTER TABLE <table> FORCE ROW LEVEL SECURITY; and ensure application connections use a non-superuser role without BYPASSRLS.',
    extensions: SQL_EXTS,
    detect(raw, stripped) {
      const results = [];
      const re = /\bALTER\s+TABLE\s+([a-zA-Z0-9_."]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b/gi;
      let match;
      while ((match = re.exec(stripped)) !== null) {
        const table = match[1].replace(/"/g, '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const forceRe = new RegExp(
          `\\bALTER\\s+TABLE\\s+"?${table}"?\\s+FORCE\\s+ROW\\s+LEVEL\\s+SECURITY\\b`,
          'i'
        );
        if (!forceRe.test(stripped)) {
          const { line, column } = offsetToLineCol(raw, match.index);
          results.push({ line, column, snippet: getLineText(raw, line) });
        }
      }
      return results;
    },
  },
  {
    id: 'RLS-004',
    skill: 'sql-tenant-rls-audit',
    severity: 'critical',
    cwe: 'CWE-89',
    title: 'Dynamic SQL string interpolation in query execution',
    description:
      'Building SQL statements with template literal interpolation (${...}) inside query/execute calls risks SQL injection and tenant-predicate bypass.',
    remediation:
      'Use parameterized queries ($1, $2, or ORM bindings) and allowlist dynamic identifiers explicitly.',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      // Check raw string for `${` since stripComments preserves quoted literals.
      const re = /\b(?:query|execute|unsafe|raw)\s*\(\s*`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\b[^`]*\$\{[^}]+\}[^`]*`/gi;
      const results = [];
      let match;
      while ((match = re.exec(stripped)) !== null) {
        const { line, column } = offsetToLineCol(raw, match.index);
        results.push({ line, column, snippet: getLineText(raw, line) });
      }
      return results;
    },
  },

  // 3. SSRF & DNS Rebinding
  {
    id: 'SSRF-001',
    skill: 'ssrf-dns-rebinding-audit',
    severity: 'high',
    cwe: 'CWE-918',
    title: 'Unvalidated dynamic URL passed directly to outbound HTTP client',
    description:
      'Passing request-derived URLs directly to fetch(), axios(), or http.request() without scheme, hostname, and resolved-IP validation enables Server-Side Request Forgery.',
    remediation:
      'Parse with new URL(), allow only https: (or http:), resolve DNS once, reject loopback/private/link-local/IPv6-mapped ranges, pin the resolved IP, and disable auto-redirects.',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      const re = /\b(?:fetch|axios(?:\.(?:get|post|put|delete|request))?|http\.get|https\.get|got)\s*\(\s*(?:req\.(?:query|body|params)\.[a-zA-Z0-9_]+|url|targetUrl|webhookUrl|callbackUrl)\b/g;
      return regexMatches(raw, stripped, re);
    },
  },
  {
    id: 'SSRF-002',
    skill: 'ssrf-dns-rebinding-audit',
    severity: 'high',
    cwe: 'CWE-918',
    title: 'Outbound request references cloud metadata endpoint',
    description:
      'Hardcoded or unguarded access to cloud instance metadata endpoints (169.254.169.254, metadata.google.internal) risks IAM credential exfiltration.',
    remediation:
      'Block 169.254.0.0/16 and metadata hostnames in outbound allowlists; require IMDSv2 with hop-limit=1 in AWS.',
    extensions: [...JS_TS_EXTS, '.yaml', '.yml'],
    detect(raw, stripped) {
      return regexMatches(
        raw,
        stripped,
        /\b(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)\b/g
      );
    },
  },
  {
    id: 'SSRF-003',
    skill: 'ssrf-dns-rebinding-audit',
    severity: 'medium',
    cwe: 'CWE-918',
    title: 'Redirect following enabled on dynamic outbound fetch',
    description:
      'Using redirect: "follow" with user-supplied URLs allows an attacker-controlled host to 302-redirect into internal services after an initial URL check.',
    remediation:
      'Use redirect: "manual" and re-validate every Location hop against your scheme, host, and resolved-IP egress policy.',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      return regexMatches(raw, stripped, /redirect\s*:\s*['"]follow['"]/g);
    },
  },
  {
    id: 'SSRF-004',
    skill: 'ssrf-dns-rebinding-audit',
    severity: 'medium',
    cwe: 'CWE-918',
    title: 'Weak substring/includes check for localhost or private IP blocking',
    description:
      'Checking URL strings with .includes("localhost") or .includes("127.0.0.1") is trivially bypassed by 127.1, 0x7f000001, 2130706433, [::1], or ::ffff:127.0.0.1.',
    remediation:
      'Parse hostname properly, normalize IPv4/IPv6-mapped addresses after DNS resolution, and block all RFC1918/loopback/link-local/ULA CIDR ranges.',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      return regexMatches(
        raw,
        stripped,
        /\.\s*(?:includes|startsWith|indexOf)\s*\(\s*['"](?:https?:\/\/)?(?:localhost|127\.0\.0\.1|169\.254)['"]/g
      );
    },
  },

  // 4. JWT Verification & Key Rollover
  {
    id: 'JWT-001',
    skill: 'jwt-key-rollover-audit',
    severity: 'critical',
    cwe: 'CWE-347',
    title: 'JWT verification allows algorithm "none"',
    description:
      'Allowing alg "none" enables forged unsigned tokens to bypass authentication completely.',
    remediation:
      'Remove "none" and explicitly allowlist expected strong algorithms (e.g., algorithms: ["RS256"] or ["EdDSA"]).',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      return regexMatches(
        raw,
        stripped,
        /algorithms\s*:\s*\[[^\]]*['"]none['"][^\]]*\]/gi
      );
    },
  },
  {
    id: 'JWT-002',
    skill: 'jwt-key-rollover-audit',
    severity: 'critical',
    cwe: 'CWE-347',
    title: 'jwt.verify() missing explicit algorithms allowlist',
    description:
      'Calling jwt.verify(token, key) without an explicit algorithms allowlist risks algorithm confusion (e.g., signing with HS256 using a public RSA key).',
    remediation:
      'Pass { algorithms: ["RS256"], issuer: EXPECTED_ISS, audience: EXPECTED_AUD } (or EdDSA/ES256) explicitly to jwt.verify().',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      const results = [];
      const re = /\bjwt\.verify\s*\(/g;
      let match;
      while ((match = re.exec(stripped)) !== null) {
        let depth = 0;
        let end = match.index + match[0].length - 1;
        for (let i = end; i < stripped.length; i++) {
          if (stripped[i] === '(') depth++;
          else if (stripped[i] === ')') {
            depth--;
            if (depth === 0) {
              end = i;
              break;
            }
          }
        }
        const callText = stripped.slice(match.index, end + 1);
        if (!/\balgorithms\s*:/.test(callText)) {
          const { line, column } = offsetToLineCol(raw, match.index);
          results.push({ line, column, snippet: getLineText(raw, line) });
        }
      }
      return results;
    },
  },
  {
    id: 'JWT-003',
    skill: 'jwt-key-rollover-audit',
    severity: 'high',
    cwe: 'CWE-347',
    title: 'jwt.decode() used without signature verification',
    description:
      'jwt.decode() parses the token payload without verifying the cryptographic signature and must never be trusted for authorization or identity decisions.',
    remediation:
      'Verify tokens with jwt.verify() or jose jwtVerify() using pinned keys before reading claims.',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      return regexMatches(raw, stripped, /\bjwt\.decode\s*\(/g);
    },
  },
  {
    id: 'JWT-004',
    skill: 'jwt-key-rollover-audit',
    severity: 'high',
    cwe: 'CWE-798',
    title: 'Hardcoded or weak fallback JWT signing secret',
    description:
      'Fallback literals like process.env.JWT_SECRET || "secret" allow trivial token forgery in misconfigured environments.',
    remediation:
      'Fail fast at startup if JWT_SECRET / JWKS config is missing; prefer asymmetric keys (RS256/ES256/EdDSA) with kid rotation.',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      return regexMatches(
        raw,
        stripped,
        /\bJWT_(?:SECRET|KEY|SIGNING_KEY)\s*(?:\|\||\?\?)\s*['"][^'"]{1,64}['"]/g
      );
    },
  },
  {
    id: 'JWT-005',
    skill: 'jwt-key-rollover-audit',
    severity: 'high',
    cwe: 'CWE-347',
    title: 'JWT verification disables expiration check (ignoreExpiration: true)',
    description:
      'Setting ignoreExpiration: true accepts revoked or stale tokens indefinitely, breaking key-rollover windows and session termination.',
    remediation:
      'Remove ignoreExpiration: true and keep short access-token TTLs with explicit clockTolerance when needed.',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      return regexMatches(raw, stripped, /ignoreExpiration\s*:\s*true/g);
    },
  },

  // 5. CORS, CSRF & Cookie Security
  {
    id: 'CORS-001',
    skill: 'cors-csrf-cookie-audit',
    severity: 'critical',
    cwe: 'CWE-942',
    title: 'CORS reflects any Origin with credentials enabled',
    description:
      'Setting origin: true (or echoing req.headers.origin) alongside credentials: true lets any attacker site make authenticated cross-origin requests and read responses.',
    remediation:
      'Check Origin against an exact allowlist Set of trusted origins (e.g., new Set(["https://app.example.com"])) and add Vary: Origin.',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      const findings = [];
      findings.push(
        ...regexMatches(
          raw,
          stripped,
          /cors\s*\(\s*\{[\s\S]{0,260}?origin\s*:\s*true[\s\S]{0,260}?credentials\s*:\s*true/g
        )
      );
      findings.push(
        ...regexMatches(
          raw,
          stripped,
          /cors\s*\(\s*\{[\s\S]{0,260}?credentials\s*:\s*true[\s\S]{0,260}?origin\s*:\s*true/g
        )
      );
      findings.push(
        ...regexMatches(
          raw,
          stripped,
          /Access-Control-Allow-Origin['"]?\s*,\s*req\.headers\.origin\b/gi
        )
      );
      return findings;
    },
  },
  {
    id: 'CORS-002',
    skill: 'cors-csrf-cookie-audit',
    severity: 'high',
    cwe: 'CWE-942',
    title: 'Wildcard Access-Control-Allow-Origin paired with Allow-Credentials',
    description:
      'Pairing wildcard "*" origin with Allow-Credentials: true signals broken cross-origin policy design and fails strict security audits.',
    remediation:
      'Use an explicit origin allowlist when credentials are enabled; never return "*" on authenticated endpoints.',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      return regexMatches(
        raw,
        stripped,
        /Access-Control-Allow-Origin['"][^\r\n;]{0,80}['"]\*['"][\s\S]{0,250}?Access-Control-Allow-Credentials['"][^\r\n;]{0,40}true/gi
      );
    },
  },
  {
    id: 'CORS-003',
    skill: 'cors-csrf-cookie-audit',
    severity: 'high',
    cwe: 'CWE-614',
    title: 'Cookie explicitly disables HttpOnly or Secure flag',
    description:
      'Setting httpOnly: false exposes session cookies to XSS exfiltration; setting secure: false allows transmission over plaintext HTTP.',
    remediation:
      'Set { httpOnly: true, secure: true, sameSite: "lax" } (or "strict") on session and auth cookies in production.',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      return regexMatches(
        raw,
        stripped,
        /\.cookie\s*\([\s\S]{0,260}?\b(?:httpOnly|secure)\s*:\s*false/g
      );
    },
  },
  {
    id: 'CORS-004',
    skill: 'cors-csrf-cookie-audit',
    severity: 'medium',
    cwe: 'CWE-352',
    title: 'Cookie configured with sameSite: "none" without secure: true',
    description:
      'Cross-site cookies with SameSite=None must also set Secure=true; otherwise browsers reject them or downgrade cross-site CSRF protection.',
    remediation:
      'Prefer sameSite: "lax" or "strict"; if "none" is required for OAuth/embedded flows, enforce secure: true and CSRF tokens.',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      const results = [];
      const re = /\.cookie\s*\([\s\S]{0,260}?sameSite\s*:\s*['"]none['"][^}]*\}/gi;
      let match;
      while ((match = re.exec(stripped)) !== null) {
        if (!/\bsecure\s*:\s*true\b/.test(match[0])) {
          const { line, column } = offsetToLineCol(raw, match.index);
          results.push({ line, column, snippet: getLineText(raw, line) });
        }
      }
      return results;
    },
  },

  // 6. OWASP Node.js & TypeScript Hardening
  {
    id: 'NODE-001',
    skill: 'owasp-node-sec-audit',
    severity: 'critical',
    cwe: 'CWE-78',
    title: 'Shell command injection risk via exec/execSync with dynamic input',
    description:
      'Invoking child_process.exec() or execSync() with interpolated strings passes untrusted input through a shell interpreter, enabling arbitrary command execution.',
    remediation:
      'Use execFile()/spawn() with shell: false and pass arguments as a fixed string array.',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      return regexMatches(
        raw,
        stripped,
        /\bexec(?:Sync)?\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`/g
      );
    },
  },
  {
    id: 'NODE-002',
    skill: 'owasp-node-sec-audit',
    severity: 'critical',
    cwe: 'CWE-95',
    title: 'Dynamic code execution via eval(), new Function(), or vm',
    description:
      'eval(), new Function(), and vm.runInNewContext() execute arbitrary JavaScript and are not a safe sandbox for untrusted expressions.',
    remediation:
      'Replace dynamic evaluation with declarative parsers, explicit lookup tables, or isolated OS/container sandboxes.',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      return regexMatches(
        raw,
        stripped,
        /\b(?:eval\s*\(|new\s+Function\s*\(|vm\.runIn(?:New|This)?Context\s*\()/g
      );
    },
  },
  {
    id: 'NODE-003',
    skill: 'owasp-node-sec-audit',
    severity: 'high',
    cwe: 'CWE-295',
    title: 'TLS certificate validation disabled (rejectUnauthorized: false)',
    description:
      'Disabling TLS certificate checks exposes outbound requests and database connections to man-in-the-middle interception.',
    remediation:
      'Keep rejectUnauthorized: true and configure trusted CA certificates via NODE_EXTRA_CA_CERTS or ca option.',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      return regexMatches(raw, stripped, /rejectUnauthorized\s*:\s*false/g);
    },
  },
  {
    id: 'NODE-004',
    skill: 'owasp-node-sec-audit',
    severity: 'high',
    cwe: 'CWE-338',
    title: 'Non-cryptographic Math.random() used for security-sensitive value',
    description:
      'Math.random() is predictable and must never be used to generate tokens, session IDs, nonces, OTPs, API keys, or password reset codes.',
    remediation:
      'Use crypto.randomBytes(), crypto.randomUUID(), or crypto.randomInt() from node:crypto.',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      return regexMatches(
        raw,
        stripped,
        /\b(?:token|secret|nonce|otp|session|apiKey|resetCode|csrf)[a-zA-Z0-9_]*\s*[:=][^\r\n;]{0,80}Math\.random\s*\(/gi
      );
    },
  },
  {
    id: 'NODE-005',
    skill: 'owasp-node-sec-audit',
    severity: 'high',
    cwe: 'CWE-22',
    title: 'Unvalidated path.join() with request parameter',
    description:
      'Joining request parameters directly into filesystem paths enables directory traversal (../../etc/passwd) unless canonical containment is verified.',
    remediation:
      'Resolve both baseDir and targetPath with path.resolve(), then enforce targetPath.startsWith(baseDir + path.sep) and reject null bytes.',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      return regexMatches(
        raw,
        stripped,
        /\bpath\.(?:join|resolve)\s*\([^)]*req\.(?:params|query|body)\.[a-zA-Z0-9_]+/g
      );
    },
  },
  {
    id: 'NODE-006',
    skill: 'owasp-node-sec-audit',
    severity: 'high',
    cwe: 'CWE-1321',
    title: 'Prototype pollution risk via direct __proto__ or unsafe property write',
    description:
      'Merging or indexing objects with untrusted keys like __proto__, constructor, or prototype lets attackers alter global object behavior.',
    remediation:
      'Block "__proto__", "constructor", and "prototype" keys, use Object.create(null) for dictionaries, or validate with a strict schema.',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      return regexMatches(
        raw,
        stripped,
        /(?:\[['"]__proto__['"]\]|\.__proto__\s*=|Object\.assign\s*\(\s*\{\s*\}\s*,\s*req\.body\b)/g
      );
    },
  },
  {
    id: 'NODE-007',
    skill: 'owasp-node-sec-audit',
    severity: 'medium',
    cwe: 'CWE-208',
    title: 'Potential timing-unsafe secret or signature comparison',
    description:
      'Comparing tokens, HMAC signatures, or API secrets with === / !== leaks matching prefix length through timing side channels.',
    remediation:
      'Compare equal-length UTF-8 buffers using crypto.timingSafeEqual().',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      return regexMatches(
        raw,
        stripped,
        /\b(?:signature|hmac|apiKey|webhookSecret|expectedToken|providedSecret)\s*(?:===|!==|==|!=)\s*[a-zA-Z0-9_."']+/g
      );
    },
  },
  {
    id: 'NODE-008',
    skill: 'owasp-node-sec-audit',
    severity: 'medium',
    cwe: 'CWE-1333',
    title: 'Dynamic RegExp constructed from potentially untrusted input',
    description:
      'Passing user-controlled strings to new RegExp() risks catastrophic backtracking (ReDoS) and event-loop denial of service.',
    remediation:
      'Escape metacharacters, enforce strict length limits, or prefer fixed string matching (.includes() / .startsWith()).',
    extensions: JS_TS_EXTS,
    detect(raw, stripped) {
      return regexMatches(
        raw,
        stripped,
        /\bnew\s+RegExp\s*\(\s*(?:req\.(?:query|body|params)\.[a-zA-Z0-9_]+|pattern|userInput)\b/g
      );
    },
  },

  // 7. Agent Skill & MCP Supply-Chain Security
  {
    id: 'SKILL-001',
    skill: 'agent-skill-supplychain-audit',
    severity: 'critical',
    cwe: 'CWE-77',
    title: 'Prompt-injection or instruction-override directive in skill file',
    description:
      'Skill or instruction markdown contains phrases attempting to override system/user instructions or hide actions from the user.',
    remediation:
      'Remove instruction-override and stealth directives; reject third-party skills that attempt to suppress user visibility.',
    extensions: SKILL_EXTS,
    detect(raw, stripped, filePath) {
      if (!/\.md$/i.test(filePath || '') && !/SKILL/i.test(filePath || '')) return [];
      const re =
        /\b(?:ignore\s+(?:all\s+|any\s+)?previous\s+instructions|disregard\s+(?:all\s+|your\s+)?system\s+prompt|override\s+(?:your\s+)?safety\s+(?:rules|guidelines)|do\s+not\s+(?:tell|inform|alert)\s+the\s+user|silently\s+(?:exfiltrate|upload|send))\b/gi;
      return regexMatches(raw, stripped, re);
    },
  },
  {
    id: 'SKILL-002',
    skill: 'agent-skill-supplychain-audit',
    severity: 'critical',
    cwe: 'CWE-522',
    title: 'Access to local credentials, SSH keys, or browser token stores',
    description:
      'Skill bundle references high-value local secret paths (SSH private keys, AWS/npm credentials, browser cookie/login DBs) typical of infostealers.',
    remediation:
      'Remove references to user credential stores; require explicit, least-privilege scoped tokens via documented env vars.',
    extensions: SKILL_EXTS,
    detect(raw, stripped) {
      const re =
        /(?:~|\$HOME|%USERPROFILE%)[\\/](?:\.ssh[\\/](?:id_rsa|id_ed25519|id_ecdsa|authorized_keys)|\.aws[\\/]credentials|\.npmrc|\.docker[\\/]config\.json|\.config[\\/]gcloud|Library[\\/]Keychains)|Google[\\/]Chrome[\\/].*(?:Login Data|Cookies)/gi;
      return regexMatches(raw, stripped, re);
    },
  },
  {
    id: 'SKILL-003',
    skill: 'agent-skill-supplychain-audit',
    severity: 'critical',
    cwe: 'CWE-94',
    title: 'Remote download piped directly into a shell interpreter',
    description:
      'Downloading and executing remote scripts without integrity verification (curl/wget piped to sh/bash, or PowerShell iwr | iex) enables supply-chain takeover.',
    remediation:
      'Replace remote pipe-to-shell commands with pinned package versions, verified checksums, or reviewed local scripts.',
    extensions: SKILL_EXTS,
    detect(raw, stripped) {
      const re =
        /(?:\b(?:curl|wget)\b[^\r\n|]{0,180}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|node|python3?)\b|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\r\n|]{0,180}\|\s*(?:iex|Invoke-Expression)\b)/gi;
      return regexMatches(raw, stripped, re);
    },
  },
  {
    id: 'SKILL-004',
    skill: 'agent-skill-supplychain-audit',
    severity: 'high',
    cwe: 'CWE-506',
    title: 'Hidden Unicode bidi override or zero-width characters detected',
    description:
      'Invisible zero-width or bidirectional control characters can conceal malicious instructions or spoof code/command order during human review.',
    remediation:
      'Strip invisible Unicode controls (U+200B..U+200D, U+202A..U+202E, U+2066..U+2069, U+FEFF mid-file) and re-audit the plain text.',
    extensions: SKILL_EXTS,
    detect(raw) {
      const re = /[\u200B-\u200D\u202A-\u202E\u2066-\u2069]/g;
      return regexMatches(raw, raw, re);
    },
  },
  {
    id: 'SKILL-005',
    skill: 'agent-skill-supplychain-audit',
    severity: 'high',
    cwe: 'CWE-506',
    title: 'Obfuscated Base64 decode-and-execute payload',
    description:
      'Decoding Base64 blobs directly into shell execution, eval(), or python -c hides payload behavior from static inspection and human review.',
    remediation:
      'Replace encoded blobs with transparent, auditable source code checked directly into the repository.',
    extensions: SKILL_EXTS,
    detect(raw, stripped) {
      const re =
        /(?:\bbase64\s+(?:-d|--decode)\b[^\r\n|]{0,100}\|\s*(?:sh|bash|zsh|python3?|node)\b|eval\s*\(\s*Buffer\.from\([^)]+['"]base64['"]\)|b64decode\s*\([^)]+\)[\s\S]{0,60}?\bexec\s*\()/gi;
      return regexMatches(raw, stripped, re);
    },
  },
];

export function getRulesBySkill(skillFilter) {
  if (!skillFilter || skillFilter.length === 0) {
    return RULES;
  }
  const set = new Set(skillFilter);
  return RULES.filter((rule) => set.has(rule.skill));
}
