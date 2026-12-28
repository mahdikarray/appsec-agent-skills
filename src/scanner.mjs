import fs from 'node:fs';
import path from 'node:path';
import { getRulesBySkill, SEVERITY_RANK, stripCommentsPreservingOffsets } from './rules.mjs';

const DEFAULT_SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.turbo',
  'coverage',
  '.cache',
]);

const MAX_FILE_BYTES = 1024 * 1024; // 1 MB
const SUPPORTED_EXTS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.sql',
  '.json',
  '.yaml',
  '.yml',
  '.tf',
  '.md',
  '.sh',
  '.bash',
  '.py',
]);

function isSuppressed(lines, lineNumber, ruleId) {
  const currentLine = lines[lineNumber - 1] || '';
  const prevLine = lines[lineNumber - 2] || '';
  const check = (text, marker) => {
    const idx = text.indexOf(marker);
    if (idx === -1) return false;
    const rest = text.slice(idx + marker.length).trim();
    if (!rest) return false;
    const tokens = rest.split(/[\s,;]+/).map((t) => t.toUpperCase());
    return tokens.includes(ruleId.toUpperCase()) || tokens.includes('ALL');
  };
  return (
    check(currentLine, 'appsec-ignore:') ||
    check(prevLine, 'appsec-ignore-next-line:')
  );
}

export function scanContent(content, filePath, options = {}) {
  const ext = path.extname(filePath).toLowerCase();
  if (!SUPPORTED_EXTS.has(ext)) {
    return [];
  }
  const minRank = SEVERITY_RANK[options.severity || 'medium'] || 1;
  const rules = getRulesBySkill(options.skills).filter(
    (rule) =>
      rule.extensions.includes(ext) &&
      (SEVERITY_RANK[rule.severity] || 0) >= minRank
  );
  if (rules.length === 0) return [];

  const stripped = stripCommentsPreservingOffsets(content, ext);
  const lines = content.split(/\r?\n/);
  const findings = [];
  const seen = new Set();

  for (const rule of rules) {
    const hits = rule.detect(content, stripped, filePath);
    for (const hit of hits) {
      if (isSuppressed(lines, hit.line, rule.id)) continue;
      const key = `${rule.id}:${hit.line}:${hit.column}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({
        ruleId: rule.id,
        skill: rule.skill,
        severity: rule.severity,
        cwe: rule.cwe,
        title: rule.title,
        description: rule.description,
        remediation: rule.remediation,
        file: filePath,
        line: hit.line,
        column: hit.column,
        snippet: hit.snippet,
      });
    }
  }
  return findings;
}

function isExcluded(relPath, excludeList) {
  if (!excludeList || excludeList.length === 0) return false;
  const norm = relPath.toLowerCase();
  return excludeList.some((token) => {
    const t = token.trim().toLowerCase();
    if (!t) return false;
    return norm === t || norm.startsWith(`${t}/`) || norm.includes(`/${t}/`) || norm.endsWith(`/${t}`);
  });
}

function collectFiles(targetPath, maxFiles = 2000, excludeList = []) {
  const resolved = path.resolve(targetPath);
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink()) return [];
  if (stat.isFile()) return [resolved];

  const files = [];
  const stack = [resolved];
  while (stack.length > 0 && files.length < maxFiles) {
    const dir = stack.pop();
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      const rel = path.relative(resolved, full).split(path.sep).join('/');
      if (isExcluded(rel, excludeList)) continue;
      if (entry.isDirectory()) {
        if (DEFAULT_SKIP_DIRS.has(entry.name)) continue;
        stack.push(full);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (!SUPPORTED_EXTS.has(ext)) continue;
        const size = fs.statSync(full).size;
        if (size <= MAX_FILE_BYTES) {
          files.push(full);
          if (files.length >= maxFiles) break;
        }
      }
    }
  }
  return files;
}

export function scanPath(targetPath, options = {}) {
  const resolvedRoot = path.resolve(targetPath);
  const rootStat = fs.statSync(resolvedRoot);
  const baseDir = rootStat.isDirectory() ? resolvedRoot : path.dirname(resolvedRoot);
  const excludeList = Array.isArray(options.exclude) ? options.exclude : [];
  const files = collectFiles(resolvedRoot, options.maxFiles || 2000, excludeList);

  const findings = [];
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf8');
    const rel = path.relative(baseDir, file).split(path.sep).join('/');
    const fileFindings = scanContent(content, rel || path.basename(file), options);
    findings.push(...fileFindings);
  }

  findings.sort((a, b) => {
    const sevDiff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
    if (sevDiff !== 0) return sevDiff;
    if (a.file !== b.file) return a.file.localeCompare(b.file);
    return a.line - b.line || a.column - b.column;
  });

  const summary = {
    filesScanned: files.length,
    total: findings.length,
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
  };

  return { target: targetPath, summary, findings };
}

export function shouldFail(findings, failOn = 'high') {
  if (!failOn || failOn === 'none') return false;
  const threshold = SEVERITY_RANK[failOn];
  if (!threshold) return false;
  return findings.some((f) => (SEVERITY_RANK[f.severity] || 0) >= threshold);
}

export function formatTextReport(result) {
  const { summary, findings } = result;
  if (findings.length === 0) {
    return `PASS: Scanned ${summary.filesScanned} file(s), 0 findings.`;
  }
  const lines = [];
  for (const f of findings) {
    lines.push(
      `[${f.severity.toUpperCase()}] ${f.ruleId} (${f.cwe}) ${f.file}:${f.line}:${f.column}`
    );
    lines.push(`  ${f.title}`);
    if (f.snippet) lines.push(`  > ${f.snippet}`);
    lines.push(`  Fix: ${f.remediation}`);
    lines.push('');
  }
  lines.push(
    `Summary: ${summary.total} finding(s) in ${summary.filesScanned} file(s) ` +
      `(critical: ${summary.critical}, high: ${summary.high}, medium: ${summary.medium}).`
  );
  return lines.join('\n');
}

function sarifLevel(severity) {
  if (severity === 'critical' || severity === 'high') return 'error';
  return 'warning';
}

export function formatSarifReport(result, version = '1.0.0') {
  const rulesMap = new Map();
  for (const f of result.findings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleId,
        shortDescription: { text: f.title },
        fullDescription: { text: f.description },
        help: { text: f.remediation },
        properties: {
          tags: ['security', f.skill, f.cwe],
          'problem.severity': sarifLevel(f.severity),
        },
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'appsec-agent-skills',
            version,
            informationUri: 'https://github.com/mahdikarray/appsec-agent-skills',
            rules: [...rulesMap.values()],
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: sarifLevel(f.severity),
          message: { text: `${f.title}. Fix: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: {
                  startLine: f.line,
                  startColumn: f.column,
                },
              },
            },
          ],
          properties: {
            severity: f.severity,
            skill: f.skill,
            cwe: f.cwe,
          },
        })),
      },
    ],
  };
}
