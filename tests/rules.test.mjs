import assert from 'node:assert/strict';
import path from 'node:path';
import test from 'node:test';
import { RULES } from '../src/rules.mjs';
import { REPO_ROOT } from '../src/skills.mjs';
import { scanContent, scanPath } from '../src/scanner.mjs';

const VULN_DIR = path.join(REPO_ROOT, 'fixtures', 'vulnerable');
const PATCHED_DIR = path.join(REPO_ROOT, 'fixtures', 'patched');

test('every rule fires at least once on vulnerable fixtures', () => {
  const result = scanPath(VULN_DIR, { severity: 'medium' });
  const fired = new Set(result.findings.map((f) => f.ruleId));
  const missing = RULES.map((r) => r.id).filter((id) => !fired.has(id));
  assert.deepEqual(missing, [], `Rules not triggered by vulnerable fixtures: ${missing.join(', ')}`);
});

test('patched fixtures produce zero findings across all rules', () => {
  const result = scanPath(PATCHED_DIR, { severity: 'medium' });
  assert.equal(
    result.findings.length,
    0,
    `Unexpected findings in patched fixtures:\n${JSON.stringify(result.findings, null, 2)}`
  );
});

test('comments are ignored while preserving line numbers', () => {
  const code = [
    '// eval(req.query.x)',
    '/* jwt.decode(token) */',
    'const ok = true;',
    'const bad = eval(expr);',
  ].join('\n');
  const findings = scanContent(code, 'sample.mjs');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'NODE-002');
  assert.equal(findings[0].line, 4);
});

test('URL literals with // are not truncated as comments', () => {
  const code = `await fetch('http://169.254.169.254/latest/meta-data/');`;
  const findings = scanContent(code, 'meta.mjs');
  assert.ok(findings.some((f) => f.ruleId === 'SSRF-002'));
});

test('inline and next-line appsec-ignore suppressions work', () => {
  const code = [
    'const a = eval(expr); // appsec-ignore: NODE-002',
    '// appsec-ignore-next-line: NODE-003',
    'const agent = { rejectUnauthorized: false };',
    'const kept = eval(other);',
  ].join('\n');
  const findings = scanContent(code, 'suppressed.mjs');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 4);
  assert.equal(findings[0].ruleId, 'NODE-002');
});

test('SQL comments are ignored and RLS policy line numbers stay exact', () => {
  const sql = [
    '-- CREATE POLICY x ON t USING (true);',
    '/* ALTER TABLE t ENABLE ROW LEVEL SECURITY; */',
    'ALTER TABLE orders ENABLE ROW LEVEL SECURITY;',
    'ALTER TABLE orders FORCE ROW LEVEL SECURITY;',
  ].join('\n');
  const findings = scanContent(sql, 'migration.sql');
  assert.equal(findings.length, 0);
});

test('skill filter restricts findings to selected domain', () => {
  const result = scanPath(VULN_DIR, {
    skills: ['jwt-key-rollover-audit'],
    severity: 'medium',
  });
  assert.ok(result.findings.length >= 5);
  assert.ok(result.findings.every((f) => f.skill === 'jwt-key-rollover-audit'));
});

test('severity filter excludes medium findings when set to high', () => {
  const result = scanPath(VULN_DIR, { severity: 'high' });
  assert.ok(result.findings.length > 0);
  assert.ok(result.findings.every((f) => f.severity === 'high' || f.severity === 'critical'));
});
