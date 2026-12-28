import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { REPO_ROOT, SKILL_SLUGS } from '../src/skills.mjs';

const CLI = path.join(REPO_ROOT, 'src', 'cli.mjs');

function runCli(args, cwd = REPO_ROOT) {
  return spawnSync(process.execPath, [CLI, ...args], {
    cwd,
    encoding: 'utf8',
  });
}

test('list --json returns all 7 skills with rule counts and CWEs', () => {
  const res = runCli(['list', '--json']);
  assert.equal(res.status, 0, res.stderr);
  const skills = JSON.parse(res.stdout);
  assert.equal(skills.length, 7);
  for (const slug of SKILL_SLUGS) {
    const entry = skills.find((s) => s.slug === slug);
    assert.ok(entry, `Missing skill ${slug}`);
    assert.ok(entry.ruleCount >= 4);
    assert.ok(entry.description.length > 20);
  }
});

test('show prints SKILL.md frontmatter and --rules-only returns JSON array', () => {
  const md = runCli(['show', 'ssrf-dns-rebinding-audit']);
  assert.equal(md.status, 0);
  assert.match(md.stdout, /^---\nname: ssrf-dns-rebinding-audit/m);

  const rules = runCli(['show', 'ssrf-dns-rebinding-audit', '--rules-only']);
  assert.equal(rules.status, 0);
  const parsed = JSON.parse(rules.stdout);
  assert.ok(Array.isArray(parsed) && parsed.length === 4);
});

test('scan returns exit 1 on high findings, exit 0 on patched or --fail-on none', () => {
  const vuln = runCli(['scan', 'fixtures/vulnerable', '--format', 'json', '--fail-on', 'high']);
  assert.equal(vuln.status, 1);
  const report = JSON.parse(vuln.stdout);
  assert.ok(report.summary.critical >= 6);
  assert.ok(report.summary.high >= 10);

  const noFail = runCli(['scan', 'fixtures/vulnerable', '--format', 'json', '--fail-on', 'none']);
  assert.equal(noFail.status, 0);

  const clean = runCli(['scan', 'fixtures/patched', '--format', 'text', '--fail-on', 'medium']);
  assert.equal(clean.status, 0);
  assert.match(clean.stdout, /^PASS:/);
});

test('scan --format sarif writes valid SARIF 2.1.0 document', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'appsec-sarif-'));
  try {
    const outPath = path.join(tmpDir, 'out.sarif');
    const res = runCli([
      'scan',
      'fixtures/vulnerable',
      '--format',
      'sarif',
      '--fail-on',
      'none',
      '--out',
      outPath,
    ]);
    assert.equal(res.status, 0, res.stderr);
    const sarif = JSON.parse(fs.readFileSync(outPath, 'utf8'));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs.length, 1);
    assert.ok(sarif.runs[0].tool.driver.rules.length >= 25);
    assert.ok(sarif.runs[0].results.length >= 29);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('install copies skills into target directory and respects --force', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'appsec-install-'));
  try {
    const first = runCli(['install', '--target', 'claude', '--skill', 'jwt-key-rollover-audit'], tmpDir);
    assert.equal(first.status, 0, first.stderr);
    const installedFile = path.join(tmpDir, '.claude', 'skills', 'jwt-key-rollover-audit', 'SKILL.md');
    assert.ok(fs.existsSync(installedFile));
    assert.match(first.stdout, /\[installed\]/);

    const second = runCli(['install', '--target', 'claude', '--skill', 'jwt-key-rollover-audit'], tmpDir);
    assert.equal(second.status, 0);
    assert.match(second.stdout, /skipped/);

    const forced = runCli(['install', '--target', 'claude', '--skill', 'jwt-key-rollover-audit', '--force'], tmpDir);
    assert.equal(forced.status, 0);
    assert.match(forced.stdout, /\[installed\]/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('scan --exclude skips specified files cleanly', () => {
  const res = runCli([
    'scan',
    'fixtures/vulnerable',
    '--exclude',
    'iam.json,rls.sql,rls-query.mjs,ssrf.mjs,jwt.mjs,cors.mjs,owasp.mjs,SKILL.md',
    '--format',
    'json',
    '--fail-on',
    'medium',
  ]);
  assert.equal(res.status, 0, res.stderr);
  const report = JSON.parse(res.stdout);
  assert.equal(report.summary.filesScanned, 0);
  assert.equal(report.summary.total, 0);
});
