import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { RULES } from './rules.mjs';

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(MODULE_DIR, '..');
export const SKILLS_DIR = path.join(REPO_ROOT, 'skills');

export const SKILL_SLUGS = [
  'iam-escalation-audit',
  'sql-tenant-rls-audit',
  'ssrf-dns-rebinding-audit',
  'jwt-key-rollover-audit',
  'cors-csrf-cookie-audit',
  'owasp-node-sec-audit',
  'agent-skill-supplychain-audit',
];

/**
 * Parses simple YAML frontmatter (`name`, `description`) from SKILL.md.
 * Keeps zero runtime dependencies while enforcing single-line/quoted metadata.
 */
export function parseFrontmatter(markdown) {
  const normalized = markdown.replace(/\r\n/g, '\n');
  if (!normalized.startsWith('---\n')) {
    return { metadata: {}, body: normalized };
  }
  const endIdx = normalized.indexOf('\n---\n', 4);
  if (endIdx === -1) {
    return { metadata: {}, body: normalized };
  }
  const raw = normalized.slice(4, endIdx);
  const body = normalized.slice(endIdx + 5).trimStart();
  const metadata = {};
  for (const line of raw.split('\n')) {
    const match = line.match(/^([a-zA-Z0-9_-]+):\s*(.+)$/);
    if (!match) continue;
    const key = match[1];
    let val = match[2].trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    metadata[key] = val;
  }
  return { metadata, body };
}

export function listSkills() {
  return SKILL_SLUGS.map((slug) => {
    const skillPath = path.join(SKILLS_DIR, slug, 'SKILL.md');
    const content = fs.readFileSync(skillPath, 'utf8');
    const { metadata } = parseFrontmatter(content);
    const rules = RULES.filter((rule) => rule.skill === slug);
    const cwes = [...new Set(rules.map((rule) => rule.cwe))];
    return {
      slug,
      name: metadata.name || slug,
      description: metadata.description || '',
      path: skillPath,
      ruleCount: rules.length,
      ruleIds: rules.map((r) => r.id),
      cwes,
    };
  });
}

export function getSkill(slug) {
  if (!SKILL_SLUGS.includes(slug)) {
    return null;
  }
  const skillPath = path.join(SKILLS_DIR, slug, 'SKILL.md');
  const content = fs.readFileSync(skillPath, 'utf8');
  const { metadata, body } = parseFrontmatter(content);
  const rules = RULES.filter((rule) => rule.skill === slug).map(
    ({ id, skill, severity, cwe, title, description, remediation, extensions }) => ({
      id,
      skill,
      severity,
      cwe,
      title,
      description,
      remediation,
      extensions,
    })
  );
  return {
    slug,
    name: metadata.name || slug,
    description: metadata.description || '',
    path: skillPath,
    content,
    body,
    rules,
  };
}
