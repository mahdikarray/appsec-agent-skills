#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { getSkill, listSkills, SKILLS_DIR, SKILL_SLUGS } from './skills.mjs';
import {
  formatSarifReport,
  formatTextReport,
  scanPath,
  shouldFail,
} from './scanner.mjs';
import { startMcpServer } from './mcp-server.mjs';

const VERSION = '1.0.0';

const INSTALL_TARGETS = {
  claude: '.claude/skills',
  codex: '.codex/skills',
  cursor: '.cursor/skills',
  gemini: '.gemini/skills',
  antigravity: '.agent/skills',
};

function printHelp() {
  console.log(`appsec-agent-skills v${VERSION}

Zero-dependency AppSec Agent Skills (SKILL.md), deterministic scanner CLI,
and stdio MCP server.

Usage:
  appsec-skills list [--json]
  appsec-skills show <skill-slug> [--rules-only]
  appsec-skills install [--target claude|codex|cursor|gemini|antigravity|all|<dir>] [--skill <slug,...>] [--force]
  appsec-skills scan <path> [--skill <slug,...>] [--exclude <name,...>] [--format text|json|sarif] [--severity medium|high|critical] [--fail-on critical|high|medium|none] [--out <file>]
  appsec-skills mcp
  appsec-skills --version | --help

Skills:
  ${SKILL_SLUGS.join('\n  ')}
`);
}

function parseFlags(args) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        flags[arg.slice(2, eqIdx)] = arg.slice(eqIdx + 1);
      } else {
        const key = arg.slice(2);
        const next = args[i + 1];
        if (next && !next.startsWith('--')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positionals.push(arg);
    }
  }
  return { positionals, flags };
}

function parseSkillList(raw) {
  if (!raw || raw === true) return [];
  const slugs = String(raw)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  for (const slug of slugs) {
    if (!SKILL_SLUGS.includes(slug)) {
      throw new Error(`Unknown skill "${slug}". Run "appsec-skills list" to see valid slugs.`);
    }
  }
  return slugs;
}

function copySkillDir(srcDir, destDir, force) {
  if (fs.existsSync(destDir) && !force) {
    return { copied: false, reason: 'exists' };
  }
  fs.mkdirSync(destDir, { recursive: true });
  const entries = fs.readdirSync(srcDir, { withFileTypes: true });
  for (const entry of entries) {
    const src = path.join(srcDir, entry.name);
    const dst = path.join(destDir, entry.name);
    if (entry.isDirectory()) {
      copySkillDir(src, dst, true);
    } else if (entry.isFile()) {
      fs.copyFileSync(src, dst);
    }
  }
  return { copied: true };
}

function handleInstall(flags) {
  const targetArg = typeof flags.target === 'string' ? flags.target : 'claude';
  const force = Boolean(flags.force);
  const selectedSkills = parseSkillList(flags.skill);
  const slugs = selectedSkills.length > 0 ? selectedSkills : SKILL_SLUGS;

  const destinations =
    targetArg === 'all'
      ? Object.values(INSTALL_TARGETS)
      : [INSTALL_TARGETS[targetArg] || targetArg];

  const results = [];
  for (const dest of destinations) {
    const baseDir = path.resolve(process.cwd(), dest);
    for (const slug of slugs) {
      const srcDir = path.join(SKILLS_DIR, slug);
      const destDir = path.join(baseDir, slug);
      const outcome = copySkillDir(srcDir, destDir, force);
      results.push({ slug, dest: destDir, ...outcome });
    }
  }

  for (const item of results) {
    const status = item.copied ? 'installed' : 'skipped (already exists; pass --force to overwrite)';
    console.log(`${item.slug} -> ${item.dest} [${status}]`);
  }
}

function main() {
  const [command, ...rest] = process.argv.slice(2);
  if (!command || command === '--help' || command === '-h' || command === 'help') {
    printHelp();
    process.exit(0);
  }
  if (command === '--version' || command === '-v' || command === 'version') {
    console.log(VERSION);
    process.exit(0);
  }

  const { positionals, flags } = parseFlags(rest);

  try {
    if (command === 'list') {
      const skills = listSkills();
      if (flags.json) {
        console.log(JSON.stringify(skills, null, 2));
      } else {
        for (const s of skills) {
          console.log(`${s.slug} (${s.ruleCount} rules · ${s.cwes.join(', ')})`);
          console.log(`  ${s.description}`);
        }
      }
      return;
    }

    if (command === 'show') {
      const slug = positionals[0];
      const skill = getSkill(slug);
      if (!skill) {
        throw new Error(`Unknown skill "${slug || ''}". Valid slugs: ${SKILL_SLUGS.join(', ')}`);
      }
      if (flags['rules-only']) {
        console.log(JSON.stringify(skill.rules, null, 2));
      } else {
        process.stdout.write(skill.content);
      }
      return;
    }

    if (command === 'install') {
      handleInstall(flags);
      return;
    }

    if (command === 'scan') {
      const target = positionals[0] || '.';
      const skills = parseSkillList(flags.skill);
      const exclude =
        typeof flags.exclude === 'string'
          ? flags.exclude
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean)
          : [];
      const format = typeof flags.format === 'string' ? flags.format.toLowerCase() : 'text';
      const severity = typeof flags.severity === 'string' ? flags.severity.toLowerCase() : 'medium';
      const failOn = typeof flags['fail-on'] === 'string' ? flags['fail-on'].toLowerCase() : 'high';
      const outPath = typeof flags.out === 'string' ? path.resolve(flags.out) : null;

      if (!['text', 'json', 'sarif'].includes(format)) {
        throw new Error(`Unsupported format "${format}". Use text, json, or sarif.`);
      }

      const result = scanPath(target, { skills, severity, exclude });
      let rendered;
      if (format === 'json') {
        rendered = JSON.stringify(result, null, 2);
      } else if (format === 'sarif') {
        rendered = JSON.stringify(formatSarifReport(result, VERSION), null, 2);
      } else {
        rendered = formatTextReport(result);
      }

      if (outPath) {
        fs.mkdirSync(path.dirname(outPath), { recursive: true });
        fs.writeFileSync(outPath, `${rendered}\n`, 'utf8');
        console.log(`Wrote ${format.toUpperCase()} report to ${outPath}`);
      } else {
        console.log(rendered);
      }

      if (shouldFail(result.findings, failOn)) {
        process.exit(1);
      }
      return;
    }

    if (command === 'mcp') {
      startMcpServer();
      return;
    }

    throw new Error(`Unknown command "${command}". Run "appsec-skills --help" for usage.`);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  }
}

main();
