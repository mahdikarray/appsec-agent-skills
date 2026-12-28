import fs from 'node:fs';
import readline from 'node:readline';
import { getSkill, listSkills, SKILL_SLUGS } from './skills.mjs';
import { scanContent, scanPath } from './scanner.mjs';

const SERVER_NAME = 'appsec-agent-skills';
const SERVER_VERSION = '1.1.0';
const DEFAULT_PROTOCOL_VERSION = '2024-11-05';

const TOOLS = [
  {
    name: 'list_security_skills',
    description:
      'List all 7 AppSec audit Agent Skills with rule counts and CWE coverage.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: 'get_security_skill',
    description:
      'Retrieve the full SKILL.md checklist and deterministic rule definitions for a security audit skill.',
    inputSchema: {
      type: 'object',
      properties: {
        slug: {
          type: 'string',
          enum: SKILL_SLUGS,
          description: 'Security skill slug to fetch.',
        },
      },
      required: ['slug'],
      additionalProperties: false,
    },
  },
  {
    name: 'scan_code_snippet',
    description:
      'Deterministically scan an inline source code, SQL, or IAM policy snippet and return structured findings with CWEs and fixes.',
    inputSchema: {
      type: 'object',
      properties: {
        filename: {
          type: 'string',
          description: 'Filename hint with extension (e.g. "api.ts", "policy.json", "rls.sql").',
        },
        code: {
          type: 'string',
          description: 'Source code or policy text to analyze.',
        },
        skills: {
          type: 'array',
          items: { type: 'string', enum: SKILL_SLUGS },
          description: 'Optional list of skill slugs to restrict the scan.',
        },
        severity: {
          type: 'string',
          enum: ['medium', 'high', 'critical'],
          description: 'Minimum severity threshold (default: medium).',
        },
      },
      required: ['filename', 'code'],
      additionalProperties: false,
    },
  },
  {
    name: 'scan_directory',
    description:
      'Scan a local file or directory path for AppSec issues across supported extensions.',
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'File or directory path to scan.',
        },
        skills: {
          type: 'array',
          items: { type: 'string', enum: SKILL_SLUGS },
        },
        severity: {
          type: 'string',
          enum: ['medium', 'high', 'critical'],
        },
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
];

function sendMessage(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

function sendResult(id, result) {
  sendMessage({ jsonrpc: '2.0', id, result });
}

function sendError(id, code, message) {
  sendMessage({ jsonrpc: '2.0', id, error: { code, message } });
}

function toolText(data, isError = false) {
  return {
    content: [
      {
        type: 'text',
        text: typeof data === 'string' ? data : JSON.stringify(data, null, 2),
      },
    ],
    ...(isError ? { isError: true } : {}),
  };
}

function handleToolCall(name, args = {}) {
  if (name === 'list_security_skills') {
    return toolText(listSkills());
  }
  if (name === 'get_security_skill') {
    const skill = getSkill(args.slug);
    if (!skill) {
      return toolText(`Unknown skill slug: ${args.slug}`, true);
    }
    return toolText({
      slug: skill.slug,
      name: skill.name,
      description: skill.description,
      rules: skill.rules,
      markdown: skill.content,
    });
  }
  if (name === 'scan_code_snippet') {
    if (typeof args.filename !== 'string' || typeof args.code !== 'string') {
      return toolText('Both "filename" and "code" strings are required.', true);
    }
    const findings = scanContent(args.code, args.filename, {
      skills: Array.isArray(args.skills) ? args.skills : undefined,
      severity: args.severity || 'medium',
    });
    return toolText({ filename: args.filename, total: findings.length, findings });
  }
  if (name === 'scan_directory') {
    if (typeof args.path !== 'string' || !fs.existsSync(args.path)) {
      return toolText(`Path does not exist: ${args.path}`, true);
    }
    const result = scanPath(args.path, {
      skills: Array.isArray(args.skills) ? args.skills : undefined,
      severity: args.severity || 'medium',
    });
    return toolText(result);
  }
  return toolText(`Unknown tool: ${name}`, true);
}

export function handleRequest(request) {
  if (!request || request.jsonrpc !== '2.0' || typeof request.method !== 'string') {
    return { kind: 'error', id: request?.id ?? null, code: -32600, message: 'Invalid Request' };
  }
  const hasId = Object.prototype.hasOwnProperty.call(request, 'id') && request.id !== undefined;
  const { id, method, params } = request;

  if (method === 'notifications/initialized' || method.startsWith('notifications/')) {
    return { kind: 'none' };
  }
  if (!hasId) {
    return { kind: 'none' };
  }
  if (method === 'initialize') {
    return {
      kind: 'result',
      id,
      result: {
        protocolVersion: params?.protocolVersion || DEFAULT_PROTOCOL_VERSION,
        capabilities: {
          tools: {},
          resources: {},
        },
        serverInfo: {
          name: SERVER_NAME,
          version: SERVER_VERSION,
        },
      },
    };
  }
  if (method === 'ping') {
    return { kind: 'result', id, result: {} };
  }
  if (method === 'tools/list') {
    return { kind: 'result', id, result: { tools: TOOLS } };
  }
  if (method === 'tools/call') {
    try {
      const output = handleToolCall(params?.name, params?.arguments);
      return { kind: 'result', id, result: output };
    } catch (err) {
      return { kind: 'result', id, result: toolText(err.message, true) };
    }
  }
  if (method === 'resources/list') {
    const resources = listSkills().map((skill) => ({
      uri: `appsec://skills/${skill.slug}`,
      name: skill.name,
      description: skill.description,
      mimeType: 'text/markdown',
    }));
    return { kind: 'result', id, result: { resources } };
  }
  if (method === 'resources/read') {
    const uri = params?.uri || '';
    const prefix = 'appsec://skills/';
    if (!uri.startsWith(prefix)) {
      return { kind: 'error', id, code: -32002, message: `Unknown resource URI: ${uri}` };
    }
    const slug = uri.slice(prefix.length);
    const skill = getSkill(slug);
    if (!skill) {
      return { kind: 'error', id, code: -32002, message: `Skill not found: ${slug}` };
    }
    return {
      kind: 'result',
      id,
      result: {
        contents: [
          {
            uri,
            mimeType: 'text/markdown',
            text: skill.content,
          },
        ],
      },
    };
  }
  return { kind: 'error', id, code: -32601, message: `Method not found: ${method}` };
}

export function startMcpServer() {
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      sendError(null, -32700, 'Parse error');
      return;
    }
    const response = handleRequest(parsed);
    if (response.kind === 'result') {
      sendResult(response.id, response.result);
    } else if (response.kind === 'error') {
      sendError(response.id, response.code, response.message);
    }
  });

  rl.on('close', () => {
    process.exit(0);
  });
}
