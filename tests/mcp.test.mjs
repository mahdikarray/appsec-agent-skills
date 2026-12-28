import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import readline from 'node:readline';
import test from 'node:test';
import { REPO_ROOT } from '../src/skills.mjs';

const CLI = path.join(REPO_ROOT, 'src', 'cli.mjs');

test('MCP stdio server handles initialize, tools, resources, and errors', async () => {
  const child = spawn(process.execPath, [CLI, 'mcp'], {
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const rl = readline.createInterface({ input: child.stdout });
  const pending = new Map();
  rl.on('line', (line) => {
    const msg = JSON.parse(line);
    const resolver = pending.get(msg.id);
    if (resolver) {
      pending.delete(msg.id);
      resolver(msg);
    }
  });

  const rpc = (id, method, params = {}) =>
    new Promise((resolve) => {
      pending.set(id, resolve);
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });

  try {
    const init = await rpc(1, 'initialize', { protocolVersion: '2024-11-05' });
    assert.equal(init.result.serverInfo.name, 'appsec-agent-skills');
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);

    const ping = await rpc(2, 'ping');
    assert.deepEqual(ping.result, {});

    const toolsList = await rpc(3, 'tools/list');
    assert.equal(toolsList.result.tools.length, 4);

    const listSkillsRes = await rpc(4, 'tools/call', {
      name: 'list_security_skills',
      arguments: {},
    });
    const skills = JSON.parse(listSkillsRes.result.content[0].text);
    assert.equal(skills.length, 7);

    const scanRes = await rpc(5, 'tools/call', {
      name: 'scan_code_snippet',
      arguments: {
        filename: 'auth.ts',
        code: 'jwt.verify(token, secret);',
      },
    });
    const scanPayload = JSON.parse(scanRes.result.content[0].text);
    assert.equal(scanPayload.total, 1);
    assert.equal(scanPayload.findings[0].ruleId, 'JWT-002');

    const resources = await rpc(6, 'resources/list');
    assert.equal(resources.result.resources.length, 7);

    const readRes = await rpc(7, 'resources/read', {
      uri: 'appsec://skills/iam-escalation-audit',
    });
    assert.match(readRes.result.contents[0].text, /IAM Privilege-Escalation Audit/);

    const unknown = await rpc(8, 'does/not/exist');
    assert.equal(unknown.error.code, -32601);
  } finally {
    rl.close();
    child.stdin.end();
    await new Promise((resolve) => child.once('exit', resolve));
  }
});
