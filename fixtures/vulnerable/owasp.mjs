import { execSync } from 'node:child_process';
import https from 'node:https';
import path from 'node:path';

export function unsafeHandler(req, expectedToken) {
  const output = execSync(`ls ${req.query.dir}`);
  const computed = eval(req.query.expr);
  const agent = new https.Agent({ rejectUnauthorized: false });
  const token = String(Math.random());
  const filePath = path.join('/data', req.params.file);
  const payload = Object.assign({}, req.body);
  payload['__proto__'] = { admin: true };
  const ok = expectedToken === req.headers.authorization;
  const matcher = new RegExp(req.query.pattern);
  return { output, computed, agent, token, filePath, ok, matcher };
}
