import { execFileSync } from 'node:child_process';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import path from 'node:path';

const BASE_DIR = path.resolve('/data');

export function safeHandler(expectedToken, providedToken, requestedFile) {
  const output = execFileSync('ls', ['--', BASE_DIR], { shell: false, encoding: 'utf8' });
  const token = randomBytes(32).toString('hex');
  const resolved = path.resolve(BASE_DIR, requestedFile);
  if (!resolved.startsWith(BASE_DIR + path.sep)) {
    throw new Error('Invalid path');
  }
  const expectedBuf = Buffer.from(expectedToken, 'utf8');
  const providedBuf = Buffer.from(providedToken, 'utf8');
  const ok =
    expectedBuf.length === providedBuf.length && timingSafeEqual(expectedBuf, providedBuf);
  return { output, token, resolved, ok };
}
