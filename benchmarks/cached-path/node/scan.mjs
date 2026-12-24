#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';

const CACHE = '.stack-check/cache.json';
const TTL_MS = 6 * 60 * 60 * 1000;

const fingerprint = () =>
  createHash('sha256')
    .update(readFileSync('package.json'))
    .update('\0')
    .update(readFileSync('package-lock.json'))
    .digest('hex');

function isFresh() {
  try {
    const cache = JSON.parse(readFileSync(CACHE, 'utf8'));
    const age = Date.now() - cache.checkedAt;
    return (
      Number.isInteger(cache.checkedAt) &&
      age >= 0 &&
      age < TTL_MS &&
      Array.isArray(cache.findings) &&
      cache.fingerprint === fingerprint()
    );
  } catch {
    return false; // missing or corrupt files are a miss
  }
}

if (process.argv[2] === 'seed') {
  mkdirSync('.stack-check', { recursive: true });
  writeFileSync(CACHE, JSON.stringify({ fingerprint: fingerprint(), checkedAt: Date.now(), findings: [] }));
} else if (!isFresh()) {
  process.stderr.write('stack-check-scan: cache miss\n');
  process.exitCode = 3;
}
