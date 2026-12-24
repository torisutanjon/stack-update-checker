import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const path = (rel) => fileURLToPath(new URL(rel, import.meta.url));
const HOUR = 60 * 60 * 1000;
const impls = {
  node: [process.execPath, [path('node/scan.mjs')]],
  rust: [path('rust/target/release/stack-check-scan'), []],
};

for (const [name, [cmd, base]] of Object.entries(impls)) {
  const setup = (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'suc-cache-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    writeFileSync(join(dir, 'package.json'), '{"name":"x"}\n');
    writeFileSync(join(dir, 'package-lock.json'), '{"lockfileVersion":3}\n');
    const scan = (...args) => spawnSync(cmd, [...base, ...args], { cwd: dir, encoding: 'utf8' });
    assert.equal(scan('seed').status, 0, `${name} seed`);
    return { dir, scan, cache: join(dir, '.stack-check/cache.json') };
  };
  const assertHit = (result) => {
    assert.equal(result.status, 0);
    assert.equal(result.stdout + result.stderr, '');
  };
  const assertMiss = (result) => {
    assert.equal(result.status, 3);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, /^[^\n]+\n$/);
  };
  const age = (cache, ms) => {
    const data = JSON.parse(readFileSync(cache, 'utf8'));
    writeFileSync(cache, JSON.stringify({ ...data, checkedAt: Date.now() - ms }));
  };

  test(`${name}: seeded cache hits silently`, (t) => assertHit(setup(t).scan()));

  test(`${name}: edited lockfile misses`, (t) => {
    const { dir, scan } = setup(t);
    writeFileSync(join(dir, 'package-lock.json'), '{"lockfileVersion":3,"x":1}\n');
    assertMiss(scan());
  });

  test(`${name}: 7h old cache misses`, (t) => {
    const { scan, cache } = setup(t);
    age(cache, 7 * HOUR);
    assertMiss(scan());
  });

  test(`${name}: checkedAt in the future misses`, (t) => {
    const { scan, cache } = setup(t);
    age(cache, -HOUR);
    assertMiss(scan());
  });

  test(`${name}: corrupt or missing cache misses`, (t) => {
    const { scan, cache } = setup(t);
    writeFileSync(cache, '{nope');
    assertMiss(scan());
    rmSync(cache);
    assertMiss(scan());
  });
}

test('percentile is nearest-rank', async () => {
  const { percentile } = await import('../scanner.mjs');
  const samples = [50, 15, 40, 20, 35];
  assert.equal(percentile(samples, 5), 15);
  assert.equal(percentile(samples, 30), 20);
  assert.equal(percentile(samples, 50), 35);
  assert.equal(percentile(samples, 95), 50);
  assert.deepEqual(samples, [50, 15, 40, 20, 35]);
});
