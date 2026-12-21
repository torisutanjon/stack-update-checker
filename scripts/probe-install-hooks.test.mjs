import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { MARKER, MATRIX, classify, hookSource, isolatedEnv, wrapDev } from './probe-install-hooks.mjs';

const DEV = `node -e "console.log('a b')" && echo "x y" $FOO`;

test('wrapDev preserves the original exactly without mutating input', () => {
  const pkg = { name: 'x', scripts: { dev: DEV, build: 'b' } };
  const out = wrapDev(pkg);
  assert.equal(out.scripts.dev, MARKER + DEV);
  assert.equal(out.scripts.build, 'b');
  assert.equal(pkg.scripts.dev, DEV);
});

test('wrapDev is idempotent', () => {
  const once = wrapDev({ scripts: { dev: DEV } });
  assert.equal(wrapDev(once), once);
});

test('wrapDev leaves a package without dev alone', () => {
  for (const pkg of [{ name: 'x' }, { scripts: { build: 'b' } }]) assert.equal(wrapDev(pkg), pkg);
});

test('classify: no record', () => {
  assert.deepEqual(classify(null, { scripts: { dev: DEV } }, DEV), { hookRan: false, hookWrote: false, survived: false });
});

test('classify: wrote but clobbered', () => {
  assert.deepEqual(classify({ wrote: true }, { scripts: { dev: DEV } }, DEV), { hookRan: true, hookWrote: true, survived: false });
});

test('classify: survived', () => {
  assert.deepEqual(classify({ wrote: true }, { scripts: { dev: MARKER + DEV } }, DEV), { hookRan: true, hookWrote: true, survived: true });
});

test('isolatedEnv strips package manager variables and CI, redirects HOME', () => {
  const base = { PATH: '/bin', HOME: '/home/real', CI: '1', npm_config_registry: 'r', NPM_CONFIG_CACHE: 'c', npm_package_name: 'n', npm_lifecycle_event: 'e' };
  const env = isolatedEnv(base, '/t');
  assert.equal(env.PATH, '/bin');
  assert.equal(env.HOME, join('/t', 'home'));
  assert.equal(env.npm_config_userconfig, join('/t', '.npmrc'));
  for (const key of ['CI', 'npm_config_registry', 'NPM_CONFIG_CACHE', 'npm_package_name', 'npm_lifecycle_event']) assert.equal(env[key], undefined, key);
  for (const key of ['XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'XDG_DATA_HOME', 'npm_config_cache', 'BUN_INSTALL_CACHE_DIR']) assert.ok(env[key].startsWith(join('/t', '/')), key);
  assert.equal(base.HOME, '/home/real');
});

test('hookSource wraps dev in the INIT_CWD package and writes a record', () => {
  const root = mkdtempSync(join(tmpdir(), 'sc-hook-'));
  try {
    const dep = join(root, 'node_modules', 'x');
    mkdirSync(dep, { recursive: true });
    writeFileSync(join(root, 'package.json'), JSON.stringify({ scripts: { dev: DEV } }));
    writeFileSync(join(dep, 'postinstall.js'), hookSource());
    for (const env of [{ ...process.env, INIT_CWD: root }, { PATH: process.env.PATH }]) {
      execFileSync(process.execPath, ['postinstall.js'], { cwd: dep, env });
      assert.equal(JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).scripts.dev, MARKER + DEV);
      assert.ok(existsSync(join(root, '.sc-probe-record.json')));
    }
    writeFileSync(join(root, 'package.json'), 'not json');
    execFileSync(process.execPath, ['postinstall.js'], { cwd: dep, env: { ...process.env, INIT_CWD: root } });
    assert.equal(JSON.parse(readFileSync(join(root, '.sc-probe-record.json'), 'utf8')).wrote, false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('every matrix cell forwards the subcommand args to its package manager', () => {
  for (const cell of MATRIX) {
    const [, args] = cell.cmd(['install']);
    assert.equal(args.at(-1), 'install', `${cell.pm}@${cell.version}`);
  }
});
