// End to end: launcher.mjs installed from its tarball by real package managers, in throwaway HOMEs.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { isolatedEnv } from '../../scripts/probe-install-hooks.mjs';
import { CHECKER, KEY, NAME, wrapperFor } from './launcher.mjs';

const WIN = process.platform === 'win32';
// DEV is sh syntax, the fake checker a shebang script, and the signal tests kill process groups
const POSIX = WIN && 'POSIX only: sh script, shebang checker, process groups';
const DEV = 'FOO=1 node app.mjs "$npm_lifecycle_event" && echo "$0 $FOO"';
const ARGS = ['a', 'b c'];
// prints its args; SC_EXPECT waits for the checker (it is killed when the app exits), SC_WAIT hangs
const APP = `import { existsSync, writeFileSync } from 'node:fs';
console.log(JSON.stringify(process.argv.slice(2)));
const { SC_EXPECT, SC_WAIT, SC_RAN } = process.env;
if (SC_EXPECT) for (let i = 0; i < 200 && !existsSync(SC_RAN); i++) await new Promise((r) => setTimeout(r, 10));
if (SC_WAIT) {
  writeFileSync(SC_WAIT, String(process.pid));
  setInterval(() => {}, 1000);
}
`;
const FAKE = `#!/bin/sh
echo $$ >> "$SC_RAN"
if [ -n "$SC_WAIT" ]; then exec sleep 30; fi
`;

const PMS = [
  {
    pm: 'npm',
    add: (tgz) => ['npm', ['install', '-D', tgz]],
    init: ['npm', ['exec', '--', 'stack-check', 'init']],
    dev: ['npm', ['run', '-s', 'dev', '--', ...ARGS]],
    uninstall: ['npm', ['uninstall', NAME]],
  },
  {
    pm: 'yarn',
    add: (tgz) => ['yarn', ['add', '-D', `file:${tgz}`]],
    init: ['yarn', ['stack-check', 'init']],
    dev: ['yarn', ['-s', 'dev', ...ARGS]],
    uninstall: ['yarn', ['remove', NAME]],
  },
  {
    pm: 'bun',
    add: (tgz) => ['bun', ['add', '-D', tgz]],
    init: ['bunx', ['stack-check', 'init']],
    dev: ['bun', ['run', 'dev', ...ARGS]],
    uninstall: ['bun', ['remove', NAME]],
  },
];

let root;
let tarball;

function makeEnv(tmp) {
  return {
    ...isolatedEnv(process.env, tmp),
    BUN_INSTALL: join(tmp, 'bun'),
    YARN_CACHE_FOLDER: join(tmp, 'yarn-cache'),
    npm_config_audit: 'false',
    npm_config_fund: 'false',
    npm_config_update_notifier: 'false',
    SC_RAN: join(tmp, 'checker-ran'),
  };
}

function exec([bin, argv], cwd, env) {
  // npm is npm.cmd on Windows, and Node starts a .cmd only through a shell, which needs quotes
  const [file, args] = WIN && bin === 'npm' ? ['npm.cmd', argv.map((arg) => `"${arg}"`)] : [bin, argv];
  const result = spawnSync(file, args, { cwd, env, encoding: 'utf8', timeout: 120_000, shell: file !== bin });
  assert.equal(result.status, 0, `${bin} ${argv.join(' ')}: ${result.error?.message ?? result.stderr}`);
  return result.stdout;
}

function consumer() {
  const tmp = mkdtempSync(join(root, 'c-'));
  const project = join(tmp, 'project');
  // the fake platform package sits above the project, where no uninstall touches it
  const platform = join(tmp, 'node_modules', `${NAME}-${process.platform}-${process.arch}`);
  for (const dir of [project, join(tmp, 'home'), platform]) mkdirSync(dir, { recursive: true });
  writeFileSync(join(tmp, '.npmrc'), '');
  writeFileSync(join(platform, 'package.json'), '{}');
  writeFileSync(join(platform, CHECKER), FAKE, { mode: 0o755 });
  writeFileSync(join(project, 'app.mjs'), APP);
  const pkg = { name: 'consumer', version: '1.0.0', private: true, scripts: { dev: DEV } };
  writeFileSync(join(project, 'package.json'), JSON.stringify(pkg, null, 2) + '\n');
  const env = makeEnv(tmp);
  const file = join(project, 'package.json');
  return { tmp, project, env, read: () => readFileSync(file, 'utf8') };
}

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function until(check, message) {
  for (let i = 0; i < 500; i++) {
    if (check()) return;
    await sleep(10);
  }
  assert.fail(message);
}

before(() => {
  root = mkdtempSync(join(tmpdir(), 'sc-pm-'));
  writeFileSync(join(root, '.npmrc'), '');
  exec(['npm', ['pack', '--pack-destination', root]], fileURLToPath(new URL('.', import.meta.url)), makeEnv(root));
  tarball = join(root, `${NAME}-0.0.0.tgz`);
});

after(() => rmSync(root, { recursive: true, force: true }));

for (const { pm, add, init, dev, uninstall } of PMS) {
  const probe = spawnSync(pm, ['--version'], { cwd: tmpdir(), encoding: 'utf8' });
  const skip = POSIX || (probe.error?.code === 'ENOENT' && `${pm} not on PATH`);

  test(`${pm} ${probe.stdout?.trim()}`, { skip }, async (t) => {
    const { project, env, read } = consumer();
    const runDev = (extra) => exec(dev, project, { ...env, ...extra });
    let baseline;

    await t.test('1 baseline', () => {
      baseline = runDev();
    });
    await t.test('2 add + init wraps', () => {
      exec(add(tarball), project, env);
      exec(init, project, env);
      assert.equal(JSON.parse(read()).scripts.dev, wrapperFor('dev'));
    });
    await t.test('3 wrapped equals baseline, checker ran', () => {
      const stdout = runDev({ SC_EXPECT: '1' });
      assert.ok(existsSync(env.SC_RAN), 'checker did not run');
      assert.equal(stdout, baseline);
    });
    await t.test('4 init again is a no-op', () => {
      const bytes = read();
      exec(init, project, env);
      assert.equal(read(), bytes);
    });
    await t.test('5 uninstall, dev still works', () => {
      exec(uninstall, project, env);
      assert.equal(runDev(), baseline);
    });
    await t.test('6 vendored remove restores', () => {
      const expected = JSON.parse(read());
      expected.scripts.dev = DEV;
      delete expected[KEY];
      exec(['node', ['.stack-check/run.mjs', 'remove']], project, env);
      const pkg = JSON.parse(read());
      assert.equal(pkg.scripts.dev, DEV);
      assert.ok(!(KEY in pkg));
      assert.equal(read(), JSON.stringify(expected, null, 2) + '\n');
      assert.ok(!existsSync(join(project, '.stack-check')));
    });
    if (pm !== 'npm') return;

    await t.test('7 script-shell=/bin/bash', () => {
      const c = consumer();
      writeFileSync(join(c.project, '.npmrc'), 'script-shell=/bin/bash\n');
      const before = exec(dev, c.project, c.env);
      exec(add(tarball), c.project, c.env);
      exec(init, c.project, c.env);
      const stdout = exec(dev, c.project, { ...c.env, SC_EXPECT: '1' });
      assert.ok(existsSync(c.env.SC_RAN), 'checker did not run');
      assert.equal(stdout, before);
    });
    await t.test('8 SIGINT to the group leaves nothing', async () => {
      const c = consumer();
      exec(add(tarball), c.project, c.env);
      exec(init, c.project, c.env);
      const appPid = join(c.tmp, 'app-pid');
      const child = spawn(...dev, { cwd: c.project, env: { ...c.env, SC_WAIT: appPid }, detached: true, stdio: 'ignore' });
      const pidIn = (file) => (existsSync(file) ? Number(readFileSync(file, 'utf8')) : 0);
      try {
        await until(() => pidIn(appPid) && pidIn(c.env.SC_RAN), 'app or checker did not start');
        const pids = [pidIn(appPid), pidIn(c.env.SC_RAN)];
        process.kill(-child.pid, 'SIGINT');
        await until(() => !pids.some(alive) && (child.exitCode ?? child.signalCode) !== null, `still alive: ${pids.filter(alive)}`);
      } finally {
        // only our own detached group
        if (alive(-child.pid)) process.kill(-child.pid, 'SIGKILL');
      }
    });
  });
}

const cargo = !spawnSync('cargo', ['--version']).error;

test('built tarballs install and run the real checker', { skip: POSIX || (!cargo && 'cargo not on PATH') }, async (t) => {
  const out = mkdtempSync(join(root, 'dist-'));
  const script = fileURLToPath(new URL('../../scripts/build-packages.mjs', import.meta.url));
  const built = spawnSync('node', [script, '--out', out], { env: { ...process.env, npm_config_cache: join(root, 'npm-cache') }, encoding: 'utf8' });
  assert.equal(built.status, 0, built.stderr);
  const platform = `${NAME}-${process.platform}-${process.arch}`;
  const json = (dir) => JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));

  const meta = json(join(out, platform));
  assert.deepEqual([meta.os, meta.cpu, meta.preferUnplugged, meta.files], [[process.platform], [process.arch], true, [CHECKER, 'THIRD-PARTY-NOTICES']]);
  assert.deepEqual(meta.libc, process.platform === 'linux' ? ['glibc'] : undefined);
  const main = json(join(out, NAME));
  assert.equal(Object.keys(main.optionalDependencies).length, 6);
  assert.ok(Object.values(main.optionalDependencies).every((version) => version === main.version));
  assert.deepEqual([main.private, main.license], [true, 'UNLICENSED']);
  assert.ok(!('optionalDependencies' in json(fileURLToPath(new URL('.', import.meta.url)))));
  const platformTgz = join(out, `${platform}-${main.version}.tgz`);
  assert.ok(built.stdout.includes(platformTgz), built.stdout);

  // the other platforms are not published, so the main package is repacked without them
  delete main.optionalDependencies;
  writeFileSync(join(out, NAME, 'package.json'), JSON.stringify(main, null, 2) + '\n');
  exec(['npm', ['pack', '--pack-destination', out]], join(out, NAME), makeEnv(root));
  const mainTgz = join(out, `${NAME}-${main.version}.tgz`);

  for (const { pm, add, init, dev } of PMS) {
    const skip = spawnSync(pm, ['--version'], { cwd: tmpdir() }).error?.code === 'ENOENT' && `${pm} not on PATH`;
    await t.test(pm, { skip }, async () => {
      const tmp = mkdtempSync(join(root, 'r-'));
      const project = join(tmp, 'project');
      for (const dir of [project, join(tmp, 'home')]) mkdirSync(dir);
      writeFileSync(join(tmp, '.npmrc'), '');
      writeFileSync(join(project, 'app.mjs'), 'setInterval(() => {}, 1000);\n');
      writeFileSync(join(project, 'package.json'), JSON.stringify({ name: 'consumer', version: '1.0.0', private: true, scripts: { dev: 'node app.mjs' } }) + '\n');
      // an unreachable registry: everything must come from the two tarballs
      const env = { ...makeEnv(tmp), npm_config_registry: 'http://127.0.0.1:9/' };
      delete env.NODE_ENV;
      const [bin, argv] = add(platformTgz);
      exec([bin, [...argv, pm === 'yarn' ? `file:${mainTgz}` : mainTgz]], project, env);
      exec(init, project, env);

      // the proxy makes the checker skip the network; it dies with the app, so keep the app up until it speaks
      const child = spawn(...dev, { cwd: project, env: { ...env, HTTPS_PROXY: 'http://127.0.0.1:9' }, detached: true, stdio: ['ignore', 'ignore', 'pipe'] });
      let stderr = '';
      child.stderr.on('data', (data) => (stderr += data));
      try {
        await until(() => stderr.includes('[stack-check]'), `no checker output: ${stderr}`);
      } finally {
        // only our own detached group
        if (alive(-child.pid)) process.kill(-child.pid, 'SIGKILL');
      }
    });
  }
});
