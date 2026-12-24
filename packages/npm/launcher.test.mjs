import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { after, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { CHECKER, KEY, NAME, VENDORED, checkerPath, cmdQuote, doctor, readPkg, scriptShell, setEnabled, shellQuote, unwrapPkg, wrapPkg, wrapperFor, writePkg } from './launcher.mjs';

const LAUNCHER = fileURLToPath(new URL('./launcher.mjs', import.meta.url));
const ROOT = realpathSync(mkdtempSync(join(tmpdir(), 'suc-')));
const spawned = new Set();

const APP = `
import { spawn } from 'node:child_process';
import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
const { APP_MODE = '', APP_AWAIT_CHECKER, APP_DELAY, FOO } = process.env;
writeFileSync('app.pid', String(process.pid));
if (APP_AWAIT_CHECKER) while (!existsSync('checker.pid') || !readFileSync('checker.pid', 'utf8')) await sleep(10);
if (APP_DELAY) await sleep(Number(APP_DELAY));
if (APP_MODE === 'wait') {
  for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(s, () => { writeFileSync('app.signal', s); process.exit(0); });
  setTimeout(() => {}, 30000);
}
if (APP_MODE === 'count') {
  if (process.env.APP_DAEMON) {
    const daemon = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { detached: true, stdio: 'ignore' });
    daemon.unref();
    writeFileSync('daemon.pid', String(daemon.pid));
  }
  process.on('SIGINT', () => { appendFileSync('app.ints', 'x'); setTimeout(() => process.exit(0), 500); });
  writeFileSync('app.ready', '');
  setTimeout(() => {}, 10000);
}
if (APP_MODE === 'cleanup') {
  process.on('SIGTERM', () => setTimeout(() => { writeFileSync('cleaned', ''); process.exit(0); }, 500));
  setTimeout(() => {}, 30000);
}
if (APP_MODE === 'stubborn') {
  process.on('SIGTERM', () => writeFileSync('app.signal', 'SIGTERM'));
  setTimeout(() => {}, 30000);
}
console.log(JSON.stringify({ argv: process.argv.slice(2), cwd: process.cwd(), FOO, event: process.env.npm_lifecycle_event, ttyIn: !!process.stdin.isTTY }));
if (APP_MODE.startsWith('exit:')) process.exit(Number(APP_MODE.slice(5)));
else if (APP_MODE === 'killself') process.kill(process.pid, 'SIGTERM');
else if (APP_MODE !== 'wait' && APP_MODE !== 'count' && APP_MODE !== 'cleanup' && APP_MODE !== 'stubborn' && !process.stdin.isTTY) process.stdin.pipe(process.stdout);
`;

const FAKE_CHECKER = `#!/usr/bin/env node
const { writeFileSync } = require('node:fs');
const { CHECKER_MODE, CHECKER_VERSION = '0.0.0' } = process.env;
if (process.argv[2] === '--version') {
  console.log('stack-check-scan ' + CHECKER_VERSION);
  process.exit(0);
}
if (process.argv.length > 2) {
  console.log('manual ' + JSON.stringify(process.argv.slice(2)));
  console.error('manual-err');
  process.exit(Number(process.env.CHECKER_EXIT ?? 0));
}
let bytes = 0;
writeFileSync('checker.bytes', '0');
process.stdout.write('checker-out\\n');
writeFileSync('checker.pid', String(process.pid));
if (CHECKER_MODE === 'exit1') process.exit(1);
if (CHECKER_MODE === 'sleep') setTimeout(() => {}, 30000);
else process.stdin.on('data', (d) => writeFileSync('checker.bytes', String((bytes += d.length)))).on('end', () => writeFileSync('checker.eof', ''));
`;

// only projects under WITH can resolve the checker packages; BIN is a decoy that must never run
const WITH = join(ROOT, 'with');
const PLATFORM = `${NAME}-${process.platform}-${process.arch}`;
for (const name of [NAME, PLATFORM]) {
  mkdirSync(join(WITH, 'node_modules', name), { recursive: true });
  writeFileSync(join(WITH, 'node_modules', name, 'package.json'), JSON.stringify({ name, version: '0.0.0' }));
}
writeFileSync(join(WITH, 'node_modules', PLATFORM, CHECKER), FAKE_CHECKER, { mode: 0o755 });

const BIN = join(ROOT, 'bin');
mkdirSync(BIN);
writeFileSync(join(BIN, CHECKER), FAKE_CHECKER, { mode: 0o755 });

const WIN = process.platform === 'win32';
// why a test cannot run there
const POSIX_SIGNALS = WIN && 'Windows has no POSIX signals';
const SHEBANG = WIN && 'the fake checker is a shebang script; Windows needs an .exe';
const SH = WIN && 'compares with a run under sh';
const { SystemRoot, ComSpec, PATHEXT, TEMP, TMP } = process.env;
// cmd.exe and node need these on Windows
const SYSTEM = WIN ? { SystemRoot, ComSpec, PATHEXT, TEMP, TMP, USERPROFILE: ROOT } : {};
const BASE_PATH = [dirname(process.execPath), ...(WIN ? [join(SystemRoot, 'System32')] : ['/usr/bin', '/bin'])].join(delimiter);
const env = (extra = {}) => ({ ...SYSTEM, PATH: BIN + delimiter + BASE_PATH, HOME: ROOT, FOO: 'bar', npm_lifecycle_event: 'dev', ...extra });
const json = (pkg, indent = 2) => JSON.stringify(pkg, null, indent) + '\n';
const read = (dir, file) => readFileSync(join(dir, file), 'utf8');

const cli = (dir, args, opts = {}) =>
  spawnSync(process.execPath, [LAUNCHER, ...args], { cwd: dir, env: env(), encoding: 'utf8', timeout: 10000, ...opts });

function project(dev = 'node app.mjs', base = WITH) {
  const dir = mkdtempSync(join(base, 'p-'));
  writeFileSync(join(dir, 'app.mjs'), APP);
  writeFileSync(join(dir, 'package.json'), json({ name: 'x', scripts: { dev } }));
  return dir;
}

function ready(dev, base) {
  const dir = project(dev, base);
  const res = cli(dir, ['init']);
  assert.equal(res.status, 0, res.stderr);
  return dir;
}

const run = (dir, args = [], extra = {}, opts = {}) =>
  spawnSync(process.execPath, [VENDORED, 'run', 'dev', ...args], { cwd: dir, env: env(extra), encoding: 'utf8', timeout: 10000, ...opts });

function start(dir, extra, opts = {}) {
  const child = spawn(process.execPath, [VENDORED, 'run', 'dev'], { cwd: dir, env: env(extra), stdio: 'ignore', ...opts });
  spawned.add(child.pid);
  const done = new Promise((resolve) => child.on('exit', (code, signal) => resolve({ code, signal })));
  return { child, done };
}

async function until(check, ms = 5000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(20)) if (check()) return true;
  return false;
}

async function pidOf(dir, file) {
  assert.ok(await until(() => existsSync(join(dir, file)) && read(dir, file)), `${file} never written`);
  const pid = Number(read(dir, file));
  spawned.add(pid);
  return pid;
}

const alive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};
const gone = async (...pids) => {
  for (const pid of pids) assert.ok(await until(() => !alive(pid), 2000), `pid ${pid} still alive`);
};

// app stays up until it is signalled; resolves once app and checker are both running
async function waiting(opts, dev) {
  const dir = ready(dev);
  const launcher = start(dir, { APP_MODE: 'wait', APP_AWAIT_CHECKER: '1' }, opts);
  assert.ok(await until(() => existsSync(join(dir, 'checker.pid')) && read(dir, 'checker.pid')));
  const app = await pidOf(dir, 'app.pid');
  const checker = await pidOf(dir, 'checker.pid');
  await sleep(200); // let the app install its handlers
  return { dir, app, checker, ...launcher };
}

after(() => {
  for (const dir of [...readdirSync(ROOT), ...readdirSync(WITH).map((d) => join('with', d))]) {
    for (const file of ['app.pid', 'checker.pid']) {
      const path = join(ROOT, dir, file);
      if (existsSync(path)) spawned.add(Number(readFileSync(path, 'utf8')));
    }
  }
  for (const pid of spawned) if (pid > 1 && alive(pid)) process.kill(pid, 'SIGKILL');
  rmSync(ROOT, { recursive: true, force: true });
});

test('wrapperFor and shellQuote', () => {
  assert.equal(wrapperFor('dev:web'), `node ${VENDORED} run dev:web`);
  assert.throws(() => wrapperFor('a b'));
  assert.equal(shellQuote('--port=3'), '--port=3');
  assert.equal(shellQuote("it's"), `'it'\\''s'`);
  assert.equal(shellQuote(''), "''");
});

test('1 wrapPkg stores the command byte-exact', () => {
  for (const cmd of ['a && b', `echo "x y" 'z'`, 'echo $FOO', 'a\nb', 'echo héllo 日本 🚀', 'FOO=1 node app.mjs']) {
    const pkg = { scripts: { dev: cmd } };
    const out = wrapPkg(pkg);
    assert.equal(out.changed, true);
    assert.equal(out.pkg.scripts.dev, wrapperFor('dev'));
    assert.equal(out.pkg[KEY].originalScripts.dev, cmd);
    assert.deepEqual(pkg, { scripts: { dev: cmd } });
    assert.equal(wrapPkg(out.pkg).changed, false);
  }
});

test('2 second init leaves bytes unchanged, also via a .bin symlink', () => {
  const dir = project();
  const link = join(dir, 'stack-check');
  symlinkSync(LAUNCHER, link);
  const init = () => spawnSync(process.execPath, [link, 'init'], { cwd: dir, env: env(), encoding: 'utf8' });
  assert.equal(init().status, 0);
  const first = [read(dir, 'package.json'), read(dir, VENDORED)];
  assert.equal(JSON.parse(first[0]).scripts.dev, wrapperFor('dev'));
  assert.equal(first[1], readFileSync(LAUNCHER, 'utf8'));
  assert.equal(init().status, 0);
  assert.deepEqual([read(dir, 'package.json'), read(dir, VENDORED)], first);
});

test('3 init then remove is byte-identical and keeps other config', () => {
  const pkg = { name: 'x', scripts: { dev: 'node app.mjs', build: 'b' }, [KEY]: { keep: true } };
  const variants = [json(pkg, 2), json(pkg, '\t'), json(pkg, 4).replace(/\n/g, '\r\n'), json(pkg).trimEnd(), '\uFEFF' + json(pkg)];
  for (const text of variants) {
    const dir = project();
    writeFileSync(join(dir, 'package.json'), text);
    assert.equal(cli(dir, ['init']).status, 0);
    assert.notEqual(read(dir, 'package.json'), text);
    assert.equal(cli(dir, ['remove']).status, 0);
    assert.equal(read(dir, 'package.json'), text);
    assert.equal(existsSync(join(dir, '.stack-check')), false);
    assert.deepEqual(readdirSync(dir).sort(), ['app.mjs', 'package.json']);
  }
  const dir = project();
  const fmt = readPkg(dir);
  writePkg(dir, fmt.pkg, fmt);
  assert.equal(read(dir, 'package.json'), json(fmt.pkg));
});

test('4 user edits survive unwrap', () => {
  const wrapped = wrapPkg({ scripts: { dev: 'a', build: 'b' } }).pkg;
  const edited = { ...wrapped, scripts: { dev: 'mine', build: 'b2' } };
  const out = unwrapPkg(edited);
  assert.deepEqual(out.pkg, { scripts: { dev: 'mine', build: 'b2' } });
  assert.equal(out.changed, true);
  assert.match(out.warning, /dev/);
  assert.equal(edited[KEY].originalScripts.dev, 'a');
  assert.deepEqual(unwrapPkg({ ...wrapped, scripts: { ...wrapped.scripts, build: 'b2' } }).pkg, { scripts: { dev: 'a', build: 'b2' } });
  const plain = { scripts: { dev: 'a' } };
  assert.deepEqual(unwrapPkg(plain), { pkg: plain, changed: false });
});

test('5 missing script and unsafe script name throw', () => {
  assert.throws(() => wrapPkg({ scripts: { build: 'b' } }), /no "dev" script/);
  assert.throws(() => wrapPkg({}), /no "dev" script/);
  assert.throws(() => wrapPkg({ scripts: { 'a b': 'x' } }, 'a b'));
});

test('5b a failed init leaves nothing behind', () => {
  for (const script of ['nope', 'a b']) {
    const dir = project();
    assert.equal(cli(dir, ['init', script]).status, 1);
    assert.deepEqual(readdirSync(dir).sort(), ['app.mjs', 'package.json']);
  }
});

test('6 arguments arrive as with a plain script run', () => {
  const dir = ready();
  const args = ['a b', '$HOME', "it's", '', '--port', '3'];
  const res = run(dir, args);
  assert.deepEqual(JSON.parse(res.stdout).argv, args);
  if (WIN) return; // no sh to compare with
  const base = spawnSync('sh', ['-c', 'node app.mjs "$@"', 'sh', ...args], { cwd: dir, env: env(), encoding: 'utf8' });
  assert.equal(res.stdout, base.stdout);
});

test('7 environment matches; stdout is only the app', () => {
  const dir = ready();
  const res = run(dir, [], { APP_AWAIT_CHECKER: WIN ? '' : '1' }); // no checker to wait for
  assert.equal(res.status, 0, res.stderr);
  assert.equal(res.stdout, JSON.stringify({ argv: [], cwd: dir, FOO: 'bar', event: 'dev', ttyIn: false }) + '\n');
  assert.equal(res.stderr, WIN ? '' : 'checker-out\n');
});

test('8 exit code and signal match a plain shell run', { skip: SH }, () => {
  for (const mode of ['exit:7', 'killself']) {
    const dir = ready();
    const base = spawnSync('sh', ['-c', 'node app.mjs'], { cwd: dir, env: env({ APP_MODE: mode }), encoding: 'utf8' });
    const res = run(dir, [], { APP_MODE: mode });
    assert.deepEqual([res.status, res.signal], [base.status, base.signal], mode);
  }
  assert.equal(run(ready('kill -TERM $$')).signal, 'SIGTERM');
});

for (const dev of ['node app.mjs', 'true && node app.mjs']) {
  test(`9 SIGTERM to the launcher reaches the app and nothing remains: ${dev}`, { skip: POSIX_SIGNALS }, async () => {
    const { dir, app, checker, child, done } = await waiting(undefined, dev);
    child.kill('SIGTERM');
    await done;
    assert.ok(await until(() => existsSync(join(dir, 'app.signal')) && read(dir, 'app.signal') === 'SIGTERM', 2000), 'app never got SIGTERM');
    await gone(child.pid, app, checker);
  });
}

test("9a launcher waits for the app's cleanup", { skip: POSIX_SIGNALS }, async () => {
  const dir = ready('true && node app.mjs');
  const { child, done } = start(dir, { APP_MODE: 'cleanup' });
  const app = await pidOf(dir, 'app.pid');
  await sleep(200);
  child.kill('SIGTERM');
  assert.deepEqual(await done, { code: null, signal: 'SIGTERM' });
  assert.ok(existsSync(join(dir, 'cleaned')), 'launcher left before the app cleaned up');
  await gone(app);
});

test('9b Ctrl+C from a terminal reaches the app exactly once', async (t) => {
  if (spawnSync('script', ['--version']).status !== 0) return t.skip('no util-linux script');
  const dir = ready('true && node app.mjs');
  // the outer shell traps INT and lingers, so the pty outlives a duplicate delivery
  const term = spawn('script', ['-qec', `trap : INT; node ${VENDORED} run dev; sleep 1`, '/dev/null'], {
    cwd: dir,
    env: env({ APP_MODE: 'count', SHELL: '/bin/sh' }),
    stdio: ['pipe', 'ignore', 'ignore'],
  });
  spawned.add(term.pid);
  const done = new Promise((resolve) => term.on('exit', resolve));
  assert.ok(await until(() => existsSync(join(dir, 'app.ready'))), 'app never ready');
  const app = await pidOf(dir, 'app.pid');
  term.stdin.write('\x03');
  await done;
  term.stdin.end();
  assert.equal(read(dir, 'app.ints'), 'x');
  await gone(app);
});

test('9c Ctrl+C from a terminal does not wait for a detached daemon', async (t) => {
  if (spawnSync('script', ['--version']).status !== 0) return t.skip('no util-linux script');
  const dir = ready('true && node app.mjs');
  const term = spawn('script', ['-qec', `trap : INT; node ${VENDORED} run dev`, '/dev/null'], {
    cwd: dir,
    env: env({ APP_MODE: 'count', APP_DAEMON: '1', SHELL: '/bin/sh' }),
    stdio: ['pipe', 'ignore', 'ignore'],
  });
  spawned.add(term.pid);
  const done = new Promise((resolve) => term.on('exit', () => resolve('done')));
  assert.ok(await until(() => existsSync(join(dir, 'app.ready'))), 'app never ready');
  const daemon = await pidOf(dir, 'daemon.pid');
  term.stdin.write('\x03');
  assert.equal(await Promise.race([done, sleep(5000, 'still waiting', { ref: false })]), 'done');
  term.stdin.end();
  assert.ok(alive(daemon), 'the daemon was meant to outlive the launcher');
  process.kill(daemon, 'SIGKILL');
});

test('10 SIGINT to the process group leaves nothing', { skip: POSIX_SIGNALS }, async () => {
  const { dir, app, checker, child, done } = await waiting({ detached: true });
  process.kill(-child.pid, 'SIGINT');
  await done;
  assert.equal(read(dir, 'app.signal'), 'SIGINT');
  await gone(child.pid, app, checker);
});

test('11 an absent or failing checker changes nothing', { skip: SHEBANG }, () => {
  const dir = ready();
  const extra = { APP_MODE: 'exit:3' };
  const bare = ready(undefined, ROOT);
  const absent = run(bare, ['z'], extra);
  const failing = run(dir, ['z'], { ...extra, CHECKER_MODE: 'exit1', APP_AWAIT_CHECKER: '1' });
  assert.equal(absent.status, 3);
  assert.equal(failing.status, 3);
  assert.equal(absent.stderr, '');
  assert.equal(failing.stdout, absent.stdout.replace(bare, dir));
});

test('12 a slow checker is killed when the app exits', { skip: SHEBANG }, async () => {
  const dir = ready();
  const began = Date.now();
  const res = run(dir, [], { CHECKER_MODE: 'sleep', APP_AWAIT_CHECKER: '1' }, { stdio: 'ignore' });
  assert.equal(res.status, 0);
  assert.ok(Date.now() - began < 5000);
  await gone(await pidOf(dir, 'checker.pid'));
});

test('13 checker sees EOF when the launcher is SIGKILLed', { skip: SHEBANG }, async () => {
  const { dir, app, checker, child, done } = await waiting();
  child.kill('SIGKILL');
  await done;
  await gone(checker);
  assert.ok(existsSync(join(dir, 'checker.eof')));
  process.kill(app, 'SIGKILL');
});

test('14 piped stdin reaches the app, not the checker', () => {
  const dir = ready();
  const res = run(dir, [], { APP_AWAIT_CHECKER: WIN ? '' : '1', APP_DELAY: '200' }, { input: 'hello\n' });
  assert.ok(res.stdout.endsWith('}\nhello\n'), res.stdout);
  if (!WIN) assert.equal(read(dir, 'checker.bytes'), '0');
});

test('15 the app keeps a TTY', (t) => {
  if (spawnSync('script', ['--version']).status !== 0) return t.skip('no util-linux script');
  const dir = ready();
  const res = spawnSync('script', ['-qec', `node ${VENDORED} run dev`, '/dev/null'], { cwd: dir, env: env(), encoding: 'utf8', input: '', timeout: 10000 });
  assert.match(res.stdout, /"ttyIn":true/);
});

test('16 CI does not spawn the checker', { skip: SHEBANG }, () => {
  const dir = ready();
  assert.equal(run(dir, [], { CI: '1', APP_DELAY: '500' }).status, 0);
  assert.equal(existsSync(join(dir, 'checker.pid')), false);
});

test('17 a missing stored original exits 1 with a message', () => {
  const dir = ready();
  writeFileSync(join(dir, 'package.json'), json({ scripts: { dev: wrapperFor('dev') } }));
  const res = run(dir);
  assert.equal(res.status, 1);
  assert.match(res.stderr, /run `stack-check init`/);
});

test('18 script shell follows the package manager', () => {
  const bun = { npm_config_user_agent: 'bun/1.4.5 npm/? node/v24', PATH: BASE_PATH };
  assert.equal(scriptShell({ ...bun, npm_config_script_shell: '/x/sh' }), '/x/sh');
  if (process.platform === 'win32') return assert.equal(scriptShell(bun), true);
  assert.match(scriptShell(bun), /\/bash$/);
  assert.equal(scriptShell({ ...bun, PATH: ROOT }), 'sh');
  assert.equal(scriptShell({ npm_config_user_agent: 'npm/11.21.3', PATH: BASE_PATH }), 'sh');
  assert.equal(scriptShell({ npm_config_user_agent: 'yarn/1.22.22 npm/? node/v24', PATH: BASE_PATH }), '/bin/sh');
  const res = run(ready('[[ 1 == 1 ]] && node app.mjs'), [], bun);
  assert.equal(res.status, 0, res.stderr);
  assert.equal(JSON.parse(res.stdout).event, 'dev');
});

test('19 a wrapper edited after init is kept, with its stored original', () => {
  const dir = ready();
  const edited = read(dir, 'package.json').replace(wrapperFor('dev'), `${wrapperFor('dev')} --port 3`);
  writeFileSync(join(dir, 'package.json'), edited);
  const res = cli(dir, ['remove']);
  assert.equal(res.status, 0, res.stderr);
  assert.match(res.stderr, /by hand.*node app\.mjs/);
  assert.equal(res.stdout, '');
  assert.equal(read(dir, 'package.json'), edited);
  assert.ok(existsSync(join(dir, VENDORED)));
});

test('20 init refuses an edited wrapper and writes nothing', () => {
  const dir = ready();
  const edited = read(dir, 'package.json').replace(wrapperFor('dev'), `${wrapperFor('dev')} --port 3`);
  writeFileSync(join(dir, 'package.json'), edited);
  writeFileSync(join(dir, VENDORED), 'old');
  const res = cli(dir, ['init']);
  assert.equal(res.status, 1);
  assert.ok(res.stderr.includes(`"dev" already wrapped and edited; restore the script to \`${wrapperFor('dev')}\` then run remove`), res.stderr);
  assert.equal(read(dir, 'package.json'), edited);
  assert.equal(read(dir, VENDORED), 'old');
});

test('21 EPERM while signalling a descendant is ignored', { skip: POSIX_SIGNALS }, async () => {
  const dir = ready('node app.mjs; true'); // the shell stays, so the app is a descendant
  writeFileSync(
    join(dir, 'eperm.cjs'),
    `const kill = process.kill.bind(process);
process.kill = (pid, signal) => {
  kill(pid, signal);
  if (pid !== process.pid) throw Object.assign(new Error('kill EPERM'), { code: 'EPERM' });
};`,
  );
  const child = spawn(process.execPath, ['--require', './eperm.cjs', VENDORED, 'run', 'dev'], { cwd: dir, env: env({ APP_MODE: 'wait' }), stdio: 'ignore' });
  spawned.add(child.pid);
  const done = new Promise((resolve) => child.on('exit', (code, signal) => resolve({ code, signal })));
  const app = await pidOf(dir, 'app.pid');
  await sleep(200);
  child.kill('SIGTERM');
  assert.deepEqual(await done, { code: null, signal: 'SIGTERM' });
  await gone(app);
});

test('21a a descendant that ignores the signal is waited for only so long', { skip: POSIX_SIGNALS }, async () => {
  const dir = ready('node app.mjs; true');
  writeFileSync(join(dir, 'quick.mjs'), `import { run } from './${VENDORED}';\nrun(process.cwd(), 'dev', [], 300);\n`);
  const child = spawn(process.execPath, ['quick.mjs'], { cwd: dir, env: env({ APP_MODE: 'stubborn' }), stdio: 'ignore' });
  spawned.add(child.pid);
  const done = new Promise((resolve) => child.on('exit', (code, signal) => resolve({ code, signal })));
  const app = await pidOf(dir, 'app.pid');
  await sleep(200);
  child.kill('SIGTERM');
  assert.deepEqual(await Promise.race([done, sleep(5000, 'still waiting', { ref: false })]), { code: null, signal: 'SIGTERM' });
  assert.ok(alive(app), 'the descendant was meant to outlive the launcher');
  process.kill(app, 'SIGKILL');
});

test('22 init and remove write through a package.json symlink', () => {
  const dir = project();
  const target = join(mkdtempSync(join(ROOT, 't-')), 'package.json');
  const file = join(dir, 'package.json');
  const text = read(dir, 'package.json');
  writeFileSync(target, text);
  rmSync(file);
  symlinkSync(target, file);
  assert.equal(cli(dir, ['init']).status, 0);
  assert.ok(lstatSync(file).isSymbolicLink());
  assert.equal(JSON.parse(readFileSync(target, 'utf8')).scripts.dev, wrapperFor('dev'));
  assert.equal(cli(dir, ['remove']).status, 0);
  assert.ok(lstatSync(file).isSymbolicLink());
  assert.equal(readFileSync(target, 'utf8'), text);
});

test('23 cmdQuote quotes for cmd.exe and refuses what it cannot pass', () => {
  assert.equal(cmdQuote('--port=3'), '--port=3');
  assert.equal(cmdQuote('a\\b'), 'a\\b');
  for (const arg of ['a b', 'x&y', 'x^y', "it's"]) assert.equal(cmdQuote(arg), `"${arg}"`);
  assert.equal(cmdQuote(''), '""');
  assert.equal(cmdQuote('c:\\d e\\'), '"c:\\d e\\\\"');
  for (const arg of ['a"b', '%PATH%', 'a\rb', 'a\nb']) assert.throws(() => cmdQuote(arg), /cannot be passed on Windows/);
});

test('24 a checker on PATH is ignored', () => {
  const dir = ready(undefined, ROOT);
  assert.equal(checkerPath(dir), undefined);
  const res = run(dir, [], { APP_DELAY: '500' });
  assert.equal(res.status, 0, res.stderr);
  assert.equal(res.stderr, '');
  assert.equal(existsSync(join(dir, 'checker.pid')), false);
});

test('25 disable stops the checker, enable restores the bytes', () => {
  const dir = ready();
  const bytes = read(dir, 'package.json');
  assert.equal(cli(dir, ['disable']).status, 0);
  assert.equal(JSON.parse(read(dir, 'package.json'))[KEY].enabled, false);
  assert.equal(run(dir, [], { APP_DELAY: '500' }).status, 0);
  assert.equal(existsSync(join(dir, 'checker.pid')), false);
  assert.equal(cli(dir, ['enable']).status, 0);
  assert.equal(read(dir, 'package.json'), bytes);

  const bare = project();
  const plain = read(bare, 'package.json');
  cli(bare, ['disable']);
  cli(bare, ['enable']);
  assert.equal(read(bare, 'package.json'), plain);
  assert.deepEqual(setEnabled({}, true), { pkg: {}, changed: false });
  assert.equal(setEnabled({ [KEY]: { enabled: false } }, false).changed, false);
});

test('26 production does not spawn the checker', { skip: SHEBANG }, () => {
  const dir = ready();
  assert.equal(run(dir, [], { NODE_ENV: 'production', APP_DELAY: '500' }).status, 0);
  assert.equal(existsSync(join(dir, 'checker.pid')), false);
});

const failed = (dir) => doctor(dir).filter((line) => !line.ok).map((line) => line.text);

test('27 doctor passes a healthy project and the command reports it', { skip: SHEBANG }, () => {
  const dir = ready();
  assert.deepEqual(failed(dir), []);
  assert.equal(doctor(dir).length, 6);
  const res = cli(dir, ['doctor']);
  assert.equal(res.status, 0, res.stdout + res.stderr);
  assert.equal(res.stdout.trim().split('\n').length, 6);
  const wrong = cli(dir, ['doctor'], { env: env({ CHECKER_VERSION: '9.9.9' }) });
  assert.equal(wrong.status, 1);
  assert.match(wrong.stdout, /FAIL .*9\.9\.9/);
});

test('28 doctor names what is wrong', () => {
  assert.match(failed(project()).join('\n'), /run stack-check init/);

  const stale = ready();
  writeFileSync(join(stale, VENDORED), 'old');
  assert.match(failed(stale).join('\n'), /run\.mjs/);

  const off = ready();
  cli(off, ['disable']);
  assert.match(failed(off).join('\n'), /disabled/);

  assert.ok(failed(ready(undefined, ROOT)).join('\n').includes(PLATFORM));

  const broken = project();
  writeFileSync(join(broken, 'package.json'), '{');
  assert.equal(doctor(broken).length, 1);
  assert.match(failed(broken)[0], /package\.json/);
});

test('29 manual commands reach the checker and keep its exit status', { skip: SHEBANG }, () => {
  const dir = project();
  for (const argv of [['check'], ['check', '--force'], ['status'], ['security'], ['sources'], ['cache', 'clear']]) {
    const res = cli(dir, argv);
    assert.equal(res.status, 0, res.stderr);
    assert.equal(res.stdout, `manual ${JSON.stringify(argv)}\n`);
    assert.equal(res.stderr, 'manual-err\n');
  }
  assert.equal(cli(dir, ['check', '--bad'], { env: env({ CHECKER_EXIT: '2' }) }).status, 2);
  assert.equal(cli(dir, ['status'], { env: env({ CHECKER_EXIT: '1' }) }).status, 1);
});

test('30 a manual command without the checker says so', () => {
  const dir = project('node app.mjs', ROOT); // cannot resolve the packages; PATH has a decoy
  const res = cli(dir, ['status']);
  assert.equal(res.status, 1);
  assert.equal(res.stdout, '');
  assert.equal(res.stderr, `stack-check: checker not installed for ${process.platform}-${process.arch}; run stack-check doctor\n`);
});

test('31 run -- wraps a command without init', () => {
  const dir = project();
  const res = cli(dir, ['run', '--', 'node', 'app.mjs', 'a b', "it's", '$FOO', ';x'], { env: env({ APP_MODE: 'exit:3', APP_AWAIT_CHECKER: WIN ? '' : '1' }) });
  assert.equal(res.status, 3, res.stderr);
  assert.deepEqual(JSON.parse(res.stdout).argv, ['a b', "it's", '$FOO', ';x']);
  if (!WIN) assert.match(res.stderr, /checker-out/);
  assert.equal(cli(dir, ['run', '--']).status, 2);
});

test('32 --help and --version answer and exit 0', () => {
  const dir = project('node app.mjs', ROOT);
  const help = cli(dir, ['--help']);
  assert.equal(help.status, 0, help.stderr);
  assert.match(help.stdout, /^usage: stack-check .*--help.*--version/);
  const version = cli(dir, ['--version']);
  assert.equal(version.status, 0, version.stderr);
  assert.equal(version.stdout, `stack-update-checker ${JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8')).version}\n`);
});

test('33 cache without clear is the launcher usage', () => {
  const res = cli(project(), ['cache']);
  assert.equal(res.status, 2);
  assert.equal(res.stdout, '');
  assert.match(res.stderr, /^usage: stack-check /);
});

test('34 a manual command with a broken package.json says it is unreadable', () => {
  const dir = project();
  writeFileSync(join(dir, 'package.json'), '{');
  const res = cli(dir, ['check']);
  assert.equal(res.status, 1);
  assert.match(res.stderr, /^stack-check: package\.json is not readable: /);
});
