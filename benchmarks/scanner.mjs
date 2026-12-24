// Measures the real scanner against the targets of spec section 17. Linux only: needs strace and
// GNU /usr/bin/time, and `cargo build --release --locked` first. `--live` asks the real network.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { cpus, release, tmpdir, totalmem, type } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CHECKER, NAME } from '../packages/npm/launcher.mjs';

const path = (rel) => fileURLToPath(new URL(rel, import.meta.url));
const BINARY = path(`../target/release/${CHECKER}`);
const LAUNCHER = path('../packages/npm/launcher.mjs');
const SIZES = [100, 3000];
// old enough to have updates and advisories
const LIVE = {
  next: '14.0.0',
  react: '18.2.0',
  'react-dom': '18.2.0',
  typescript: '5.0.2',
  vite: '5.0.0',
  eslint: '8.50.0',
  express: '4.18.2',
  lodash: '4.17.20',
  axios: '1.5.0',
  webpack: '5.88.0',
  prettier: '3.0.0',
  jest: '29.7.0',
  tailwindcss: '3.3.0',
  vue: '3.3.4',
  zod: '3.22.0',
};

export function percentile(samples, p) {
  const sorted = [...samples].sort((a, b) => a - b);
  return sorted[Math.max(Math.ceil((p * sorted.length) / 100) - 1, 0)];
}

function exec(cmd, args, opts) {
  const result = spawnSync(cmd, args, { encoding: 'utf8', ...opts });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(`${cmd} ${args.join(' ')} exited ${result.status ?? result.signal}: ${result.stderr}`);
  }
  return result;
}

// `versions`: name to installed version
function makeProject(versions, registry) {
  const dir = mkdtempSync(join(tmpdir(), 'suc-bench-'));
  const dependencies = {};
  const packages = { '': { name: 'bench', version: '1.0.0', dependencies } };
  for (const [name, version] of Object.entries(versions)) {
    dependencies[name] = `^${version}`;
    packages[`node_modules/${name}`] = {
      version,
      resolved: `${registry}/${name}/-/${name}-${version}.tgz`,
      integrity: `sha512-${createHash('sha512').update(name).digest('base64')}`,
    };
  }
  const json = (file, value) => writeFileSync(join(dir, file), JSON.stringify(value, null, 2) + '\n');
  const lock = { name: 'bench', version: '1.0.0', lockfileVersion: 3, requires: true, packages };
  json('package.json', { name: 'bench', version: '1.0.0', scripts: { dev: 'node app.js' }, dependencies });
  json('package-lock.json', lock);
  mkdirSync(join(dir, 'node_modules'));
  json('node_modules/.package-lock.json', lock);
  writeFileSync(join(dir, 'app.js'), '');
  return dir;
}

// private: the registry is not a public one, so nothing is sent
const privateProject = (count) =>
  makeProject(Object.fromEntries(Array.from({ length: count }, (_, i) => [`bench-pkg-${i}`, '1.0.0'])), 'https://npm.example.test');

function environ(cache) {
  const env = { ...process.env, XDG_CACHE_HOME: cache };
  // CI and production skip the checker; npm_* would change which shell the launcher uses
  for (const key of ['CI', 'NODE_ENV', 'npm_config_script_shell', 'npm_config_user_agent', 'GITHUB_TOKEN', 'GH_TOKEN']) delete env[key];
  return env;
}

// milliseconds
function time(cmd, args, opts, n = 300, warmup = 20) {
  const samples = [];
  for (let i = 0; i < warmup + n; i++) {
    const start = process.hrtime.bigint();
    exec(cmd, args, opts);
    if (i >= warmup) samples.push(Number(process.hrtime.bigint() - start) / 1e6);
  }
  return { p50: percentile(samples, 50), p95: percentile(samples, 95) };
}

// seconds, KB, what the command printed
function measure(cmd, args, opts) {
  const lines = exec('/usr/bin/time', ['-f', '%e %M', cmd, ...args], opts).stderr.trimEnd().split('\n');
  const [seconds, rss] = lines.pop().split(' ').map(Number);
  return { seconds, rss, output: lines.join('\n') };
}

const peakRssKb = (cmd, args, opts) => Math.max(...Array.from({ length: 10 }, () => measure(cmd, args, opts).rss));

function networkSyscalls(cmd, args, opts) {
  const dir = mkdtempSync(join(tmpdir(), 'suc-strace-'));
  const log = join(dir, 'trace');
  try {
    exec('strace', ['-f', '-e', 'trace=network', '-o', log, cmd, ...args], opts);
    // one line per call: skips signals, exits and the "resumed" half of split calls
    return readFileSync(log, 'utf8').split('\n').filter((line) => /^\d+\s+\w+\(/.test(line)).length;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const ms = (value) => value.toFixed(2);
const table = (head, rows) =>
  [head, head.map(() => '---'), ...rows].map((row) => `| ${row.join(' | ')} |`).join('\n') + '\n';
const shell = (command) => spawnSync('sh', ['-c', command], { encoding: 'utf8' }).stdout.trim();

function environment() {
  const fs = shell(`df -T '${tmpdir()}' | awk 'NR==2 {print $2}'`);
  return table(
    ['item', 'value'],
    [
      ['OS', shell('. /etc/os-release && echo "$PRETTY_NAME"') || type()],
      ['Kernel', `${type()} ${release()}`],
      ['WSL', /microsoft/i.test(release()) ? 'yes' : 'no'],
      ['CPU', cpus()[0].model],
      ['Cores (logical)', cpus().length],
      ['RAM', `${(totalmem() / 2 ** 30).toFixed(1)} GiB`],
      ['tmpdir filesystem', `${fs} (${tmpdir()})`],
      ['Node', process.version],
      ['rustc', shell('rustc --version')],
      ['Date', new Date().toISOString().slice(0, 10)],
    ],
  );
}

// the layout the packages install: main and platform package side by side
function install(dir) {
  const platform = `${NAME}-${process.platform}-${process.arch}`;
  for (const name of [NAME, platform]) {
    mkdirSync(join(dir, 'node_modules', name), { recursive: true });
    writeFileSync(join(dir, 'node_modules', name, 'package.json'), '{}');
  }
  copyFileSync(BINARY, join(dir, 'node_modules', platform, CHECKER));
}

function scanner(size) {
  const dir = privateProject(size);
  const caches = mkdtempSync(join(tmpdir(), 'suc-cache-'));
  try {
    const fresh = (i) => ({ cwd: dir, env: environ(join(caches, String(i))) });
    // the first scan, each time with an empty cache
    const scans = Array.from({ length: 20 }, (_, i) => measure(BINARY, [], fresh(i)));
    const activeNet = networkSyscalls(BINARY, [], fresh('strace'));
    const opts = fresh(0);
    const second = exec(BINARY, [], opts);
    if (second.stdout + second.stderr !== '') throw new Error(`the second run spoke: ${second.stderr}`);
    const cached = { ...time(BINARY, [], opts), rss: peakRssKb(BINARY, [], opts), net: networkSyscalls(BINARY, [], opts) };

    install(dir);
    exec(process.execPath, [LAUNCHER, 'init'], opts);
    exec(BINARY, [], opts); // init rewrote package.json
    const baseline = time('sh', ['-c', 'node app.js'], opts);
    const wrapped = time(process.execPath, ['.stack-check/run.mjs', 'run', 'dev'], opts);
    return {
      size,
      lockBytes: statSync(join(dir, 'package-lock.json')).size,
      cached,
      active: {
        p50: percentile(scans.map((s) => s.seconds), 50),
        p95: percentile(scans.map((s) => s.seconds), 95),
        rss: Math.max(...scans.map((s) => s.rss)),
        net: activeNet,
      },
      baseline,
      wrapped,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(caches, { recursive: true, force: true });
  }
}

function live() {
  const dir = makeProject(LIVE, 'https://registry.npmjs.org');
  const cache = mkdtempSync(join(tmpdir(), 'suc-cache-'));
  try {
    // what `npm run` sets: without it the registry is unknown and nothing is sent
    const env = {
      ...environ(cache),
      npm_config_userconfig: join(dir, 'no-userconfig'),
      npm_config_globalconfig: join(dir, 'no-globalconfig'),
      npm_config_local_prefix: dir,
      npm_execpath: join(dirname(process.execPath), '../lib/node_modules/npm/bin/npm-cli.js'),
    };
    const { seconds, rss, output } = measure(BINARY, ['check'], { cwd: dir, env, timeout: 120_000 });
    // `check` reports on stdout, so run it again from the cache to read it
    const report = exec(BINARY, ['status'], { cwd: dir, env }).stdout;
    console.log(`### Live scan (${Object.keys(LIVE).length} public packages, empty cache)\n`);
    console.log(table(['wall s', 'peak RSS KB'], [[seconds, rss]]));
    console.log(output, report);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(cache, { recursive: true, force: true });
  }
}

function main() {
  if (process.argv.includes('--live')) return live();
  const results = SIZES.map(scanner);
  console.log('### Cached run (300 runs, 20 warmup)\n');
  console.log(
    table(
      ['packages', 'lockfile bytes', 'p50 ms', 'p95 ms', 'peak RSS KB', 'network syscalls'],
      results.map((r) => [r.size, r.lockBytes, ms(r.cached.p50), ms(r.cached.p95), r.cached.rss, r.cached.net]),
    ),
  );
  console.log('### First scan, private packages (20 runs, empty cache)\n');
  console.log(
    table(
      ['packages', 'p50 s', 'p95 s', 'peak RSS KB', 'network syscalls'],
      results.map((r) => [r.size, r.active.p50, r.active.p95, r.active.rss, r.active.net]),
    ),
  );
  console.log('### End to end through the installed launcher (300 runs, 20 warmup)\n');
  console.log(
    table(
      ['packages', 'run', 'p50 ms', 'p95 ms', 'added p50 ms', 'added p95 ms'],
      results.flatMap(({ size, baseline, wrapped }) => [
        [size, 'baseline `sh -c "node app.js"`', ms(baseline.p50), ms(baseline.p95), '-', '-'],
        [size, 'wrapped', ms(wrapped.p50), ms(wrapped.p95), ms(wrapped.p50 - baseline.p50), ms(wrapped.p95 - baseline.p95)],
      ]),
    ),
  );

  const worst = (value) => Math.max(...results.map(value));
  const binary = statSync(BINARY).size;
  const row = (target, value, limit, unit) => [target, `${value} ${unit}`, value <= limit ? 'pass' : 'miss'];
  console.log('### Targets (worst case across sizes; MB = 1,000,000 bytes)\n');
  console.log(
    table(
      ['target', 'measured', 'result'],
      [
        row('cached p95 <= 10 ms', +ms(worst((r) => r.cached.p95)), 10, 'ms'),
        row('added startup p95 <= 50 ms', +ms(worst((r) => r.wrapped.p95 - r.baseline.p95)), 50, 'ms'),
        row('cached peak RSS <= 10 MB', worst((r) => r.cached.rss), 10e6 / 1024, 'KB'),
        row('active peak RSS <= 30 MB', worst((r) => r.active.rss), 30e6 / 1024, 'KB'),
        row('binary <= 5 MB', binary, 5e6, 'B'),
        row('scan <= 60 s', worst((r) => r.active.p95), 60, 's'),
      ],
    ),
  );

  console.log('### Environment\n');
  console.log(environment());
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) main();
