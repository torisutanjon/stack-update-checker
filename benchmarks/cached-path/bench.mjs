import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { cpus, release, tmpdir, totalmem, type } from 'node:os';
import { delimiter, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const path = (rel) => fileURLToPath(new URL(rel, import.meta.url));
const SCRIPT = path('node/scan.mjs');
const BINARY = path('rust/target/release/stack-check-scan');
const LAUNCHER = path('../../packages/npm/launcher.mjs');
const IMPLS = { node: [process.execPath, [SCRIPT]], rust: [BINARY, []] };
const SIZES = [100, 3000];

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

function makeProject(packageCount) {
  const dir = mkdtempSync(join(tmpdir(), 'suc-bench-'));
  const dependencies = {};
  const packages = { '': { name: 'bench', version: '1.0.0', dependencies } };
  for (let i = 0; i < packageCount; i++) {
    const name = `bench-pkg-${i}`;
    dependencies[name] = '^1.0.0';
    packages[`node_modules/${name}`] = {
      version: '1.0.0',
      resolved: `https://registry.npmjs.org/${name}/-/${name}-1.0.0.tgz`,
      integrity: `sha512-${createHash('sha512').update(name).digest('base64')}`,
    };
  }
  const json = (file, value) => writeFileSync(join(dir, file), JSON.stringify(value, null, 2) + '\n');
  json('package.json', { name: 'bench', version: '1.0.0', scripts: { dev: 'node app.js' }, dependencies });
  json('package-lock.json', { name: 'bench', version: '1.0.0', lockfileVersion: 3, requires: true, packages });
  writeFileSync(join(dir, 'app.js'), '');
  return dir;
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

function peakRssKb(cmd, args, opts) {
  const runs = Array.from({ length: 10 }, () =>
    Number(exec('/usr/bin/time', ['-f', '%M', cmd, ...args], opts).stderr.trim().split('\n').at(-1)),
  );
  return Math.max(...runs);
}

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

function cachedPath() {
  const rows = [];
  for (const size of SIZES) {
    const dir = makeProject(size);
    try {
      const lockBytes = statSync(join(dir, 'package-lock.json')).size;
      for (const [name, [cmd, base]] of Object.entries(IMPLS)) {
        const opts = { cwd: dir };
        exec(cmd, [...base, 'seed'], opts);
        const { p50, p95 } = time(cmd, base, opts);
        rows.push({ name, size, lockBytes, p50, p95, rss: peakRssKb(cmd, base, opts), net: networkSyscalls(cmd, base, opts) });
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  return rows;
}

function endToEnd(size) {
  const dir = makeProject(size);
  const bins = mkdtempSync(join(tmpdir(), 'suc-bins-'));
  try {
    const env = { ...process.env };
    // CI skips the checker; npm_* would change which shell the launcher uses
    for (const key of ['CI', 'npm_config_script_shell', 'npm_config_user_agent']) delete env[key];
    const opts = { cwd: dir, env };
    exec(process.execPath, [LAUNCHER, 'init'], opts);
    const baseline = time('sh', ['-c', 'node app.js'], opts);
    const variants = [['no checker on PATH', null], ['Node prototype', SCRIPT], ['Rust prototype', BINARY]];
    const rows = variants.map(([label, target], i) => {
      let PATH = env.PATH;
      if (target) {
        const bin = join(bins, String(i));
        mkdirSync(bin);
        symlinkSync(target, join(bin, 'stack-check-scan'));
        PATH = bin + delimiter + PATH;
        // the launcher ignores checker failures, so prove it is a cache hit first
        exec('stack-check-scan', ['seed'], { cwd: dir, env: { ...env, PATH } });
        exec('stack-check-scan', [], { cwd: dir, env: { ...env, PATH } });
      } else if (spawnSync('stack-check-scan', [], opts).error?.code !== 'ENOENT') {
        throw new Error('a stack-check-scan is already on PATH');
      }
      const run = time('node', ['.stack-check/run.mjs', 'run', 'dev'], { cwd: dir, env: { ...env, PATH } });
      return { label, ...run, added50: run.p50 - baseline.p50, added95: run.p95 - baseline.p95 };
    });
    return { size, baseline, rows };
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(bins, { recursive: true, force: true });
  }
}

function main() {
  const cached = cachedPath();
  console.log('### Cached path (300 runs, 20 warmup)\n');
  console.log(
    table(
      ['impl', 'packages', 'lockfile bytes', 'p50 ms', 'p95 ms', 'peak RSS KB', 'network syscalls'],
      cached.map((r) => [r.name, r.size, r.lockBytes, ms(r.p50), ms(r.p95), r.rss, r.net]),
    ),
  );

  const sizes = { node: statSync(SCRIPT).size, rust: statSync(BINARY).size };
  console.log('### Artifact size\n');
  console.log(
    table(
      ['impl', 'bytes', 'also needs'],
      [
        ['node', sizes.node, 'the Node.js runtime'],
        ['rust', sizes.rust, 'system libc (dynamically linked)'],
      ],
    ),
  );

  const e2e = SIZES.map(endToEnd);
  console.log('### End to end through the launcher (300 runs, 20 warmup)\n');
  console.log(
    table(
      ['packages', 'run', 'p50 ms', 'p95 ms', 'added p50 ms', 'added p95 ms'],
      e2e.flatMap(({ size, baseline, rows }) => [
        [size, 'baseline `sh -c "node app.js"`', ms(baseline.p50), ms(baseline.p95), '-', '-'],
        ...rows.map((r) => [size, `wrapped, ${r.label}`, ms(r.p50), ms(r.p95), ms(r.added50), ms(r.added95)]),
      ]),
    ),
  );

  const worst = (name, key) => Math.max(...cached.filter((r) => r.name === name).map((r) => r[key]));
  const added = (label) => Math.max(...e2e.map(({ rows }) => rows.find((r) => r.label === label).added95));
  const verdict = (value, limit, unit) => `${unit === 'KB' ? value : ms(value)} ${unit}: ${value <= limit ? 'pass' : 'miss'}`;
  console.log('### Targets (worst case across sizes; MB = 1,000,000 bytes)\n');
  console.log(
    table(
      ['target', 'node', 'rust'],
      [
        ['cached p95 <= 10 ms', verdict(worst('node', 'p95'), 10, 'ms'), verdict(worst('rust', 'p95'), 10, 'ms')],
        ['added startup p95 <= 50 ms', verdict(added('Node prototype'), 50, 'ms'), verdict(added('Rust prototype'), 50, 'ms')],
        ['cached peak RSS <= 10 MB', verdict(worst('node', 'rss'), 10e6 / 1024, 'KB'), verdict(worst('rust', 'rss'), 10e6 / 1024, 'KB')],
        ['binary <= 5 MB', 'n/a (needs the Node.js runtime)', `${sizes.rust} B: ${sizes.rust <= 5e6 ? 'pass' : 'miss'}`],
      ],
    ),
  );

  console.log('### Environment\n');
  console.log(environment());
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) main();
