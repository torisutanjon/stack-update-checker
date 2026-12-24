#!/usr/bin/env node
// Packs the launcher and this machine's checker binary. Nothing is published.
import { execFileSync } from 'node:child_process';
import { chmodSync, copyFileSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { CHECKER, NAME } from '../packages/npm/launcher.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const PLATFORMS = ['linux', 'darwin', 'win32'].flatMap((os) => ['x64', 'arm64'].map((cpu) => `${NAME}-${os}-${cpu}`));
const MAX_BYTES = 5_000_000;
const read = (file) => readFileSync(join(ROOT, file), 'utf8');

function pack(out, name, manifest, files) {
  const dir = join(out, name);
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  for (const [file, from] of files) copyFileSync(from, join(dir, file));
  writeFileSync(join(dir, 'package.json'), JSON.stringify(manifest, null, 2) + '\n');
  for (const [file] of files) chmodSync(join(dir, file), 0o755);
  // npm is a .cmd file on Windows; the relative destination needs no quoting there
  const [{ filename }] = JSON.parse(
    execFileSync('npm', ['pack', '--json', '--pack-destination', '..'], { cwd: dir, encoding: 'utf8', shell: process.platform === 'win32' }),
  );
  console.log(join(out, filename));
}

function main() {
  const { values } = parseArgs({ options: { out: { type: 'string', default: join(ROOT, 'dist') } } });
  const out = resolve(values.out);
  const source = JSON.parse(read('packages/npm/package.json'));
  const { version } = source;
  const cargo = /^version\s*=\s*"([^"]+)"/m.exec(read('crates/cli/Cargo.toml'))?.[1];
  if (cargo !== version) throw new Error(`Cargo.toml is ${cargo} but package.json is ${version}`);
  const linux = process.platform === 'linux';
  if (linux && !process.report.getReport().header.glibcVersionRuntime) throw new Error('only glibc Linux builds are supported');

  execFileSync('cargo', ['build', '--release', '--locked'], { cwd: ROOT, stdio: 'inherit' });
  const exe = CHECKER + (process.platform === 'win32' ? '.exe' : '');
  const binary = join(resolve(ROOT, process.env.CARGO_TARGET_DIR ?? 'target'), 'release', exe);
  const { size } = statSync(binary);
  console.log(`${exe}: ${size} bytes`);
  if (size > MAX_BYTES) throw new Error(`the binary is over ${MAX_BYTES} bytes`);

  const platform = `${NAME}-${process.platform}-${process.arch}`;
  const manifest = {
    name: platform,
    version,
    private: true,
    license: 'UNLICENSED',
    os: [process.platform],
    cpu: [process.arch],
    ...(linux && { libc: ['glibc'] }),
    preferUnplugged: true,
    files: [exe],
  };
  pack(out, platform, manifest, [[exe, binary]]);
  const optionalDependencies = Object.fromEntries(PLATFORMS.map((name) => [name, version]));
  pack(out, NAME, { ...source, optionalDependencies }, [['launcher.mjs', join(ROOT, 'packages/npm/launcher.mjs')]]);
}

try {
  main();
} catch (error) {
  console.error(`build-packages: ${error.message}`);
  process.exit(1);
}
