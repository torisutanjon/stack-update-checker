#!/usr/bin/env node
// Packs the launcher and this machine's checker binary, or with --binaries every platform's from
// <dir>/<platform package name>/. Nothing is published.
import { execFileSync } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { CHECKER, NAME } from '../packages/npm/launcher.mjs';
import { notices } from './notices.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const PLATFORMS = ['linux', 'darwin', 'win32'].flatMap((os) => ['x64', 'arm64'].map((cpu) => `${NAME}-${os}-${cpu}`));
const MAX_BYTES = 5_000_000;
const LICENSE = existsSync(join(ROOT, 'LICENSE')) ? [['LICENSE', join(ROOT, 'LICENSE')]] : [];
const read = (file) => readFileSync(join(ROOT, file), 'utf8');

function pack(out, name, manifest, files, extra = {}) {
  const dir = join(out, name);
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  for (const [file, from] of files) copyFileSync(from, join(dir, file));
  for (const [file, text] of Object.entries(extra)) writeFileSync(join(dir, file), text);
  writeFileSync(join(dir, 'package.json'), JSON.stringify(manifest, null, 2) + '\n');
  chmodSync(join(dir, files[0][0]), 0o755); // the binary or the launcher
  // npm is a .cmd file on Windows; the relative destination needs no quoting there
  const [{ filename }] = JSON.parse(
    execFileSync('npm', ['pack', '--json', '--pack-destination', '..'], { cwd: dir, encoding: 'utf8', shell: process.platform === 'win32' }),
  );
  console.log(join(out, filename));
}

function build() {
  if (process.platform === 'linux' && !process.report.getReport().header.glibcVersionRuntime) {
    throw new Error('only glibc Linux builds are supported');
  }
  execFileSync('cargo', ['build', '--release', '--locked'], { cwd: ROOT, stdio: 'inherit' });
  return join(resolve(ROOT, process.env.CARGO_TARGET_DIR ?? 'target'), 'release');
}

function main() {
  const { values } = parseArgs({ options: { out: { type: 'string', default: join(ROOT, 'dist') }, binaries: { type: 'string' } } });
  const out = resolve(values.out);
  const source = JSON.parse(read('packages/npm/package.json'));
  const { version } = source;
  const cargo = /^version\s*=\s*"([^"]+)"/m.exec(read('crates/cli/Cargo.toml'))?.[1];
  if (cargo !== version) throw new Error(`Cargo.toml is ${cargo} but package.json is ${version}`);

  const built = values.binaries === undefined && build();
  const targets = built ? [`${NAME}-${process.platform}-${process.arch}`] : PLATFORMS;
  const extra = { 'THIRD-PARTY-NOTICES': notices() };
  for (const platform of targets) {
    const [os, cpu] = platform.split('-').slice(-2);
    const exe = CHECKER + (os === 'win32' ? '.exe' : '');
    const binary = join(built || resolve(values.binaries, platform), exe);
    const { size } = statSync(binary);
    console.log(`${platform}/${exe}: ${size} bytes`);
    if (size > MAX_BYTES) throw new Error(`the binary is over ${MAX_BYTES} bytes`);

    const manifest = {
      name: platform,
      version,
      license: source.license,
      repository: source.repository,
      os: [os],
      cpu: [cpu],
      ...(os === 'linux' && { libc: ['glibc'] }),
      preferUnplugged: true,
      files: [exe, ...Object.keys(extra)], // npm packs LICENSE by itself
    };
    pack(out, platform, manifest, [[exe, binary], ...LICENSE], extra);
  }
  const optionalDependencies = Object.fromEntries(PLATFORMS.map((name) => [name, version]));
  pack(out, NAME, { ...source, optionalDependencies }, [['launcher.mjs', join(ROOT, 'packages/npm/launcher.mjs')], ['README.md', join(ROOT, 'README.md')], ...LICENSE]);
}

try {
  main();
} catch (error) {
  console.error(`build-packages: ${error.message}`);
  process.exit(1);
}
