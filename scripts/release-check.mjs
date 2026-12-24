#!/usr/bin/env node
// Refuses to release packages that are not ready: release-check.mjs <tag> [tarball-dir]
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const REPOSITORY = 'git+https://github.com/torisutanjon/stack-update-checker.git';

export function problems({ tag, pkg, platformPkgs, cargoVersion, hasLicense }) {
  const found = [];
  if (tag !== `v${pkg.version}`) found.push(`tag ${tag} is not v${pkg.version}`);
  if (cargoVersion !== pkg.version) found.push(`Cargo.toml version ${cargoVersion} is not ${pkg.version}`);
  if (!hasLicense) found.push('there is no LICENSE file');
  for (const p of [pkg, ...platformPkgs]) {
    if (p.version !== pkg.version) found.push(`${p.name}: version ${p.version} is not ${pkg.version}`);
    if (p.private) found.push(`${p.name}: private`);
    if (!p.license || p.license === 'UNLICENSED') found.push(`${p.name}: no license (${p.license})`);
    if (p.repository?.url !== REPOSITORY) found.push(`${p.name}: repository.url is not ${REPOSITORY}`);
  }
  return found;
}

function main([tag, dir]) {
  const read = (file) => readFileSync(join(ROOT, file), 'utf8');
  // the manifests as packed, which is what would be published
  const platformPkgs = !dir
    ? []
    : readdirSync(dir)
        .filter((file) => file.endsWith('.tgz'))
        .map((file) => JSON.parse(execFileSync('tar', ['-xOzf', join(dir, file), 'package/package.json'], { encoding: 'utf8' })));
  const found = problems({
    tag,
    pkg: JSON.parse(read('packages/npm/package.json')),
    platformPkgs,
    cargoVersion: /^version\s*=\s*"([^"]+)"/m.exec(read('crates/cli/Cargo.toml'))?.[1],
    hasLicense: existsSync(join(ROOT, 'LICENSE')),
  });
  for (const problem of found) console.error(`release-check: ${problem}`);
  process.exit(found.length ? 1 : 0);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main(process.argv.slice(2));
