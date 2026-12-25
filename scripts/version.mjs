#!/usr/bin/env node
// version.mjs next            prints the version to release, or nothing
// version.mjs set <version>   stamps it into the manifests; never committed
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const FIRST = '0.1.0';
const STABLE = /^v(\d+)\.(\d+)\.(\d+)$/;
const HEADER = /^(\w+)(?:\([^)]*\))?(!)?: \S/;

export function next(tag, messages) {
  if (!tag) return FIRST;
  let level = 0;
  for (const message of messages) {
    const text = message.trim();
    const [, type, bang] = HEADER.exec(text.split('\n')[0]) ?? [];
    if (bang || /^BREAKING[ -]CHANGE: /m.test(text)) level = 3;
    else if (type === 'feat') level = Math.max(level, 2);
    else if (['fix', 'perf', 'revert'].includes(type)) level = Math.max(level, 1);
  }
  const [major, minor, patch] = STABLE.exec(tag).slice(1).map(Number);
  return ['', `${major}.${minor}.${patch + 1}`, `${major}.${minor + 1}.0`, `${major + 1}.0.0`][level];
}

export function setVersion(root, version) {
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error(`not a version: ${version}`);
  const stamped = [
    ['packages/npm/package.json', /("version":\s*")[^"]*(?=")/],
    ['crates/cli/Cargo.toml', /^(version\s*=\s*")[^"]*(?=")/m],
    ['Cargo.lock', /(name = "stack-check-scan"\r?\nversion = ")[^"]*(?=")/],
  ].map(([file, pattern]) => {
    const text = readFileSync(join(root, file), 'utf8');
    if (!pattern.test(text)) throw new Error(`no version in ${file}`);
    return [join(root, file), text.replace(pattern, `$1${version}`)];
  });
  // written only once every file has matched
  for (const [file, text] of stamped) writeFileSync(file, text);
}

function main([command, version, ...rest]) {
  const git = (...args) => execFileSync('git', args, { cwd: ROOT, encoding: 'utf8' });
  if (command === 'next' && version === undefined) {
    const tag = git('tag', '-l', 'v*', '--sort=-v:refname').split('\n').find((line) => STABLE.test(line));
    const found = next(tag, tag ? git('log', '--format=%B%x00', `${tag}..HEAD`).split('\0') : []);
    if (found) console.log(found);
  } else if (command === 'set' && version !== undefined && !rest.length) {
    setVersion(ROOT, version);
  } else {
    console.error('usage: version.mjs next | set <version>');
    process.exit(1);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main(process.argv.slice(2));
