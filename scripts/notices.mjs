#!/usr/bin/env node
// Prints the notices for every crate compiled into the checker.
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
// crate name -> why it may ship without a license text of its own
const NO_TEXT = {};

export function withoutText(crates, listed = NO_TEXT) {
  return crates.filter((c) => c.texts.length === 0 && !listed[c.name]).map((c) => `${c.name} ${c.version}`);
}

function dependencies() {
  const metadata = JSON.parse(
    execFileSync('cargo', ['metadata', '--locked', '--format-version', '1'], { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }),
  );
  const nodes = new Map(metadata.resolve.nodes.map((node) => [node.id, node]));
  const seen = new Set(metadata.workspace_members);
  for (const id of seen) {
    // a Set visits what is added while it is being walked; kind null is a normal dependency
    for (const dep of nodes.get(id).deps) if (dep.dep_kinds.some(({ kind }) => kind === null)) seen.add(dep.pkg);
  }
  return metadata.packages
    .filter((p) => seen.has(p.id) && !metadata.workspace_members.includes(p.id))
    .sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version))
    .map(({ name, version, license, manifest_path }) => {
      const dir = dirname(manifest_path);
      const texts = readdirSync(dir, { withFileTypes: true })
        .filter((entry) => entry.isFile() && /^(license|notice|copying)/i.test(entry.name))
        .map((entry) => entry.name)
        .sort()
        .map((file) => readFileSync(join(dir, file), 'utf8'));
      return { name, version, license, texts };
    });
}

export function notices() {
  const crates = dependencies();
  const missing = withoutText(crates);
  if (missing.length) throw new Error(`no license text for ${missing.join(', ')}`);
  return crates
    .map((c) => [`${c.name} ${c.version} (${c.license})`, ...(c.texts.length ? c.texts : [NO_TEXT[c.name]])].join('\n\n'))
    .join(`\n\n${'-'.repeat(72)}\n\n`) + '\n';
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.stdout.write(notices());
  } catch (error) {
    console.error(`notices: ${error.message}`);
    process.exit(1);
  }
}
