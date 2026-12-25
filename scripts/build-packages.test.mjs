import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { withoutText } from './notices.mjs';

const SCRIPT = fileURLToPath(new URL('./build-packages.mjs', import.meta.url));

test('a crate with neither a license text nor a listed reason is reported', () => {
  const crates = [{ name: 'a', version: '1', texts: [] }, { name: 'b', version: '1', texts: ['MIT'] }, { name: 'c', version: '1', texts: [] }];
  assert.deepEqual(withoutText(crates, { c: 'why' }), ['a 1']);
});

// Windows has no executable bit to pack
test('packs every platform with notices and an executable binary', { skip: process.platform === 'win32' && 'no file modes' }, (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'suc-pack-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const os of ['linux', 'darwin', 'win32']) {
    for (const cpu of ['x64', 'arm64']) {
      const from = join(dir, 'bin', `stack-update-checker-${os}-${cpu}`);
      mkdirSync(from, { recursive: true });
      writeFileSync(join(from, `stack-check-scan${os === 'win32' ? '.exe' : ''}`), 'binary', { mode: 0o644 });
    }
  }
  const out = join(dir, 'dist');
  execFileSync(process.execPath, [SCRIPT, '--binaries', join(dir, 'bin'), '--out', out], { stdio: 'pipe' });
  const tarballs = readdirSync(out).filter((file) => file.endsWith('.tgz'));
  assert.equal(tarballs.length, 7);
  const list = (file) => execFileSync('tar', ['-tvzf', join(out, file)], { encoding: 'utf8' });
  const linux = list(tarballs.find((file) => file.includes('linux-x64')));
  assert.match(linux, /^-rwxr-xr-x.* package\/stack-check-scan$/m);
  assert.match(linux, /^-rw-r--r--.* package\/THIRD-PARTY-NOTICES$/m);
  const licensed = existsSync(new URL('../LICENSE', import.meta.url));
  for (const file of tarballs) assert.equal(/^-rw-r--r--.* package\/LICENSE$/m.test(list(file)), licensed, file);
});
