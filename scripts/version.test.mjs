import assert from 'node:assert/strict';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { next, setVersion } from './version.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const FILES = ['packages/npm/package.json', 'crates/cli/Cargo.toml', 'Cargo.lock'];

test('next version', () => {
  for (const [tag, messages, want] of [
    [undefined, [], '0.1.0'],
    ['v1.2.3', ['feat: SUC-1 - x'], '1.3.0'],
    ['v1.2.3', ['fix(cli): x'], '1.2.4'],
    ['v1.2.3', ['perf: x'], '1.2.4'],
    ['v1.2.3', ['revert: x'], '1.2.4'],
    ['v1.2.3', ['feat!: x'], '2.0.0'],
    ['v1.2.3', ['chore: x\n\nBREAKING CHANGE: gone'], '2.0.0'],
    ['v1.2.3', ['SUC-009: x'], ''],
    ['v1.2.3', ['chore: x\n\nfeat: only in the body'], ''],
    ['v1.2.3', ['chore: x'], ''],
    ['v1.2.3', [], ''],
    ['v1.2.3', ['fix: a', '\nfeat: b\n', 'docs: c'], '1.3.0'],
    ['v0.4.2', ['feat!: x'], '1.0.0'],
  ]) {
    assert.equal(next(tag, messages), want, `${tag} ${JSON.stringify(messages)}`);
  }
});

for (const eol of ['\n', '\r\n']) {
  test(`setVersion changes only the version, ${JSON.stringify(eol)}`, (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'suc-version-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const before = FILES.map((file) => {
      mkdirSync(dirname(join(dir, file)), { recursive: true });
      copyFileSync(join(ROOT, file), join(dir, file));
      const text = readFileSync(join(dir, file), 'utf8').replace(/\r?\n/g, eol);
      writeFileSync(join(dir, file), text);
      return text;
    });
    setVersion(dir, '9.8.7');
    const current = JSON.parse(readFileSync(join(ROOT, FILES[0]), 'utf8')).version;
    FILES.forEach((file, i) => {
      const after = readFileSync(join(dir, file), 'utf8');
      const changed = after.split(eol).filter((line, n) => line !== before[i].split(eol)[n]);
      assert.equal(changed.length, 1, file);
      assert.equal(after.replace('9.8.7', current), before[i], file);
    });
    for (const bad of ['v1.0.0', '1.0', '1.0.0-rc.1', '1.0.0\n', undefined]) assert.throws(() => setVersion(dir, bad), `${bad}`);
  });
}
