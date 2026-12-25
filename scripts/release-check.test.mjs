import assert from 'node:assert/strict';
import { test } from 'node:test';
import { problems } from './release-check.mjs';

const pkg = {
  name: 'x',
  version: '1.2.3',
  license: 'MIT',
  repository: { type: 'git', url: 'git+https://github.com/torisutanjon/stack-update-checker.git' },
};
const good = { tag: 'v1.2.3', pkg, platformPkgs: [{ ...pkg, name: 'x-linux-x64' }], cargoVersion: '1.2.3', hasLicense: true };
const platform = (patch) => ({ platformPkgs: [{ ...good.platformPkgs[0], ...patch }] });

test('a releasable package has no problems', () => {
  assert.deepEqual(problems(good), []);
});

const rules = {
  'tag differs from the version': [{ tag: 'v1.2.4' }, /tag/],
  'platform version differs': [platform({ version: '1.2.2' }), /x-linux-x64.*version/],
  'Cargo version differs': [{ cargoVersion: '1.2.2' }, /Cargo/],
  'private': [platform({ private: true }), /private/],
  'no license': [{ pkg: { ...pkg, license: undefined } }, /license/],
  'UNLICENSED': [platform({ license: 'UNLICENSED' }), /license/],
  'no LICENSE file': [{ hasLicense: false }, /LICENSE/],
  'another repository': [platform({ repository: { url: 'https://github.com/torisutanjon/stack-update-checker' } }), /repository/],
};
for (const [name, [patch, message]] of Object.entries(rules)) {
  test(name, () => {
    const found = problems({ ...good, ...patch });
    assert.equal(found.length, 1, found.join('\n'));
    assert.match(found[0], message);
  });
}
