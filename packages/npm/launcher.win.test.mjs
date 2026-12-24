// cmd.exe behaviour, which only a real Windows can show.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { VENDORED } from './launcher.mjs';

const LAUNCHER = fileURLToPath(new URL('./launcher.mjs', import.meta.url));

test('init, arguments through a .cmd shim, exit code, remove', { skip: process.platform !== 'win32' && 'Windows only' }, (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'suc-win-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const text = JSON.stringify({ name: 'x', scripts: { dev: 'shim.cmd' } }, null, 2).replaceAll('\n', '\r\n') + '\r\n';
  writeFileSync(join(dir, 'package.json'), text);
  writeFileSync(join(dir, 'app.mjs'), 'console.log(JSON.stringify(process.argv.slice(2)));\nprocess.exit(7);\n');
  writeFileSync(join(dir, 'shim.cmd'), `@"${process.execPath}" "%~dp0app.mjs" %*\r\n`); // as npm's .bin shims forward
  const env = { ...process.env };
  delete env.npm_config_script_shell;
  const node = (...args) => spawnSync(process.execPath, args, { cwd: dir, env, encoding: 'utf8', timeout: 30_000 });

  const init = node(LAUNCHER, 'init');
  assert.equal(init.status, 0, init.stderr);
  const args = ['a b', 'x&y', 'c:\\d e\\', ''];
  const res = node(VENDORED, 'run', 'dev', ...args);
  assert.equal(res.status, 7, res.stderr);
  assert.deepEqual(JSON.parse(res.stdout), args);
  const remove = node(LAUNCHER, 'remove');
  assert.equal(remove.status, 0, remove.stderr);
  assert.equal(readFileSync(join(dir, 'package.json'), 'utf8'), text);
  assert.ok(!existsSync(join(dir, '.stack-check')));
});
