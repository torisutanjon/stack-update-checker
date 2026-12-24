import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run, contracts } from './probe-api-contracts.mjs';

const row = (extra = {}) => ({
  name: 'x', url: 'https://example.test/', init: {},
  check: (res) => (res.status === 200 ? null : `status ${res.status}`), ...extra,
});
const reply = (status, headers) => new Response(status === 304 ? null : 'body', { status, headers });

test('good row passes', async () => {
  const [r] = await run([row()], async () => reply(200));
  assert.equal(r.ok, true);
});

test('wrong status fails', async () => {
  const [r] = await run([row()], async () => reply(500));
  assert.deepEqual([r.ok, r.detail], [false, 'status 500']);
});

test('thrown fetch gives failed row, later rows still run', async () => {
  let n = 0;
  const out = await run([row(), row()], async () => { if (!n++) throw new Error('boom'); return reply(200); });
  assert.deepEqual(out.map((r) => r.ok), [false, true]);
  assert.match(out[0].detail, /boom/);
});

test('conditional: 304 passes and sends validator, 200 fails', async () => {
  const sent = [];
  const fake = (second) => { let n = 0; return async (_u, init) => { sent.push(new Headers(init.headers)); return reply(n++ ? second : 200, { etag: '"a"' }); }; };
  assert.equal((await run([row({ conditional: 'etag' })], fake(304)))[0].ok, true);
  assert.equal(sent[1].get('if-none-match'), '"a"');
  assert.equal((await run([row({ conditional: 'etag' })], fake(200)))[0].ok, false);
});

test('conditional without validator fails', async () => {
  const [r] = await run([row({ conditional: 'last-modified' })], async () => reply(200));
  assert.equal(r.ok, false);
});

test('User-Agent always sent, redirects manual, contracts keep it', async () => {
  const seen = [];
  await run(contracts, async (u, init) => { seen.push([u, init]); return reply(200, { etag: '"a"', 'last-modified': 'x' }); });
  assert.ok(seen.length >= contracts.length);
  for (const [u, init] of seen) {
    assert.equal(new Headers(init.headers).get('user-agent'), 'stack-update-checker-probe/0');
    assert.equal(init.redirect, 'manual');
    assert.ok(!u.includes('gitlab.com/api/'));
  }
});
