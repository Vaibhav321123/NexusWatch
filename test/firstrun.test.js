'use strict';
// Item 1: first-run safety. No account can be created from the web while there are none; the first admin comes from the command line.
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path');
const h = require('./helpers');

const dirs = []; const fresh = () => { const d = h.tmpDir(); dirs.push(d); return d; };
const servers = []; const boot = async o => { const s = await h.startServer(o); servers.push(s); return s; };
after(async () => { for (const s of servers) await s.stop(); for (const d of dirs) h.rmDir(d); });

test('with no accounts, nobody can sign up from the web (even with ALLOW_SIGNUP=1)', async () => {
  for (const env of [{}, { ALLOW_SIGNUP: '1' }]) {
    const srv = await boot({ dir: fresh(), env }), c = srv.client();
    const st = (await c.get('/api/auth/state')).data; assert.equal(st.hasUsers, false); assert.equal(st.setupNeeded, true); assert.equal(st.canSignup, false);
    const r = await c.signup('Eve', 'eve@example.test'); assert.equal(r.status, 403); assert.match(r.data.error, /create-admin/); assert.equal(r.data.setupNeeded, true); assert.equal(c.cookie, '');
    assert.equal((await c.get('/api/auth/state')).data.hasUsers, false, 'nothing was created');
    assert.equal((await c.login('eve@example.test')).status, 401);
    const page = await c.get('/login'); assert.match(page.text, /npm run create-admin/, 'the sign-in page tells the operator what to run');
    await srv.stop();
  }
});

test('create-admin makes an administrator with a one-time password that must be changed', async () => {
  const dir = fresh(), r = await h.createAdmin(dir, 'Boss@Example.Test');
  assert.equal(r.code, 0, r.output); assert.ok(r.password && r.password.length >= 20, 'a long random password is printed'); assert.match(r.output, /shown only now/);
  assert.match(r.password, /[A-Za-z]/); assert.match(r.password, /\d/);
  const row = h.readDb(path.join(dir, 'nexuswatch.db'), q => q('SELECT email, role, must_change, hash FROM users')); assert.equal(row.length, 1);
  assert.deepEqual([row[0].email, row[0].role, row[0].must_change], ['boss@example.test', 'admin', 1]); assert.match(row[0].hash, /^s2\$17\$8\$1\$/); assert.ok(!row[0].hash.includes(r.password));
  assert.ok(!fs.readdirSync(dir).some(f => f.endsWith('.log')) && !fs.readFileSync(path.join(dir, 'nexuswatch.db')).includes(r.password), 'the password is not written anywhere');
  const srv = await boot({ dir }), c = srv.client();
  assert.equal((await c.get('/api/auth/state')).data.setupNeeded, false);
  assert.equal((await c.login('boss@example.test', r.password)).status, 200);
  const blocked = await c.get('/api/monitors'); assert.equal(blocked.status, 403); assert.equal(blocked.data.mustChange, true);
  assert.equal((await c.post('/api/account/password', { current: r.password, next: h.PASSWORD })).status, 200);
  assert.equal((await c.get('/api/monitors')).status, 200);
  assert.equal((await c.get('/api/auth/state')).data.role, 'admin');
  assert.ok((await c.get('/api/events')).data.some(e => e.type === 'team_member_added' && e.by === 'server console'));
  await srv.stop();
});

test('create-admin rejects bad input, duplicates, and a running server', async () => {
  const dir = fresh();
  assert.equal((await h.runCli(['--create-admin'], dir)).code, 1);
  const bad = await h.runCli(['--create-admin', 'not-an-email'], dir); assert.equal(bad.code, 1); assert.match(bad.output, /email address/);
  assert.equal((await h.createAdmin(dir, 'one@example.test')).code, 0);
  const dup = await h.createAdmin(dir, 'ONE@example.test'); assert.equal(dup.code, 1); assert.match(dup.output, /already has an account/);
  const srv = await boot({ dir });
  const live = await h.createAdmin(dir, 'two@example.test'); assert.equal(live.code, 1); assert.match(live.output, /NexusWatch is running/);
  assert.equal(h.readDb(path.join(dir, 'nexuswatch.db'), q => q('SELECT COUNT(*) c FROM users'))[0].c, 1, 'nothing was added behind the running app');
  assert.equal((await h.runCli(['--restore', path.join(dir, 'nope.db')], dir)).code, 1);
  await srv.stop();
  assert.ok(!fs.existsSync(path.join(dir, 'nexuswatch.lock')), 'the lock goes away on a clean stop');
  assert.equal((await h.createAdmin(dir, 'two@example.test')).code, 0, 'works again once the app is stopped');
});

test('a stale lock file left by a crash does not block create-admin', async () => {
  const dir = fresh(); fs.writeFileSync(path.join(dir, 'nexuswatch.lock'), '2999999');
  assert.equal((await h.createAdmin(dir, 'stale@example.test')).code, 0);
});

test('sign-up stays off by default; with ALLOW_SIGNUP=1 it only ever makes view-only accounts, and is rate limited', async () => {
  const dir = fresh(), made = await h.createAdmin(dir); const closed = await boot({ dir }); let c = closed.client();
  let st = (await c.get('/api/auth/state')).data; assert.equal(st.canSignup, false);
  const r = await c.signup('Eve', 'eve@example.test'); assert.equal(r.status, 403); assert.match(r.data.error, /closed/i);
  await closed.stop();
  const open = await boot({ dir, env: { ALLOW_SIGNUP: '1' } }); c = open.client();
  st = (await c.get('/api/auth/state')).data; assert.equal(st.canSignup, true);
  assert.equal((await c.signup('Eve', 'eve@example.test', 'short1')).status, 400);
  const ok = await c.signup('Eve', 'eve@example.test'); assert.equal(ok.status, 200);
  const me = (await c.get('/api/auth/state')).data; assert.equal(me.role, 'viewer'); assert.equal((await c.post('/api/monitors', { name: 'x', type: 'tcp', target: '127.0.0.1', port: 80 })).status, 403);
  assert.equal((await open.client().signup('Eve again', 'eve@example.test')).status, 409);
  for (let i = 0; i < 4; i++) assert.equal((await open.client().signup('N' + i, `n${i}@example.test`)).status, 200);
  const limited = await open.client().signup('Late', 'late@example.test'); assert.equal(limited.status, 429, 'at most 5 sign-ups an hour from one address');
  assert.ok(made.password);
});
