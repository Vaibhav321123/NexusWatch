'use strict';
// Item 1: first-run safety. No account can be created from the web while there are none; the first admin comes from the command line.
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path');
const h = require('./helpers');

const dirs = []; const fresh = () => { const d = h.tmpDir(); dirs.push(d); return d; };
const servers = []; const boot = async o => { const s = await h.startServer(o); servers.push(s); return s; };
after(async () => { for (const s of servers) await s.stop(); for (const d of dirs) h.rmDir(d); });

test('with no accounts, the web cannot create one', async () => {
  const srv = await boot({ dir: fresh() }), c = srv.client();
  const st = (await c.get('/api/auth/state')).data; assert.equal(st.hasUsers, false); assert.equal(st.setupNeeded, true);
  assert.notEqual((await c.post('/api/auth/signup', { name: 'Eve', email: 'eve@example.test', password: h.PASSWORD })).status, 200);
  assert.equal((await c.get('/api/auth/state')).data.hasUsers, false);
  await srv.stop();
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
