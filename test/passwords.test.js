'use strict';
// Item 4: password hashing is scrypt with strong settings, runs off the main thread, upgrades old hashes at the next sign-in.
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto'), path = require('node:path');
const sec = require('../security');
const h = require('./helpers');

const lag = async work => { let max = 0, last = Date.now(); const iv = setInterval(() => { const n = Date.now(); max = Math.max(max, n - last); last = n; }, 5); try { await work(); } finally { clearInterval(iv); } return max; };
const kept = []; after(async () => { for (const s of kept) { await s.stop(); h.rmDir(s.dir); } });

test('new hashes use scrypt N=2^17, r=8, p=1 with a random salt, and verify correctly', async () => {
  const a = await sec.hashPassword(h.PASSWORD), b = await sec.hashPassword(h.PASSWORD);
  assert.match(a, /^s2\$17\$8\$1\$[0-9a-f]{32}\$[0-9a-f]{64}$/); assert.notEqual(a, b, 'every hash has its own salt'); assert.ok(!a.includes(h.PASSWORD));
  assert.deepEqual(await sec.verifyPassword(h.PASSWORD, a), { ok: true, rehash: false });
  assert.equal((await sec.verifyPassword(h.PASSWORD + 'x', a)).ok, false); assert.equal((await sec.verifyPassword('', a)).ok, false); assert.equal((await sec.verifyPassword(undefined, a)).ok, false);
  assert.equal((await sec.verifyPassword(h.PASSWORD, 's2$17$8$1$zz$zz')).ok, false, 'a damaged hash is a failure, not a crash');
  assert.equal((await sec.verifyPassword('x'.repeat(300), a)).ok, false, 'over-long passwords are refused without hashing them');
  assert.equal(sec.passwordOk('x'.repeat(300) + '1'), false); assert.equal(sec.passwordOk('abcdefghi1'), true); assert.equal(sec.passwordOk('abcdefghij'), false); assert.equal(sec.passwordOk('1234567890'), false);
});

test('the old format is still accepted once and is flagged for an upgrade; weaker new-format settings are flagged too', async () => {
  const salt = crypto.randomBytes(16).toString('hex'), legacy = crypto.scryptSync(h.PASSWORD, salt, 32).toString('hex');   // what versions before 3.3 stored
  assert.deepEqual(await sec.verifyPassword(h.PASSWORD, legacy, salt), { ok: true, rehash: true });
  assert.equal((await sec.verifyPassword('wrong-Password-1', legacy, salt)).ok, false);
  const weak = 's2$15$8$1$' + salt + '$' + crypto.scryptSync(h.PASSWORD, Buffer.from(salt, 'hex'), 32, { N: 2 ** 15, r: 8, p: 1, maxmem: 128 * 1024 * 1024 }).toString('hex');
  assert.deepEqual(await sec.verifyPassword(h.PASSWORD, weak), { ok: true, rehash: true });
});

test('hashing does not block the event loop', async () => {
  const worst = await lag(() => Promise.all([1, 2, 3, 4].map(() => sec.hashPassword('Timing-Test-123'))));
  assert.ok(worst < 100, `the longest pause was ${worst} ms (a blocking hash would pause for about 400 ms each)`);
  const t = Date.now(); crypto.scryptSync('x', 'y', 32, { N: 2 ** 17, r: 8, p: 1, maxmem: 256 * 1024 * 1024 }); assert.ok(Date.now() - t > 100, 'for comparison: the synchronous call really does block for a long time');
});

test('too many hashes at once are refused instead of exhausting memory', async () => {
  const results = await Promise.allSettled(Array.from({ length: 50 }, () => sec.hashPassword('Flood-Test-123')));
  const rejected = results.filter(r => r.status === 'rejected'); assert.ok(rejected.length >= 5, 'some were refused'); assert.ok(rejected.every(r => r.reason.code === 'BUSY'));
  assert.ok(results.filter(r => r.status === 'fulfilled').length >= 40, 'the rest were served');
});

test('an old account signs in with its old hash and is upgraded on that sign-in', async () => {
  const { srv, admin } = await h.startWithAdmin(); kept.push(srv); const dir = srv.dir; await srv.stop();
  const salt = crypto.randomBytes(16).toString('hex'), legacy = crypto.scryptSync(h.PASSWORD, salt, 32).toString('hex'), db = path.join(dir, 'nexuswatch.db');
  h.writeDb(db, 'UPDATE users SET hash=?, salt=? WHERE email=?', legacy, salt, 'admin@example.test');
  kept.pop(); const again = await h.startServer({ dir }); kept.push(again); const c = again.client();
  assert.equal((await c.login('admin@example.test', 'Wrong-Password-9')).status, 401); assert.equal(h.readDb(db, q => q('SELECT hash FROM users'))[0].hash, legacy, 'a failed sign-in changes nothing');
  assert.equal((await c.login('admin@example.test')).status, 200);
  const u = h.readDb(db, q => q('SELECT hash, salt FROM users'))[0]; assert.match(u.hash, /^s2\$17\$8\$1\$/); assert.equal(u.salt, '');
  const d = again.client(); assert.equal((await d.login('admin@example.test')).status, 200, 'the new hash works'); assert.equal((await again.client().login('admin@example.test', 'Wrong-Password-9')).status, 401);
});

test('an unknown email costs the same time as a wrong password, and the server stays responsive during hashing', async () => {
  const { srv } = await h.startWithAdmin(); kept.push(srv); const c = srv.client(), time = async (email) => { const t = Date.now(); await c.login(email, 'Wrong-Password-1'); return Date.now() - t; };
  const known = await time('admin@example.test'), unknown = await time('nobody@example.test');
  assert.ok(unknown > 100 && known > 100, `both do the full hashing work (${known} ms / ${unknown} ms)`); assert.ok(Math.abs(known - unknown) < Math.max(known, unknown) * 0.6, 'and take about the same time');
  let worst = 0, run = true; const probe = (async () => { while (run) { const t = Date.now(); await srv.client().get('/api/auth/state'); worst = Math.max(worst, Date.now() - t); await h.sleep(20); } })();
  await Promise.all([1, 2, 3, 4].map(i => srv.client().login(`nobody${i}@example.test`, 'Wrong-Password-1'))); run = false; await probe;
  assert.ok(worst < 250, `a plain request waited at most ${worst} ms while four sign-ins were being hashed`);
});

test('passwords longer than 256 characters are refused when set or used', async () => {
  const { srv, admin } = await h.startWithAdmin(); kept.push(srv); const long = 'Aa1' + 'x'.repeat(300);
  assert.equal((await admin.post('/api/account/password', { current: h.PASSWORD, next: long })).status, 400);
  assert.equal((await admin.post('/api/team', { name: 'L', email: 'long@example.test', password: long, role: 'viewer' })).status, 400);
  assert.equal((await srv.client().login('admin@example.test', long)).status, 401);
});
