'use strict';
// Item 3: rate limits and lock-outs live in the database, grow with repeated failures, and cannot be used to lock the real admin out for good.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const h = require('./helpers');

let srv, admin, db;
const KNOWN = '192.0.2.10', ENV = { TRUST_PROXY: 'loopback' };
const login = (ip, email, pw, extra = {}) => srv.client().call('POST', '/api/auth/login', { email, password: pw }, { 'X-Forwarded-For': ip, ...extra });
const wrong = (ip, email = 'admin@example.test') => login(ip, email, 'Wrong-Password-1');
const row = key => h.readDb(db, q => q(`SELECT * FROM rate_limits WHERE key='${key}'`))[0];
const lockSecs = key => { const r = row(key); return r ? Math.round((r.locked_until - Date.now()) / 1000) : 0; };
const expire = key => h.writeDb(db, 'UPDATE rate_limits SET locked_until=0 WHERE key=?', key);
const expireAll = () => h.writeDb(db, 'UPDATE rate_limits SET locked_until=0');   // as if the waiting time had passed

before(async () => { ({ srv, admin } = await h.startWithAdmin({ env: ENV })); db = path.join(srv.dir, 'nexuswatch.db'); assert.equal((await login(KNOWN, 'admin@example.test', h.PASSWORD)).status, 200, 'the admin has signed in from a known address'); });
after(async () => { await srv.stop(); h.rmDir(srv.dir); });

test('failures are counted in the database and a lock survives a restart', async () => {
  for (let i = 0; i < 5; i++) assert.equal((await wrong('198.51.100.1')).status, 401);
  const r = row('pair:admin@example.test|198.51.100.1'); assert.equal(r.n, 5); assert.ok(r.locked_until > Date.now());
  assert.ok(row('ip:198.51.100.1').n >= 5 && row('acct:admin@example.test').n >= 5);
  const locked = await login('198.51.100.1', 'admin@example.test', h.PASSWORD); assert.equal(locked.status, 429); assert.ok(Number(locked.headers.get('retry-after')) > 0);
  const dir = srv.dir; await srv.stop(); srv = await h.startServer({ dir, env: ENV });
  assert.equal((await login('198.51.100.1', 'admin@example.test', h.PASSWORD)).status, 429, 'still locked after the restart');
  assert.equal(row('pair:admin@example.test|198.51.100.1').n, 5);
});

test('locks get longer with repeated failures, up to one hour, and are never permanent', async () => {
  const key = 'pair:admin@example.test|198.51.100.1', expected = [[5, 60], [8, 300], [11, 900], [14, 3600], [17, 3600], [30, 3600]];
  assert.ok(Math.abs(lockSecs(key) - 60) < 10, 'first lock: about a minute');
  let n = 5;
  for (const [target, secs] of expected.slice(1)) {
    while (n < target) { expireAll(); const r = await wrong('198.51.100.1'); assert.equal(r.status, 401); n++; }
    assert.equal(row(key).n, target); assert.ok(Math.abs(lockSecs(key) - secs) < 10, `after ${target} failures the lock is about ${secs}s, was ${lockSecs(key)}`);
    if (target >= 14) assert.ok(lockSecs(key) <= 3600 + 5, 'capped at one hour');
  }
});

test('an attacker cannot lock the real admin out: known addresses and trusted browsers get through, the lock expires, and it is capped', async () => {
  const attack = async ips => { for (const ip of ips) for (let i = 0; i < 5; i++) await wrong(ip); };
  h.writeDb(db, "DELETE FROM rate_limits WHERE key LIKE 'acct:%'");
  await attack(['198.51.100.21', '198.51.100.22', '198.51.100.23']); const a = row('acct:admin@example.test'); assert.ok(a.n >= 10 && a.locked_until > Date.now(), 'the account-wide lock is on after ten failures from several places');
  assert.ok(lockSecs('acct:admin@example.test') <= 3600, 'bounded');
  const fresh = await login('203.0.113.99', 'admin@example.test', h.PASSWORD);
  assert.equal(fresh.status, 429, 'an address the account has never seen is held for now'); assert.ok(Number(fresh.headers.get('retry-after')) <= 3600);
  const token = 'trusted-browser-token-for-the-test', now = Date.now();
  h.writeDb(db, 'INSERT INTO trusted_browsers(token_hash,email,created,last_used,exp,ip,ua) VALUES(?,?,?,?,?,?,?)', h.sha256(token), 'admin@example.test', now, now, now + 864e5, '1.1.1.1', 'test');
  assert.equal((await login('203.0.113.98', 'admin@example.test', h.PASSWORD, { Cookie: 'nwtb=' + token })).status, 200, 'a browser the admin chose to trust gets through from a new address');
  assert.equal((await login(KNOWN, 'admin@example.test', h.PASSWORD)).status, 200, 'the admin on a known address gets in');
  await attack(['198.51.100.41', '198.51.100.42', '198.51.100.43']); assert.ok(lockSecs('acct:admin@example.test') > 0, 'locked again by a second attack from other addresses');
  assert.equal((await login('203.0.113.97', 'admin@example.test', h.PASSWORD)).status, 429);
  expire('acct:admin@example.test');
  assert.equal((await login('203.0.113.97', 'admin@example.test', h.PASSWORD)).status, 200, 'once the lock runs out, a new address can sign in');
  h.writeDb(db, "INSERT OR REPLACE INTO rate_limits(key,n,first_t,last_t,locked_until) VALUES('acct:admin@example.test',100000,?,?,0)", Date.now(), Date.now());
  await wrong('198.51.100.30'); assert.ok(lockSecs('acct:admin@example.test') > 0 && lockSecs('acct:admin@example.test') <= 3600 + 5, 'even after a hundred thousand failures the lock is at most an hour');
});

test('a successful sign-in clears the failure counters for that account and address', async () => {
  h.writeDb(db, "DELETE FROM rate_limits WHERE key LIKE 'acct:%'");
  const ip = '192.0.2.77'; for (let i = 0; i < 3; i++) await wrong(ip, 'admin@example.test');
  assert.equal(row(`pair:admin@example.test|${ip}`).n, 3);
  assert.equal((await login(ip, 'admin@example.test', h.PASSWORD)).status, 200);
  assert.equal(row(`pair:admin@example.test|${ip}`), undefined); assert.equal(row('acct:admin@example.test'), undefined);
});

test('twenty failures from one address, against any accounts, block that address for everything', async () => {
  h.writeDb(db, "DELETE FROM rate_limits WHERE key LIKE 'acct:%'");
  const ip = '203.0.113.50';
  for (let i = 0; i < 20; i++) assert.equal((await wrong(ip, `nobody${i}@example.test`)).status, 401);
  assert.ok(row(`ip:${ip}`).locked_until > Date.now());
  assert.equal((await login(ip, 'admin@example.test', h.PASSWORD)).status, 429, 'even the right password is refused from that address');
  assert.equal((await login('203.0.113.51', 'admin@example.test', h.PASSWORD)).status, 200, 'other addresses are unaffected');
});

test('old counters are cleaned up when the server starts', async () => {
  const dir = srv.dir; await srv.stop();
  h.writeDb(db, "INSERT OR REPLACE INTO rate_limits(key,n,first_t,last_t,locked_until) VALUES('pair:stale@example.test|9.9.9.9',3,?,?,0)", Date.now() - 3 * 864e5, Date.now() - 3 * 864e5);
  h.writeDb(db, "INSERT OR REPLACE INTO rate_limits(key,n,first_t,last_t,locked_until) VALUES('pair:fresh@example.test|9.9.9.9',3,?,?,0)", Date.now(), Date.now());
  srv = await h.startServer({ dir, env: ENV });
  assert.equal(row('pair:stale@example.test|9.9.9.9'), undefined); assert.ok(row('pair:fresh@example.test|9.9.9.9'));
});
