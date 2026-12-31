'use strict';
// Login and logout: sessions, cookies, wrong passwords, lock-out, cross-site protection, password changes.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const h = require('./helpers');

let srv, admin;
before(async () => { ({ srv, admin } = await h.startWithAdmin()); });
after(async () => { await srv.stop(); h.rmDir(srv.dir); });

test('everything is behind sign-in', async () => {
  const anon = srv.client(), st = await anon.get('/api/auth/state');
  assert.equal(st.data.authed, false); assert.equal(st.data.hasUsers, true); assert.equal(st.data.setupNeeded, false);
  for (const p of ['/api/monitors', '/api/incidents', '/api/history', '/api/reports', '/api/settings', '/api/team', '/api/data/info', '/api/account/sessions', '/app.js', '/ux.js', '/ux.css']) {
    const r = await anon.get(p); assert.equal(r.status, 401, p + ' must need a session');
  }
  const home = await anon.get('/'); assert.equal(home.status, 302); assert.equal(home.headers.get('location'), '/login');
  assert.equal((await anon.get('/login')).status, 200);
});

test('there is no sign-up: only an admin can create accounts', async () => {
  const c = srv.client(), r = await c.post('/api/auth/signup', { name: 'Intruder', email: 'intruder@example.test', password: h.PASSWORD });
  assert.notEqual(r.status, 200);
  assert.equal((await c.get('/api/auth/state')).data.authed, false);
  assert.equal((await c.post('/api/team', { name: 'Intruder', email: 'intruder@example.test', role: 'viewer', password: h.PASSWORD })).status, 401);
});

test('a successful sign-in gives a safe session cookie and a working session', async () => {
  const c = srv.client(), r = await c.login('Admin@Example.Test');
  assert.equal(r.status, 200);
  const cookie = (r.headers.getSetCookie() || []).find(x => x.startsWith('sid='));
  assert.ok(cookie, 'a session cookie is set'); assert.match(cookie, /HttpOnly/); assert.match(cookie, /SameSite=Lax/); assert.match(cookie, /Path=\//);
  assert.match(cookie, /Max-Age=1209600/, 'the cookie lasts at most 14 days');
  const st = (await c.get('/api/auth/state')).data;
  assert.equal(st.authed, true); assert.equal(st.role, 'admin'); assert.equal(st.email, 'admin@example.test', 'email is stored in lower case');
  assert.equal((await c.get('/api/monitors')).status, 200); assert.equal((await c.get('/')).status, 200, 'the dashboard page opens');
});

test('security headers are sent and the framework banner is hidden', async () => {
  const r = await srv.client().get('/login'), g = n => r.headers.get(n);
  assert.equal(g('x-frame-options'), 'DENY'); assert.equal(g('x-content-type-options'), 'nosniff'); assert.equal(g('cache-control'), 'no-store');
  assert.match(g('content-security-policy'), /default-src 'self'/); assert.match(g('content-security-policy'), /frame-ancestors 'none'/);
  assert.equal(g('x-powered-by'), null);
});

test('logout ends the session on the server, so a copied cookie stops working', async () => {
  const c = srv.client(); assert.equal((await c.login('admin@example.test')).status, 200);
  const stolen = c.cookie; assert.match(stolen, /^sid=[0-9a-f]{48}$/);
  assert.equal((await c.get('/api/monitors')).status, 200);
  assert.equal((await c.post('/api/auth/logout')).status, 200);
  assert.equal(c.cookie, '', 'the browser cookie is cleared');
  assert.equal((await c.get('/api/monitors')).status, 401);
  const replay = srv.client(); replay.cookie = stolen;
  assert.equal((await replay.get('/api/monitors')).status, 401, 'the old cookie is dead on the server too');
});

test('passwords and session tokens are stored only as hashes', async () => {
  const row = h.readDb(srv.dir + '/nexuswatch.db', q => q('SELECT hash, salt FROM users')[0]);
  assert.match(row.hash, /^s2\$17\$8\$1\$[0-9a-f]{32}\$[0-9a-f]{64}$/, 'scrypt N=2^17, r=8, p=1, random salt'); assert.ok(!row.hash.includes(h.PASSWORD));
  assert.equal(h.readDb(srv.dir + '/nexuswatch.db', q => q('SELECT token_hash FROM sessions')).every(s => /^[0-9a-f]{64}$/.test(s.token_hash)), true);
});

test('wrong password and unknown email give the same message, and both are logged', async () => {
  const c = srv.client(), a = await c.login('admin@example.test', 'Wrong-Password-1'), b = await c.login('nobody@example.test', 'Wrong-Password-1');
  assert.equal(a.status, 401); assert.equal(b.status, 401); assert.equal(a.data.error, b.data.error);
  assert.equal(c.cookie, '', 'no session was started');
  const ev = (await admin.get('/api/events')).data.filter(e => e.type === 'login_fail');
  assert.ok(ev.length >= 2); assert.ok(ev.some(e => e.email === 'nobody@example.test'));
});

test('requests that claim to come from another website are refused', async () => {
  const c = srv.client();
  const bad = await c.post('/api/auth/login', { email: 'admin@example.test', password: h.PASSWORD }, { Origin: 'https://evil.example' });
  assert.equal(bad.status, 403); assert.equal(c.cookie, '');
  const good = await c.post('/api/auth/login', { email: 'admin@example.test', password: h.PASSWORD }, { Origin: srv.url });
  assert.equal(good.status, 200);
});

test('changing a password signs out the other sessions and the old password stops working', async () => {
  const user = await h.addUser(srv, admin, 'editor', 'changer@example.test');
  const second = srv.client(); assert.equal((await second.login('changer@example.test')).status, 200);
  assert.equal((await second.get('/api/monitors')).status, 200);
  const NEW = 'Another-Pass-77';
  assert.equal((await user.post('/api/account/password', { current: 'wrong-current-1', next: NEW })).status, 400);
  assert.equal((await user.post('/api/account/password', { current: h.PASSWORD, next: 'short1' })).status, 400, 'new password must be strong');
  assert.equal((await user.post('/api/account/password', { current: h.PASSWORD, next: h.PASSWORD })).status, 400, 'must differ from the current one');
  assert.equal((await user.post('/api/account/password', { current: h.PASSWORD, next: NEW })).status, 200);
  assert.equal((await user.get('/api/monitors')).status, 200, 'this session stays');
  assert.equal((await second.get('/api/monitors')).status, 401, 'the other session is ended');
  assert.equal((await srv.client().login('changer@example.test', h.PASSWORD)).status, 401);
  assert.equal((await srv.client().login('changer@example.test', NEW)).status, 200);
});

test('five wrong passwords lock that account for that address, even for the right password', async () => {
  await h.addUser(srv, admin, 'viewer', 'victim@example.test');
  const c = srv.client();
  for (let i = 0; i < 5; i++) assert.equal((await c.login('victim@example.test', 'Wrong-Password-' + i)).status, 401);
  const locked = await c.login('victim@example.test', h.PASSWORD);
  assert.equal(locked.status, 429); assert.match(locked.data.error, /Too many attempts/); assert.ok(Number(locked.headers.get('retry-after')) > 0);
  assert.equal((await srv.client().login('admin@example.test')).status, 200, 'other accounts are not affected');
});
