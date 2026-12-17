'use strict';
// Item 7: every request that changes something needs the X-Requested-With: NexusWatch header, in addition to the Origin check.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path');
const h = require('./helpers');

let srv, admin; const NO = { 'X-Requested-With': null }, mon = { name: 'CSRF target', type: 'tcp', target: '127.0.0.1', port: 9 };
before(async () => { ({ srv, admin } = await h.startWithAdmin()); });
after(async () => { await srv.stop(); h.rmDir(srv.dir); });
const count = async () => (await admin.get('/api/monitors')).data.length;

test('a change request without the header is refused, even from the right Origin', async () => {
  for (const [m, p, b] of [['POST', '/api/monitors', mon], ['PUT', '/api/settings', { to: 'x@example.test' }], ['DELETE', '/api/team/nobody@example.test'], ['POST', '/api/account/password', { current: 'a', next: 'b' }], ['POST', '/api/account/sign-out-everywhere'], ['POST', '/api/data/backups'], ['PATCH', '/api/monitors/x', {}]]) {
    const r = await admin.call(m, p, b, { ...NO, Origin: srv.url }); assert.equal(r.status, 403, m + ' ' + p); assert.match(r.data.error, /X-Requested-With/);
  }
  assert.equal(await count(), 0, 'nothing was created');
});

test('a request with no Origin and no header is refused (a form post from another site, an old client)', async () => {
  const r = await admin.call('POST', '/api/monitors', mon, NO); assert.equal(r.status, 403); assert.equal(await count(), 0);
  const raw = await fetch(srv.url + '/api/monitors', { method: 'POST', headers: { 'Content-Type': 'text/plain', cookie: admin.cookie }, body: JSON.stringify(mon) }); assert.equal(raw.status, 403, 'a cross-site form can send this much, and it is not enough');
});

test('the header must carry the expected value', async () => {
  for (const v of ['', 'XMLHttpRequest', 'nexuswatch', 'NexusWatch2', 'Nexus Watch']) { const r = await admin.call('POST', '/api/monitors', mon, { 'X-Requested-With': v }); assert.equal(r.status, 403, JSON.stringify(v)); }
  assert.equal(await count(), 0);
});

test('with the header, a request with no Origin works (scripts, curl) and one from the same site works', async () => {
  const a = await admin.call('POST', '/api/monitors', mon); assert.equal(a.status, 200);
  const b = await admin.call('POST', '/api/monitors', { ...mon, name: 'second' }, { Origin: srv.url }); assert.equal(b.status, 200);
  assert.equal(await count(), 2); await admin.del('/api/monitors/' + a.data.id); await admin.del('/api/monitors/' + b.data.id);
});

test('with the header, a request from another site is still refused (the Origin check stays)', async () => {
  // the scheme is not compared: behind a TLS proxy the app sees http while the browser says https, so the host must match either way
  for (const o of ['https://evil.example', 'http://127.0.0.1:1', 'http://localhost:' + srv.port, 'null', 'not a url', 'http://127.0.0.1:' + (srv.port + 1)]) {
    const r = await admin.call('POST', '/api/monitors', mon, { Origin: o }); assert.equal(r.status, 403, o); assert.match(r.data.error, /another site/);
  }
  assert.equal(await count(), 0);
});

test('sign-in, sign-out and sign-up need the header too', async () => {
  const c = srv.client();
  assert.equal((await c.call('POST', '/api/auth/login', { email: 'admin@example.test', password: h.PASSWORD }, NO)).status, 403); assert.equal(c.cookie, '');
  assert.equal((await c.call('POST', '/api/auth/signup', { name: 'x', email: 'x@example.test', password: h.PASSWORD }, NO)).status, 403);
  assert.equal((await c.call('POST', '/api/auth/email-code', { challenge: 'a'.repeat(32), code: '123456' }, NO)).status, 403);
  assert.equal((await c.login('admin@example.test')).status, 200);
  assert.equal((await c.call('POST', '/api/auth/logout', {}, NO)).status, 403); assert.equal((await c.get('/api/monitors')).status, 200, 'still signed in: the forged logout did nothing');
  assert.equal((await c.post('/api/auth/logout')).status, 200);
});

test('reading data does not need the header', async () => {
  for (const p of ['/api/monitors', '/api/auth/state', '/api/incidents', '/login']) assert.equal((await admin.call('GET', p, undefined, NO)).status, 200, p);
});

test('the web pages send the header on every change request', () => {
  const pub = f => fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');
  for (const f of ['app.js', 'login.js']) { const t = pub(f); assert.match(t, /X-Requested-With['"]?\s*:\s*['"]NexusWatch/); assert.match(t, /window\.fetch\s*=/); assert.match(t, /m!=='GET'&&m!=='HEAD'/, f + ' adds it to everything except reads'); }
  assert.ok(pub('app.js').trimStart().startsWith('(()=>{const f=window.fetch'), 'the header is added before any other script code runs');
});
