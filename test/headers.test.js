'use strict';
// Item 10: browser security headers, on every kind of response; errors do not leak internals.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const h = require('./helpers');

let srv, admin;
before(async () => { ({ srv, admin } = await h.startWithAdmin()); });
after(async () => { await srv.stop(); h.rmDir(srv.dir); });
const EXPECT = { 'x-content-type-options': /^nosniff$/, 'x-frame-options': /^DENY$/, 'referrer-policy': /^no-referrer$/, 'cache-control': /^no-store$/, 'cross-origin-opener-policy': /^same-origin$/, 'cross-origin-resource-policy': /^same-origin$/, 'cross-origin-embedder-policy': /^require-corp$/, 'x-permitted-cross-domain-policies': /^none$/,
  'permissions-policy': /camera=\(\).*microphone=\(\).*geolocation=\(\).*payment=\(\).*usb=\(\)/, 'content-security-policy': /default-src 'self'.*frame-ancestors 'none'.*base-uri 'none'.*form-action 'self'.*object-src 'none'/ };
const check = (r, label) => { for (const [k, re] of Object.entries(EXPECT)) assert.match(r.headers.get(k) || '', re, `${label}: ${k}`); assert.equal(r.headers.get('x-powered-by'), null, label); };

test('the headers are on pages, scripts, data, redirects and errors', async () => {
  const anon = srv.client();
  for (const p of ['/login', '/login.js', '/login-fx.css', '/logo.svg', '/api/auth/state', '/api/monitors', '/app.js', '/']) check(await anon.get(p), 'anonymous ' + p);
  for (const p of ['/', '/app.js', '/ux.js', '/ux.css', '/api/monitors', '/api/settings', '/api/data/info', '/api/nothing-here']) check(await admin.get(p), 'signed in ' + p);
  check(await admin.call('POST', '/api/monitors', {}, { 'X-Requested-With': null }), 'blocked request'); check(await admin.post('/api/monitors', {}), 'validation error');
});

test('the content security policy allows no inline or outside scripts', async () => {
  const csp = (await srv.client().get('/login')).headers.get('content-security-policy'), script = /script-src ([^;]*)/.exec(csp)[1];
  assert.equal(script.trim(), "'self'"); assert.doesNotMatch(csp, /unsafe-eval|script-src[^;]*unsafe-inline/); assert.match(csp, /connect-src 'self'/); assert.doesNotMatch(csp, /\*/);
  for (const page of ['/login', '/']) { const html = (await admin.get(page)).text; assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/i, page + ' has no inline script'); assert.doesNotMatch(html, /\son(click|load|error)=/i); }
});

test('HSTS is only sent in production mode', async () => { assert.equal((await srv.client().get('/login')).headers.get('strict-transport-security'), null); });

test('malformed or oversized requests get a short JSON error, never a stack trace', async () => {
  const bad = await fetch(srv.url + '/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'NexusWatch' }, body: '{"email": ' }); const t = await bad.text();
  assert.equal(bad.status, 400); assert.deepEqual(JSON.parse(t), { error: 'Bad request.' }); assert.doesNotMatch(t, /SyntaxError|node_modules|at .*\.js/);
  const big = await fetch(srv.url + '/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'NexusWatch' }, body: JSON.stringify({ email: 'a'.repeat(60000) }) }); assert.equal(big.status, 400); assert.doesNotMatch(await big.text(), /PayloadTooLarge|node_modules/);
  const notFound = await admin.get('/no/such/page'); assert.ok([404].includes(notFound.status)); assert.doesNotMatch(notFound.text, /node_modules|Error:/);
});
