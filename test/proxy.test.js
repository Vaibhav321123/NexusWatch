'use strict';
// Item 2: proxy and production mode. Loud warnings, real client address only when TRUST_PROXY is right, Secure cookie and HSTS in production.
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const h = require('./helpers');

const kept = []; const boot = async o => { const r = await h.startWithAdmin(o); kept.push(r.srv); return r; };
after(async () => { for (const s of kept) { await s.stop(); h.rmDir(s.dir); } });
const bad = (c, ip, email = 'admin@example.test', pw = 'Wrong-Password-1') => c.post('/api/auth/login', { email, password: pw }, ip ? { 'X-Forwarded-For': ip } : {});
const failIps = async admin => (await admin.get('/api/events?limit=1000')).data.filter(e => e.type === 'login_fail').map(e => e.ip);

test('production mode without a proxy or TLS warns loudly at startup', async () => {
  const { srv } = await boot({ env: { NODE_ENV: 'production' } });
  await h.waitFor(() => /not behind a trusted proxy/.test(srv.output()), { label: 'the warning' });
  assert.match(srv.output(), /!!!!!!!!/); assert.match(srv.output(), /TRUST_PROXY=loopback/); assert.match(srv.output(), /sign-in will not work/);
});

test('production behind a proxy on this machine (TRUST_PROXY=loopback) starts without that warning', async () => {
  const { srv } = await boot({ env: { NODE_ENV: 'production', TRUST_PROXY: 'loopback' } });
  await h.sleep(300); assert.doesNotMatch(srv.output(), /not behind a trusted proxy/); assert.doesNotMatch(srv.output(), /WARNING/);
});

test('a trusted proxy setting on a server that listens on all interfaces warns that the header can be forged', async () => {
  const { srv } = await boot({ env: { NODE_ENV: 'production', TRUST_PROXY: 'loopback', HOST: '0.0.0.0' } });
  await h.waitFor(() => /can be reached without the proxy/.test(srv.output()), { label: 'the warning' }); assert.match(srv.output(), /forge X-Forwarded-For/);
});

test('TRUST_PROXY=1 (trust whatever connects) is allowed but the log recommends loopback; development on all interfaces warns too', async () => {
  const a = await boot({ env: { NODE_ENV: 'production', TRUST_PROXY: '1' } }); await h.waitFor(() => /TRUST_PROXY=loopback is safer/.test(a.srv.output()), { label: 'advice' });
  const b = await boot({ env: { HOST: '0.0.0.0' } }); await h.waitFor(() => /without NODE_ENV=production/.test(b.srv.output()), { label: 'the warning' });
});

test('an invalid TRUST_PROXY value stops the server with a clear message', async () => {
  await assert.rejects(h.startServer({ env: { TRUST_PROXY: 'not a valid range!' } }), /TRUST_PROXY=.* is not valid/);
});

test('production sets the Secure flag on the session cookie and the HSTS header; development does not', async () => {
  const prod = await boot({ env: { NODE_ENV: 'production', TRUST_PROXY: 'loopback' } }), login = await prod.srv.client().login('admin@example.test');
  const cookie = login.headers.getSetCookie().find(c => c.startsWith('sid=')); assert.match(cookie, /; Secure/); assert.match(cookie, /HttpOnly/); assert.match(cookie, /SameSite=Lax/);
  assert.equal(login.headers.get('strict-transport-security'), 'max-age=31536000; includeSubDomains');
  assert.ok((await prod.srv.client().get('/login')).headers.get('strict-transport-security'), 'on every response, including errors');
  assert.ok((await prod.srv.client().get('/api/monitors')).headers.get('strict-transport-security'));
  const dev = await boot(), l2 = await dev.srv.client().login('admin@example.test');
  assert.doesNotMatch(l2.headers.getSetCookie().find(c => c.startsWith('sid=')), /Secure/); assert.equal(l2.headers.get('strict-transport-security'), null);
});

test('without TRUST_PROXY a forged X-Forwarded-For is ignored and the log warns once about a missing proxy setting', async () => {
  const { srv, admin } = await boot(); const c = srv.client();
  await bad(c, '9.9.9.9'); await bad(c, '8.8.8.8');
  const ips = await failIps(admin); assert.deepEqual([...new Set(ips)], ['127.0.0.1'], 'the connecting address is used');
  await h.waitFor(() => /X-Forwarded-For but TRUST_PROXY is not set/.test(srv.output()), { label: 'the notice' });
  assert.equal(srv.output().match(/TRUST_PROXY is not set/g).length, 1);
});

test('with TRUST_PROXY=loopback the real client address is used, and only the part the proxy added is believed', async () => {
  const { srv, admin } = await boot({ env: { TRUST_PROXY: 'loopback' } }); const c = srv.client();
  await bad(c, '9.9.9.9'); await bad(c, '1.1.1.1, 2.2.2.2'); await bad(c, null);
  const ips = await failIps(admin); assert.ok(ips.includes('9.9.9.9')); assert.ok(ips.includes('2.2.2.2'), 'the left-hand entries are what the client claimed, so they are not trusted'); assert.ok(!ips.includes('1.1.1.1')); assert.ok(ips.includes('127.0.0.1'));
  await h.waitFor(() => /without X-Forwarded-For although TRUST_PROXY is set/.test(srv.output()), { label: 'the notice' });
});

test('a proxy that is not in the trusted list cannot supply the client address', async () => {
  const { srv, admin } = await boot({ env: { TRUST_PROXY: '10.0.0.0/8' } }); await bad(srv.client(), '9.9.9.9');
  assert.deepEqual([...new Set(await failIps(admin))], ['127.0.0.1']);
});

test('rate limits follow the real client address behind a trusted proxy, and one shared address without it', async () => {
  const t = await boot({ env: { TRUST_PROXY: 'loopback' } }), c = t.srv.client();
  for (let i = 0; i < 5; i++) assert.equal((await bad(c, '203.0.113.1')).status, 401);
  assert.equal((await bad(c, '203.0.113.1')).status, 429, 'that client is locked');
  assert.equal((await c.post('/api/auth/login', { email: 'admin@example.test', password: h.PASSWORD }, { 'X-Forwarded-For': '203.0.113.2' })).status, 200, 'a different client is not');
  const u = await boot(), d = u.srv.client();
  for (let i = 0; i < 5; i++) await bad(d, '203.0.113.1');
  assert.equal((await d.post('/api/auth/login', { email: 'admin@example.test', password: h.PASSWORD }, { 'X-Forwarded-For': '203.0.113.2' })).status, 429, 'untrusted headers cannot be used to dodge the lock');
});
