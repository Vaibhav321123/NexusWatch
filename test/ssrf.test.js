'use strict';
// Item 8: cloud metadata addresses are refused (after DNS resolution, on every redirect, in every spelling) for HTTP, TCP, SSL, ping and webhook targets.
// Private addresses (10.x, 192.168.x, 127.x, fd00::/8 ...) stay allowed because internal servers are what gets monitored.
process.env.FAKE_DNS = JSON.stringify({ 'meta.test': '169.254.169.254', 'meta6.test': 'fd00:ec2::254', 'mapped.test': '::ffff:169.254.169.254', 'internal.test': '10.1.2.3', 'pin.test': '127.0.0.1', 'flip.test': ['127.0.0.1', '169.254.169.254'], 'flip3.test': ['127.0.0.1', '169.254.169.254'], 'flip2.test': ['127.0.0.1', '169.254.169.254'] });
require('./fake-dns');   // in this process too, for the unit tests
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const g = require('../netguard');
const h = require('./helpers');

const BLOCKED = ['169.254.169.254', '169.254.0.1', '2852039166', '0xA9FEA9FE', '0xa9.0xfe.0xa9.0xfe', '0251.0376.0251.0376', '169.254.43518', '[::ffff:169.254.169.254]', '::ffff:a9fe:a9fe', '0:0:0:0:0:ffff:a9fe:a9fe', 'fd00:ec2::254', '[fd00:ec2::254]', 'FD00:EC2:0:0:0:0:0:254', 'fd00:ec2::1', 'fd20:ce::254', '64:ff9b::a9fe:a9fe', '64:ff9b::169.254.169.254', '2002:a9fe:a9fe::1', '::169.254.169.254', '100.100.100.200', '192.0.0.192', '168.63.129.16', '2001:0:4136:e378:8000:63bf:5601:5601'];
const ALLOWED = ['10.0.0.1', '10.255.255.254', '172.16.5.5', '192.168.1.1', '127.0.0.1', '::1', 'fd00::1', 'fc00::1', '100.64.0.1', '8.8.8.8', '169.253.1.1', '169.255.1.1', '2001:db8::1', '::ffff:10.0.0.1', '::ffff:127.0.0.1', '0.0.0.0', 'fe80::1', '2002:0a00:0001::1', '64:ff9b::0a00:0001'];

test('address checks: metadata addresses are caught in every spelling', () => {
  for (const a of BLOCKED) assert.ok(g.checkAddress(a), 'should be blocked: ' + a);
  for (const a of ALLOWED) assert.equal(g.checkAddress(a), null, 'should be allowed: ' + a);
  assert.deepEqual(g.parseIPv4Loose('2852039166'), [169, 254, 169, 254]); assert.deepEqual(g.parseIPv4Loose('0x7f.1'), [127, 0, 0, 1]); assert.deepEqual(g.parseIPv4Loose('0177.0.0.1'), [127, 0, 0, 1]);
  for (const x of ['', '1.2.3.4.5', '256.1.1.1', '08.1.1.1', 'a.b.c.d', '4294967296', '1..2']) assert.equal(g.parseIPv4Loose(x), null, x);
});

test('names are resolved first and refused when any answer is a metadata address', async () => {
  for (const n of ['meta.test', 'meta6.test', 'mapped.test', 'metadata.google.internal', 'METADATA.GOOGLE.INTERNAL.', 'instance-data.ec2.internal', '169.254.169.254', '2852039166'])
    await assert.rejects(g.resolveAllowed(n), e => e.code === 'EBLOCKED', n);
  assert.deepEqual((await g.resolveAllowed('internal.test')).map(a => a.address), ['10.1.2.3']); assert.deepEqual((await g.resolveAllowed('localhost')).length > 0, true);
  await assert.rejects(g.resolveAllowed('does-not-exist.invalid'), e => e.code !== 'EBLOCKED', 'an unknown name is an ordinary lookup error');
  await g.assertAllowed('does-not-exist.invalid'); await assert.rejects(g.assertAllowed('meta.test'), e => e.code === 'EBLOCKED');
});

// ---------- a small web server to redirect through ----------
let web, webPort, hits, sink, sinkPort, srv, admin, certs, dir;
const wait = (id, pred, label) => h.waitFor(async () => { const m = (await admin.get('/api/monitors')).data.find(x => x.id === id); return m && m.lastCheck > 0 && pred(m) ? m : null; }, { timeout: 25000, label });
const mk = async (b, status = 200) => { const r = await admin.post('/api/monitors', { interval: 30, confirm: 1, ...b }); assert.equal(r.status, status, JSON.stringify(b) + ' -> ' + r.text); return r.data; };
before(async () => {
  hits = []; web = http.createServer((req, res) => { hits.push({ url: req.url, host: req.headers.host }); const u = new URL(req.url, 'http://x'), c = /^\/chain\/(\d+)$/.exec(u.pathname);
    if (u.pathname === '/redir') { res.statusCode = 302; res.setHeader('Location', u.searchParams.get('to')); return res.end(); }
    if (c && +c[1] > 0) { res.statusCode = 302; res.setHeader('Location', '/chain/' + (+c[1] - 1)); return res.end(); }
    res.end('ok'); });
  webPort = await new Promise(r => web.listen(0, '127.0.0.1', () => r(web.address().port)));
  sink = http.createServer((req, res) => { sink.hits.push(req.url); res.end('sink'); }); sink.hits = []; sinkPort = await new Promise(r => sink.listen(0, '127.0.0.1', () => r(sink.address().port)));
  dir = h.tmpDir(); certs = h.makeCert(dir);
  ({ srv, admin } = await h.startWithAdmin({ dir, env: { ...h.fakeDns(JSON.parse(process.env.FAKE_DNS)), NODE_EXTRA_CA_CERTS: certs.cert } }));
});
after(async () => { await h.closeServer(web); await h.closeServer(sink); await srv.stop(); h.rmDir(dir); });

test('website monitors: metadata targets are refused when created', async () => {
  const urls = ['http://169.254.169.254/latest/meta-data/', 'http://2852039166/', 'http://0xA9FEA9FE/', 'http://0251.0376.0251.0376/', 'http://[::ffff:169.254.169.254]/', 'http://[::ffff:a9fe:a9fe]/', 'http://[fd00:ec2::254]/', 'http://[fd20:ce::254]/', 'http://[64:ff9b::a9fe:a9fe]/', 'http://[2002:a9fe:a9fe::]/', 'http://metadata.google.internal/computeMetadata/v1/', 'http://100.100.100.200/', 'http://168.63.129.16/', 'http://meta.test/', 'http://meta6.test:8080/', 'http://mapped.test/', 'https://169.254.169.254:443/x'];
  for (const t of urls) { const r = await admin.post('/api/monitors', { name: 'm', type: 'http', target: t }); assert.equal(r.status, 400, t); assert.match(r.data.error, /not allowed/, t); }
  assert.equal((await admin.get('/api/monitors')).data.length, 0);
});

test('TCP, SSL and ping monitors: the same targets are refused', async () => {
  const hosts = ['169.254.169.254', '2852039166', '0xA9FEA9FE', '0251.0376.0251.0376', 'fd00:ec2::254', 'fd20:ce::254', 'metadata.google.internal', 'meta.test', 'meta6.test', 'mapped.test', '100.100.100.200'];
  for (const t of hosts) {
    const tcp = await admin.post('/api/monitors', { name: 'm', type: 'tcp', target: t, port: 80 }); assert.equal(tcp.status, 400, 'tcp ' + t); assert.match(tcp.data.error, /not allowed|not valid/);
    const ping = await admin.post('/api/monitors', { name: 'm', type: 'ping', target: t }); assert.equal(ping.status, 400, 'ping ' + t);
    if (!t.includes(':')) { const ssl = await admin.post('/api/monitors', { name: 'm', type: 'http', target: 'https://' + t }); assert.equal(ssl.status, 400, 'ssl ' + t); assert.match(ssl.data.error, /not allowed|not valid/); }
  }
  for (const t of ['169.254.169.254', 'meta.test']) assert.match((await admin.post('/api/monitors', { name: 'm', type: 'tcp', target: t, port: 80 })).data.error, /not allowed/);
  assert.equal((await admin.get('/api/monitors')).data.length, 0);
});

test('a DNS monitor may not use a metadata address as its DNS server', async () => {
  for (const resolver of ['169.254.169.254', '169.254.169.254:53', '8.8.8.8, 169.254.169.254']) { const r = await admin.post('/api/monitors', { name: 'd', type: 'dns', target: 'example.test', record: 'A', resolver }); assert.equal(r.status, 400, resolver); }
  assert.equal((await admin.post('/api/monitors', { name: 'd', type: 'dns', target: 'example.test', record: 'A', resolver: '10.0.0.53' })).status, 200, 'an internal DNS server is fine');
});

test('internal addresses stay allowed', async () => {
  const ok = [{ type: 'http', target: 'http://10.0.0.5/' }, { type: 'http', target: 'http://192.168.1.10:8080/health' }, { type: 'http', target: 'http://[fd00::1]/' }, { type: 'http', target: `http://127.0.0.1:${webPort}/ok` }, { type: 'http', target: 'http://internal.test/' }, { type: 'http', target: 'http://localhost:9/' },
    { type: 'tcp', target: '172.16.0.1', port: 22 }, { type: 'tcp', target: '10.1.2.3', port: 5432 }, { type: 'tcp', target: 'internal.test', port: 25 }, { type: 'tcp', target: '192.168.0.2', port: 8443 }, { type: 'ping', target: '10.0.0.1' }];
  for (const b of ok) { const m = await mk({ name: 'internal', ...b }); await admin.del('/api/monitors/' + m.id); }
});

test('a redirect to a metadata address is refused at check time, whatever the spelling', async () => {
  const targets = ['http://169.254.169.254/latest/meta-data/', 'http://2852039166/', 'http://0xA9FEA9FE/', 'http://[::ffff:a9fe:a9fe]/', 'http://[fd00:ec2::254]/', 'http://[64:ff9b::a9fe:a9fe]/', 'http://metadata.google.internal/', 'http://meta.test/', '//169.254.169.254/x'];
  for (const to of targets) {
    const m = await mk({ name: 'redir', type: 'http', target: `http://127.0.0.1:${webPort}/redir?to=${encodeURIComponent(to)}` });
    const done = await wait(m.id, x => x.lastErr, 'the check'); assert.equal(done.lastErr, 'blocked address', 'redirect to ' + to); await admin.del('/api/monitors/' + m.id);
  }
});

test('redirects to internal addresses are followed (and a path is not mistaken for a metadata address)', async () => {
  const m = await mk({ name: 'ok redirect', type: 'http', target: `http://127.0.0.1:${webPort}/redir?to=${encodeURIComponent(`http://127.0.0.1:${sinkPort}/landed`)}` });
  await wait(m.id, x => x.status === 'up', 'up'); assert.deepEqual(sink.hits, ['/landed']); await admin.del('/api/monitors/' + m.id);
});

test('at most 5 redirects are followed', async () => {
  const five = await mk({ name: 'five', type: 'http', target: `http://127.0.0.1:${webPort}/chain/5` }), six = await mk({ name: 'six', type: 'http', target: `http://127.0.0.1:${webPort}/chain/6` });
  await wait(five.id, x => x.status === 'up', 'five redirects are fine'); const s = await wait(six.id, x => x.lastErr, 'six are too many'); assert.equal(s.lastErr, 'too many redirects');
  await admin.del('/api/monitors/' + five.id); await admin.del('/api/monitors/' + six.id);
});

test('the connection goes to the address that was checked, with the right Host header', async () => {
  hits.length = 0; const m = await mk({ name: 'pinned', type: 'http', target: `http://pin.test:${webPort}/ok` });
  await wait(m.id, x => x.status === 'up', 'up'); assert.ok(hits.some(x => x.host === `pin.test:${webPort}`), 'the server saw the name it was asked for'); await admin.del('/api/monitors/' + m.id);
});

test('a name that points somewhere safe when the monitor is saved but at the metadata address later (DNS rebinding) is refused when checked', async () => {
  const web1 = await mk({ name: 'rebind http', type: 'http', target: `http://flip.test:${webPort}/ok` }); const tcp1 = await mk({ name: 'rebind tcp', type: 'tcp', target: 'flip3.test', port: webPort });
  assert.equal((await wait(web1.id, x => x.lastErr, 'the http check')).lastErr, 'blocked address'); assert.equal((await wait(tcp1.id, x => x.lastErr, 'the tcp check')).lastErr, 'blocked address');
});

test('webhook alert addresses: metadata addresses are refused when saved and when used; internal ones work', async () => {
  for (const u of ['https://169.254.169.254/hook', 'https://[fd00:ec2::254]/hook', 'https://2852039166/hook', 'https://0xA9FEA9FE/hook', 'https://[::ffff:a9fe:a9fe]/hook', 'https://metadata.google.internal/hook', 'https://meta.test/hook', 'http://127.0.0.1/hook', 'ftp://x/hook']) {
    const r = await admin.put('/api/settings', { hookUrl: u }); assert.equal(r.status, 400, u); }
  const hook = await h.fakeWebhook(certs); try {
    assert.equal((await admin.put('/api/settings', { hookUrl: hook.url })).status, 200); const t = await admin.post('/api/test-alert', { channel: 'webhook' }); assert.equal(t.status, 200); assert.equal(hook.calls.length, 1, 'an internal https webhook is reached');
    assert.equal((await admin.put('/api/settings', { hookUrl: 'https://flip2.test/hook' })).status, 200, 'looks safe when saved');
    const bad = await admin.post('/api/test-alert', { channel: 'webhook' }); assert.equal(bad.status, 400); assert.match(bad.data.error, /blocked address/);
  } finally { await hook.close(); }
});

test('outgoing requests never follow a redirect for a POST, and bodies are size-limited', async () => {
  const s = http.createServer((req, res) => { if (req.url === '/post') { res.statusCode = 307; res.setHeader('Location', 'http://127.0.0.1:' + sinkPort + '/should-not-be-called'); return res.end(); } res.end('x'.repeat(5e6)); });
  const p = await new Promise(r => s.listen(0, '127.0.0.1', () => r(s.address().port)));
  try { sink.hits.length = 0; const r = await g.gfetch(`http://127.0.0.1:${p}/post`, { method: 'POST', body: '{}' }); assert.equal(r.status, 307); assert.deepEqual(sink.hits, []);
    const big = await g.gfetch(`http://127.0.0.1:${p}/big`, { maxBytes: 1000 }); assert.equal((await big.text()).length, 1000);
    const none = await g.gfetch(`http://127.0.0.1:${p}/big`, { maxBytes: 0 }); assert.equal(await none.text(), '');
    await assert.rejects(g.gfetch('http://169.254.169.254/'), e => e.code === 'EBLOCKED'); await assert.rejects(g.gfetch('file:///etc/passwd'), e => e.code === 'EPROTOCOL');
  } finally { await h.closeServer(s); }
});
