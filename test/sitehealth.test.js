'use strict';
// Only a site that does not answer is DOWN; certificate and domain checks come with each website.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), https = require('node:https'), http = require('node:http');
const h = require('./helpers'), AW = require('../attackwatch');

let srv, admin, dir, certDir, tlsSrv, limited;
const listen = s => new Promise(r => s.listen(0, '127.0.0.1', () => r(s.address().port)));
before(async () => {
  certDir = h.tmpDir(); const c = h.makeCert(certDir);
  tlsSrv = https.createServer({ key: fs.readFileSync(c.key), cert: fs.readFileSync(c.cert) }, (q, s) => s.end('ok'));
  limited = http.createServer((q, s) => { s.statusCode = 429; s.end(); });
  ({ srv, admin, dir } = await h.startWithAdmin({}));
  dir = srv.dir;
});
after(async () => { await h.closeServer(tlsSrv); await h.closeServer(limited); await srv.stop(); h.rmDir(dir); h.rmDir(certDir); });

const add = async b => { const r = await admin.post('/api/monitors', { interval: 30, confirm: 1, ...b }); assert.equal(r.status, 200, r.text); return r.data.id; };
const until = (id, f, label) => h.waitFor(async () => (await admin.get('/api/monitors')).data.find(x => x.id === id && f(x)), { label, timeout: 30000 });

test('a bad certificate leaves the site UP and shows its certificate details', async () => {
  const id = await add({ name: 'Cert', type: 'http', target: `https://127.0.0.1:${await listen(tlsSrv)}` });
  const m = await until(id, x => x.status === 'up' && x.ssl, 'up with certificate');
  assert.equal(m.ssl.trusted, false); assert.ok(m.ssl.expires > 0); assert.equal(m.incident, null);
});

test('a name that does not resolve, and a 429, are problems but not downtime', async () => {
  const a = await add({ name: 'Nowhere', type: 'http', target: 'https://nowhere.invalid' });
  const b = await add({ name: 'Limited', type: 'http', target: `http://127.0.0.1:${await listen(limited)}` });
  for (const [id, kind] of [[a, 'dns'], [b, 'refused']]) { const m = await until(id, x => x.issue, kind); assert.equal(m.issue.kind, kind); assert.notEqual(m.status, 'down'); }
  assert.deepEqual((await admin.get('/api/incidents')).data, []);
});

test('old SSL and domain monitors are folded into website monitors at start', async () => {
  const id = await add({ name: 'Old cert', type: 'http', target: 'https://old.invalid' });
  await srv.stop();
  h.writeDb(dir + '/nexuswatch.db', "UPDATE monitors SET type='ssl', target='old.invalid:443' WHERE id=?", id);
  srv = await h.startServer({ dir }); admin = srv.client(); await admin.login('admin@example.test');
  const m = (await admin.get('/api/monitors')).data.find(x => x.id === id);
  assert.equal(m.type, 'http'); assert.equal(m.target, 'https://old.invalid');
});

test('an old DNS monitor is folded into a website monitor at start', async () => {
  const id = await add({ name: 'Old dns', type: 'http', target: 'https://olddns.invalid' });
  await srv.stop();
  h.writeDb(dir + '/nexuswatch.db', "UPDATE monitors SET type='dns', target='olddns.invalid', record='NS' WHERE id=?", id);
  srv = await h.startServer({ dir }); admin = srv.client(); await admin.login('admin@example.test');
  const m = (await admin.get('/api/monitors')).data.find(x => x.id === id);
  assert.equal(m.type, 'http'); assert.equal(m.record, undefined);
});

test('attack watch ignores certificate errors, two stray failures and a stopped server', () => {
  const row = (o = {}) => ({ t: 1, ok: 1, ms: 200, status: 200, ...o }), many = (n, o) => Array.from({ length: n }, () => row(o));
  const fail = err => ({ ok: 0, ms: null, status: null, err, phase: 'connect' });
  assert.equal(AW.diagnose([...many(4), ...many(2, fail('ETIMEDOUT'))], null).degraded, false);
  assert.notEqual(AW.diagnose(many(8, fail('CERT_HAS_EXPIRED')), null).degraded, true);
  assert.equal(AW.diagnose(many(8, fail('ECONNREFUSED')), null).attackLike, false);
});

test('Check now runs a check at once; a second press straight after is refused; viewers cannot', async () => {
  const id = await add({ name: 'Now', type: 'http', target: 'https://now.invalid' });
  await h.sleep(1500);
  const r = await admin.post(`/api/monitors/${id}/check`); assert.equal(r.status, 200, r.text); assert.ok(r.data.lastCheck > Date.now() - 20000);
  assert.equal((await admin.post(`/api/monitors/${id}/check`)).status, 429);
  const viewer = await h.addUser(srv, admin, 'viewer'); assert.equal((await viewer.post(`/api/monitors/${id}/check`)).status, 403);
});

test('attack watch lists missing protections and history, and alerts can be muted by editors only', async () => {
  const site = http.createServer((q, s) => s.end('ok')), port = await listen(site);
  const id = await add({ name: 'Plain', type: 'http', target: `http://127.0.0.1:${port}` });
  await until(id, x => x.status === 'up', 'up');
  const row = async () => (await admin.get('/api/attack/status')).data.sites.find(x => x.id === id);
  assert.ok((await row()).gaps.includes('No Content-Security-Policy'));
  assert.equal((await admin.post(`/api/monitors/${id}/mute`, { hours: 5 })).status, 400);
  assert.equal((await admin.post(`/api/monitors/${id}/mute`, { hours: 1 })).status, 200); assert.ok((await row()).muteUntil > Date.now());
  assert.ok(Array.isArray((await admin.get('/api/attack/history')).data));
  const viewer = await h.addUser(srv, admin, 'viewer', 'v2@example.test'); assert.equal((await viewer.post(`/api/monitors/${id}/mute`, { hours: 0 })).status, 403);
  await h.closeServer(site);
});
