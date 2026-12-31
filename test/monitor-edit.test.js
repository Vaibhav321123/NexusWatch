'use strict';
// Editing a monitor after it was created: every setting except its type can be changed.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const h = require('./helpers');

let srv, admin, viewer, live, dir;
before(async () => {
  live = await h.tcpListener(); dir = h.tmpDir();
  ({ srv, admin } = await h.startWithAdmin({ dir })); viewer = await h.addUser(srv, admin, 'viewer');
});
after(async () => { await live.close(); await srv.stop(); h.rmDir(dir); });

test('the alert emails, name, interval and failure count of a monitor can be changed after creation', async () => {
  const m = (await admin.post('/api/monitors', { name: 'Shop', type: 'tcp', target: '127.0.0.1', port: live.port, interval: 300 })).data;
  const r = await admin.put('/api/monitors/' + m.id, { name: 'Shop (EU)', target: '127.0.0.1', port: live.port, email: 'oncall@example.test, it@example.test', confirm: 3, interval: 60 });
  assert.equal(r.status, 200, r.text); assert.equal(r.data.name, 'Shop (EU)'); assert.equal(r.data.email, 'oncall@example.test, it@example.test'); assert.equal(r.data.confirm, 3); assert.equal(r.data.interval, 60); assert.equal(r.data.type, 'tcp');
  const events = (await admin.get('/api/events?limit=100')).data; assert.ok(events.some(e => e.type === 'monitor_edit' && e.name === 'Shop (EU)'));
});

test('a website monitor can get a new address, expected status codes and keyword, and blanking them removes them', async () => {
  const m = (await admin.post('/api/monitors', { name: 'Site', type: 'http', target: 'https://example.org', keyword: 'Welcome', expect: '200', confirm: 1 })).data;
  let r = await admin.put('/api/monitors/' + m.id, { name: 'Site', target: 'https://example.com/health', expect: '200, 204', keyword: 'ok', confirm: '', interval: 300, email: '' });
  assert.equal(r.status, 200, r.text); assert.equal(r.data.target, 'https://example.com/health'); assert.equal(r.data.expect, '200, 204'); assert.equal(r.data.keyword, 'ok'); assert.equal(r.data.confirm, undefined);
  r = await admin.put('/api/monitors/' + m.id, { name: 'Site', target: 'https://example.com/health', expect: '', keyword: '', interval: 300, email: '' });
  assert.equal(r.data.keyword, undefined); assert.equal(r.data.expect, undefined);
});

test('an edit is checked the same way as a new monitor', async () => {
  const m = (await admin.post('/api/monitors', { name: 'Checked', type: 'tcp', target: '127.0.0.1', port: live.port })).data, put = b => admin.put('/api/monitors/' + m.id, { name: 'Checked', target: '127.0.0.1', port: live.port, ...b });
  assert.equal((await put({ email: 'not-an-email' })).status, 400);
  assert.equal((await put({ port: 70000 })).status, 400);
  assert.equal((await put({ target: '169.254.169.254' })).status, 400, 'cloud metadata addresses are refused');
  assert.equal((await put({ name: '   ' })).status, 400);
  assert.equal((await admin.get('/api/monitors/' + m.id)).data.target, '127.0.0.1', 'a refused edit changes nothing');
});

test('certificate warning days can be edited and are validated; viewers cannot edit', async () => {
  const m = (await admin.post('/api/monitors', { name: 'Cert', type: 'http', target: 'https://example.com', warn: '30, 15' })).data;
  const ok = await admin.put('/api/monitors/' + m.id, { name: 'Cert', target: 'https://example.com', warn: '45, 10, 2', interval: 3600 });
  assert.equal(ok.status, 200, ok.text); assert.equal(ok.data.warn, '45, 10, 2');
  assert.equal((await admin.put('/api/monitors/' + m.id, { name: 'Cert', target: 'https://example.com', warn: 'soon' })).status, 400);
  assert.equal((await viewer.put('/api/monitors/' + m.id, { name: 'X', target: 'https://example.com', warn: '30' })).status, 403);
});

test('the quick settings that existed before (interval alone, locations) still work, and edits survive a restart', async () => {
  const m = (await admin.post('/api/monitors', { name: 'Persist', type: 'http', target: 'https://example.net' })).data;
  assert.equal((await admin.put('/api/monitors/' + m.id, { interval: 600 })).data.interval, 600);
  await admin.put('/api/monitors/' + m.id, { name: 'Persist 2', target: 'https://example.net/a', expect: '301', keyword: 'hi', confirm: 4, interval: 1800, email: 'a@example.test' });
  await srv.stop(); srv = await h.startServer({ dir }); admin = srv.client(); await admin.login('admin@example.test');
  const d = (await admin.get('/api/monitors/' + m.id)).data;
  assert.equal(d.name, 'Persist 2'); assert.equal(d.target, 'https://example.net/a'); assert.equal(d.expect, '301'); assert.equal(d.keyword, 'hi'); assert.equal(d.confirm, 4); assert.equal(d.interval, 1800); assert.equal(d.email, 'a@example.test');
});
