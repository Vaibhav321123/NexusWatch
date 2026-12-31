'use strict';
// Alert delivery: an alert that cannot be sent is kept, retried (even across a restart), and shown, instead of being dropped.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const h = require('./helpers');

let srv, admin, viewer, hook, certs, dir, ENV;
const db = () => dir + '/nexuswatch.db';
const events = async () => (await admin.get('/api/events?limit=1000')).data;
const callsAbout = name => hook.calls.filter(c => c.body && c.body.monitor === name);
const rows = name => h.readDb(db(), q => q(`SELECT state, attempts, last_error FROM outbox WHERE subject LIKE '%${name}%'`));
const closedPort = async () => { const l = await h.tcpListener(); const p = l.port; await l.close(); return p; };
const downMonitor = async name => (await admin.post('/api/monitors', { name, type: 'tcp', target: '127.0.0.1', port: await closedPort(), confirm: 1, interval: 30 })).data;

before(async () => {
  dir = h.tmpDir(); certs = h.makeCert(dir); hook = await h.fakeWebhook(certs);
  ENV = { NODE_EXTRA_CA_CERTS: certs.cert, OUTBOX_BACKOFF: '1,1', OUTBOX_TICK_MS: '500' };
  ({ srv, admin } = await h.startWithAdmin({ dir, env: ENV }));
  viewer = await h.addUser(srv, admin, 'viewer');
  assert.equal((await admin.put('/api/settings', { hookUrl: hook.url })).status, 200);
});
after(async () => { await hook.close(); await srv.stop(); h.rmDir(dir); });

test('an alert whose first three tries fail is delivered later by the outbox, and the sending is logged as late', { timeout: 60000 }, async () => {
  hook.failFor['Outbox A'] = 3;
  await downMonitor('Outbox A');
  await h.waitFor(() => callsAbout('Outbox A').length >= 4, { timeout: 40000, interval: 500, label: 'the fourth try' });
  assert.equal(callsAbout('Outbox A').at(-1).raw.includes('DOWN: Outbox A'), true);
  await h.waitFor(async () => (await events()).some(e => e.type === 'alert' && e.ok === true && e.late === true && e.subject.includes('Outbox A')), { label: 'the late delivery to be logged' });
  assert.deepEqual(rows('Outbox A').map(r => r.state), ['sent']);
  const o = (await admin.get('/api/alerts/outbox')).data; assert.equal(o.retrying, 0); assert.equal(o.failed, 0);
});

test('an alert that never gets through ends as undelivered, is shown to everyone, and can be retried', { timeout: 60000 }, async () => {
  hook.failFor['Outbox B'] = 1000;
  await downMonitor('Outbox B');
  await h.waitFor(async () => (await events()).some(e => e.type === 'alert_undelivered' && e.subject.includes('Outbox B')), { timeout: 45000, interval: 500, label: 'the alert to be given up on' });
  const o = (await viewer.get('/api/alerts/outbox')); assert.equal(o.status, 200); assert.equal(o.data.failed, 1);
  assert.equal(o.data.items[0].state, 'failed'); assert.equal(o.data.items[0].channel, 'webhook'); assert.match(o.data.items[0].subject, /Outbox B/);
  assert.equal((await viewer.post('/api/alerts/outbox/retry', {})).status, 403, 'viewers cannot retry');
  hook.failFor['Outbox B'] = 0;                                                   // the webhook comes back
  assert.equal((await admin.post('/api/alerts/outbox/retry', {})).data.queued, 1);
  await h.waitFor(() => rows('Outbox B').every(r => r.state === 'sent'), { timeout: 15000, interval: 300, label: 'the retried alert to be delivered' });
  assert.equal((await admin.get('/api/alerts/outbox')).data.failed, 0);
});

test('dismissing clears undelivered alerts from the list', { timeout: 60000 }, async () => {
  hook.failFor['Outbox D'] = 1000; await downMonitor('Outbox D');
  await h.waitFor(async () => (await events()).some(e => e.type === 'alert_undelivered' && e.subject.includes('Outbox D')), { timeout: 45000, interval: 500, label: 'the alert to be given up on' });
  assert.equal((await viewer.post('/api/alerts/outbox/dismiss', {})).status, 403);
  assert.equal((await admin.post('/api/alerts/outbox/dismiss', {})).data.dismissed, 1);
  assert.equal((await admin.get('/api/alerts/outbox')).data.failed, 0);
});

test('an alert still being retried when the server stops is delivered after it starts again', { timeout: 90000 }, async () => {
  hook.failFor['Outbox C'] = 1000; hook.failFor['Outbox C'] = 1000;
  await downMonitor('Outbox C');
  await h.waitFor(() => { const r = rows('Outbox C'); return r.length && r[0].attempts >= 3; }, { timeout: 30000, interval: 300, label: 'three failed tries' });
  await srv.stop(); hook.failFor['Outbox C'] = 0;                                  // the webhook is fine again while NexusWatch is down
  const before = callsAbout('Outbox C').length;
  srv = await h.startServer({ dir, env: ENV }); admin = srv.client(); await admin.login('admin@example.test');
  await h.waitFor(() => rows('Outbox C').some(r => r.state === 'sent'), { timeout: 30000, interval: 500, label: 'delivery after the restart' });
  assert.ok(callsAbout('Outbox C').length > before);
});
