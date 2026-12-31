'use strict';
// Incidents (open and close) and alerts, sent through a fake webhook channel (a local https server that records every call).
// The recovery half has to wait for the next scheduled check, which is 30 seconds at the fastest, so this file takes about 40 seconds.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const h = require('./helpers');

let srv, admin, hook, certs, live, payrollPort;
const events = async () => (await admin.get('/api/events?limit=1000')).data;
const callsAbout = name => hook.calls.filter(c => c.body && c.body.monitor === name);
const incidentOf = async name => (await admin.get('/api/incidents')).data.find(i => i.name === name);

before(async () => {
  const dir = h.tmpDir(); certs = h.makeCert(dir); hook = await h.fakeWebhook(certs);
  ({ srv, admin } = await h.startWithAdmin({ dir, env: { NODE_EXTRA_CA_CERTS: certs.cert } }));
});
after(async () => { if (live) await live.close(); await hook.close(); await srv.stop(); h.rmDir(srv.dir); });

test('alert settings: secrets are encrypted on disk and hidden from the screen; only https webhooks are accepted', async () => {
  assert.equal((await admin.put('/api/settings', { hookUrl: 'http://insecure.example/hook' })).status, 400);
  assert.equal((await admin.put('/api/settings', { mailMode: 'carrier-pigeon' })).status, 400);
  assert.equal((await admin.put('/api/settings', { to: 'broken' })).status, 400);
  assert.equal((await admin.put('/api/settings', { hookUrl: hook.url, tgToken: 'TELEGRAM-SECRET-TOKEN', to: 'ops@example.test' })).status, 200);
  const s = (await admin.get('/api/settings')).data;
  assert.equal(s.hookUrl, '********'); assert.equal(s.tgToken, '********'); assert.equal(s.to, 'ops@example.test');
  assert.ok(!JSON.stringify(s).includes('TELEGRAM-SECRET-TOKEN'));
  const rows = h.readDb(srv.dir + '/nexuswatch.db', q => q("SELECT key, value FROM settings WHERE key IN ('hookUrl','tgToken')"));
  assert.equal(rows.length, 2); for (const r of rows) { assert.match(r.value, /^enc:/); assert.ok(!r.value.includes('TELEGRAM-SECRET-TOKEN') && !r.value.includes('127.0.0.1')); }
  assert.equal((await admin.put('/api/settings', { hookUrl: '********' })).status, 200, 'saving the masked value keeps the old secret');
});

test('test alert goes out through the webhook channel and is logged', async () => {
  const r = await admin.post('/api/test-alert', { channel: 'webhook' }); assert.equal(r.status, 200);
  assert.equal(hook.calls.length, 1); const c = hook.calls[0];
  assert.equal(c.method, 'POST'); assert.equal(c.body.test, true); assert.match(c.body.text, /Test alert/);
  assert.ok((await events()).some(e => e.type === 'test_alert' && e.channel === 'webhook' && e.ok === true));
  const none = await admin.post('/api/test-alert', { channel: 'telegram' }); assert.equal(none.status, 400); assert.match(none.data.error, /every field/i);
  assert.equal((await admin.post('/api/test-alert', { channel: 'fax' })).status, 400);
});

test('a failing monitor opens one incident after the set number of failures and alerts the channel', async () => {
  live = await h.tcpListener(); const port = live.port; await live.close(); live = null;     // a port with nothing listening
  const r = await admin.post('/api/monitors', { name: 'Payroll server', type: 'tcp', target: '127.0.0.1', port, confirm: 1, interval: 30 });
  assert.equal(r.status, 200); payrollPort = port;
  const inc = await h.waitFor(() => incidentOf('Payroll server'), { timeout: 20000, label: 'the incident to open' });
  assert.equal(inc.end, null); assert.equal(inc.mid, r.data.id); assert.match(inc.reason, /ECONNREFUSED/);
  const mon = (await admin.get('/api/monitors')).data.find(m => m.id === r.data.id); assert.equal(mon.status, 'down'); assert.equal(mon.fails, 1);
  const call = (await h.waitFor(() => callsAbout('Payroll server')[0], { label: 'the DOWN alert' }));
  assert.equal(call.body.subject, '[NexusWatch] DOWN: Payroll server is not responding'); assert.equal(call.body.status, 'down');
  assert.match(call.body.text, /Payroll server/); assert.match(call.body.spoken, /is down/);
  const live1 = (await admin.get('/api/live-alerts')).data; assert.ok(live1.open.some(o => o.id === inc.id));
  const ev = await events(); assert.ok(ev.some(e => e.type === 'incident_open' && e.id === inc.id));
  assert.ok(ev.some(e => e.type === 'alert' && e.channel === 'webhook' && e.ok === true && e.subject.includes('DOWN: Payroll server')));
  assert.equal((await admin.get('/api/incidents')).data.filter(i => i.name === 'Payroll server').length, 1, 'exactly one incident');
  const rep = (await admin.get('/api/reports?period=weekly')).data; assert.ok(rep.incidents.some(i => i.id === inc.id && i.ongoing));
});

test('a monitor with a higher failure count does not open an incident on the first failure', async () => {
  const closed = await h.tcpListener(); const port = closed.port; await closed.close();
  const r = await admin.post('/api/monitors', { name: 'Patient monitor', type: 'tcp', target: '127.0.0.1', port, confirm: 3, interval: 30 });
  const m = await h.waitFor(async () => (await admin.get('/api/monitors')).data.find(x => x.id === r.data.id && x.fails >= 1), { timeout: 20000, label: 'the first failed check' });
  assert.equal(m.fails, 1); assert.notEqual(m.status, 'down'); assert.equal(await incidentOf('Patient monitor'), undefined); assert.equal(callsAbout('Patient monitor').length, 0);
  await admin.del('/api/monitors/' + r.data.id);
});

test('a failed alert is retried and the activity log says how many retries it took', async () => {
  hook.failFor['Flaky alert target'] = 1;                                                    // first delivery gets HTTP 500
  const closed = await h.tcpListener(); const port = closed.port; await closed.close();
  const r = await admin.post('/api/monitors', { name: 'Flaky alert target', type: 'tcp', target: '127.0.0.1', port, confirm: 1, interval: 30 });
  await h.waitFor(() => callsAbout('Flaky alert target').length >= 2, { timeout: 25000, label: 'the retry' });
  assert.equal(callsAbout('Flaky alert target').length, 2);
  const e = await h.waitFor(async () => (await events()).find(x => x.type === 'alert' && x.subject && x.subject.includes('Flaky alert target')), { label: 'the alert log entry' });
  assert.equal(e.ok, true); assert.equal(e.retries, 1);
  await admin.del('/api/monitors/' + r.data.id);
});

test('when the service comes back the incident closes and a recovery alert is sent', { timeout: 90000 }, async () => {
  live = await h.tcpListener(payrollPort);                                                     // the service is back
  const inc0 = await incidentOf('Payroll server'); assert.ok(inc0 && !inc0.end);
  const inc = await h.waitFor(async () => { const i = await incidentOf('Payroll server'); return i && i.end ? i : null; }, { timeout: 70000, interval: 500, label: 'the next check to close the incident' });
  assert.ok(inc.end > inc.start);
  const mon = (await admin.get('/api/monitors')).data.find(m => m.id === inc.mid); assert.equal(mon.status, 'up');
  const up = await h.waitFor(() => callsAbout('Payroll server').find(c => c.body.status === 'up'), { label: 'the recovery alert' });
  assert.equal(up.body.subject, '[NexusWatch] UP: Payroll server is back'); assert.match(up.body.text, /recovered/);
  const ev = await events(); assert.ok(ev.some(e => e.type === 'incident_close' && e.id === inc.id));
  assert.ok(ev.some(e => e.type === 'alert' && e.ok === true && e.subject.includes('UP: Payroll server')));
  assert.ok(!(await admin.get('/api/live-alerts')).data.open.some(o => o.id === inc.id), 'no longer listed as open');
  const rep = (await admin.get('/api/reports?period=weekly')).data, ri = rep.incidents.find(i => i.id === inc.id);
  assert.ok(ri && !ri.ongoing && ri.durationMs > 0); assert.ok(rep.monitors.find(m => m.name === 'Payroll server').downtimeMs > 0);
  assert.equal(callsAbout('Payroll server').filter(c => c.body.status === 'down').length, 1, 'one DOWN alert, not one per check');
});

test('incidents survive a restart and the closed one stays closed', async () => {
  const dir = srv.dir; await srv.stop(); srv = await h.startServer({ dir, env: { NODE_EXTRA_CA_CERTS: certs.cert } });
  admin = srv.client(); await admin.login('admin@example.test');
  const inc = await incidentOf('Payroll server'); assert.ok(inc && inc.end);
});
