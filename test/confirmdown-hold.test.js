'use strict';
// The hold has a limit: if the NexusWatch server keeps failing while other locations keep reaching the site, the alert goes out anyway.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const h = require('./helpers');

let srv, admin, hook, token;
const hdr = t => ({ Authorization: 'Bearer ' + t, 'X-Requested-With': 'NexusWatch', 'content-type': 'application/json' });
const events = async () => (await admin.get('/api/events?limit=1000')).data;
before(async () => {
  const dir = h.tmpDir(), certs = h.makeCert(dir); hook = await h.fakeWebhook(certs);
  ({ srv, admin } = await h.startWithAdmin({ dir, env: { NODE_EXTRA_CA_CERTS: certs.cert, AGENT_PRIVATE_TARGETS: 'on', REGION_HOLD_MINUTES: '0.05' } }));
  await admin.put('/api/settings', { hookUrl: hook.url }); token = (await admin.post('/api/agents', { name: 'Singapore', region: 'SG' })).data.token;
});
after(async () => { await hook.close(); await srv.stop(); h.rmDir(srv.dir); });

test('after the hold runs out the DOWN alert is sent and says the fault may be on the NexusWatch side', { timeout: 90000 }, async () => {
  const l = await h.tcpListener(); const port = l.port; await l.close();
  const m = (await admin.post('/api/monitors', { name: 'Long hold site', type: 'tcp', target: '127.0.0.1', port, confirm: 1, interval: 30 })).data;
  await fetch(srv.url + '/api/agent/results', { method: 'POST', headers: hdr(token), body: JSON.stringify({ results: [0, 1].map(i => ({ id: m.id, t: Date.now() - 5000 + i * 1000, ok: true, ms: 40 })) }) });
  await h.waitFor(async () => (await events()).some(e => e.type === 'down_held' && e.mid === m.id), { timeout: 20000, label: 'the alert to be held' });
  const call = await h.waitFor(() => hook.calls.find(c => c.body && c.body.monitor === 'Long hold site'), { timeout: 70000, interval: 1000, label: 'the DOWN alert after the hold' });
  assert.equal(call.body.status, 'down'); assert.match(call.body.text, /could not reach this for/); assert.match(call.body.text, /Singapore \(SG\): up/);
  assert.ok((await admin.get('/api/incidents')).data.some(i => i.name === 'Long hold site' && !i.end));
});
