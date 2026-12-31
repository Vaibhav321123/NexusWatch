'use strict';
// Confirming DOWN from other locations: a failure seen only from the NexusWatch server waits for the other locations.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const h = require('./helpers');

let srv, admin, hook, certs, agent, token, ENV;
const db = () => srv.dir + '/nexuswatch.db';
const hdr = t => ({ Authorization: 'Bearer ' + t, 'X-Requested-With': 'NexusWatch', 'content-type': 'application/json' });
const agentPost = (p, body) => fetch(srv.url + p, { method: 'POST', headers: hdr(token), body: JSON.stringify(body) }).then(async r => ({ status: r.status, data: await r.json().catch(() => null) }));
const events = async () => (await admin.get('/api/events?limit=1000')).data;
const callsAbout = name => hook.calls.filter(c => c.body && c.body.monitor === name);
const incidentOf = async name => (await admin.get('/api/incidents')).data.find(i => i.name === name);
let seq = 0; const tick = () => Date.now() - 30000 + (seq += 1000);
const closedPort = async () => { const l = await h.tcpListener(); const p = l.port; await l.close(); return p; };
const sendUp = (id, n = 2) => agentPost('/api/agent/results', { results: Array.from({ length: n }, () => ({ id, t: tick(), ok: true, ms: 30 })) });
const sendDown = (id, n = 2) => agentPost('/api/agent/results', { results: Array.from({ length: n }, () => ({ id, t: tick(), ok: false, err: 'ETIMEDOUT' })) });

before(async () => {
  const dir = h.tmpDir(); certs = h.makeCert(dir); hook = await h.fakeWebhook(certs);
  ENV = { NODE_EXTRA_CA_CERTS: certs.cert, AGENT_PRIVATE_TARGETS: 'on' };
  ({ srv, admin } = await h.startWithAdmin({ dir, env: ENV }));
  assert.equal((await admin.put('/api/settings', { hookUrl: hook.url })).status, 200);
  const r = await admin.post('/api/agents', { name: 'Frankfurt', region: 'DE' }); agent = r.data.agent; token = r.data.token;
});
after(async () => { await hook.close(); await srv.stop(); h.rmDir(srv.dir); });

test('a failure seen only from here is held while another location can reach the site, and goes out at once when that location loses it too', async () => {
  const port = await closedPort();
  const m = (await admin.post('/api/monitors', { name: 'Held site', type: 'tcp', target: '127.0.0.1', port, confirm: 1, interval: 30 })).data;
  await sendUp(m.id);                                                   // Frankfurt can reach it
  await h.waitFor(async () => (await events()).some(e => e.type === 'down_held' && e.mid === m.id), { timeout: 20000, label: 'the alert to be held' });
  const view = (await admin.get('/api/monitors')).data.find(x => x.id === m.id);
  assert.notEqual(view.status, 'down'); assert.ok(view.held && view.held.maxMin === 10); assert.equal(await incidentOf('Held site'), undefined);
  assert.equal(callsAbout('Held site').length, 0, 'no alert while held');
  await sendDown(m.id);                                                 // now Frankfurt loses it too
  const inc = await h.waitFor(() => incidentOf('Held site'), { timeout: 15000, label: 'the incident after the second location failed' });
  assert.equal(inc.end, null);
  const call = await h.waitFor(() => callsAbout('Held site')[0], { label: 'the DOWN alert' });
  assert.equal(call.body.status, 'down'); assert.match(call.body.text, /Also unreachable from Frankfurt \(DE\)/); assert.match(call.body.text, /Seen from: Home: down, Frankfurt \(DE\): down/);
  const after = (await admin.get('/api/monitors')).data.find(x => x.id === m.id); assert.equal(after.status, 'down'); assert.equal(after.held, undefined);
});

test('a failure that clears by itself while other locations could reach the site never alerts', { timeout: 90000 }, async () => {
  const l = await h.tcpListener(); const port = l.port; await l.close();
  const m = (await admin.post('/api/monitors', { name: 'Blip site', type: 'tcp', target: '127.0.0.1', port, confirm: 1, interval: 30 })).data;
  await sendUp(m.id);
  await h.waitFor(async () => (await events()).some(e => e.type === 'down_held' && e.mid === m.id), { timeout: 20000, label: 'the alert to be held' });
  const back = await h.tcpListener(port);                               // the home network problem goes away
  try {
    await h.waitFor(async () => (await events()).some(e => e.type === 'down_dismissed' && e.mid === m.id), { timeout: 60000, interval: 1000, label: 'the held alert to be dismissed' });
    assert.equal(await incidentOf('Blip site'), undefined); assert.equal(callsAbout('Blip site').length, 0);
    const view = (await admin.get('/api/monitors')).data.find(x => x.id === m.id); assert.equal(view.status, 'up'); assert.equal(view.held, undefined);
  } finally { await back.close(); }
});

test('a location that has gone quiet is ignored, so a failure still alerts immediately', async () => {
  const port = await closedPort();
  const m = (await admin.post('/api/monitors', { name: 'Quiet location site', type: 'tcp', target: '127.0.0.1', port, confirm: 1, interval: 30 })).data;
  // no results from any location: nothing can confirm the site is reachable
  const inc = await h.waitFor(() => incidentOf('Quiet location site'), { timeout: 20000, label: 'an immediate incident' });
  assert.equal(inc.mid, m.id); assert.equal((await events()).some(e => e.type === 'down_held' && e.mid === m.id), false);
});
