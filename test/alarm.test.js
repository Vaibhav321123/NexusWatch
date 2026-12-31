'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const h = require('./helpers');

test('acknowledging an outage is saved for everyone, survives a restart, and viewers cannot do it', async () => {
  let { srv, admin } = await h.startWithAdmin();
  const l = await h.tcpListener(), port = l.port; await l.close(); // nothing listens here
  await admin.post('/api/monitors', { name: 'Down site', type: 'tcp', target: '127.0.0.1', port, confirm: 1, interval: 30 });
  const mon = async () => (await admin.get('/api/monitors')).data[0];
  const inc = (await h.waitFor(async () => { const m = await mon(); return m.incident && m; }, { timeout: 25000, label: 'the outage' })).incident;
  assert.equal(inc.ackAt, null);
  const viewer = await h.addUser(srv, admin, 'viewer');
  assert.equal((await viewer.post('/api/incidents/ack', { ids: [inc.id] })).status, 403);
  assert.equal((await admin.post('/api/incidents/ack', { ids: ['other'] })).data.acked, 0);
  assert.equal((await admin.post('/api/incidents/ack', { ids: [inc.id] })).data.acked, 1);
  assert.equal((await mon()).incident.ackBy, 'admin@example.test');
  const dir = srv.dir; await srv.stop(); srv = await h.startServer({ dir });
  const again = srv.client(); again.cookie = admin.cookie; again.jar = admin.jar;
  assert.ok((await again.get('/api/monitors')).data[0].incident.ackAt, 'still acknowledged after a restart');
  await srv.stop(); h.rmDir(dir);
});

test('scheduled checks never run above the limit, and all of them still run', async () => {
  let active = 0, peak = 0; const seen = new Set();
  const site = http.createServer((q, r) => { active++; peak = Math.max(peak, active); seen.add(q.url); setTimeout(() => { active--; r.end('ok'); }, 700); });
  await new Promise(r => site.listen(0, '127.0.0.1', r)); const port = site.address().port;
  let { srv, admin } = await h.startWithAdmin();
  for (let i = 0; i < 6; i++) assert.equal((await admin.post('/api/monitors', { name: 's' + i, type: 'http', target: `http://127.0.0.1:${port}/${i}`, interval: 30 })).status, 200);
  const dir = srv.dir; await h.sleep(1500); await srv.stop();
  h.writeDb(dir + '/nexuswatch.db', 'DELETE FROM monitor_state'); h.writeDb(dir + '/nexuswatch.db', 'DELETE FROM checks'); // every monitor is now overdue
  await h.sleep(800); seen.clear(); peak = 0;
  srv = await h.startServer({ dir, env: { CHECK_CONCURRENCY: '2' } });
  await h.waitFor(() => seen.size === 6, { timeout: 20000, label: 'all six checks' });
  assert.equal(peak, 2);
  await srv.stop(); site.closeAllConnections(); site.close(); h.rmDir(dir);
});
