'use strict';
// Locations: probe agents that check from other places, and the "down in some regions" alert.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), { spawn } = require('node:child_process');
const h = require('./helpers');

let srv, admin, viewer, hook, live, certs, agent, token, child, ENV;
const db = () => srv.dir + '/nexuswatch.db';
const hdr = t => ({ Authorization: 'Bearer ' + t, 'X-Requested-With': 'NexusWatch', 'content-type': 'application/json' });
const agentGet = (t, p) => fetch(srv.url + p, { headers: hdr(t) }).then(async r => ({ status: r.status, data: await r.json().catch(() => null) }));
const agentPost = (t, p, body) => fetch(srv.url + p, { method: 'POST', headers: hdr(t), body: JSON.stringify(body) }).then(async r => ({ status: r.status, data: await r.json().catch(() => null) }));
const events = type => h.readDb(db(), q => q(`SELECT type, data FROM events WHERE type='${type}' ORDER BY id`)).map(e => ({ type: e.type, ...JSON.parse(e.data || '{}') }));
const hooks = re => hook.calls.filter(c => re.test(c.raw));
let seq = 0; const tick = () => Date.now() - 20000 + (seq += 1000); // increasing, always in the recent past

before(async () => {
  const dir = h.tmpDir(); certs = h.makeCert(dir); hook = await h.fakeWebhook(certs); live = await h.tcpListener();
  ENV = { NODE_EXTRA_CA_CERTS: certs.cert, AGENT_PRIVATE_TARGETS: 'on' }; ({ srv, admin } = await h.startWithAdmin({ dir, env: ENV }));
  viewer = await h.addUser(srv, admin, 'viewer');
  assert.equal((await admin.put('/api/settings', { hookUrl: hook.url })).status, 200);
});
after(async () => { if (child) child.kill(); await live.close(); await hook.close(); await srv.stop(); h.rmDir(srv.dir); });

test('only administrators manage locations; the token is shown once and stored only as a hash', async () => {
  assert.equal((await viewer.post('/api/agents', { name: 'Nope' })).status, 403);
  assert.equal((await admin.post('/api/agents', { name: '  ' })).status, 400);
  const r = await admin.post('/api/agents', { name: 'Frankfurt', region: 'DE' }); assert.equal(r.status, 200);
  agent = r.data.agent; token = r.data.token; assert.match(token, /^[A-Za-z0-9_-]{30,}$/);
  assert.equal((await admin.post('/api/agents', { name: 'frankfurt' })).status, 400, 'names are unique');
  const rows = h.readDb(db(), q => q('SELECT token_hash FROM agents')); assert.equal(rows.length, 1);
  assert.ok(!rows[0].token_hash.includes(token) && /^[0-9a-f]{64}$/.test(rows[0].token_hash));
  const list = (await viewer.get('/api/agents')).data.agents; assert.equal(list.length, 1); assert.equal('ip' in list[0], false, 'viewers do not see addresses');
  assert.equal(list[0].status, 'never');
});

test('the agent API needs a valid token, and a rotated or paused token stops working', async () => {
  assert.equal((await srv.client().get('/api/agent/jobs')).status, 401);
  assert.equal((await agentGet('wrong-token-wrong-token-1234', '/api/agent/jobs')).status, 401);
  assert.equal((await agentGet(token, '/api/agent/jobs')).status, 200);
  assert.equal((await admin.put('/api/agents/' + agent.id, { paused: true })).status, 200);
  assert.equal((await agentGet(token, '/api/agent/jobs')).status, 403);
  assert.equal((await admin.put('/api/agents/' + agent.id, { paused: false })).status, 200);
  const rot = await admin.post('/api/agents/' + agent.id + '/token', {}); assert.equal(rot.status, 200);
  assert.equal((await agentGet(token, '/api/agent/jobs')).status, 401); token = rot.data.token;
  assert.equal((await agentGet(token, '/api/agent/jobs')).status, 200);
});

let mon, mon2;
test('an agent is given the website and TCP monitors it should check, and only those', async () => {
  mon = (await admin.post('/api/monitors', { name: 'Shop', type: 'tcp', target: '127.0.0.1', port: live.port })).data;
  const paused = (await admin.post('/api/monitors', { name: 'Paused', type: 'tcp', target: '127.0.0.1', port: live.port })).data; await admin.post('/api/monitors/' + paused.id + '/pause', {});
  const ssl = (await admin.post('/api/monitors', { name: 'Cert', type: 'ssl', target: 'example.com:443', warn: '30' })).data; assert.ok(ssl);
  const jobs = (await agentGet(token, '/api/agent/jobs')).data;
  assert.deepEqual(jobs.jobs.map(j => j.id), [mon.id]); assert.equal(jobs.jobs[0].type, 'tcp'); assert.equal(jobs.jobs[0].port, live.port); assert.ok(jobs.jobs[0].interval >= 30);
  assert.equal((await admin.put('/api/monitors/' + mon.id, { regions: [] })).status, 200);
  assert.deepEqual((await agentGet(token, '/api/agent/jobs')).data.jobs, [], 'a monitor can opt out of locations');
  assert.equal((await admin.put('/api/monitors/' + mon.id, { regions: null })).status, 200);
  assert.equal((await agentGet(token, '/api/agent/jobs')).data.jobs.length, 1);
  assert.equal((await agentGet(token, '/api/agent/jobs')).data.jobs[0].id, mon.id);
});

test('results are validated: unknown monitors, future times and oversized batches are refused', async () => {
  const ok = { id: mon.id, t: tick(), ok: true, ms: 20 };
  assert.equal((await agentPost(token, '/api/agent/results', { results: Array.from({ length: 201 }, () => ok) })).status, 400);
  assert.equal((await agentPost(token, '/api/agent/results', { nope: 1 })).status, 400);
  const r = await agentPost(token, '/api/agent/results', { results: [{ id: 'unknown', t: tick(), ok: true, ms: 5 }, { id: mon.id, t: Date.now() + 3600e3, ok: true, ms: 5 }, ok] });
  assert.equal(r.status, 200); assert.equal(r.data.accepted, 1);
});

test('down from one location but up at home raises one partial-outage alert, and recovery is announced', async () => {
  const before = hooks(/PARTIAL OUTAGE/).length;
  await agentPost(token, '/api/agent/results', { results: [{ id: mon.id, t: tick(), ok: false, err: 'ETIMEDOUT' }] });
  let d = (await admin.get('/api/monitors/' + mon.id)).data; assert.notEqual(d.locations[0].status, 'down', 'one failure is not enough');
  await agentPost(token, '/api/agent/results', { results: [{ id: mon.id, t: tick(), ok: false, err: 'ETIMEDOUT' }, { id: mon.id, t: tick(), ok: false, err: 'ETIMEDOUT' }] });
  d = (await admin.get('/api/monitors/' + mon.id)).data; assert.equal(d.locations[0].status, 'down'); assert.equal(d.locations[0].lastErr, 'ETIMEDOUT'); assert.equal(d.status, 'up');
  await h.waitFor(() => hooks(/PARTIAL OUTAGE/).length > before, { label: 'partial outage alert' });
  assert.match(hooks(/PARTIAL OUTAGE/).at(-1).raw, /Frankfurt/);
  assert.equal(events('region_down').length >= 1, true);
  const list = (await admin.get('/api/monitors')).data.find(m => m.id === mon.id); assert.deepEqual(list.rg, { total: 1, down: 1, up: 0 });
  await agentPost(token, '/api/agent/results', { results: [{ id: mon.id, t: tick(), ok: true, ms: 40 }] });
  await h.waitFor(() => hooks(/Regional recovery/).length >= 1, { label: 'recovery alert' });
  assert.equal(events('region_up').length >= 1, true); assert.equal(hooks(/PARTIAL OUTAGE/).length, before + 1, 'no repeat alerts');
  assert.equal((await admin.get('/api/monitors/' + mon.id)).data.locations[0].status, 'up');
});

test('a location that goes quiet is shown as offline', async () => {
  h.writeDb(db(), 'UPDATE agents SET last_seen = ? WHERE id = ?', Date.now() - 20 * 60000, agent.id);
  assert.equal((await admin.get('/api/agents')).data.agents[0].status, 'offline');
});

test('monitor options survive a restart (keyword, expected status, failure count, locations)', async () => {
  const m = (await admin.post('/api/monitors', { name: 'Blog', type: 'http', target: 'https://example.org', keyword: 'Welcome', expect: '200, 301', confirm: 3, regions: [agent.id] })).data;
  const dir = srv.dir; await srv.stop(); srv = await h.startServer({ dir, env: ENV }); admin = srv.client(); await admin.login('admin@example.test');
  const again = (await admin.get('/api/monitors/' + m.id)).data;
  assert.equal(again.keyword, 'Welcome'); assert.equal(again.expect, '200, 301'); assert.equal(again.confirm, 3); assert.deepEqual(again.regions, [agent.id]);
});

test('the real agent, downloaded from the server as one file, checks a monitor and reports back', { timeout: 90000 }, async () => {
  const file = path.join(srv.dir, 'nexuswatch-agent.js'), r = await fetch(srv.url + '/api/agent/agent.js', { headers: hdr(token) });
  assert.equal(r.status, 200); const src = await r.text(); assert.ok(!src.includes("require('./netguard')"), 'netguard is bundled in'); fs.writeFileSync(file, src);
  await admin.put('/api/monitors/' + mon.id, { regions: null });
  const count = () => h.readDb(db(), q => q(`SELECT COUNT(*) c FROM agent_checks WHERE ok=1 AND monitor_id='${mon.id}'`))[0].c, had = count();
  child = spawn(process.execPath, [file, '--server', srv.url, '--token', token], { stdio: 'ignore' });
  await h.waitFor(() => count() > had, { timeout: 60000, interval: 1000, label: 'new results from the agent process' });
  const d = (await admin.get('/api/monitors/' + mon.id)).data; assert.equal(d.locations[0].status, 'up'); assert.ok(d.locations[0].lastMs >= 0);
  const a = (await admin.get('/api/agents')).data.agents[0]; assert.equal(a.status, 'online'); assert.match(a.version, /^1\./);
});
