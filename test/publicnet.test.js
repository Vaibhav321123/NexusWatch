'use strict';
// Public probe network: countries chosen in NexusWatch are checked through a check-host.net style service and behave like any other location.
// A local HTTPS server stands in for the real service and answers in its documented shapes.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const https = require('node:https'), fs = require('node:fs');
const h = require('./helpers');

let srv, admin, viewer, hook, live, fake, dir, certs, seen = [], resultCalls = 0, failDe = true;
const NODES = { 'us1.node.check-host.net': ['us', 'USA', 'Los Angeles'], 'us2.node.check-host.net': ['us', 'USA', 'New York'], 'de1.node.check-host.net': ['de', 'Germany', 'Frankfurt'], 'in1.node.check-host.net': ['in', 'India', 'Mumbai'] };
const startFake = certs => new Promise(res => {
  const s = https.createServer({ key: fs.readFileSync(certs.key), cert: fs.readFileSync(certs.cert) }, (req, rsp) => {
    const u = new URL(req.url, 'https://x'), send = o => { rsp.setHeader('content-type', 'application/json'); rsp.end(JSON.stringify(o)); };
    if (u.pathname === '/nodes/hosts') return send({ nodes: Object.fromEntries(Object.entries(NODES).map(([n, l]) => [n, { asn: 'AS1', ip: '192.0.2.1', location: l }])) });
    if (u.pathname === '/check-tcp' || u.pathname === '/check-http') { seen.push({ path: u.pathname, host: u.searchParams.get('host'), nodes: u.searchParams.getAll('node'), accept: req.headers.accept }); return send({ ok: 1, request_id: 'req' + seen.length, permanent_link: 'https://check-host.net/check-report/x', nodes: Object.fromEntries(u.searchParams.getAll('node').map(n => [n, NODES[n]])) }); }
    if (u.pathname.startsWith('/check-result/')) {
      resultCalls++; const last = seen[seen.length - 1], out = {};
      for (const n of last.nodes) { const cc = NODES[n][0];
        if (resultCalls % 2 === 1 && cc !== 'us') { out[n] = null; continue; }                                   // not finished yet on the first look
        out[n] = cc === 'de' && failDe ? [{ error: 'Connection timed out' }] : [{ address: '203.0.113.7', time: 0.042 }]; }
      return send(out);
    }
    rsp.statusCode = 404; rsp.end('{}');
  }); s.listen(0, '127.0.0.1', () => res({ port: s.address().port, close: () => new Promise(r => s.close(r)) }));
});
const hooks = re => hook.calls.filter(c => re.test(c.raw));

before(async () => {
  dir = h.tmpDir(); certs = h.makeCert(dir); hook = await h.fakeWebhook(certs); live = await h.tcpListener(); fake = await startFake(certs);
  ({ srv, admin } = await h.startWithAdmin({ dir, env: { NODE_EXTRA_CA_CERTS: certs.cert, CHECKHOST_BASE: 'https://127.0.0.1:' + fake.port, AGENT_PRIVATE_TARGETS: 'on', PUBLIC_GAP_MS: '0', PUBLIC_POLL_MS: '150', PUBLIC_TICK_MS: '300', PUBLIC_MIN_INTERVAL: '1', REGION_CONFIRM: '1' } }));
  viewer = await h.addUser(srv, admin, 'viewer'); assert.equal((await admin.put('/api/settings', { hookUrl: hook.url })).status, 200);
});
after(async () => { await fake.close(); await live.close(); await hook.close(); await srv.stop(); h.rmDir(dir); });

test('the list of countries comes from the service, and only administrators can switch countries on', async () => {
  const d = (await viewer.get('/api/public-network')).data;
  assert.deepEqual(d.catalog.map(c => c.cc), ['DE', 'IN', 'US']); assert.equal(d.catalog.find(c => c.cc === 'US').nodes, 2); assert.deepEqual(d.enabled, []);
  assert.equal((await viewer.put('/api/public-network', { countries: ['US'], consent: true })).status, 403);
  assert.equal((await admin.put('/api/public-network', { countries: ['US'] })).status, 400, 'consent is required');
  assert.equal((await admin.put('/api/public-network', { countries: ['FR'], consent: true })).status, 400, 'a country with no probe is refused');
  assert.equal((await admin.put('/api/public-network', { countries: Array.from({ length: 13 }, (_, i) => 'A' + String.fromCharCode(65 + i)), consent: true })).status, 400);
});

test('chosen countries become locations; a site down in one of them raises a partial-outage alert, and the others are shown up', { timeout: 60000 }, async () => {
  assert.equal((await admin.put('/api/public-network', { countries: ['US', 'DE', 'IN'], consent: true })).status, 200);
  const agents = (await admin.get('/api/agents')).data.agents; assert.deepEqual(agents.filter(a => a.kind === 'public').map(a => a.country).sort(), ['DE', 'IN', 'US']);
  assert.equal((await admin.put('/api/locations/home', { country: 'in' })).data.home, 'IN');
  const m = (await admin.post('/api/monitors', { name: 'World site', type: 'tcp', target: '127.0.0.1', port: live.port, interval: 30 })).data;
  await h.waitFor(() => seen.length >= 1, { timeout: 15000, interval: 200, label: 'a request to the public service' });
  assert.equal(seen[0].path, '/check-tcp'); assert.equal(seen[0].host, '127.0.0.1:' + live.port); assert.equal(seen[0].nodes.length, 3, 'one probe per country'); assert.equal(seen[0].accept, 'application/json');
  assert.deepEqual(seen[0].nodes.map(n => n.slice(0, 2)).sort(), ['de', 'in', 'us']);
  const d = await h.waitFor(async () => { const x = (await admin.get('/api/monitors/' + m.id)).data; return x.locations.every(l => l.status !== 'pending') && x; }, { timeout: 30000, interval: 300, label: 'results from all three countries' });
  const by = Object.fromEntries(d.locations.map(l => [l.country, l])); assert.equal(by.US.status, 'up'); assert.equal(by.IN.status, 'up'); assert.equal(by.DE.status, 'down'); assert.match(by.DE.lastErr, /timed out/i);
  assert.ok(d.locations.every(l => l.kind === 'public')); assert.equal(by.US.lastMs, 42); assert.equal(d.homeCountry, 'IN'); assert.equal(d.status, 'up');
  await h.waitFor(() => hooks(/PARTIAL OUTAGE/).length >= 1, { timeout: 15000, label: 'the partial outage alert' }); assert.match(hooks(/PARTIAL OUTAGE/)[0].raw, /Germany/);
  assert.deepEqual((await admin.get('/api/monitors')).data.find(x => x.id === m.id).rg, { total: 3, down: 1, up: 2 });
});

test('when the country recovers, the recovery is announced and its status turns up', { timeout: 60000 }, async () => {
  failDe = false;
  const m = (await admin.get('/api/monitors')).data.find(x => x.name === 'World site');
  await h.waitFor(async () => (await admin.get('/api/monitors/' + m.id)).data.locations.find(l => l.country === 'DE').status === 'up', { timeout: 45000, interval: 500, label: 'Germany to recover' });
  await h.waitFor(() => hooks(/Regional recovery/).length >= 1, { timeout: 15000, label: 'the recovery message' });
});

test('a monitor can leave out a country, and switching a country off removes its location', async () => {
  const m = (await admin.get('/api/monitors')).data.find(x => x.name === 'World site'), d = (await admin.get('/api/monitors/' + m.id)).data, keep = d.locations.filter(l => l.country !== 'US').map(l => l.id);
  assert.equal((await admin.put('/api/monitors/' + m.id, { regions: keep })).status, 200);
  assert.equal((await admin.get('/api/monitors/' + m.id)).data.locations.find(l => l.country === 'US').assigned, false);
  assert.equal((await admin.put('/api/public-network', { countries: ['IN'] })).status, 200);
  assert.deepEqual((await admin.get('/api/agents')).data.agents.filter(a => a.kind === 'public').map(a => a.country), ['IN']);
  assert.equal((await admin.put('/api/public-network', { countries: [] })).status, 200); assert.equal((await admin.get('/api/agents')).data.agents.length, 0);
});

test('countries of own agents and the home country are cleaned, and viewers cannot change them', async () => {
  const a = (await admin.post('/api/agents', { name: 'Tokyo', region: 'Vultr', country: 'jp' })).data.agent; assert.equal(a.country, 'JP');
  assert.equal((await admin.put('/api/agents/' + a.id, { country: 'zzz' })).data.country, '', 'not a country code: cleared');
  assert.equal((await admin.put('/api/agents/' + a.id, { country: 'sg' })).data.country, 'SG');
  assert.equal((await viewer.put('/api/locations/home', { country: 'US' })).status, 403);
  assert.equal((await admin.post('/api/agents/' + a.id + '/token', {})).status, 200);
});
