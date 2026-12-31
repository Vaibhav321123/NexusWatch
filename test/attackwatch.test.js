'use strict';
// Attack watch: what the probes look like, who is in an access log, and who may use the tools.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const AW = require('../attackwatch');
const h = require('./helpers');

const probe = (o = {}) => ({ ok: 1, ms: 200, status: 200, err: null, phase: null, dns: 5, conn: 20, tls: 40, ttfb: 100, ip: '192.0.2.10', edge: '', ...o });
const many = (n, o) => Array.from({ length: n }, () => probe(o));
const base = AW.baselineOf(many(60));

// ---------- diagnosis ----------
test('a healthy site is reported healthy, and too few checks are not judged', () => {
  assert.equal(AW.diagnose(many(6), base).state, 'ok');
  assert.equal(AW.diagnose(many(2), base).state, 'unknown');
});

test('slow answers with a normal connection look like a request flood (application layer)', () => {
  const d = AW.diagnose(many(8, { ms: 7000, ttfb: 6800 }), base);
  assert.equal(d.degraded, true); assert.equal(d.layer, 'application'); assert.equal(d.attackLike, true);
  assert.ok(['medium', 'high'].includes(d.confidence), d.confidence);
  assert.match(d.evidence.join(' '), /slower|normally/);
});

test('connections that time out look like a network-layer flood, and DNS failures are DNS', () => {
  const t = AW.diagnose(many(8, { ok: 0, ms: null, status: null, err: 'ETIMEDOUT', phase: 'connect', conn: null, tls: null, ttfb: null }), base);
  assert.equal(t.layer, 'network'); assert.equal(t.confidence, 'high');
  const dn = AW.diagnose(many(8, { ok: 0, ms: null, status: null, err: 'ENOTFOUND', phase: 'dns', conn: null, tls: null, ttfb: null }), base);
  assert.equal(dn.layer, 'dns'); assert.equal(dn.attackLike, false);
});

test('Cloudflare 52x errors and challenges are the CDN layer; a constant 403 from a fine site is "blocked"', () => {
  assert.equal(AW.diagnose(many(8, { ok: 0, status: 522, edge: 'cloudflare' }), base).layer, 'edge');
  assert.equal(AW.diagnose(many(8, { ok: 0, status: 403, edge: 'cloudflare+challenge' }), base).layer, 'edge');
  assert.equal(AW.diagnose(many(8, { ok: 0, status: 403 }), base).layer, 'blocked');
});

test('one slow response is not an alarm', () => {
  const rows = [...many(7), probe({ ms: 9000, ttfb: 8800 })];
  assert.equal(AW.diagnose(rows, base).degraded, false);
});

test('several sites on one address going bad together are linked, and a dead monitor connection is called out', () => {
  const c = AW.correlate([{ name: 'a', degraded: true, ip: '192.0.2.10' }, { name: 'b', degraded: true, ip: '192.0.2.10' }, { name: 'c', degraded: false, ip: '192.0.2.99' }], { ok: 3, total: 3 });
  assert.deepEqual(c.sharedIps, [{ ip: '192.0.2.10', monitors: ['a', 'b'] }]); assert.equal(c.monitorSide, false);
  assert.equal(AW.correlate([{ name: 'a', degraded: true, ip: '1.1.1.1' }], { ok: 0, total: 3 }).monitorSide, true);
});

test('which protection service sits in front is read from the response headers', () => {
  assert.equal(AW.edgeOf({ 'cf-ray': 'abc' }), 'cloudflare'); assert.equal(AW.edgeOf({ server: 'AkamaiGHost' }), 'akamai'); assert.equal(AW.edgeOf({ server: 'nginx' }), '');
  assert.equal(AW.probeFrom({ res: { status: 403, headers: { 'cf-ray': 'x', 'cf-mitigated': 'challenge' }, timing: {} } }).edge, 'cloudflare+challenge');
});

// ---------- access log ----------
const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'], p2 = n => String(n).padStart(2, '0');
const stamp = t => { const d = new Date(t); return `${p2(d.getUTCDate())}/${MON[d.getUTCMonth()]}/${d.getUTCFullYear()}:${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())} +0000`; };
const line = (ip, t, path = '/', st = 200, ua = 'Mozilla/5.0', method = 'GET') => `${ip} - - [${stamp(t)}] "${method} ${path} HTTP/1.1" ${st} 512 "-" "${ua}"`;
const T0 = Date.UTC(2026, 11, 16, 10, 0, 0);
function floodLog() {
  const L = [];
  for (let m = 0; m < 60; m++) for (let k = 0; k < 20; k++) L.push(line('203.0.113.' + (k + 1), T0 + m * 60000 + k * 2000, '/page' + k));
  for (let m = 30; m < 35; m++) for (let k = 0; k < 2000; k++) L.push(line('198.51.100.' + (k % 3 + 7), T0 + m * 60000 + (k % 60) * 1000, '/search?s=x', 503, 'python-requests/2.31'));
  return L.join('\n');
}

test('a log with a flood from three addresses names them, and the block list excludes the visitor running the analysis', async () => {
  const r = await AW.analyzeLog(floodLog(), { ownIps: ['203.0.113.1'] });
  assert.equal(r.ok, true); assert.equal(r.kind, 'single-source'); assert.equal(r.window.busy, true);
  assert.deepEqual(r.blockable.sort(), ['198.51.100.7', '198.51.100.8', '198.51.100.9']);
  assert.ok(r.traffic.spike >= 50); assert.match(r.blocklists.nginx, /deny 198\.51\.100\.7;/); assert.match(r.blocklists.cloudflare, /^\(ip\.src in \{/);
  assert.ok(r.sources[0].flags.includes('automation user agent') && r.sources[0].flags.includes('high volume'));
});

test('steady normal traffic is reported as normal and nobody is listed for blocking', async () => {
  const L = []; for (let m = 0; m < 30; m++) for (let k = 0; k < 15; k++) L.push(line('203.0.113.' + (k + 1), T0 + m * 60000 + k * 3000));
  const r = await AW.analyzeLog(L.join('\n')); assert.equal(r.kind, 'normal'); assert.deepEqual(r.blockable, []);
});

test('a botnet-style flood (many addresses, one page, one agent) is called distributed', async () => {
  const L = []; for (let m = 0; m < 20; m++) for (let k = 0; k < 10; k++) L.push(line('203.0.113.' + (k + 1), T0 + m * 60000 + k * 3000));
  for (let m = 10; m < 13; m++) for (let k = 0; k < 1500; k++) L.push(line(`45.${k % 250}.${(k * 7) % 250}.${(k * 13) % 250 + 1}`, T0 + m * 60000 + (k % 60) * 1000, '/', 200, 'BotAgent/1.0'));
  const r = await AW.analyzeLog(L.join('\n')); assert.equal(r.kind, 'distributed'); assert.match(r.headline, /distributed/i);
});

test('requests that come from Cloudflare addresses are flagged as the CDN, not as visitors', async () => {
  const L = []; for (let m = 0; m < 20; m++) for (let k = 0; k < 20; k++) L.push(line('104.16.' + (k + 1) + '.9', T0 + m * 60000 + k * 2000));
  const r = await AW.analyzeLog(L.join('\n')); assert.equal(r.kind, 'cdn-addresses'); assert.equal(r.behindCdn, 'cloudflare'); assert.deepEqual(r.blockable, []);
});

test('text that is not a combined log is refused with a clear message, and hostile lines do not break the reader', async () => {
  const bad = await AW.analyzeLog('hello world\n'.repeat(50)); assert.equal(bad.ok, false); assert.match(bad.error, /combined/i);
  const r = await AW.analyzeLog([floodLog(), '<script>alert(1)</script>', 'x'.repeat(10000), line('999.1.1.1', T0)].join('\n')); assert.equal(r.ok, true); assert.ok(r.skipped >= 3);
});

test('private, loopback and Cloudflare ranges are recognised', () => {
  for (const ip of ['10.0.0.1', '192.168.1.5', '127.0.0.1', '172.20.1.1', '169.254.1.1', '::1', 'fd00::1']) assert.equal(AW.isPrivate(ip), true, ip);
  for (const ip of ['198.51.100.7', '8.8.8.8', '2001:db8::1']) assert.equal(AW.isPrivate(ip), false, ip);
  assert.equal(AW.isCloudflare('104.16.1.1'), true); assert.equal(AW.isCloudflare('198.51.100.7'), false);
});

// ---------- network owner ----------
test('an RDAP answer is reduced to owner, country, range and abuse contact, with markup stripped', () => {
  const o = AW.parseRdapIp({ name: 'EXAMPLE-NET', handle: 'NET-1', country: 'NL', startAddress: '198.51.100.0', endAddress: '198.51.100.255', cidr0_cidrs: [{ v4prefix: '198.51.100.0', length: 24 }],
    entities: [{ roles: ['registrant'], vcardArray: ['vcard', [['fn', {}, 'text', 'Example Hosting <b>BV</b>']], ], entities: [{ roles: ['abuse'], vcardArray: ['vcard', [['email', {}, 'text', 'abuse@example.test']]] }] }] });
  assert.equal(o.country, 'NL'); assert.equal(o.range, '198.51.100.0/24'); assert.equal(o.abuse, 'abuse@example.test'); assert.ok(!/[<>]/.test(o.org), o.org);
  assert.equal(AW.parseRdapIp(null), null);
});

// ---------- the server ----------
let srv, admin, viewer, live;
before(async () => {
  live = await h.tcpListener();
  ({ srv, admin } = await h.startWithAdmin({ env: { ATTACK_CONTROL_HOSTS: '127.0.0.1:' + live.port } }));
  viewer = await h.addUser(srv, admin, 'viewer');
});
after(async () => { await live.close(); await srv.stop(); h.rmDir(srv.dir); });

const postText = (c, p, text) => fetch(srv.url + p, { method: 'POST', headers: { cookie: c.cookie, 'X-Requested-With': 'NexusWatch', 'content-type': 'text/plain' }, body: text }).then(async r => ({ status: r.status, data: await r.json().catch(() => null) }));

test('everyone signed in can read the diagnosis, but it needs a sign-in', async () => {
  const s = await viewer.get('/api/attack/status'); assert.equal(s.status, 200); assert.ok(s.data.overall && Array.isArray(s.data.monitors));
  assert.equal((await viewer.get('/api/attack/advice')).data.layers.application.prevent.length > 0, true);
  assert.equal((await srv.client().get('/api/attack/status')).status, 401);
});

test('only administrators can analyse a log or look up owners', async () => {
  assert.equal((await postText(viewer, '/api/attack/analyze-log', floodLog())).status, 403);
  assert.equal((await viewer.post('/api/attack/whois', { ips: ['198.51.100.7'] })).status, 403);
  const r = await postText(admin, '/api/attack/analyze-log', floodLog()); assert.equal(r.status, 200); assert.equal(r.data.kind, 'single-source');
  assert.equal((await postText(admin, '/api/attack/analyze-log', 'tiny')).status, 400);
  const ev = (await admin.get('/api/events')).data; const e = (Array.isArray(ev) ? ev : ev.events || []).find(x => x.type === 'attack_log_analyzed');
  if (e) assert.ok(!/198\.51\.100/.test(JSON.stringify(e)), 'addresses from the log are not kept in the activity log');
});

test('owner lookups refuse private addresses and bad input, and the request needs the browser header', async () => {
  assert.equal((await admin.post('/api/attack/whois', { ips: ['10.0.0.1', '127.0.0.1', 'not-an-ip'] })).status, 400);
  assert.equal((await admin.post('/api/attack/whois', {})).status, 400);
  assert.equal((await admin.post('/api/attack/whois', { ips: ['198.51.100.7'] }, { 'X-Requested-With': null })).status, 403);
});

test('every check of a monitor leaves a probe record, with where it spent its time', async () => {
  const m = await admin.post('/api/monitors', { name: 'Mail', type: 'tcp', target: '127.0.0.1', port: live.port }); assert.equal(m.status, 200, m.text);
  await h.waitFor(() => h.readDb(srv.dir + '/nexuswatch.db', q => q('SELECT * FROM probes')).length > 0, { label: 'probe stored' });
  const row = h.readDb(srv.dir + '/nexuswatch.db', q => q('SELECT * FROM probes')[0]); assert.equal(row.ok, 1); assert.equal(row.ip, '127.0.0.1'); assert.ok(row.conn >= 0);
});
