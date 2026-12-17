#!/usr/bin/env node
'use strict';
// NexusWatch probe agent: runs website and TCP checks from the place where it is installed (another country, another network)
// and reports the results to your NexusWatch server. It only makes outbound connections: no port is opened on this machine.
//
//   node agent.js --server https://nexuswatch.example.com --token <token from the Locations page>
//   (or set NEXUSWATCH_SERVER and NEXUSWATCH_TOKEN)
//
// Needs Node 18 or newer and nothing else. The Locations page of NexusWatch shows the exact install commands, including this file.
const net = require('net');
const guard = require('./netguard'); // @bundle

const VERSION = '1.0.0';
const arg = n => { const i = process.argv.indexOf('--' + n); return i > 0 ? process.argv[i + 1] : undefined; };
const SERVER = String(arg('server') || process.env.NEXUSWATCH_SERVER || '').replace(/\/+$/, ''), TOKEN = String(arg('token') || process.env.NEXUSWATCH_TOKEN || '');
if (process.argv.includes('--help') || process.argv.includes('-h') || !SERVER || !TOKEN) {
  console.log(`NexusWatch probe agent ${VERSION}\nUsage: node agent.js --server https://your-nexuswatch --token <token>\n       NEXUSWATCH_SERVER and NEXUSWATCH_TOKEN can be used instead.\nRuns the checks NexusWatch assigns to this location and sends the results back.`);
  process.exit(SERVER && TOKEN ? 0 : 2);
}
if (!/^https?:\/\//.test(SERVER)) { console.error('The server address must start with https:// (or http:// on a private network).'); process.exit(2); }
if (SERVER.startsWith('http://') && !/^http:\/\/(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|\[::1\])/.test(SERVER)) console.error('Warning: the token is sent unencrypted over plain http. Use https.');

const UA = 'NexusWatch-Agent/' + VERSION, sleep = ms => new Promise(z => setTimeout(z, ms)), log = (...a) => console.log(new Date().toISOString(), ...a);
const errCode = e => e.code === 'EBLOCKED' ? 'blocked address' : e.code === 'EREDIRECTS' ? 'too many redirects' : e.code || e.cause?.code || e.name || 'error';
const list = s => String(s || '').split(/[,;\s]+/).map(x => x.trim()).filter(Boolean);

async function checkHttp(j) {
  const t = Date.now();
  try {
    const r = await guard.gfetch(j.target, { timeout: 10000, maxRedirects: 5, maxBytes: j.keyword ? 1e6 : 0, headers: { 'User-Agent': UA } });
    const ms = Date.now() - t, want = list(j.expect).map(Number).filter(n => n > 0);
    let ok = want.length ? want.includes(r.status) : r.status < 400, err = ok ? '' : 'HTTP ' + r.status;
    if (ok && j.keyword) { const body = (await r.text()).slice(0, 1e6); if (!body.includes(j.keyword)) { ok = false; err = 'keyword not found'; } }
    return { ok, ms, err };
  } catch (e) { return { ok: false, ms: null, err: errCode(e), skip: e.code === 'EBLOCKED' }; }
}
async function checkTcp(j) {
  let a; try { a = (await guard.resolveAllowed(j.target))[0]; } catch (e) { return { ok: false, ms: null, err: errCode(e), skip: e.code === 'EBLOCKED' }; }
  return new Promise(res => {
    const t = Date.now(), s = net.connect({ host: a.address, family: a.family, port: Number(j.port), timeout: 8000 });
    s.on('connect', () => { s.destroy(); res({ ok: true, ms: Date.now() - t, err: '' }); });
    s.on('timeout', () => { s.destroy(); res({ ok: false, ms: null, err: 'timeout' }); });
    s.on('error', e => res({ ok: false, ms: null, err: e.code || 'error' }));
  });
}
const CHECK = { http: checkHttp, tcp: checkTcp };

// ---- talking to NexusWatch ----
let offset = 0, authFail = 0; // offset: server clock minus this machine's clock, so results carry the server's time
async function call(method, path, body) {
  const r = await fetch(SERVER + path, { method, signal: AbortSignal.timeout(20000), headers: { Authorization: 'Bearer ' + TOKEN, 'X-Requested-With': 'NexusWatch', 'X-Agent-Version': VERSION, 'User-Agent': UA, ...(body ? { 'Content-Type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let data = null; try { data = JSON.parse(text); } catch {}
  return { status: r.status, data };
}

const jobs = new Map(); // id -> { job, next, busy }
let pollEvery = 60;
async function refresh() {
  try {
    const t0 = Date.now(), r = await call('GET', '/api/agent/jobs');
    if (r.status === 401 || r.status === 403) { authFail++; log(`The server refused this token (${r.status}${r.data?.error ? ': ' + r.data.error : ''}). It may have been rotated, or this location is paused. Trying again later.`); return; }
    if (r.status !== 200 || !r.data) { log('Could not fetch the check list (HTTP ' + r.status + ').'); return; }
    authFail = 0; offset = Number(r.data.now) - (t0 + Date.now()) / 2; pollEvery = Math.max(20, Number(r.data.pollSeconds) || 60);
    const ids = new Set();
    for (const j of r.data.jobs || []) { if (!CHECK[j.type]) continue; ids.add(j.id); const cur = jobs.get(j.id);
      if (cur) cur.job = j; else jobs.set(j.id, { job: j, next: Date.now() + Math.random() * Math.min(10, j.interval) * 1000, busy: false }); }
    for (const id of [...jobs.keys()]) if (!ids.has(id)) jobs.delete(id);
  } catch (e) { log('Could not reach NexusWatch:', e.message); }
}

const queue = []; let running = 0;
async function runJob(st) {
  const j = st.job; running++; st.busy = true;
  try {
    let r = await CHECK[j.type](j);
    if (!r.ok && !r.skip) { await sleep(2000); const r2 = await CHECK[j.type](j); if (r2.ok) r = r2; } // one quick second look before a failure is reported
    if (!r.skip) { queue.push({ id: j.id, t: Math.round(Date.now() + offset), ok: r.ok, ms: r.ms, err: r.err }); if (queue.length > 5000) queue.splice(0, queue.length - 5000); }
  } catch (e) { log('check failed to run:', e.message); }
  finally { running--; st.busy = false; }
}
function tick() {
  const now = Date.now();
  for (const st of jobs.values()) { if (st.busy || st.next > now || running >= 8) continue; st.next = now + Math.max(30, Number(st.job.interval) || 300) * 1000; runJob(st); }
}
let flushing = false;
async function flush() {
  if (flushing || !queue.length) return; flushing = true;
  try {
    const batch = queue.slice(0, 100), r = await call('POST', '/api/agent/results', { results: batch });
    if (r.status === 200) queue.splice(0, batch.length);
    else if (r.status === 400) { queue.splice(0, batch.length); log('The server rejected a batch of results:', r.data?.error || r.status); }
    else log('Results not accepted yet (HTTP ' + r.status + '); will retry.');
  } catch (e) { log('Could not send results:', e.message); }
  finally { flushing = false; }
}

(async () => {
  log(`NexusWatch agent ${VERSION} reporting to ${SERVER}`);
  await refresh();
  setInterval(tick, 1000); setInterval(flush, 10000);
  for (;;) { await sleep(authFail ? 300000 : pollEvery * 1000); await refresh(); }
})();
const bye = () => { flush().finally(() => process.exit(0)); setTimeout(() => process.exit(0), 3000).unref(); };
process.on('SIGTERM', bye); process.on('SIGINT', bye);
