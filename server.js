'use strict';
const express = require('express');
const fs = require('fs'), path = require('path'), net = require('net'), http = require('http'), https = require('https'), crypto = require('crypto');
const { execFile } = require('child_process');
const nodemailer = require('nodemailer');
const QRCode = require('qrcode');
const dns = require('dns'), tlsMod = require('tls'), DW = require('./dnswatch');
const zlib = require('zlib'), { pipeline } = require('stream/promises');
const archiver = require('archiver');
const { createStore, importLegacy, restoreFromBackup, listBackups, pruneBackups, ymd } = require('./db');
const exporter = require('./export');
const sec = require('./security'), guard = require('./netguard'), AW = require('./attackwatch');

const NAME = 'NexusWatch';
const PROD = process.env.NODE_ENV === 'production';
const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || '127.0.0.1'; // local only by default; set HOST=0.0.0.0 to share on your network
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
fs.mkdirSync(DATA, { recursive: true, mode: 0o700 });
const CONFIRM_FAILS = 2; // consecutive failures before a monitor is marked down

// ---------- encryption of secrets at rest (AES-256-GCM) ----------
const KEY_FILE = path.join(DATA, 'secret.key');
const KEY = process.env.NEXUSWATCH_KEY ? crypto.createHash('sha256').update(process.env.NEXUSWATCH_KEY).digest()
  : (() => { try { return Buffer.from(fs.readFileSync(KEY_FILE, 'utf8'), 'hex'); }
    catch { const k = crypto.randomBytes(32); fs.writeFileSync(KEY_FILE, k.toString('hex'), { mode: 0o600 }); return k; } })();
const enc = t => { if (!t) return ''; const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const b = Buffer.concat([c.update(t, 'utf8'), c.final()]); return 'enc:' + Buffer.concat([iv, c.getAuthTag(), b]).toString('base64'); };
const dec = t => { if (!t || !String(t).startsWith('enc:')) return t || ''; try { const b = Buffer.from(t.slice(4), 'base64');
  const d = crypto.createDecipheriv('aes-256-gcm', KEY, b.subarray(0, 12)); d.setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8'); } catch { return ''; } };
const sha = s => crypto.createHash('sha256').update(s).digest('hex');

// A running NexusWatch keeps its accounts in memory and writes them back, so the command-line tools below refuse to run while it is running.
const lockFile = path.join(DATA, 'nexuswatch.lock');
const runningPid = () => { try { const pid = Number(fs.readFileSync(lockFile, 'utf8')); if (pid && pid !== process.pid) { try { process.kill(pid, 0); return pid; } catch (e) { return e.code === 'EPERM' ? pid : 0; } } } catch {} return 0; };
// Creating an administrator: stop NexusWatch, then run  npm run create-admin -- you@company.com
// This is the only way to make the first account. A one-time password is printed once; it must be changed at the first sign-in.
if (process.argv.includes('--create-admin')) {
  (async () => {
    const i = process.argv.indexOf('--create-admin'), email = String(process.argv[i + 1] || '').trim().toLowerCase(), ni = process.argv.indexOf('--name'), name = ni > 0 ? String(process.argv[ni + 1] || '').trim() : '';
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error("Give the new administrator's email address:  npm run create-admin -- you@company.com");
    const pid = runningPid(); if (pid) throw new Error(`NexusWatch is running (process ${pid}). Stop it first, then run this again.`);
    const st = createStore(DATA);
    try {
      const c = st.loadConfig(); if (c.users.some(u => u.email === email)) throw new Error('That email already has an account.');
      const pw = crypto.randomBytes(15).toString('base64url') + 'a1';
      c.users.push({ name: (name || email.split('@')[0]).slice(0, 80), email, role: 'admin', salt: '', hash: await sec.hashPassword(pw), mustChange: true, createdAt: Date.now() });
      st.saveConfig(c); st.addEvent({ t: Date.now(), type: 'team_member_added', email, role: 'admin', by: 'server console' });
      console.log(`Administrator created.\n  Email:             ${email}\n  One-time password: ${pw}\n\nThis password is shown only now. At the first sign-in you will be asked to choose your own,\nand to set up an authenticator app (two-step login). Start NexusWatch and sign in.`);
    } finally { st.close(); }
    process.exit(0);
  })().catch(e => { console.error('Could not create the administrator: ' + e.message); process.exit(1); });
  return;
}
// Restoring a backup: stop NexusWatch, then run  npm run restore -- path/to/backup.db.gz
if (process.argv.includes('--restore')) {
  if (runningPid()) { console.error(`Restore failed: NexusWatch is running (process ${runningPid()}). Stop it first.`); process.exit(1); }
  restoreFromBackup(process.argv[process.argv.indexOf('--restore') + 1], DATA).then(r => {
    console.log(`Restored: ${r.counts.monitors} monitors, ${r.counts.users} users, ${r.counts.checks.toLocaleString()} check results, ${r.counts.events.toLocaleString()} events.`);
    if (r.kept) console.log('The database that was there before is kept at ' + r.kept);
    console.log('Everyone has to sign in again. The saved email and phone settings are only readable with the same key (secret.key or NEXUSWATCH_KEY) that the backup was made with. Start NexusWatch now.'); process.exit(0);
  }).catch(e => { console.error('Restore failed: ' + e.message); process.exit(1); });
  return;
}

// ---------- database (SQLite: data/nexuswatch.db) ----------
const store = createStore(DATA);
let cfg = store.loadConfig();
const S = {}; let incidents = [];
if (store.isEmpty()) { // first start of this version: bring over the monitors, accounts and history kept in files by older versions
  try { importLegacy(store, DATA, m => console.log('[import]', m)); cfg = store.loadConfig(); } catch (e) { console.error('Importing the old data files failed:', e.message); process.exit(1); }
}
cfg.users.forEach((u, i) => { if (!['admin','editor','viewer'].includes(u.role)) u.role = i === 0 ? 'admin' : 'viewer'; });
const saveCfg = () => store.saveConfig(cfg);
const saveStats = () => store.saveAllState(S);
const RETENTION_DAYS = Math.max(30, Number(process.env.CHECK_RETENTION_DAYS || process.env.LOG_RETENTION_DAYS) || 400); // check results older than this are moved to archive/
const BACKUP_DIR = path.join(DATA, 'backups'), ARCHIVE_DIR = path.join(DATA, 'archive'), BACKUP_KEEP = Math.max(1, Number(process.env.BACKUP_KEEP) || 7);
const incCache = { t: 0, v: [] };
const recentAlerts = [], LIVE = { incident_open: 'down', incident_close: 'up', expiry_alert: 'expiry', expiry_renewed: 'renewed', dns_change: 'dns', cert_issuer_changed: 'cert' };
const logEvent = e => { const ev = { t: Date.now(), ...e }; if (String(e.type).startsWith('incident_')) incCache.t = 0;
  if (LIVE[e.type]) { recentAlerts.push(ev); if (recentAlerts.length > 200) recentAlerts.shift(); } // the dashboard reads these for voice alerts
  try { store.addEvent(ev); } catch (err) { console.error('event not saved:', err.message); } };
async function maintain() { // every 6 hours: move very old check results to archive/, and make sure there is a backup from today
  try { store.pruneOutbox(); } catch (e) { console.error('outbox cleanup failed:', e.message); }
  try { store.pruneAgentChecks(14); } catch (e) { console.error('location cleanup failed:', e.message); }
  try { store.pruneProbes(Math.max(1, Number(process.env.PROBE_RETENTION_DAYS) || 3)); } catch (e) { console.error('probe cleanup failed:', e.message); }
  try { const r = await store.purgeOld(RETENTION_DAYS, ARCHIVE_DIR); if (r.deleted) logEvent({ type: 'data_archived', detail: `${r.deleted.toLocaleString()} check results older than ${RETENTION_DAYS} days moved to archive/ (${r.months.map(x => x.month).join(', ')})` }); } catch (e) { console.error('archiving failed:', e.message); }
  try { fs.mkdirSync(BACKUP_DIR, { recursive: true, mode: 0o700 }); const today = ymd(Date.now());
    if (!listBackups(BACKUP_DIR).some(b => b.name.startsWith('nexuswatch-' + today))) { const name = `nexuswatch-${today}.db.gz`; await store.backupGz(path.join(BACKUP_DIR, name)); logEvent({ type: 'backup_created', file: name, by: 'schedule' }); }
    pruneBackups(BACKUP_DIR, BACKUP_KEEP); } catch (e) { console.error('automatic backup failed:', e.message); }
}

// ---------- uptime statistics (buckets: [checks, successful, total ms of successful, slowest ms]) ----------
const hk = t => new Date(t).toISOString().slice(0, 13), dk = t => new Date(t).toISOString().slice(0, 10), DAYMS = 864e5;
function bump(o, k, ok, keep, ms) {
  let b = o[k];
  if (!b) { b = o[k] = [0, 0, 0, 0]; const ks = Object.keys(o); // only when a new hour/day starts, so this stays cheap
    if (ks.length > keep) { ks.sort(); for (let i = 0; i < ks.length - keep; i++) delete o[ks[i]]; } }
  b[0]++;
  if (ok) { b[1]++; if (ms != null) { b[2] = (b[2] || 0) + ms; if (ms > (b[3] || 0)) b[3] = ms; } }
}
function pct(o, n, fmt, step) {
  let t = 0, u = 0; const now = Date.now();
  for (let i = 0; i < n; i++) { const b = (o || {})[fmt(now - i * step)]; if (b) { t += b[0]; u += b[1]; } }
  return t ? +(u / t * 100).toFixed(2) : null;
}
function bucketsFor(s, days) { // hourly buckets (kept 31 days) for short ranges, daily buckets (kept 366 days) beyond that
  const hourly = days <= 31, step = hourly ? 36e5 : DAYMS, fmt = hourly ? hk : dk, o = (hourly ? s.hourly : s.daily) || {}, n = hourly ? days * 24 : days, now = Date.now(), out = [];
  for (let i = n - 1; i >= 0; i--) { const t = now - i * step; out.push({ t: Math.floor(t / step) * step, b: o[fmt(t)] }); }
  return out;
}
function sumBuckets(list) { let n = 0, ok = 0, sum = 0, max = 0; for (const { b } of list) if (b) { n += b[0]; ok += b[1]; sum += b[2] || 0; if ((b[3] || 0) > max) max = b[3]; }
  return { n, ok, fail: n - ok, uptime: n ? +(ok / n * 100).toFixed(3) : null, avgMs: ok && sum ? Math.round(sum / ok) : null, maxMs: max || null }; }
const rangeStats = (s, days) => sumBuckets(bucketsFor(s, days));
function series(s, days, points = 240) { // at most `points` rows however long the range
  const bs = bucketsFor(s, days), per = Math.max(1, Math.ceil(bs.length / points)), out = [];
  for (let i = 0; i < bs.length; i += per) { const r = sumBuckets(bs.slice(i, i + per)); if (r.n) out.push({ t: bs[i].t, n: r.n, ok: r.ok, avg: r.avgMs, max: r.maxMs }); }
  return out;
}
const ensure = m => S[m.id] ||= { status: 'pending', since: 0, fails: 0, lastCheck: 0, lastMs: null, lastErr: '', history: [], hourly: {}, daily: {} };
function applyCheck(id, r) {
  const s = S[id]; if (!s) return;
  s.lastCheck = r.t; s.lastMs = r.ms; s.lastErr = r.err || '';
  bump(s.hourly, hk(r.t), r.ok, 744, r.ms); bump(s.daily, dk(r.t), r.ok, 366, r.ms);
  s.history.push({ t: r.t, ok: r.ok, ms: r.ms }); if (s.history.length > 300) s.history.shift();
}
// Load each monitor's last state, recent checks and statistics from the database.
function loadState() {
  const st = store.loadState(cfg.monitors); Object.assign(S, st.S); incidents = st.incidents;
  for (const m of cfg.monitors) {
    const s = ensure(m); let f = 0; for (let k = s.history.length - 1; k >= 0 && !s.history[k].ok; k--) f++; s.fails = f;
    const open = incidents.find(x => x.mid === m.id && !x.end);
    s.status = open ? 'down' : (s.status === 'up' || s.status === 'pending') ? s.status : (s.history.length ? 'up' : 'pending');
    if (!s.since) s.since = open ? open.start : (s.history[0]?.t || 0);
    if (['ssl', 'domain', 'dns'].includes(m.type) && !s.info) s.lastCheck = 0; // look again at once, so the details are not blank after an upgrade
  }
}
loadState();
setTimeout(maintain, 30000); setInterval(maintain, 6 * 36e5);

// ---------- checks ----------
const VERSION = require('./package.json').version, UA = `${NAME}/${VERSION}`;
const sleep = ms => new Promise(z => setTimeout(z, ms));
const isCertErr = e => /CERT|SELF_SIGNED|UNABLE_TO_(VERIFY|GET)|certificate/i.test(String(e || ''));
const isDnsErr = e => /ENOTFOUND|EAI_AGAIN|ESERVFAIL|ENODATA|EREFUSED|unknown host|resolve|name or service/i.test(String(e || ''));
const lookupFail = e => ({ ok: false, ms: null, err: errCode(e), issue: e.code === 'EBLOCKED' ? undefined : 'dns' });
// protections a visitor can see are missing from a website's answer
function headerGaps(h, https) {
  const out = [], v = k => String(h[k] || '');
  if (https && !v('strict-transport-security')) out.push('No HSTS');
  if (!v('content-security-policy')) out.push('No Content-Security-Policy');
  if (!v('x-content-type-options')) out.push('No X-Content-Type-Options');
  if (!v('x-frame-options') && !/frame-ancestors/i.test(v('content-security-policy'))) out.push('Can be framed by other sites');
  if (/\/\d/.test(v('server')) || v('x-powered-by')) out.push('Reveals server software');
  return out;
}
async function checkHttp(m, insecure = false) {
  const t = Date.now();
  try {
    const r = await guard.gfetch(m.target, { timeout: 10000, maxRedirects: 5, maxBytes: m.keyword ? 1e6 : 0, insecure, headers: { 'User-Agent': UA } }); // checked on every redirect too
    const ms = Date.now() - t, want = list(m.expect).map(Number).filter(n => n > 0);
    let ok = want.length ? want.includes(r.status) : r.status < 400, err = ok ? '' : 'HTTP ' + r.status;
    if (ok && m.keyword) { const body = (await r.text()).slice(0, 1e6); if (!body.includes(m.keyword)) { ok = false; err = 'keyword not found'; } }
    const issue = !ok && (r.status === 429 || r.headers['cf-mitigated'] === 'challenge' || (!want.length && (r.status === 401 || r.status === 403))) ? 'refused' : undefined; // the site answered; it refused this check
    return { ok, ms, err, issue, gaps: r.status < 400 ? headerGaps(r.headers, String(r.url).startsWith('https:')) : undefined, probe: AW.probeFrom({ res: r }) };
  } catch (e) {
    if (!insecure && isCertErr(e.code)) return { ...await checkHttp(m, true), certError: e.code }; // bad certificate: still find out whether the site answers
    return { ok: false, ms: null, err: errCode(e), issue: e.phase === 'dns' ? 'dns' : undefined, probe: AW.probeFrom({ err: e }) };
  }
}
const errCode = e => e.code === 'EBLOCKED' ? 'blocked address' : e.code === 'EREDIRECTS' ? 'too many redirects' : e.code || e.cause?.code || e.name || 'error';
async function checkTcp(m) {
  let a; try { a = (await guard.resolveAllowed(m.target))[0]; } catch (e) { return lookupFail(e); } // the address that was checked is the address that is used
  return new Promise(res => {
    const t = Date.now(), s = net.connect({ host: a.address, family: a.family, port: Number(m.port), timeout: 8000 });
    s.on('connect', () => { s.destroy(); const ms = Date.now() - t; res({ ok: true, ms, err: '', probe: { phase: null, conn: ms, ip: a.address } }); });
    s.on('timeout', () => { s.destroy(); res({ ok: false, ms: null, err: 'timeout', probe: { phase: 'connect', ip: a.address } }); });
    s.on('error', e => res({ ok: false, ms: null, err: e.code || 'error', probe: { phase: 'connect', ip: a.address } }));
  });
}
async function checkPing(m) {
  let a; try { a = (await guard.resolveAllowed(m.target))[0]; } catch (e) { return lookupFail(e); }
  return new Promise(res => {
    const win = process.platform === 'win32', t = Date.now();
    const args = win ? ['-n', '1', '-w', '5000', a.address] : ['-c', '1', '-W', '5', a.address];
    execFile('ping', args, { timeout: 8000 }, err => res({ ok: !err, ms: err ? null : Date.now() - t, err: err ? 'no reply' : '' }));
  });
}
// ---------- certificate, domain-renewal and DNS-change checks ----------
const splitHostPort = t => { const x = /^(.+?)(?::(\d{1,5}))?$/.exec(t); return [x[1], Number(x[2]) || 443]; };
async function checkSsl(m) { // connects, reads the certificate and counts the days left. Checks the chain too when "strict" is on.
  const [host, port] = splitHostPort(m.target); let a; try { a = (await guard.resolveAllowed(host))[0]; } catch (e) { return { ok: false, ms: null, err: errCode(e) }; }
  return new Promise(res => {
    const t0 = Date.now(); let done = false;
    const fin = r => { if (!done) { done = true; res(r); } };
    const sock = tlsMod.connect({ host: a.address, family: a.family, port, servername: guard.literalBytes(host) ? undefined : host, rejectUnauthorized: false, timeout: 10000 }, () => {
      const c = sock.getPeerCertificate(), ms = Date.now() - t0;
      if (!c || !c.valid_to) { sock.destroy(); return fin({ ok: false, ms: null, err: 'no certificate' }); }
      const exp = new Date(c.valid_to).getTime(), daysLeft = Math.floor((exp - Date.now()) / DAYMS);
      const info = { kind: 'ssl', expires: exp, daysLeft, issuer: c.issuer?.O || c.issuer?.CN || '', subject: c.subject?.CN || '', trusted: !!sock.authorized, trustError: sock.authorizationError ? String(sock.authorizationError) : '',
        validFrom: c.valid_from ? new Date(c.valid_from).getTime() : null, sans: String(c.subjectaltname || '').split(/,\s*/).map(x => x.replace(/^(DNS|IP Address):/, '')).filter(Boolean).slice(0, 25), fingerprint: c.fingerprint256 || '' };
      sock.destroy();
      if (daysLeft < 0) return fin({ ok: false, ms, err: 'certificate expired', info });
      if (m.strict && !info.trusted) return fin({ ok: false, ms, err: 'certificate not trusted: ' + info.trustError, info });
      fin({ ok: true, ms, err: '', info });
    });
    sock.on('timeout', () => { sock.destroy(); fin({ ok: false, ms: null, err: 'timeout' }); });
    sock.on('error', e => fin({ ok: false, ms: null, err: e.code || 'error' }));
  });
}
async function rdapLookup(name) { // rdap.org sends the question on to the registry that runs this domain
  const r = await guard.gfetch('https://rdap.org/domain/' + encodeURIComponent(name), { timeout: 15000, maxRedirects: 5, headers: { Accept: 'application/rdap+json, application/json', 'User-Agent': UA } });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error('RDAP answered HTTP ' + r.status);
  return r.json();
}
async function checkDomain(m) {
  const t0 = Date.now(), parts = m.target.split('.');
  try {
    let j = null; for (let i = 0; i <= Math.min(parts.length - 2, 3) && !j; i++) { const n = parts.slice(i).join('.'); try { j = await rdapLookup(n); } catch (e) { await sleep(1500); j = await rdapLookup(n); } }
    const ms = Date.now() - t0;
    if (!j) return { ok: true, ms, err: '', info: { kind: 'domain', unsupported: true, note: 'Expiry date not available. The registry for this domain does not offer RDAP, or the name is not registered.' } };
    const ev = (j.events || []).find(e => /expiration/i.test(e.eventAction)), exp = ev ? new Date(ev.eventDate).getTime() : NaN;
    const reg = (j.entities || []).find(e => (e.roles || []).includes('registrar')), registrar = reg?.vcardArray?.[1]?.find(x => x[0] === 'fn')?.[3] || '';
    if (!(exp > 0)) return { ok: true, ms, err: '', info: { kind: 'domain', unsupported: true, note: 'The registry did not publish an expiry date for this domain.', registrar } };
    const daysLeft = Math.floor((exp - Date.now()) / DAYMS), info = { kind: 'domain', domain: j.ldhName || m.target, expires: exp, daysLeft, registrar, status: (j.status || []).slice(0, 4) };
    return daysLeft < 0 ? { ok: false, ms, err: 'domain expired', info } : { ok: true, ms, err: '', info };
  } catch (e) { return { ok: false, soft: true, ms: null, err: e.name === 'TimeoutError' ? 'lookup timeout' : String(e.message || 'error').slice(0, 60) }; } // a failed lookup is not an outage: it is skipped, not counted
}
const checkers = { http: checkHttp, tcp: checkTcp, ping: checkPing, ssl: checkSsl, domain: checkDomain };

// ---------- certificate and domain renewal, automatically for every website ----------
const TLS_PORTS = [443, 465, 636, 853, 993, 995, 8443];
const bare = h => String(h || '').toLowerCase().replace(/^www\./, '');
function endpoint(m) { // the host a monitor watches, and the port its certificate is on (null = no certificate)
  if (m.type === 'tcp') return { host: m.target, port: TLS_PORTS.includes(Number(m.port)) ? Number(m.port) : null };
  if (m.type !== 'http') return null;
  try { const u = new URL(m.target); return { host: u.hostname.replace(/^\[|\]$/g, ''), port: u.protocol === 'https:' ? Number(u.port) || 443 : null }; } catch { return null; }
}
const hasDomain = h => h.includes('.') && !net.isIP(h) && !/\.(local|localhost|internal|lan|home|corp|intranet|localdomain|test|invalid|example)$/.test(h);
async function watchDns(m, host) {
  const s = S[m.id], live = () => S[m.id] === s && cfg.monitors.includes(m), zone = s.domain?.info?.domain?.toLowerCase() || bare(host);
  const c = s.dns ||= {}; c.at = Date.now();
  const resolver = new dns.promises.Resolver({ timeout: 4000, tries: 2 }), look = () => DW.lookupAll(resolver, host, zone);
  let now = await look(); if (!live() || s.dns !== c || !now.types.length) return;
  let d = DW.compare(c, now);
  if (d.added.length || d.removed.length) { // a change must be seen twice in a row
    await sleep(3000); const again = await look(); if (!live() || s.dns !== c) return;
    if (JSON.stringify(again) !== JSON.stringify(now)) return;
  }
  const first = !c.baseline, t = Date.now();
  Object.assign(c, { baseline: d.baseline, known: d.known });
  if (first) logEvent({ type: 'dns_baseline', mid: m.id, name: m.name, records: d.baseline, known: d.known, detail: `${d.baseline.length} DNS record(s) noted as the starting point` });
  else if (d.added.length || d.removed.length) {
    logEvent({ type: 'dns_change', mid: m.id, name: m.name, record: 'DNS', added: d.added, removed: d.removed, records: d.baseline, known: d.known, detail: `DNS changed: ${d.added.length} added, ${d.removed.length} removed` });
    if (d.alert) { c.lastChange = { t, added: d.added, removed: d.removed };
      notify(m, `[${NAME}] DNS records changed: ${m.name}`, `DNS records for ${host} changed at ${new Date(t).toLocaleString()}.\nRemoved: ${d.removed.join(', ') || 'none'}\nAdded: ${d.added.join(', ') || 'none'}`); }
  }
  saveStats();
}
let rdapQueue = Promise.resolve(); // one registry lookup at a time
async function refreshExpiry(m, certBad) {
  const e = endpoint(m), s = S[m.id]; if (!e || !s) return;
  const now = Date.now(), live = () => S[m.id] === s && cfg.monitors.includes(m);
  if (e.port && (!s.ssl || now - (s.ssl.at || 0) > (certBad || s.ssl.failed || !s.ssl.info?.trusted ? 3e5 : 6 * 36e5))) {
    const c = s.ssl ||= {}; c.at = now;
    const r = await checkSsl({ target: `${e.host}:${e.port}` }); if (!live() || s.ssl !== c) return;
    c.failed = !r.info;
    if (r.info) {
      c.info = r.info; processInfo(m, c, r.info, Date.now());
      const bad = !r.info.trusted && r.info.daysLeft >= 0;
      if (bad && !c.warned) { logEvent({ type: 'cert_problem', mid: m.id, name: m.name, detail: `Certificate not trusted: ${r.info.trustError}` });
        notify(m, `[${NAME}] Certificate problem: ${m.name}`, `${m.name} (${m.target}) has a certificate that is not trusted (${r.info.trustError}). This is not a downtime alert.`); }
      c.warned = bad;
    }
    saveStats();
  }
  const d = bare(e.host);
  if (hasDomain(e.host) && (!s.dns || now - (s.dns.at || 0) > 18e5)) await watchDns(m, e.host);
  if (!live()) return;
  if (hasDomain(d) && (!s.domain || now - (s.domain.at || 0) > (s.domain.failed ? 36e5 : DAYMS))) {
    const c = s.domain ||= {}; c.at = now;
    const job = rdapQueue.then(() => checkDomain({ target: d })); rdapQueue = job.catch(() => {});
    const r = await job; if (!live() || s.domain !== c) return;
    c.failed = !r.info;
    if (r.info) { c.info = r.info; processInfo(m, c, r.info, Date.now()); }
    saveStats();
  }
}
// The separate SSL and Domain monitors of earlier versions are folded into website monitors, once, at start.
function mergeExpiryMonitors() {
  const old = cfg.monitors.filter(m => ['ssl', 'domain', 'dns'].includes(m.type)); if (!old.length) return;
  for (const m of old) {
    const kind = m.type, [host, port] = kind === 'ssl' ? splitHostPort(m.target) : [m.target, 443], p = S[m.id] || {}, rec = m.record;
    const carry = kind === 'dns' ? (p.baseline && rec ? { baseline: p.baseline.map(v => `${rec} ${v}`), known: [rec], lastChange: p.lastChange && { t: p.lastChange.t, added: p.lastChange.added.map(v => `${rec} ${v}`), removed: p.lastChange.removed.map(v => `${rec} ${v}`) } } : {})
      : { info: p.info, expDate: p.expDate, alertedAt: p.alertedAt, lastRemind: p.lastRemind, issuer: p.issuer };
    delete m.record; delete m.resolver;
    for (const i of incidents.filter(x => x.mid === m.id && !x.end)) { i.end = Date.now(); store.closeIncident(i.id, i.end); }
    const site = cfg.monitors.find(x => { const e = endpoint(x); return e && bare(e.host) === bare(host) && (kind !== 'ssl' || e.port === port); });
    if (site) {
      site.email = [...new Set([...list(site.email), ...list(m.email)])].join(', '); if (m.warn && !site.warn) site.warn = m.warn;
      { const st = ensure(site); st[kind] = kind === 'dns' && st.dns?.baseline ? { ...st.dns, baseline: [...new Set([...st.dns.baseline, ...(carry.baseline || [])])], known: [...new Set([...st.dns.known, ...(carry.known || [])])] } : carry; } cfg.monitors = cfg.monitors.filter(x => x !== m); delete S[m.id];
    } else {
      const web = kind !== 'ssl' || port === 443 || port === 8443;
      Object.assign(m, web ? { type: 'http', target: `https://${host}${port === 443 ? '' : ':' + port}`, port: null } : { type: 'tcp', target: host, port });
      delete m.strict; delete S[m.id]; Object.assign(ensure(m), { [kind]: carry });
    }
    logEvent({ type: 'monitor_merged', name: m.name, detail: `The ${{ ssl: 'SSL certificate', domain: 'domain renewal', dns: 'DNS records' }[kind]} monitor is now part of ${site ? site.name : 'a website or port monitor'}` });
  }
  saveCfg(); saveStats();
}
mergeExpiryMonitors();

// ---------- alerts: email (Microsoft 365), Telegram, WhatsApp, SMS, webhook ----------
const SECRET = ['smtpPass', 'msSecret', 'tgToken', 'waToken', 'smsToken', 'hookUrl'];
const KEYS = ['mailMode', 'to', 'from', 'smtpHost', 'smtpPort', 'smtpUser', 'smtpPass', 'msTenant', 'msClient', 'msSecret', 'msSender', 'tgToken', 'tgChats', 'callTo', 'waToken', 'waPhoneId', 'waTemplate', 'waLang', 'waTo', 'smsSid', 'smsToken', 'smsFrom', 'smsTo', 'hookUrl', 'secTo'];
const list = s => String(s || '').split(/[,;\n]+/).map(x => x.trim()).filter(Boolean);
const isEmail = s => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
const cfgs = () => Object.fromEntries(Object.entries(cfg.settings).map(([k, v]) => [k, SECRET.includes(k) ? dec(v) : v]));
async function post(url, opts = {}) { // every outgoing alert goes through the same address check as the monitors
  const r = await guard.gfetch(url, { timeout: 15000, method: opts.method || 'GET', headers: opts.headers, body: opts.body });
  if (!r.ok) throw new Error(url.split('/')[2] + ' answered HTTP ' + r.status + ': ' + (await r.text()).slice(0, 160));
  return r;
}
let msTok = { v: '', exp: 0 };
async function msToken(s) {
  if (msTok.exp > Date.now() + 6e4) return msTok.v;
  const r = await post(`https://login.microsoftonline.com/${encodeURIComponent(s.msTenant)}/oauth2/v2.0/token`, { method: 'POST',
    body: new URLSearchParams({ client_id: s.msClient, client_secret: s.msSecret, scope: 'https://graph.microsoft.com/.default', grant_type: 'client_credentials' }) });
  const j = await r.json(); if (!j.access_token) throw new Error('Microsoft 365 did not return an access token. Check the tenant, client ID and secret.');
  msTok = { v: j.access_token, exp: Date.now() + j.expires_in * 1000 }; return msTok.v;
}
const smtpTransport = s => { const port = Number(s.smtpPort) || 587; return nodemailer.createTransport({ host: s.smtpHost, port, secure: port === 465, requireTLS: port !== 465, connectionTimeout: 15000,
  greetingTimeout: 10000, socketTimeout: 20000, auth: { user: s.smtpUser, pass: s.smtpPass } }); };
async function checkEmail(s) { // proves the saved email settings can connect and sign in, without sending a message
  if (s.mailMode === 'smtp' || s.mailMode === 'gmail') { const t = smtpTransport(s); try { await t.verify(); } finally { t.close(); } }
  else { msTok.exp = 0; await msToken(s); }
}
async function sendEmail(to, subject, text) {
  const s = cfgs(); if (!to.length) throw new Error('No recipients');
  if (s.mailMode === 'graph' || !s.mailMode) { // Microsoft Graph API with OAuth
    if (!s.msTenant || !s.msClient || !s.msSecret || !s.msSender) throw new Error('Microsoft 365 settings are incomplete.');
    await post(`https://graph.microsoft.com/v1.0/users/${encodeURIComponent(s.msSender)}/sendMail`, { method: 'POST',
      headers: { Authorization: 'Bearer ' + await msToken(s), 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: { subject, body: { contentType: 'Text', content: text }, toRecipients: to.map(a => ({ emailAddress: { address: a } })) }, saveToSentItems: false }) });
  } else { // Custom SMTP or Gmail SMTP (Gmail requires a Google App Password)
    if (!s.smtpHost || !s.smtpUser || !s.smtpPass) throw new Error('SMTP settings are incomplete.');
    const transport = smtpTransport(s);
    try { await transport.sendMail({ from: s.from || s.smtpUser, to: to.join(','), subject, text }); }
    finally { transport.close(); }
  }
}
const J = (h, b) => ({ method: 'POST', headers: { 'Content-Type': 'application/json', ...h }, body: JSON.stringify(b) });
const channels = {
  telegram: async (s, text) => { for (const id of list(s.tgChats)) await post(`https://api.telegram.org/bot${s.tgToken}/sendMessage`, J({}, { chat_id: id, text })); },
  whatsapp: async (s, text) => { for (const n of list(s.waTo)) await post(`https://graph.facebook.com/v21.0/${encodeURIComponent(s.waPhoneId)}/messages`,
    J({ Authorization: 'Bearer ' + s.waToken }, { messaging_product: 'whatsapp', to: n.replace(/\D/g, ''), type: 'template',
      template: { name: s.waTemplate, language: { code: s.waLang || 'en' }, components: [{ type: 'body', parameters: [{ type: 'text', text: text.slice(0, 900) }] }] } })); },
  sms: async (s, text) => { for (const n of list(s.smsTo)) await post(`https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(s.smsSid)}/Messages.json`,
    { method: 'POST', headers: { Authorization: 'Basic ' + Buffer.from(s.smsSid + ':' + s.smsToken).toString('base64') }, body: new URLSearchParams({ To: n, From: s.smsFrom, Body: text.slice(0, 300) }) }); },
  call: async (s, text, meta) => { // a phone call that reads the alert aloud, twice
    const say = String(meta?.spoken || text).replace(/[<>&"']/g, c => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&apos;' }[c])).slice(0, 400);
    for (const n of list(s.callTo)) await post(`https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(s.smsSid)}/Calls.json`, { method: 'POST',
      headers: { Authorization: 'Basic ' + Buffer.from(s.smsSid + ':' + s.smsToken).toString('base64') },
      body: new URLSearchParams({ To: n, From: s.smsFrom, Twiml: `<Response><Say language="en-IN">${say}</Say><Pause length="1"/><Say language="en-IN">${say}</Say></Response>` }) }); },
  webhook: async (s, text, meta) => { await post(s.hookUrl, J({}, { text, ...meta })); }
};
const enabled = (s, c) => !!({ telegram: s.tgToken && s.tgChats, whatsapp: s.waToken && s.waPhoneId && s.waTemplate && s.waTo, sms: s.smsSid && s.smsToken && s.smsFrom && s.smsTo, call: s.smsSid && s.smsToken && s.smsFrom && s.callTo, webhook: s.hookUrl }[c]);
// Every alert is written to the outbox first, tried at once (three quick attempts), and if it still has not gone out it is retried
// for about two hours (and across restarts). The dashboard shows anything that is stuck, so a lost DOWN alert is never silent.
const BACKOFF = String(process.env.OUTBOX_BACKOFF || '60,120,300,600,1200,1800,3600').split(',').map(Number).filter(n => n >= 0.2).map(n => n * 1000), OUTBOX_TICK = Math.max(250, Number(process.env.OUTBOX_TICK_MS) || 15000), OUTBOX_MAX_AGE = 6 * 36e5;
const maxAttempts = c => c === 'call' ? 4 : 3 + BACKOFF.length; // a phone call is not repeated for hours
function deliver(row) { const s = cfgs(), meta = row.meta || {};
  if (row.channel === 'email') return sendEmail(meta.to || [], row.subject, row.body);
  return channels[row.channel](s, meta.flat, { subject: row.subject, monitor: meta.monitor, status: meta.status, spoken: meta.spoken || meta.flat }); }
async function notify(m, subject, text, urgent = false, spoken = '') { // urgent alerts (down, certificate about to expire) also ring phones
  const s = cfgs(), to = list(m.email).length ? list(m.email) : list(s.to), flat = (subject + ' - ' + text).replace(/\s+/g, ' ').slice(0, 280), targets = [];
  if (to.length && ((s.mailMode === 'smtp' || s.mailMode === 'gmail') ? s.smtpHost : s.msSender)) targets.push('email');
  for (const c in channels) if (enabled(s, c) && (c !== 'call' || urgent)) targets.push(c);
  await Promise.all(targets.map(async c => {
    const meta = { to, flat, monitor: m.name, status: S[m.id]?.status, spoken: spoken || flat }; let id = null;
    try { id = store.outboxAdd({ created: Date.now(), channel: c, subject, body: text, meta: JSON.stringify(meta), urgent, mid: m.id }); } catch (e) { console.error('outbox:', e.message); }
    let last = null;
    for (let a = 0; a < 3; a++) { // quick attempts first
      try { await deliver({ channel: c, subject, body: text, meta }); logEvent({ type: 'alert', channel: c, ok: true, subject, ...(a ? { retries: a } : {}) }); if (id) store.outboxDone(id, 'sent', a + 1); return; }
      catch (e) { last = e; if (a < 2) await sleep(a ? 6000 : 2000); }
    }
    logEvent({ type: 'alert', channel: c, ok: false, subject, err: last.message }); console.error('[alert failed, will keep trying]', c, last.message);
    if (id) store.outboxFail(id, 3, last.message, Date.now() + (BACKOFF[0] ?? 60000));
  }));
}
let outboxBusy = false;
async function outboxTick() {
  if (outboxBusy) return; outboxBusy = true;
  try {
    for (const row of store.outboxDue(Date.now(), 20)) {
      if (Date.now() - row.created > OUTBOX_MAX_AGE) { store.outboxDone(row.id, 'expired', row.attempts, 'too old to send'); logEvent({ type: 'alert_undelivered', channel: row.channel, subject: row.subject, err: 'Gave up: too old to be useful' }); continue; }
      let meta = {}; try { meta = JSON.parse(row.meta); } catch {}
      try { await deliver({ ...row, meta }); store.outboxDone(row.id, 'sent', row.attempts + 1); logEvent({ type: 'alert', channel: row.channel, ok: true, subject: row.subject, late: true, attempts: row.attempts + 1 }); }
      catch (e) { const n = row.attempts + 1;
        if (n >= maxAttempts(row.channel)) { store.outboxDone(row.id, 'failed', n, e.message); logEvent({ type: 'alert_undelivered', channel: row.channel, subject: row.subject, err: e.message, attempts: n }); console.error('[alert undelivered]', row.channel, e.message); }
        else store.outboxFail(row.id, n, e.message, Date.now() + (BACKOFF[Math.min(n - 3, BACKOFF.length - 1)] ?? 3600000)); }
    }
  } catch (e) { console.error('outbox:', e.message); } finally { outboxBusy = false; }
}
setInterval(outboxTick, OUTBOX_TICK); setTimeout(outboxTick, Math.min(5000, OUTBOX_TICK));

// ---------- scheduler ----------
const running = new Set();
// ---------- what to do with certificate, domain and DNS results ----------
const warnDays = m => { const d = list(m.warn).map(Number).filter(n => n > 0); return (d.length ? d : [30, 15, 7, 3, 1]).sort((a, b) => b - a); };
const dayText = d => d < 0 ? 'has expired' : d === 0 ? 'expires today' : `expires in ${d} day${d === 1 ? '' : 's'}`;
function processInfo(m, s, info, t) {
  if (info.kind === 'ssl' || info.kind === 'domain') {
    if (!info.expires) return;
    if (info.kind === 'ssl' && info.issuer) { // the certificate provider changed: unexpected issuance is worth a look
      if (s.issuer && s.issuer !== info.issuer) { const d = `Certificate issuer changed from ${s.issuer} to ${info.issuer}`;
        logEvent({ type: 'cert_issuer_changed', mid: m.id, name: m.name, from: s.issuer, to: info.issuer, detail: d });
        notify(m, `[${NAME}] Certificate issuer changed: ${m.name}`, `${m.name} (${m.target}): ${d}.\nIf you did not change the certificate provider, investigate.`); }
      s.issuer = info.issuer; }
    const what = info.kind === 'ssl' ? 'SSL certificate' : 'Domain registration', date = new Date(info.expires).toISOString().slice(0, 10);
    if (s.expDate && info.expires > s.expDate + DAYMS) { // the expiry date moved forward: it was renewed
      logEvent({ type: 'expiry_renewed', mid: m.id, name: m.name, detail: `${what} now valid until ${date}` }); s.alertedAt = undefined;
      notify(m, `[${NAME}] ${what} renewed: ${m.name}`, `${m.name} (${m.target}) is now valid until ${date}.`);
    }
    s.expDate = info.expires;
    const crossed = warnDays(m).filter(d => info.daysLeft <= d);
    if (crossed.length) { const target = Math.min(...crossed); // one alert per threshold, however many were passed at once
      if (s.alertedAt === undefined || target < s.alertedAt) { s.alertedAt = target; const when = dayText(info.daysLeft);
        logEvent({ type: 'expiry_alert', mid: m.id, name: m.name, threshold: target, detail: `${what} ${when}` });
        notify(m, `[${NAME}] ${what} ${when}: ${m.name}`, `${m.name} (${m.target}) ${when} (${date}).` + (info.issuer ? `\nIssuer: ${info.issuer}` : '') + (info.registrar ? `\nRegistrar: ${info.registrar}` : '') + '\nRenew it before it expires to avoid an outage.', info.daysLeft <= 3, `NexusWatch alert. ${what} for ${m.name} ${when}.`); }
      else if (info.daysLeft <= 3 && t - (s.lastRemind || 0) >= DAYMS) { s.lastRemind = t; // still not renewed: remind once a day
        notify(m, `[${NAME}] REMINDER, ${what} ${dayText(info.daysLeft)}: ${m.name}`, `${m.name} (${m.target}) ${dayText(info.daysLeft)} (${date}). It has still not been renewed.`, true, `NexusWatch reminder. ${what} for ${m.name} ${dayText(info.daysLeft)}.`); } }
  }
}
const CHECK_CONCURRENCY = Math.max(1, Math.floor(Number(process.env.CHECK_CONCURRENCY)) || 20); // scheduled checks running at once
async function run(m) {
  running.add(m.id);
  try { await runCheck(m); } catch (e) { console.error('check crashed:', m.name, e.message); } finally { running.delete(m.id); } // a crash can no longer freeze a monitor
}
const tgtOf = m => `${m.type.toUpperCase()} ${m.target}${m.type === 'tcp' ? ':' + m.port : ''}`;
function goDown(m, s, t, err, note = '') { // the monitor is down: open the incident and alert
  s.status = 'down'; s.since = t; HOLD.delete(m.id);
  const inc = { id: t.toString(36) + crypto.randomBytes(2).toString('hex'), mid: m.id, name: m.name, start: t, end: null, reason: err };
  incidents.unshift(inc); incidents = incidents.slice(0, 500); store.openIncident(inc);
  logEvent({ type: 'incident_open', id: inc.id, mid: m.id, name: m.name, reason: err });
  const rl = regionLine(m);
  notify(m, `[${NAME}] DOWN: ${m.name} is not responding`, `${m.name} (${tgtOf(m)}) failed ${s.fails} checks in a row.\nReason: ${err || 'no response'}\nTime: ${new Date(t).toLocaleString()}${rl ? '\n' + rl : ''}${note ? '\n' + note : ''}`, true, `NexusWatch alert. ${m.name} is down. Reason: ${err || 'no response'}.`);
  saveStats();
}
const ISSUE = { dns: 'DNS problem: the name does not resolve', refused: 'Site is refusing the check' };
function raiseIssue(m, s, t, r) { // something is wrong, but it is not proof that the site is down: no incident, no downtime
  s.lastCheck = t; s.lastErr = r.err; s.fails = 0; s.issueN = (s.issueN || 0) + 1;
  if (s.issueN >= (Number(m.confirm) || CONFIRM_FAILS) && s.issue?.kind !== r.issue) {
    s.issue = { kind: r.issue, err: r.err, since: t };
    logEvent({ type: 'site_issue', mid: m.id, name: m.name, detail: `${ISSUE[r.issue]} (${r.err})` });
    notify(m, `[${NAME}] ${ISSUE[r.issue]}: ${m.name}`, `${m.name} (${tgtOf(m)}): ${r.err}.\nThis is not counted as downtime.`);
  }
  saveStats();
}
async function runCheck(m) {
  const s = ensure(m);
  let r = await checkers[m.type](m);
  if (!r.ok && !r.soft && !r.issue && ['http', 'tcp', 'ping'].includes(m.type)) { await sleep(2000); const r2 = await checkers[m.type](m); if (r2.ok) r = r2; } // one quick re-check before a failure counts
  const t = Date.now();
  if (r.soft) { s.lastCheck = t; s.note = r.err; return; }
  s.note = undefined;
  if (r.gaps) s.gaps = r.gaps;
  refreshExpiry(m, !!r.certError).catch(e => console.error('expiry check failed:', m.name, e.message));
  if (!r.ok && r.issue) return raiseIssue(m, s, t, r);
  s.issueN = 0;
  if (s.issue) { logEvent({ type: 'site_issue_cleared', mid: m.id, name: m.name, detail: `${ISSUE[s.issue.kind]}: cleared` }); notify(m, `[${NAME}] Cleared, ${ISSUE[s.issue.kind]}: ${m.name}`, `${m.name} no longer shows this problem.`); s.issue = undefined; saveStats(); }
  applyCheck(m.id, { t, ok: r.ok, ms: r.ms, err: r.err });
  if (r.probe) { try { store.addProbe(m.id, t, r.ok, r.ms, { ...r.probe, err: r.err }); } catch (e) { console.error('probe not saved:', e.message); } }
  if (r.info) { s.info = r.info; processInfo(m, s, r.info, t); }
  const prev = s.status, tgt = `${m.type.toUpperCase()} ${m.target}${m.type === 'tcp' ? ':' + m.port : ''}`;
  if (r.ok) {
    s.fails = 0; if (HOLD.has(m.id)) dismissHold(m, t);
    if (prev !== 'up') {
      s.status = 'up';
      if (prev === 'down') {
        const i = incidents.find(x => x.mid === m.id && !x.end);
        if (i) { i.end = t; store.closeIncident(i.id, t); logEvent({ type: 'incident_close', id: i.id, mid: m.id, name: m.name }); }
        notify(m, `[${NAME}] UP: ${m.name} is back`, `${m.name} (${tgt}) recovered after about ${Math.max(1, Math.round((t - s.since) / 60000))} minute(s) of downtime.`);
        saveStats();
      }
      s.since = t;
    }
  } else {
    s.fails++; s.lastErr = r.err;
    if (s.fails >= (Number(m.confirm) || CONFIRM_FAILS) && prev !== 'down') {
      const v = regionVerdict(m, t); // a failure seen only from here waits for the other locations before it becomes an alert
      if (v.go) goDown(m, s, t, r.err, v.note);
    }
  }
  try { store.commitCheck(m.id, { t, ok: r.ok, ms: r.ms, err: r.err }, s, hk(t), dk(t)); } catch (e) { console.error('database write failed:', e.message); }
}
function pump() { // start what is due, longest overdue first, without going over the limit
  if (running.size >= CHECK_CONCURRENCY) return;
  const now = Date.now(), due = [];
  for (const m of cfg.monitors) { if (m.paused || running.has(m.id)) continue; const late = now - ensure(m).lastCheck - m.interval * 1000; if (late >= 0) due.push([late, m]); }
  due.sort((a, b) => b[0] - a[0]);
  for (const [, m] of due.slice(0, CHECK_CONCURRENCY - running.size)) run(m).finally(() => setImmediate(pump)); // a free slot is filled at once, not at the next tick
}
setInterval(pump, 3000);

// ---------- Attack watch: what do the recent checks look like, and is it an attack or something else? ----------
const ATTACK_ALERTS = !['off', 'no', '0', 'false'].includes(String(process.env.ATTACK_ALERTS ?? 'on').toLowerCase());
const AS = new Map(), BASE = new Map(); let ATTACK = { t: 0, monitors: [], overall: { state: 'unknown', headline: 'Waiting for the first checks.' }, control: null, corr: null }, CONTROL = { t: 0, v: null }, attackBusy = false;
const dur = ms => ms < 90e3 ? Math.round(ms / 1000) + ' seconds' : ms < 5400e3 ? Math.round(ms / 60e3) + ' minutes' : (ms / 36e5).toFixed(1) + ' hours';
const winOf = m => Math.min(30 * 60000, Math.max(5 * 60000, (Number(m.interval) || 300) * 4000)); // about 4 checks of evidence, 5 to 30 minutes
function baseFor(m, now) { const c = BASE.get(m.id); if (c && now - c.t < 10 * 60000) return c.b; const w = winOf(m), b = AW.baselineOf(store.probes(m.id, now - DAYMS).filter(r => r.t < now - w)); BASE.set(m.id, { t: now, b }); return b; }
async function controlProbe() { // can this machine reach well-known public servers at all? If not, the problem is here and not at the sites
  if (CONTROL.v && Date.now() - CONTROL.t < 60000) return CONTROL.v;
  const hosts = list(process.env.ATTACK_CONTROL_HOSTS || '1.1.1.1:443, 8.8.8.8:443, 9.9.9.9:443').map(h => { const i = h.lastIndexOf(':'); return [h.slice(0, i), Number(h.slice(i + 1))]; }).filter(([h, p]) => h && p > 0 && p < 65536);
  const r = await Promise.all(hosts.map(([host, port]) => new Promise(z => { const x = net.connect({ host, port, timeout: 4000 }); x.on('connect', () => { x.destroy(); z(true); }); x.on('timeout', () => { x.destroy(); z(false); }); x.on('error', () => z(false)); })));
  CONTROL = { t: Date.now(), v: { ok: r.filter(Boolean).length, total: r.length } }; return CONTROL.v;
}
const muted = id => (S[id]?.muteUntil || 0) > Date.now();
function raiseAttack(m, d, st, now) {
  logEvent({ type: 'attack_suspected', mid: m.id, name: m.name, layer: d.layer, confidence: d.confidence, detail: d.headline });
  if (!ATTACK_ALERTS || muted(m.id) || now - (st.alertedAt || 0) < 30 * 60000) return; st.alertedAt = now;
  notify(m, `[${NAME}] Possible attack or overload: ${m.name}`, `${m.name} (${m.target}) shows a pattern that fits an attack or an overloaded server (${AW.adviceFor(d.layer).label}, confidence ${d.confidence}).\n${d.headline}\n\nWhat NexusWatch saw:\n- ${d.evidence.join('\n- ')}\n\nThis is a diagnosis from outside and can be wrong: slow pages also come from busy days and deployments. Open Attack watch in NexusWatch for what to check on the server, the access-log analysis that names the sources, and prevention steps.`, false, `NexusWatch alert. ${m.name} shows a pattern that looks like an attack or overload.`);
}
async function attackTick() {
  if (attackBusy) return; attackBusy = true;
  try {
    const now = Date.now(), items = [];
    for (const m of cfg.monitors) { if (m.paused || !['http', 'tcp'].includes(m.type)) continue;
      const rows = store.probes(m.id, now - winOf(m)); items.push({ m, rows, d: AW.diagnose(rows, baseFor(m, now)) }); }
    const control = items.some(x => x.d.degraded) ? await controlProbe() : null;
    const corr = AW.correlate(items.map(x => ({ id: x.m.id, name: x.m.name, degraded: x.d.degraded, layer: x.d.layer, ip: x.d.ip })), control), out = [];
    for (const { m, rows, d } of items) {
      if (d.degraded && corr.monitorSide) Object.assign(d, { layer: 'monitor', attackLike: false, headline: 'NexusWatch cannot reach well-known public servers either, so the problem is probably on its own connection.' });
      const st = AS.get(m.id) || { bad: 0, good: 0, state: 'none', since: 0, alertedAt: 0 };
      const newest = rows.at(-1)?.t, fresh = newest !== undefined && newest !== st.lastT; st.lastT = newest; // the same result seen again 30 s later is not new evidence
      if (fresh) { if (d.degraded) { st.good = 0; st.bad = d.attackLike && d.confidence !== 'low' ? st.bad + 1 : 0; } else if (d.state === 'ok') { st.good++; st.bad = 0; } }
      if (st.state === 'none' && st.bad >= 3) { st.state = 'suspected'; st.since = now; st.layer = d.layer; raiseAttack(m, d, st, now); }
      else if (st.state === 'suspected' && st.good >= 3) { st.state = 'none'; logEvent({ type: 'attack_cleared', mid: m.id, name: m.name, detail: `Back to normal after ${dur(now - st.since)}` }); if (ATTACK_ALERTS && !muted(m.id)) notify(m, `[${NAME}] Back to normal: ${m.name}`, `${m.name} has responded normally for several minutes. The suspected attack or overload lasted about ${dur(now - st.since)}.`); }
      else if (st.state === 'suspected' && d.degraded) st.layer = d.layer;
      AS.set(m.id, st);
      out.push({ id: m.id, name: m.name, type: m.type, target: m.target, state: st.state === 'suspected' ? 'suspected' : d.state === 'unknown' ? 'unknown' : d.degraded ? 'watching' : 'ok', layer: d.layer || 'ok', confidence: d.confidence || null, headline: d.headline, evidence: d.evidence, since: st.state === 'suspected' ? st.since : null, n: d.n, ip: d.ip || null, edge: d.edge || '',
        windowMin: Math.round(winOf(m) / 60000), recent: rows.slice(-12).map(r => ({ t: r.t, ok: !!r.ok, ms: r.ms, status: r.status, err: r.err, phase: r.phase, conn: r.conn, tls: r.tls, ttfb: r.ttfb })) });
    }
    const sus = out.filter(x => x.state === 'suspected'), wat = out.filter(x => x.state === 'watching'), okc = out.filter(x => x.state === 'ok');
    const overall = sus.length ? { state: 'suspected', headline: `${sus.length} of ${out.length} site${out.length > 1 ? 's' : ''} ${sus.length === 1 ? 'shows' : 'show'} a pattern that fits an attack or overload.` }
      : wat.length ? { state: 'watching', headline: `${wat.length} site${wat.length > 1 ? 's are' : ' is'} degraded. Watching to see whether it continues.` }
      : okc.length ? { state: 'ok', headline: 'No sign of an attack. Every watched site is responding normally.' } : { state: 'unknown', headline: out.length ? 'Not enough checks yet to judge.' : 'No website or TCP monitors to analyse yet.' };
    ATTACK = { t: now, monitors: out, overall, control, corr };
  } catch (e) { console.error('attack watch failed:', e.message); } finally { attackBusy = false; }
}
setTimeout(attackTick, 20000); setInterval(attackTick, 30000);

// ---------- accounts, sessions, 2-step login ----------
const limiter = sec.createLimiter(store), hmac = sec.makeHmac(KEY), HOUR = 36e5;
const IDLE_MS = 12 * HOUR, ABS_MS = 14 * DAYMS, TRUST_MS = 30 * DAYMS, KNOWN_MS = 30 * DAYMS, MAX_SESSIONS = 20;
const ROLES = ['admin', 'editor', 'viewer'];
const REQ2FA = (() => { // who must set up an authenticator app: REQUIRE_2FA=admin,editor (default) | all | none
  const v = String(process.env.REQUIRE_2FA ?? 'admin,editor').toLowerCase().trim();
  if (['none', 'off', 'no', '0', 'false'].includes(v)) return new Set();
  if (v === 'all') return new Set(ROLES);
  const set = new Set(v.split(/[,\s]+/).filter(r => ROLES.includes(r)));
  if (!set.size) { console.error(`[security] REQUIRE_2FA="${process.env.REQUIRE_2FA}" is not understood (use admin,editor,viewer, all or none). Using the default: admin,editor.`); return new Set(['admin', 'editor']); }
  return set;
})();
const needs2fa = u => !!u && REQ2FA.has(u.role) && !u.totpOn;
const A32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const b32 = b => { let bits = '', o = ''; for (const x of b) bits += x.toString(2).padStart(8, '0'); for (let i = 0; i < bits.length; i += 5) o += A32[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)]; return o; };
const unb32 = s => { let bits = ''; for (const c of s) bits += A32.indexOf(c).toString(2).padStart(5, '0'); const o = []; for (let i = 0; i + 8 <= bits.length; i += 8) o.push(parseInt(bits.slice(i, i + 8), 2)); return Buffer.from(o); };
const totp = (secret, step) => { const c = Buffer.alloc(8); c.writeBigUInt64BE(BigInt(step)); const h = crypto.createHmac('sha1', unb32(secret)).update(c).digest(); const o = h[19] & 15; return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0'); };
const totpStep = (secret, code) => { const c = String(code).trim(); if (!/^\d{6}$/.test(c)) return null; const n = Math.floor(Date.now() / 30000); for (const d of [-1, 0, 1]) if (sec.safeEq(totp(secret, n + d), c)) return n + d; return null; }; // the 30-second step the code belongs to
const cookie = req => Object.fromEntries((req.headers.cookie || '').split(';').map(c => { const i = c.indexOf('='); return [c.slice(0, i).trim(), c.slice(i + 1).trim()]; }).filter(x => x[0]));
const clientIp = req => sec.normalizeIp(req.ip || req.socket.remoteAddress);   // the connecting address, or the real client address only when TRUST_PROXY is set
const setCookie = (req, res, name, val, maxAge) => res.append('Set-Cookie', `${name}=${val}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${PROD || req.secure ? '; Secure' : ''}`);
const clearCookie = (req, res, name) => res.append('Set-Cookie', `${name}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${PROD || req.secure ? '; Secure' : ''}`);
const dropSession = k => { if (cfg.sessions[k]) { delete cfg.sessions[k]; try { store.run('DELETE FROM sessions WHERE token_hash=?', k); } catch {} } };
const sessKey = req => { const t = cookie(req).sid, k = t && sha(t); return k && cfg.sessions[k] ? k : null; };
const sess = req => { // a session ends after 12 hours without use, or 14 days after sign-in, whichever comes first
  const t = cookie(req).sid; if (!t) return null; const k = sha(t), s = cfg.sessions[k]; if (!s) return null; const now = Date.now();
  if (s.exp <= now || now - (s.last || s.created || now) > IDLE_MS) { dropSession(k); return null; }
  if (now - (s.last || 0) > 15000) { s.last = now; if (now - (s.saved || 0) > 60000) { s.saved = now; try { store.run('UPDATE sessions SET last_used=? WHERE token_hash=?', now, k); } catch {} } }
  return s;
};
const me = req => cfg.users.find(u => u.email === sess(req)?.email);
const who = req => sess(req)?.email || '';
function startSession(req, res, email) { // always a brand-new session id; the one the browser sent (if any) is destroyed
  const old = cookie(req).sid; if (old) dropSession(sha(old));
  const t = sec.newToken(), now = Date.now();
  for (const k in cfg.sessions) if (cfg.sessions[k].exp < now) delete cfg.sessions[k];
  const mine = Object.keys(cfg.sessions).filter(k => cfg.sessions[k].email === email).sort((a, b) => (cfg.sessions[a].last || 0) - (cfg.sessions[b].last || 0));
  while (mine.length >= MAX_SESSIONS) dropSession(mine.shift());
  cfg.sessions[sha(t)] = { email, exp: now + ABS_MS, created: now, last: now, ip: clientIp(req), ua: String(req.headers['user-agent'] || '').slice(0, 300) }; saveCfg();
  setCookie(req, res, 'sid', t, ABS_MS / 1000);
}
const revokeSessions = (email, exceptKey) => { for (const k of Object.keys(cfg.sessions)) if (cfg.sessions[k].email === email && k !== exceptKey) delete cfg.sessions[k]; };
const revokeTrust = email => store.run('DELETE FROM trusted_browsers WHERE email=?', email);
const knownIp = (email, ip) => !!store.get('SELECT 1 x FROM known_ips WHERE email=? AND ip=? AND last_seen>?', email, ip, Date.now() - KNOWN_MS);
const trustedBrowser = (req, email) => { const t = cookie(req).nwtb; if (!t) return false; const k = sha(t), r = store.get('SELECT email, exp FROM trusted_browsers WHERE token_hash=?', k);
  if (!r || r.exp <= Date.now() || r.email !== email) return false; store.run('UPDATE trusted_browsers SET last_used=? WHERE token_hash=?', Date.now(), k); return true; };
const ah = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const waitText = s => s >= 3600 ? Math.ceil(s / 3600) + ' hour(s)' : s >= 60 ? Math.ceil(s / 60) + ' minute(s)' : s + ' second(s)';
const tooMany = (res, secs) => res.set('Retry-After', String(secs)).status(429).json({ error: `Too many attempts. Try again in ${waitText(secs)}.`, retryAfter: secs });
const maskEmail = e => e.replace(/^(.).*(@.*)$/, '$1***$2');
setInterval(() => { try { limiter.prune(); store.run('DELETE FROM trusted_browsers WHERE exp<?', Date.now()); store.run('DELETE FROM login_codes WHERE exp<?', Date.now()); } catch {} }, 30 * 60e3).unref();
try { limiter.prune(); } catch {}

// ---------- security alerts by email: new admin address, 2-step login off, password changed, many failed sign-ins ----------
const emailReady = s => (s.mailMode === 'smtp' || s.mailMode === 'gmail') ? !!(s.smtpHost && s.smtpUser && s.smtpPass) : !!(s.msTenant && s.msClient && s.msSecret && s.msSender);
// Sign-in codes are asked for only after the saved email settings have been proven to work (settings saved with a working connection, or a successful "Send test").
// Otherwise a mistyped mail server would lock every administrator out: the code could never arrive. Changing any mail field makes the proof void until it is repeated.
const mailFp = s => hmac('mailok', [s.mailMode, s.from, s.smtpHost, s.smtpPort, s.smtpUser, s.smtpPass, s.msTenant, s.msClient, s.msSecret, s.msSender].map(x => String(x ?? '')).join('\u0001'));
const emailVerified = s => !!s.mailVerified && s.mailVerified === mailFp(s);
const stampEmail = () => { const s = cfgs(); if (emailReady(s)) { cfg.settings.mailVerified = mailFp(s); saveCfg(); } };
const emailCodesOn = () => { const s = cfgs(); return String(process.env.EMAIL_LOGIN_CODE || 'on').toLowerCase() !== 'off' && emailReady(s) && emailVerified(s); };
async function securityAlert(kind, subject, text, alsoTo = []) {
  try {
    const s = cfgs(), to = [...new Set([...cfg.users.filter(u => u.role === 'admin').map(u => u.email), ...list(s.secTo), ...alsoTo].map(x => String(x).toLowerCase()).filter(isEmail))];
    if (!emailReady(s) || !to.length) { logEvent({ type: 'security_alert', kind, sent: false, why: 'email is not set up' }); return; }
    await sendEmail(to, `[${NAME} security] ${subject}`, text + `\n\nThis message was sent by ${NAME} because of a security-relevant event. If it was not you, change your password and check "My account" for the list of sign-ins.`);
    logEvent({ type: 'security_alert', kind, sent: true, to: to.length });
  } catch (e) { logEvent({ type: 'security_alert', kind, sent: false, why: String(e.message).slice(0, 120) }); }
}

// ---------- web server ----------
const app = express();
app.disable('x-powered-by');
const TRUST = process.env.TRUST_PROXY || '';
if (TRUST) { try { app.set('trust proxy', /^\d+$/.test(TRUST) ? Number(TRUST) : TRUST === 'true' ? true : TRUST); } catch (e) { console.error(`TRUST_PROXY="${TRUST}" is not valid (${e.message}). Use "loopback" when a proxy on this machine forwards to NexusWatch, a number of proxy hops, or the proxy's address or range, e.g. 10.0.0.0/8.`); process.exit(1); } }
let warnedXff = false, warnedNoXff = false;
app.use((req, res, next) => { // tell the administrator, once, when the proxy setting does not match what is arriving
  const x = req.headers['x-forwarded-for'];
  if (x && !TRUST && !warnedXff) { warnedXff = true; console.error('[security] A request carried X-Forwarded-For but TRUST_PROXY is not set. Behind a proxy, every visitor then looks like the proxy: one attacker\'s failed sign-ins would lock out everyone. Set TRUST_PROXY=loopback (proxy on this machine) or the proxy\'s address.'); }
  if (!x && TRUST && !warnedNoXff) { warnedNoXff = true; console.error('[security] A request arrived without X-Forwarded-For although TRUST_PROXY is set: it came straight to NexusWatch, or the proxy does not pass the client address on. Rate limits use the connecting address for such requests.'); }
  next();
});
app.use(express.json({ limit: '50kb' }));
app.use((req, res, next) => {
  res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'",
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=(), display-capture=(), accelerometer=(), gyroscope=(), magnetometer=(), interest-cohort=()',
    'Cross-Origin-Opener-Policy': 'same-origin', 'Cross-Origin-Resource-Policy': 'same-origin', 'Cross-Origin-Embedder-Policy': 'require-corp', 'X-Permitted-Cross-Domain-Policies': 'none' });
  if (PROD || req.secure) res.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method)) { // cross-site request forgery: the Origin must match, and a header that other websites cannot add must be present
    const o = req.headers.origin; let ok = true;
    if (o) { try { ok = new URL(o).host === req.headers.host; } catch { ok = false; } }
    if (!ok) return res.status(403).json({ error: 'Blocked: request came from another site.' });
    if (req.headers['x-requested-with'] !== 'NexusWatch') return res.status(403).json({ error: 'Blocked: the X-Requested-With: NexusWatch header is missing.' });
  }
  next();
});
const pub = f => (req, res) => res.sendFile(path.join(__dirname, 'public', f));
app.get(['/logo.svg', '/favicon.svg'], pub('logo.svg'));
app.get('/login', pub('login.html')); app.get('/login.js', pub('login.js')); app.get('/login-fx.js', pub('login-fx.js')); app.get('/login-fx.css', pub('login-fx.css'));
app.get('/invite', pub('invite.html')); app.get('/invite.js', pub('invite.js'));
// ---- invitations: a single-use link, valid for 24 hours, in which the new member chooses a password. Only a hash of it is stored. ----
const INVITE_MS = 24 * 36e5, tokenHash = t => require('crypto').createHash('sha256').update(String(t)).digest('hex');
async function sendInvite(req, u) {
  const token = require('crypto').randomBytes(32).toString('hex');
  store.run('INSERT OR REPLACE INTO invites(email,token_hash,exp) VALUES(?,?,?)', u.email, tokenHash(token), Date.now() + INVITE_MS);
  const base = String(process.env.PUBLIC_URL || req.headers.origin || `${req.protocol}://${req.get('host')}`).replace(/\/+$/, '');
  await sendEmail([u.email], `You are invited to ${NAME}`, `Hello ${u.name},\n\n${who(req)} created a ${NAME} account for you.\n\nChoose your password here:\n${base}/invite#${token}\n\nThe link works once and expires in 24 hours. Then sign in with ${u.email}.\nIf you did not expect this, ignore this message.`);
}
app.post('/api/invite/accept', ah(async (req, res) => {
  const bad = () => res.status(400).json({ error: 'This invitation link has expired or was already used. Ask your administrator to send a new one.' });
  const password = String(req.body?.password || ''), hash = tokenHash(req.body?.token || '');
  const row = store.get('SELECT email,exp FROM invites WHERE token_hash=?', hash);
  const u = row && row.exp > Date.now() && cfg.users.find(x => x.email === row.email); if (!u) return bad();
  if (!sec.passwordOk(password)) return res.status(400).json({ error: 'The password needs at least 10 characters with a letter and a number.' });
  store.run('DELETE FROM invites WHERE token_hash=?', hash); // used up before the slow hashing, so it cannot be used twice
  u.hash = await sec.hashPassword(password); u.salt = ''; u.mustChange = false; saveCfg();
  logEvent({ type: 'invite_accepted', email: u.email }); res.json({ ok: true });
}));
app.get('/', (req, res) => sess(req) ? pub('index.html')(req, res) : res.redirect('/login'));
app.get('/app.js', (req, res) => sess(req) ? pub('app.js')(req, res) : res.status(401).end());
app.get('/ux.js', (req, res) => sess(req) ? pub('ux.js')(req, res) : res.status(401).end());
app.get('/attack.js', (req, res) => sess(req) ? pub('attack.js')(req, res) : res.status(401).end());
app.get('/locations.js', (req, res) => sess(req) ? pub('locations.js')(req, res) : res.status(401).end());
app.get('/worldmap.js', (req, res) => sess(req) ? pub('worldmap.js')(req, res) : res.status(401).end());
app.get('/ux.css', (req, res) => sess(req) ? pub('ux.css')(req, res) : res.status(401).end());

app.get('/api/auth/state', (req, res) => { const u = me(req), n = cfg.users.length;
  res.json({ authed: !!u, name: u?.name, email: u?.email, role: u?.role || 'viewer', totpOn: !!u?.totpOn, mustChange: !!u?.mustChange, need2faSetup: needs2fa(u), hasUsers: n > 0, setupNeeded: n === 0 }); });
// No account is created from the sign-in page. The first administrator is made on the server (npm run create-admin -- you@company.com); admins add everyone else under Team.

// what stops a sign-in attempt before the password is even checked
function gate(req, e) {
  const ip = clientIp(req); let secs = Math.max(limiter.blocked('ip:' + ip), limiter.blocked('pair:' + e + '|' + ip));
  if (!secs) { const a = limiter.blocked('acct:' + e); if (a && !knownIp(e, ip) && !trustedBrowser(req, e)) secs = a; } // the account-wide lock only applies to places and browsers that have never signed in to it
  return secs;
}
function recordFail(req, e, why) {
  const ip = clientIp(req); limiter.fail('ip:' + ip); limiter.fail('pair:' + e + '|' + ip); const a = limiter.fail('acct:' + e);
  logEvent({ type: 'login_fail', email: e, ip, ...(why ? { why } : {}) });
  if (a.n >= 5 && cfg.users.some(u => u.email === e) && limiter.throttle('failalert:' + e, HOUR))
    securityAlert('failed_logins', `${a.n} failed sign-ins for ${e}`, `${a.n} failed sign-in attempts were made for ${e} in the last 24 hours. The latest came from ${ip}.\nThe account is slowed down automatically; nothing was accessed.`, [e]);
}
const useRecovery = (email, code) => store.run('UPDATE recovery_codes SET used_at=? WHERE email=? AND code_hash=? AND used_at IS NULL', Date.now(), email, hmac('rc:' + email, sec.normalizeRecovery(code))).changes === 1;
const recoveryLeft = email => store.get('SELECT COUNT(*) c FROM recovery_codes WHERE email=? AND used_at IS NULL', email).c;
function newRecoveryCodes(email) { const codes = sec.newRecoveryCodes(10); store.tx(() => { store.run('DELETE FROM recovery_codes WHERE email=?', email); for (const c of codes) store.run('INSERT INTO recovery_codes(email,code_hash) VALUES(?,?)', email, hmac('rc:' + email, sec.normalizeRecovery(c))); }); return codes; }

async function finishLogin(req, res, u, { trust = false, via = '' } = {}) {
  const ip = clientIp(req), e = u.email, now = Date.now();
  limiter.clear('pair:' + e + '|' + ip); limiter.clear('acct:' + e); limiter.clear('code:' + e);
  const fresh = !store.get('SELECT 1 x FROM known_ips WHERE email=? AND ip=?', e, ip);
  store.run('INSERT INTO known_ips(email,ip,first_seen,last_seen) VALUES(?,?,?,?) ON CONFLICT(email,ip) DO UPDATE SET last_seen=excluded.last_seen', e, ip, now, now);
  store.run('DELETE FROM known_ips WHERE email=? AND ip NOT IN (SELECT ip FROM known_ips WHERE email=? ORDER BY last_seen DESC LIMIT 50)', e, e);
  if (trust) { const tok = sec.newToken(), ua = String(req.headers['user-agent'] || '').slice(0, 300);
    store.run('INSERT INTO trusted_browsers(token_hash,email,created,last_used,exp,ip,ua) VALUES(?,?,?,?,?,?,?)', sha(tok), e, now, now, now + TRUST_MS, ip, ua);
    store.run('DELETE FROM trusted_browsers WHERE email=? AND token_hash NOT IN (SELECT token_hash FROM trusted_browsers WHERE email=? ORDER BY created DESC LIMIT 10)', e, e);
    setCookie(req, res, 'nwtb', tok, TRUST_MS / 1000); }
  startSession(req, res, e); logEvent({ type: 'login', email: e, ip, ...(via ? { via } : {}) });
  if (via === 'recovery code') securityAlert('recovery_code_used', `A recovery code was used to sign in: ${e}`, `${e} signed in with a one-time recovery code from ${ip}. ${recoveryLeft(e)} recovery code(s) are left.`, [e]);
  if (fresh && u.role === 'admin') securityAlert('admin_new_ip', `Administrator sign-in from a new address: ${e}`, `${e} (administrator) signed in from ${ip}, an address not used before.\nBrowser: ${sec.describeUA(req.headers['user-agent'])}\nTime: ${new Date(now).toISOString()}`);
  res.json({ ok: true, mustChange: !!u.mustChange, need2faSetup: needs2fa(u) });
}
async function emailLoginCode(req, u, id) { // creates (or renews) the 6-digit code and emails it; returns an error object or null
  const e = u.email, code = sec.newEmailCode(), now = Date.now();
  if (limiter.blocked('mail:' + e)) return { status: 429, error: 'Too many sign-in codes were requested. Try again later.' };
  if (!id) { id = sec.newToken(16); store.run('DELETE FROM login_codes WHERE email=?', e); store.run('INSERT INTO login_codes(id,email,code_hash,exp,attempts,sends,sent_at,created) VALUES(?,?,?,?,0,1,?,?)', id, e, hmac('ec:' + id, code), now + 10 * 60e3, now, now); }
  else store.run('UPDATE login_codes SET code_hash=?, exp=?, attempts=0, sends=sends+1, sent_at=? WHERE id=?', hmac('ec:' + id, code), now + 10 * 60e3, now, id);
  try { await sendEmail([e], `[${NAME}] Your sign-in code: ${code}`, `Your ${NAME} sign-in code is ${code}\n\nIt works once and expires in 10 minutes.\nRequested from ${clientIp(req)} (${sec.describeUA(req.headers['user-agent'])}).\n\nIf you did not try to sign in, someone knows your password: change it now.`); }
  catch (err) { store.run('DELETE FROM login_codes WHERE id=?', id); logEvent({ type: 'login_code_failed', email: e, err: String(err.message).slice(0, 120) }); return { status: 503, error: u.role === 'admin' ? 'The sign-in code could not be emailed. You are an administrator: open Alert settings, Email, and press Send test to see the error. If you cannot sign in to do that, restart NexusWatch once with EMAIL_LOGIN_CODE=off (see SECURITY.md).' : 'The sign-in code could not be emailed. Ask an administrator to check the email settings.' }; }
  limiter.fail('mail:' + e); logEvent({ type: 'login_code_sent', email: e, ip: clientIp(req) }); return { id };
}
app.post('/api/auth/login', ah(async (req, res) => {
  const b = req.body || {}, e = String(b.email || '').toLowerCase().slice(0, 254), password = typeof b.password === 'string' ? b.password : '', code = String(b.code || '').trim();
  const secs = gate(req, e); if (secs) return tooMany(res, secs);
  const u = cfg.users.find(x => x.email === e); let v;
  try { v = await sec.verifyPassword(password, u ? u.hash : await sec.dummyHash(), u?.salt); } catch (err) { if (err.code === 'BUSY') return res.status(503).json({ error: 'The server is busy. Try again in a moment.' }); throw err; }
  if (!u || !v.ok) { recordFail(req, e); return res.status(401).json({ error: 'Wrong email or password.' }); }
  if (v.rehash) { try { u.hash = await sec.hashPassword(password); u.salt = ''; saveCfg(); } catch {} } // old accounts move to the stronger hash on their next sign-in
  let via = '';
  if (u.totpOn) {
    if (!code) return res.status(401).json({ need2fa: true, error: 'Enter the 6-digit code from your authenticator app, or a recovery code.' });
    const cs = limiter.blocked('code:' + e); if (cs) return tooMany(res, cs);
    if (/^\d{6}$/.test(code)) {
      const step = totpStep(dec(u.totp), code);
      if (step === null) { limiter.fail('code:' + e); recordFail(req, e, 'bad code'); return res.status(401).json({ error: 'Wrong code.' }); }
      if (step <= (u.totpLast || 0)) { limiter.fail('code:' + e); recordFail(req, e, 'code reused'); return res.status(401).json({ error: 'That code was already used. Wait for the next code in your app.' }); }
      u.totpLast = step; saveCfg(); via = 'authenticator';
    } else if (sec.isRecoveryShape(code) && useRecovery(e, code)) via = 'recovery code';
    else { limiter.fail('code:' + e); recordFail(req, e, 'bad code'); return res.status(401).json({ error: 'Wrong code.' }); }
  }
  if (emailCodesOn() && !trustedBrowser(req, e)) { // a browser this person has not been signed in on before: the password alone is not enough
    const r = await emailLoginCode(req, u); if (r.error) return res.status(r.status).json({ error: r.error });
    return res.status(401).json({ needEmailCode: true, challenge: r.id, sentTo: maskEmail(e), error: `We emailed a 6-digit code to ${maskEmail(e)}.` });
  }
  return finishLogin(req, res, u, { via });
}));
const challengeOf = id => /^[0-9a-f]{32}$/.test(String(id || '')) ? store.get('SELECT * FROM login_codes WHERE id=?', id) : null;
const codeExpired = res => res.status(401).json({ error: 'That code has expired. Sign in again to get a new one.', expired: true });
app.post('/api/auth/email-code', ah(async (req, res) => {
  const b = req.body || {}, id = String(b.challenge || ''), code = String(b.code || '').replace(/\s/g, ''), ip = clientIp(req);
  const ipSecs = limiter.blocked('ip:' + ip); if (ipSecs) return tooMany(res, ipSecs);
  const row = challengeOf(id); if (!row || row.exp <= Date.now()) { if (row) store.run('DELETE FROM login_codes WHERE id=?', id); return codeExpired(res); }
  const u = cfg.users.find(x => x.email === row.email); if (!u) { store.run('DELETE FROM login_codes WHERE id=?', id); return codeExpired(res); }
  if (!/^\d{6}$/.test(code) || !sec.safeEq(hmac('ec:' + id, code), row.code_hash)) {
    const n = row.attempts + 1; if (n >= 5) store.run('DELETE FROM login_codes WHERE id=?', id); else store.run('UPDATE login_codes SET attempts=? WHERE id=?', n, id);
    limiter.fail('ip:' + ip); logEvent({ type: 'login_fail', email: row.email, ip, why: 'bad email code' });
    return res.status(401).json({ error: n >= 5 ? 'Too many wrong codes. Sign in again to get a new code.' : `Wrong code. ${5 - n} attempt(s) left.`, attemptsLeft: Math.max(0, 5 - n), expired: n >= 5 });
  }
  store.run('DELETE FROM login_codes WHERE id=?', id);
  return finishLogin(req, res, u, { trust: !!b.trust, via: 'email code' });
}));
app.post('/api/auth/email-code/resend', ah(async (req, res) => {
  const id = String(req.body?.challenge || ''), row = challengeOf(id); if (!row || row.exp <= Date.now()) return codeExpired(res);
  const wait = Math.ceil((row.sent_at + 60e3 - Date.now()) / 1000); if (wait > 0) return res.set('Retry-After', String(wait)).status(429).json({ error: `Wait ${wait} second(s) before asking for another code.`, retryAfter: wait });
  if (row.sends >= 5) return res.status(429).json({ error: 'Too many codes were sent for this sign-in. Start again.', expired: true });
  const u = cfg.users.find(x => x.email === row.email); if (!u) return codeExpired(res);
  const r = await emailLoginCode(req, u, id); if (r.error) return res.status(r.status).json({ error: r.error });
  res.json({ ok: true, sentTo: maskEmail(u.email) });
}));
app.post('/api/auth/logout', (req, res) => {
  const t = cookie(req).sid; if (t) { dropSession(sha(t)); saveCfg(); }
  clearCookie(req, res, 'sid'); res.end();
});
// ---------- Locations: probe agents that check the same monitors from other places ----------
// An agent (agent.js) runs on a small server in another country, asks here which checks to run, and sends the results back.
// Each monitor is then judged from several places: "down in Singapore but up everywhere else" is a different problem from "down for everyone".
const AGENT_CONFIRM = Math.max(1, Number(process.env.REGION_CONFIRM) || 2); // failed checks in a row from one location before it counts as down there
const RS = new Map(), RN = new Map(), BADTOK = new Map(), AGRATE = new Map(), PUBT = new Map(); let AG = { t: 0, v: [] };
for (const r of store.agentStates()) { try { RS.set(r.agent_id + '|' + r.monitor_id, JSON.parse(r.state)); } catch {} }
const agentsNow = () => { if (Date.now() - AG.t > 5000) AG = { t: Date.now(), v: store.agents() }; return AG.v; };
const agentsChanged = () => { AG.t = 0; };
const regionLabel = a => a.region && a.kind !== 'public' ? `${a.name} (${a.region})` : a.name;
const PUBOK = new Map(); // monitors whose target is a public address (public probes cannot reach private ones)
const assigned = (m, a) => !a.paused && !m.paused && ['http', 'tcp'].includes(m.type) && (!Array.isArray(m.regions) || m.regions.includes(a.id)) && (a.kind !== 'public' || PUBOK.get(m.id) !== false);
const ivFor = (a, m) => a.kind === 'public' ? Math.max(m.interval || 300, 300) : (m.interval || 300); // public probes report every five minutes or slower
function effStatus(a, m) { // what a location last said, or "stale" when it has gone quiet
  const st = RS.get(a.id + '|' + m.id); if (!st) return { status: 'pending' };
  return Date.now() - st.lastCheck < Math.max(3 * ivFor(a, m) * 1000, 180000) + 60000 ? st : { ...st, status: 'stale', was: st.status };
}
async function publicTarget(m) { // a private address means something different in every network, so those are checked from here only
  const host = hostOf(m.type, m.target); if (!host) return false;
  if (process.env.AGENT_PRIVATE_TARGETS === 'on') return true; // for agents that sit on the same private network as the monitored servers
  const c = PUBT.get(m.id + '|' + host); if (c && Date.now() - c.t < 10 * 60000) return c.v;
  const h = host.replace(/^\[|\]$/g, '').toLowerCase(); let v = true;
  if (net.isIP(h)) v = !AW.isPrivate(h); else if (!h.includes('.') || /\.(local|internal|lan|home|corp|intranet|localdomain)$/.test(h)) v = false;
  else { try { v = !(await guard.resolveAllowed(h)).some(a => AW.isPrivate(a.address)); } catch { v = true; } }
  if (PUBT.size > 2000) PUBT.clear(); PUBT.set(m.id + '|' + host, { t: Date.now(), v }); return v;
}
function agentFrom(req, res) { // the token is the only credential; it is stored as a keyed hash
  const ip = clientIp(req), b = BADTOK.get(ip);
  if (b && b.n >= 20 && Date.now() - b.t < 600000) { res.status(429).json({ error: 'Too many wrong tokens from this address. Wait ten minutes.' }); return null; }
  const t = /^Bearer ([A-Za-z0-9_-]{20,100})$/.exec(req.headers.authorization || ''), a = t && store.agentByToken(hmac('agent', t[1]));
  if (!a) { const x = BADTOK.get(ip); BADTOK.set(ip, { n: x && Date.now() - x.t < 600000 ? x.n + 1 : 1, t: Date.now() }); if (BADTOK.size > 1000) BADTOK.clear(); res.status(401).json({ error: 'Unknown token.' }); return null; }
  if (a.paused) { res.status(403).json({ error: 'This location is paused in NexusWatch.' }); return null; }
  const r = AGRATE.get(a.id), now = Date.now(); if (!r || now - r.t > 60000) AGRATE.set(a.id, { t: now, n: 1 }); else if (++r.n > 120) { res.status(429).json({ error: 'Too many requests.' }); return null; }
  return a;
}
function markSeen(a, req) {
  const row = agentsNow().find(x => x.id === a.id), now = Date.now(), v = String(req.headers['x-agent-version'] || '').replace(/[^\w.\-]/g, '').slice(0, 20);
  store.seenAgent(a.id, now, clientIp(req), v);
  if (row?.offline_alerted) { store.editAgent(a.id, { offlineAlerted: false }); logEvent({ type: 'agent_online', name: regionLabel(a), detail: 'Location is reporting again' });
    notify({ id: 'agent:' + a.id, name: 'Location ' + regionLabel(a), email: '' }, `[${NAME}] Location back: ${regionLabel(a)}`, `The location ${regionLabel(a)} is reporting to NexusWatch again.`); }
  agentsChanged();
}
const agentBundle = () => { // agent.js and the address guard as one file, so an agent is a single download
  const ng = fs.readFileSync(path.join(__dirname, 'netguard.js'), 'utf8').replace(/^'use strict';\r?\n/, ''), ag = fs.readFileSync(path.join(__dirname, 'agent.js'), 'utf8');
  return ag.replace("const guard = require('./netguard'); // @bundle", () => `const guard = (() => { const module = { exports: {} }, exports = module.exports;\n${ng}\nreturn module.exports; })();`);
};
app.get('/api/agent/jobs', ah(async (req, res) => {
  const a = agentFrom(req, res); if (!a) return; markSeen(a, req); const jobs = [];
  for (const m of cfg.monitors) if (assigned(m, a) && await publicTarget(m)) jobs.push({ id: m.id, type: m.type, target: m.target, port: m.port || undefined, interval: Math.max(30, Number(m.interval) || 300), keyword: m.keyword || undefined, expect: m.expect || undefined });
  res.json({ now: Date.now(), pollSeconds: 60, jobs });
}));
app.get('/api/agent/agent.js', (req, res) => { const a = agentFrom(req, res); if (!a) return; res.type('application/javascript').send(agentBundle()); });
// ---- confirming DOWN from other locations ----
// A failure seen only from the NexusWatch server may be a problem on its own network. When other locations can reach the site, the DOWN alert waits
// (up to REGION_HOLD_MINUTES) while the site is checked again. If any location also loses it, or the wait runs out, the alert goes out at once.
// Without locations, or with CONFIRM_FROM_REGIONS=off, nothing changes: a confirmed failure alerts immediately.
const CONFIRM_FROM_REGIONS = !['off', 'no', '0', 'false'].includes(String(process.env.CONFIRM_FROM_REGIONS ?? 'on').toLowerCase());
const HOLD_MS = (Number(process.env.REGION_HOLD_MINUTES) > 0 ? Number(process.env.REGION_HOLD_MINUTES) : 10) * 60000, HOLD = new Map();
const freshFor = (st, a, m) => Date.now() - st.lastCheck < Math.max(2 * ivFor(a, m) * 1000, 120000) + 30000;
function regionVerdict(m, t) {
  if (!CONFIRM_FROM_REGIONS) { HOLD.delete(m.id); return { go: true }; }
  const eff = agentsNow().filter(a => assigned(m, a)).map(a => ({ a, st: effStatus(a, m) })).filter(x => (x.st.status === 'up' || x.st.status === 'down') && freshFor(x.st, x.a, m));
  const down = eff.filter(x => x.st.status === 'down'), up = eff.filter(x => x.st.status === 'up');
  if (!eff.length) { HOLD.delete(m.id); return { go: true }; }
  if (down.length) { HOLD.delete(m.id); return { go: true, note: `Also unreachable from ${down.map(x => regionLabel(x.a)).join(', ')}, so this is not only a problem on the NexusWatch server's network.` }; }
  const names = up.map(x => regionLabel(x.a)).join(', '); let h = HOLD.get(m.id);
  if (!h) { h = { since: t }; HOLD.set(m.id, h); logEvent({ type: 'down_held', mid: m.id, name: m.name, detail: `Failing from the NexusWatch server, but reachable from ${names}. The DOWN alert is on hold while it is checked again.` }); }
  if (t - h.since >= HOLD_MS) { HOLD.delete(m.id); return { go: true, note: `The NexusWatch server could not reach this for ${dur(t - h.since)} while ${names} could. The fault may be on NexusWatch's own network, or on the route from it.` }; }
  return { go: false };
}
function dismissHold(m, t) { const h = HOLD.get(m.id); HOLD.delete(m.id); if (h) logEvent({ type: 'down_dismissed', mid: m.id, name: m.name, detail: `Failed from the NexusWatch server for about ${dur(t - h.since)} but was reachable from other locations. It recovered without an alert.` }); }
function releaseHeld(m) { const s = S[m.id]; if (!s || !HOLD.has(m.id) || s.status === 'down') return; const t = Date.now(), v = regionVerdict(m, t); if (v.go) goDown(m, s, t, s.lastErr, v.note); }
function regionLine(m) { const parts = agentsNow().filter(a => assigned(m, a)).map(a => [regionLabel(a), effStatus(a, m).status]).filter(([, st]) => st === 'up' || st === 'down'); return parts.length ? 'Seen from: Home: ' + (S[m.id]?.status === 'down' ? 'down' : 'failing') + ', ' + parts.map(([n, st]) => `${n}: ${st}`).join(', ') : ''; }
function applyRegional(a, m, r) {
  if (!r.ok && isDnsErr(r.err)) return; // a lookup failure is not downtime
  if (!r.ok && isCertErr(r.err)) r = { ...r, ok: true }; // the site answered; the certificate is watched separately
  const k = a.id + '|' + m.id, st = RS.get(k) || { status: 'pending', since: 0, fails: 0, lastCheck: 0, lastMs: null, lastErr: '' };
  if (r.t <= st.lastCheck) return; st.lastCheck = r.t; st.lastMs = r.ms; st.lastErr = r.err; let changed = false;
  if (r.ok) { st.fails = 0; if (st.status !== 'up') { const was = st.status; st.status = 'up'; st.since = r.t; changed = true; if (was === 'down') logEvent({ type: 'region_up', mid: m.id, name: m.name, agent: a.name, detail: `Reachable again from ${regionLabel(a)}` }); } }
  else { st.fails++; if (st.fails >= (Number(m.confirm) || AGENT_CONFIRM) && st.status !== 'down') { st.status = 'down'; st.since = r.t; changed = true; logEvent({ type: 'region_down', mid: m.id, name: m.name, agent: a.name, detail: `Unreachable from ${regionLabel(a)}: ${r.err || 'no response'}` }); } }
  RS.set(k, st); if (changed) store.setAgentState(a.id, m.id, st);
  if (changed && st.status === 'down') releaseHeld(m);
}
function evaluateRegions(m) { // decide whether this is a partial outage worth an alert
  const ags = agentsNow().filter(a => assigned(m, a)), rn = RN.get(m.id) || { key: '', alerted: false, at: 0 }; if (!ags.length) return;
  const eff = ags.map(a => ({ a, st: effStatus(a, m) })), down = eff.filter(x => x.st.status === 'down'), up = eff.filter(x => x.st.status === 'up'), now = Date.now();
  const homeDown = S[m.id]?.status === 'down', key = down.map(x => x.a.id).sort().join(','), tgt = `${m.type.toUpperCase()} ${m.target}${m.type === 'tcp' ? ':' + m.port : ''}`;
  RN.set(m.id, rn);
  if (!down.length) {
    if (rn.alerted && !eff.some(x => x.st.status === 'stale' && x.st.was === 'down')) { rn.alerted = false; rn.key = ''; // a location that merely went quiet is not a recovery
      notify(m, `[${NAME}] Regional recovery: ${m.name} is reachable from every location again`, `${m.name} (${tgt}) is reachable again from all the locations that had lost it.`); }
    else if (!rn.alerted) rn.key = ''; return; }
  if (homeDown && !up.length) return; // down everywhere: the normal DOWN alert covers it
  if (key === rn.key || (rn.alerted && now - rn.at < 10 * 60000)) return; // same picture as before, or a flapping location: wait
  rn.key = key; rn.alerted = true; rn.at = now;
  const names = down.map(x => regionLabel(x.a)), still = [...(homeDown ? [] : ['Home (this server)']), ...up.map(x => regionLabel(x.a))];
  notify(m, `[${NAME}] PARTIAL OUTAGE: ${m.name} is unreachable from ${names.join(', ')}`, `${m.name} (${tgt}) cannot be reached from some locations.\n\nDown from:\n- ${down.map(x => `${regionLabel(x.a)}: ${x.st.lastErr || 'no response'}`).join('\n- ')}\n\nStill reachable from: ${still.join(', ') || 'no other location'}\n\nA problem seen from only some places usually means a routing or ISP fault, a regional CDN or DNS problem, or a firewall that blocks those countries or networks. The site is not down for everyone.`, false, `NexusWatch alert. ${m.name} is unreachable from ${names.join(' and ')}, but not from everywhere.`);
}
app.post('/api/agent/results', ah(async (req, res) => {
  const a = agentFrom(req, res); if (!a) return; const arr = req.body?.results;
  if (!Array.isArray(arr) || arr.length > 200) return res.status(400).json({ error: 'Send up to 200 results in a "results" list.' });
  markSeen(a, req); const now = Date.now(), rows = [], byId = new Map(cfg.monitors.map(m => [m.id, m]));
  for (const r of arr) {
    const m = byId.get(r?.id), t = Number(r?.t); if (!m || !assigned(m, a) || !Number.isFinite(t) || t < now - 6 * 36e5 || t > now + 120000) continue;
    const ok = r.ok === true, ms = ok && Number.isFinite(Number(r.ms)) ? Math.max(0, Math.min(120000, Math.round(Number(r.ms)))) : null;
    rows.push({ mid: m.id, t: Math.round(t), ok, ms, err: ok ? '' : String(r.err || 'failed').replace(/[^\x20-\x7e]/g, '').slice(0, 60) });
  }
  rows.sort((x, y) => x.t - y.t); if (rows.length) store.addAgentChecks(a.id, rows);
  for (const r of rows) applyRegional(a, byId.get(r.mid), r);
  for (const id of new Set(rows.map(r => r.mid))) evaluateRegions(byId.get(id));
  res.json({ accepted: rows.length });
}));
async function agentTick() {
  const now = Date.now();
  for (const a of store.agents()) if (a.kind !== 'public' && !a.paused && a.last_seen && now - a.last_seen > 5 * 60000 && !a.offline_alerted) {
    store.editAgent(a.id, { offlineAlerted: true }); agentsChanged(); logEvent({ type: 'agent_offline', name: regionLabel(a), detail: 'Location has stopped reporting' });
    notify({ id: 'agent:' + a.id, name: 'Location ' + regionLabel(a), email: '' }, `[${NAME}] Location offline: ${regionLabel(a)}`, `The location ${regionLabel(a)} has not reported to NexusWatch for more than 5 minutes. Until it is back, your sites are not being checked from there.\nCheck that the agent is still running on that machine.`);
  }
  for (const m of cfg.monitors) { try { evaluateRegions(m); } catch (e) { console.error('regions:', e.message); } }
}
setInterval(agentTick, 60000);
// ---------- Public probe network: regional checks with nothing to install ----------
// Uses the free check-host.net service, which runs checks from probes in many countries. Each chosen country becomes a location like any agent,
// so partial-outage alerts, confirming DOWN and the map all work the same. The address of the monitored site is sent to that service.
const CH_BASE = String(process.env.CHECKHOST_BASE || 'https://check-host.net').replace(/\/+$/, '');
const PUB_GAP = Math.max(0, Number(process.env.PUBLIC_GAP_MS ?? 3000)), PUB_MIN_S = Math.max(1, Number(process.env.PUBLIC_MIN_INTERVAL ?? 300)), PUB_POLL_MS = Math.max(100, Number(process.env.PUBLIC_POLL_MS) || 2500), PUB_MAX = 12, PUB_CONC = 2;
let CATALOG = { t: 0, tried: 0, v: [], err: '' }, PUBSTAT = { t: 0, ok: null, err: '' }, pubBusy = 0, pubLastStart = 0; const chLast = new Map(), pubRot = new Map();
async function chGet(p) { const r = await guard.gfetch(CH_BASE + p, { timeout: 15000, maxBytes: 1e6, headers: { Accept: 'application/json', 'User-Agent': UA } }); if (r.status !== 200) throw new Error('check-host.net answered ' + r.status); return r.json(); }
function parseCatalog(j) { // tolerant: an object keyed by node name, or a list
  const src = j && (j.nodes || j), rows = Array.isArray(src) ? src.map(x => [x?.name || x?.host || x?.node, x]) : Object.entries(src || {}), by = new Map();
  for (const [name, info] of rows) {
    if (typeof name !== 'string' || !/^[a-z0-9.-]{3,80}$/i.test(name)) continue; const loc = Array.isArray(info?.location) ? info.location : [];
    const cc = String(loc[0] || (name.match(/^([a-z]{2})\d*\./i) || [])[1] || '').toUpperCase(); if (!/^[A-Z]{2}$/.test(cc)) continue;
    const e = by.get(cc) || { cc, name: cleanLabel(loc[1] || cc, 60), nodes: [], cities: [] }; e.nodes.push(name); if (loc[2]) e.cities.push(cleanLabel(loc[2], 40)); by.set(cc, e);
  }
  return [...by.values()].sort((a, b) => a.name.localeCompare(b.name));
}
async function loadCatalog() {
  if (CATALOG.v.length && Date.now() - CATALOG.t < 6 * HOUR) return CATALOG; if (Date.now() - CATALOG.tried < 60000 && CATALOG.err) return CATALOG;
  const tried = Date.now(); try { const v = parseCatalog(await chGet('/nodes/hosts')); CATALOG = { t: Date.now(), tried, v, err: v.length ? '' : 'The list of probe locations was empty.' }; }
  catch (e) { CATALOG = { ...CATALOG, tried, err: 'Could not load the list of probe locations (' + e.message + ').' }; } return CATALOG;
}
const pickNode = cc => { const e = CATALOG.v.find(x => x.cc === cc); if (!e || !e.nodes.length) return null; const i = (pubRot.get(cc) || 0) % e.nodes.length; pubRot.set(cc, i + 1); return e.nodes[i]; };
function parsePublic(kind, v, m) { // one node's answer -> { ok, ms, err } or null when it says nothing usable
  if (!Array.isArray(v)) return null; const e = Array.isArray(v[0]) ? v[0] : v[0] && typeof v[0] === 'object' ? v[0] : (kind === 'http' && typeof v[0] === 'number' ? v : null); if (!e) return null;
  if (kind === 'tcp') { if (typeof e.time === 'number') return { ok: true, ms: Math.round(e.time * 1000), err: '' }; return e.error ? { ok: false, ms: null, err: String(e.error).slice(0, 60) } : null; }
  const conn = Number(e[0]) === 1, code = Number(e[3]), want = list(m.expect).map(Number).filter(n => n > 0);
  if (!conn) return { ok: false, ms: null, err: String(e[2] || 'no connection').slice(0, 60) };
  const ok = want.length ? want.includes(code) : code > 0 && code < 400; return { ok, ms: ok ? Math.round(Number(e[1]) * 1000) : null, err: ok ? '' : 'HTTP ' + code };
}
async function runPublicCheck(m, ags) {
  await loadCatalog(); const pairs = ags.map(a => [a, pickNode(a.country)]).filter(([, n]) => n); if (!pairs.length) return;
  const kind = m.type === 'tcp' ? 'tcp' : 'http', q = new URLSearchParams(); q.set('host', kind === 'tcp' ? `${m.target}:${m.port}` : m.target); for (const [, n] of pairs) q.append('node', n);
  const start = await chGet(`/check-${kind}?${q}`); if (!start || !start.request_id || !/^[A-Za-z0-9_-]{4,64}$/.test(String(start.request_id))) throw new Error('check-host.net did not start the check');
  const got = {}, t0 = Date.now();
  while (Date.now() - t0 < 30000) { await sleep(PUB_POLL_MS); const res = await chGet('/check-result/' + start.request_id); for (const [node, v] of Object.entries(res || {})) if (v) got[node] = v; if (pairs.every(([, n]) => got[n])) break; }
  const t = Date.now();
  for (const [a, n] of pairs) { const r = got[n] && parsePublic(kind, got[n], m); if (!r) continue; const row = { mid: m.id, t, ok: r.ok, ms: r.ms, err: r.err };
    store.addAgentChecks(a.id, [row]); applyRegional(a, m, row); store.seenAgent(a.id, t, null, 'public'); }
  agentsChanged(); evaluateRegions(m);
}
async function publicTick() { // starts at most two checks at a time, a few seconds apart, so the free service is not hammered
  if (pubBusy >= PUB_CONC || Date.now() - pubLastStart < PUB_GAP) return;
  const pubs = agentsNow().filter(a => a.kind === 'public' && !a.paused); if (!pubs.length) return; const now = Date.now(); let pick = null;
  for (const m of cfg.monitors) { if (!['http', 'tcp'].includes(m.type) || m.paused) continue; const ags = pubs.filter(a => assigned(m, a)); if (!ags.length) continue;
    const due = (chLast.get(m.id) || 0) + Math.max(PUB_MIN_S, m.interval || 300) * 1000; if (due <= now && (!pick || due < pick.due)) pick = { m, ags, due }; }
  if (!pick) return; chLast.set(pick.m.id, now); pubLastStart = now; pubBusy++;
  try {
    const ok = await publicTarget(pick.m); PUBOK.set(pick.m.id, ok); if (!ok) return;
    await runPublicCheck(pick.m, pick.ags); PUBSTAT = { t: Date.now(), ok: true, err: '' };
  } catch (e) { PUBSTAT = { t: Date.now(), ok: false, err: String(e.message || e).slice(0, 120) }; console.error('public check failed:', e.message); }
  finally { pubBusy--; }
}
setInterval(publicTick, Math.max(200, Number(process.env.PUBLIC_TICK_MS) || 2000));

app.use('/api', (req, res, next) => sess(req) ? next() : res.status(401).json({ error: 'Login required' }));
app.use('/api', (req, res, next) => { const u = me(req); if (u?.mustChange && req.path !== '/account/password') return res.status(403).json({ error: 'Please set a new password first.', mustChange: true }); next(); });
app.use('/api', (req, res, next) => { // administrators and editors cannot use anything until an authenticator app is set up
  const u = me(req); if (needs2fa(u) && !['/2fa/setup', '/2fa/enable', '/account/password', '/account/security'].includes(req.path)) return res.status(403).json({ error: 'Set up two-step login first (My account).', need2faSetup: true }); next(); });
const roleOf = req => me(req)?.role || 'viewer';
const requireRole = (...roles) => (req, res, next) => roles.includes(roleOf(req)) ? next() : res.status(403).json({ error: 'Your account does not have permission to perform this action.' });
// Read-only users can view all dashboard data; editors can manage monitors; admins manage users and settings.
app.use('/api', (req, res, next) => { if (['GET','HEAD','OPTIONS'].includes(req.method) || req.path.startsWith('/2fa/') || req.path.startsWith('/account/')) return next();
  const role = roleOf(req); if (role === 'admin' || role === 'editor') return next();
  return res.status(403).json({ error: 'View-only access: ask an admin for edit permissions.' }); });

app.post('/api/2fa/setup', ah(async (req, res) => { const u = me(req), secret = b32(crypto.randomBytes(20)); u.totpPending = enc(secret); saveCfg();
  const uri = `otpauth://totp/${NAME}:${encodeURIComponent(u.email)}?secret=${secret}&issuer=${NAME}`;
  try { res.json({ uri, secret, qr: await QRCode.toDataURL(uri, { width: 220, margin: 2 }) }); } catch { res.status(500).json({ error: 'Could not generate the QR code.' }); } }));
app.post('/api/2fa/enable', (req, res) => { const u = me(req), k = 'code:' + u.email, secs = limiter.blocked(k); if (secs) return tooMany(res, secs);
  const step = u.totpPending ? totpStep(dec(u.totpPending), req.body?.code) : null;
  if (step === null) { limiter.fail(k); return res.status(400).json({ error: 'That code is not right. Check the time on your phone and try again.' }); }
  u.totp = u.totpPending; u.totpPending = ''; u.totpOn = true; u.totpLast = step; limiter.clear(k);
  const codes = newRecoveryCodes(u.email); startSession(req, res, u.email); logEvent({ type: '2fa_on', email: u.email, ip: clientIp(req) }); res.json({ ok: true, recoveryCodes: codes }); });
app.post('/api/2fa/disable', ah(async (req, res) => { const u = me(req);
  if (REQ2FA.has(u.role)) return res.status(400).json({ error: `Two-step login is required for ${u.role}s here, so it cannot be turned off.` });
  const k = 'pw:' + u.email, secs = limiter.blocked(k); if (secs) return tooMany(res, secs);
  if (!(await sec.verifyPassword(String(req.body?.password || ''), u.hash, u.salt)).ok) { limiter.fail(k); return res.status(400).json({ error: 'Wrong password.' }); }
  u.totpOn = false; u.totp = ''; u.totpPending = ''; saveCfg(); store.run('DELETE FROM recovery_codes WHERE email=?', u.email); logEvent({ type: '2fa_off', email: u.email, ip: clientIp(req) });
  securityAlert('2fa_disabled', `Two-step login was turned off for ${u.email}`, `${u.email} turned off two-step login (from ${clientIp(req)}).`, [u.email]); res.json({ ok: true }); }));
app.post('/api/2fa/recovery', ah(async (req, res) => { const u = me(req); if (!u.totpOn) return res.status(400).json({ error: 'Turn on two-step login first.' });
  const k = 'pw:' + u.email, secs = limiter.blocked(k); if (secs) return tooMany(res, secs);
  if (!(await sec.verifyPassword(String(req.body?.password || ''), u.hash, u.salt)).ok) { limiter.fail(k); return res.status(400).json({ error: 'Wrong password.' }); }
  const codes = newRecoveryCodes(u.email); logEvent({ type: 'recovery_codes_renewed', email: u.email }); res.json({ ok: true, recoveryCodes: codes }); }));

// ---------- own account: password, security summary, active sessions ----------
app.get('/api/account/security', (req, res) => { const u = me(req);
  res.json({ totpOn: !!u.totpOn, requires2fa: REQ2FA.has(u.role), need2faSetup: needs2fa(u), recoveryRemaining: u.totpOn ? recoveryLeft(u.email) : 0, emailCodes: emailCodesOn(), trustedBrowsers: store.get('SELECT COUNT(*) c FROM trusted_browsers WHERE email=? AND exp>?', u.email, Date.now()).c, idleHours: IDLE_MS / HOUR, maxDays: ABS_MS / DAYMS }); });
app.get('/api/account/sessions', (req, res) => { const u = me(req), cur = sessKey(req);
  res.json(Object.entries(cfg.sessions).filter(([, s]) => s.email === u.email && s.exp > Date.now()).map(([k, s]) => ({ id: k.slice(0, 16), current: k === cur, browser: sec.describeUA(s.ua), ip: s.ip || '', created: s.created || null, lastUsed: s.last || s.created || null, expires: Math.min(s.exp, (s.last || s.created || Date.now()) + IDLE_MS) })).sort((a, b) => b.lastUsed - a.lastUsed)); });
app.delete('/api/account/sessions/:id', (req, res) => { const u = me(req), k = Object.keys(cfg.sessions).find(x => x.startsWith(String(req.params.id)) && req.params.id.length >= 16 && cfg.sessions[x].email === u.email);
  if (!k) return res.status(404).json({ error: 'That session no longer exists.' });
  const cur = k === sessKey(req); dropSession(k); saveCfg(); logEvent({ type: 'session_revoked', email: u.email, ip: clientIp(req) }); if (cur) clearCookie(req, res, 'sid'); res.json({ ok: true, current: cur }); });
app.post('/api/account/sign-out-everywhere', (req, res) => { const u = me(req), keepThis = !!req.body?.others, keep = keepThis ? sessKey(req) : null;
  revokeSessions(u.email, keep); revokeTrust(u.email); store.run('DELETE FROM login_codes WHERE email=?', u.email); saveCfg();
  logEvent({ type: 'sign_out_everywhere', email: u.email, ip: clientIp(req), others: keepThis }); if (!keepThis) { clearCookie(req, res, 'sid'); clearCookie(req, res, 'nwtb'); } res.json({ ok: true, signedOut: !keepThis }); });
app.post('/api/account/password', ah(async (req, res) => {
  const u = me(req), { current = '', next = '' } = req.body || {}, k = 'pw:' + u.email, secs = limiter.blocked(k); if (secs) return tooMany(res, secs);
  if (!(await sec.verifyPassword(String(current), u.hash, u.salt)).ok) { limiter.fail(k); return res.status(400).json({ error: 'Your current password is not right.' }); }
  if (!sec.passwordOk(next)) return res.status(400).json({ error: 'The new password needs at least 10 characters with a letter and a number.' });
  if (next === current) return res.status(400).json({ error: 'Choose a different password from the current one.' });
  u.hash = await sec.hashPassword(next); u.salt = ''; u.mustChange = false; store.run('DELETE FROM invites WHERE email=?', u.email); limiter.clear(k);
  revokeSessions(u.email, sessKey(req)); revokeTrust(u.email); store.run('DELETE FROM login_codes WHERE email=?', u.email);
  startSession(req, res, u.email); logEvent({ type: 'password_changed', email: u.email, ip: clientIp(req) });
  securityAlert('password_changed', `Password changed for ${u.email}`, `The password for ${u.email} was changed (from ${clientIp(req)}). Other sessions and remembered browsers were signed out.`, [u.email]); res.json({ ok: true });
}));
// ---------- team and access control ----------
app.get('/api/team', requireRole('admin'), (req, res) => res.json(cfg.users.map(u => ({ invite: (x => x ? (x.exp > Date.now() ? 'pending' : 'expired') : undefined)(store.get('SELECT exp FROM invites WHERE email=?', u.email)), name:u.name, email:u.email, role:u.role || 'viewer', totpOn:!!u.totpOn, createdAt:u.createdAt || null }))));
app.post('/api/team', requireRole('admin'), ah(async (req, res) => {
  const b=req.body||{}, name=String(b.name||'').trim(), email=String(b.email||'').trim().toLowerCase(), password=String(b.password||'');
  if (!name || !isEmail(email) || (password && !sec.passwordOk(password)) || !ROLES.includes(b.role)) return res.status(400).json({error:'Enter a name, valid email and valid role. A password, if given, needs 10+ characters with a letter and a number.'});
  if (!password && !emailReady(cfgs())) return res.status(400).json({error:'Set up email in Alert settings to send invitations, or enter an initial password.'});
  if (cfg.users.some(u=>u.email===email)) return res.status(409).json({error:'That email already has an account.'});
  cfg.users.push({name:name.slice(0,80),email,salt:'',hash:await sec.hashPassword(password || require('crypto').randomBytes(32).toString('hex')),role:b.role,createdAt:Date.now(),mustChange:true});
  store.run('DELETE FROM invites WHERE email=?', email); saveCfg(); logEvent({type:'team_member_added',email,role:b.role,by:who(req)});
  if (password) return res.json({ok:true});
  try { await sendInvite(req, cfg.users.find(u => u.email === email)); res.json({ ok: true, invited: true }); }
  catch (e) { console.error('invite email failed:', e.message); res.json({ ok: true, invited: false, warning: 'The account was created, but the invitation email could not be sent. Check Alert settings, then press Resend invite.' }); }
}));
app.post('/api/team/:email/invite', requireRole('admin'), ah(async (req, res) => {
  const u = cfg.users.find(x => x.email === decodeURIComponent(req.params.email).toLowerCase()); if (!u) return res.status(404).json({ error: 'User not found.' });
  if (!u.mustChange) return res.status(400).json({ error: 'This person has already set a password.' });
  if (!emailReady(cfgs())) return res.status(400).json({ error: 'Set up email in Alert settings first.' });
  try { await sendInvite(req, u); } catch (e) { console.error('invite email failed:', e.message); return res.status(502).json({ error: 'The email could not be sent. Check Alert settings.' }); }
  logEvent({ type: 'invite_sent', email: u.email, by: who(req) }); res.json({ ok: true });
}));
app.put('/api/team/:email', requireRole('admin'), (req,res)=>{
  const email=decodeURIComponent(req.params.email).toLowerCase(), u=cfg.users.find(x=>x.email===email), role=req.body?.role;
  if(!u) return res.status(404).json({error:'User not found.'});
  if(!ROLES.includes(role)) return res.status(400).json({error:'Invalid role.'});
  if(u.email===who(req) && role!=='admin') return res.status(400).json({error:'You cannot remove your own admin access.'});
  if(u.role==='admin' && role!=='admin' && cfg.users.filter(x=>x.role==='admin').length===1) return res.status(400).json({error:'At least one admin account must remain.'});
  u.role=role; saveCfg(); logEvent({type:'team_role_changed',email,role,by:who(req)}); res.json({ok:true});
});
app.delete('/api/team/:email', requireRole('admin'), (req,res)=>{
  const email=decodeURIComponent(req.params.email).toLowerCase(); if(email===who(req)) return res.status(400).json({error:'You cannot remove your own account.'});
  const u=cfg.users.find(x=>x.email===email); if(!u) return res.status(404).end();
  store.run('DELETE FROM invites WHERE email=?', email);
  if(u.role==='admin' && cfg.users.filter(x=>x.role==='admin').length===1) return res.status(400).json({error:'At least one admin account must remain.'});
  cfg.users=cfg.users.filter(x=>x!==u); revokeSessions(email); saveCfg(); logEvent({type:'team_member_removed',email,by:who(req)}); res.end();
});

// ---------- monitors, incidents, settings ----------
const INTERVALS = [30, 60, 300, 600, 900, 1800, 3600, 21600, 86400];
function cleanTarget(type, raw) {
  let t = String(raw || '').trim();
  if (type === 'http') { if (!/^https?:\/\//i.test(t)) t = 'https://' + t; try { return new URL(t).hostname ? t : null; } catch { return null; } }
  if (type === 'ssl') { const x = /^([a-zA-Z0-9][a-zA-Z0-9.\-]{0,252})(?::(\d{1,5}))?$/.exec(t.replace(/^https?:\/\//i, '').replace(/\/.*$/, '')); return x && (!x[2] || +x[2] < 65536) ? x[1].toLowerCase() + (x[2] ? ':' + x[2] : '') : null; }
  if (type === 'domain' || type === 'dns') { t = t.replace(/^https?:\/\//i, '').replace(/\/.*$/, '').toLowerCase().replace(/\.$/, ''); if (type === 'domain') t = t.replace(/^www\./, ''); return /^([a-z0-9-]+\.)+[a-z0-9-]{2,}$/.test(t) ? t : null; }
  return /^[a-zA-Z0-9][a-zA-Z0-9.\-:]{0,252}$/.test(t) ? t : null;
}
// the host a monitor will connect to (null for DNS and domain monitors: they only look names up)
const hostOf = (type, t) => { try { return type === 'http' ? new URL(t).hostname : type === 'ssl' ? splitHostPort(t)[0] : type === 'tcp' || type === 'ping' ? t : null; } catch { return null; } };
const okResolver = x => net.isIP(x) || /^(\d{1,3}(\.\d{1,3}){3}|\[[0-9a-fA-F:]+\]):\d{1,5}$/.test(x);
const parseWarn = v => { const d = list(v).map(Number); return d.length > 8 || d.some(n => !Number.isInteger(n) || n < 1 || n > 365) ? null : d; };
const openIncidentOf = id => incidents.find(i => i.mid === id && !i.end);
const view = (m, full) => { const s = ensure(m), inc = s.status === 'down' ? openIncidentOf(m.id) : null;
  return { ...m, incident: inc ? { id: inc.id, ackBy: inc.ackBy || null, ackAt: inc.ackAt || null } : null, status: s.status, since: s.since, fails: s.fails, lastCheck: s.lastCheck, lastMs: s.lastMs, lastErr: s.lastErr, info: s.info, lastChange: s.lastChange, ssl: s.ssl?.info, domain: s.domain?.info, dns: s.dns?.baseline && { records: s.dns.baseline, lastChange: s.dns.lastChange }, issue: s.issue, held: HOLD.has(m.id) ? { since: HOLD.get(m.id).since, maxMin: Math.round(HOLD_MS / 60000) } : undefined, rg: regionSummary(m), attack: AS.get(m.id)?.state === 'suspected' ? { since: AS.get(m.id).since, layer: AS.get(m.id).layer } : undefined, history: s.history.slice(full ? -300 : -40),
    u24: pct(s.hourly, 24, hk, 36e5), u7: pct(s.daily, 7, dk, 864e5), u30: pct(s.daily, 30, dk, 864e5), u365: pct(s.daily, 365, dk, 864e5) }; };
const find = req => cfg.monitors.find(x => x.id === req.params.id);
app.get('/api/monitors', (req, res) => res.json(cfg.monitors.map(m => view(m))));
app.get('/api/monitors/:id', (req, res) => { const m = find(req); if (!m) return res.status(404).end();
  res.json({ ...view(m, true), locations: regionDetail(m), homeCountry: cleanCountry(cfg.settings.homeCountry), incidents: incidentsFromLogs(365).filter(i => i.mid === m.id).slice(0, 50),
    changes: store.events(365, 30, { mid: m.id, types: ['dns_change', 'expiry_alert', 'expiry_renewed'] }) }); });
app.post('/api/team/:email/reset-password', requireRole('admin'), ah(async (req, res) => {
  const u = cfg.users.find(x => x.email === decodeURIComponent(req.params.email).toLowerCase()), pw = String(req.body?.password || '');
  if (!u) return res.status(404).json({ error: 'User not found.' });
  if (!sec.passwordOk(pw)) return res.status(400).json({ error: 'The password needs at least 10 characters with a letter and a number.' });
  u.hash = await sec.hashPassword(pw); u.salt = ''; u.mustChange = u.email !== who(req); store.run('DELETE FROM invites WHERE email=?', u.email);
  if (u.email !== who(req)) { revokeSessions(u.email); revokeTrust(u.email); }
  saveCfg(); logEvent({ type: 'password_reset', email: u.email, by: who(req) });
  securityAlert('password_changed', `Password reset for ${u.email}`, `An administrator (${who(req)}) reset the password for ${u.email}. Their sessions and remembered browsers were signed out.`, [u.email]); res.json({ ok: true });
}));
app.post('/api/team/:email/reset-2fa', requireRole('admin'), (req, res) => {
  const u = cfg.users.find(x => x.email === decodeURIComponent(req.params.email).toLowerCase()); if (!u) return res.status(404).json({ error: 'User not found.' });
  u.totpOn = false; u.totp = ''; u.totpPending = ''; saveCfg(); store.run('DELETE FROM recovery_codes WHERE email=?', u.email); logEvent({ type: '2fa_reset', email: u.email, by: who(req) });
  securityAlert('2fa_disabled', `Two-step login was reset for ${u.email}`, `An administrator (${who(req)}) turned off two-step login for ${u.email}.${REQ2FA.has(u.role) ? ' They must set it up again at their next sign-in.' : ''}`, [u.email]); res.json({ ok: true });
});

// ---------- incidents, history, reports: all answered from compact statistics, never by re-reading big logs ----------
function incidentsFromLogs(days = 365) {
  if (Date.now() - incCache.t > 5000) { incCache.v = store.incidents(365); incCache.t = Date.now(); } // asked on every dashboard refresh, so keep the answer for 5 seconds
  const cut = Date.now() - days * DAYMS; return incCache.v.filter(i => i.start >= cut || !i.end);
}
app.get('/api/incidents', (req, res) => res.json(incidentsFromLogs(Math.min(365, Number(req.query.days) || 365))));
app.get('/api/monitors/:id/series', (req, res) => { const m = find(req); if (!m) return res.status(404).end(); const days = Math.min(365, Math.max(1, Number(req.query.days) || 1)), s = ensure(m);
  res.json({ days, points: series(s, days), stats: rangeStats(s, days) }); });
app.get('/api/history', (req, res) => {
  const days = Math.min(365, Math.max(1, Number(req.query.days) || 7)), cut = Date.now() - days * DAYMS;
  const monitors = cfg.monitors.map(m => ({ id: m.id, name: m.name, target: m.target, type: m.type, ...rangeStats(ensure(m), days) }));
  const n = monitors.reduce((a, m) => a + m.n, 0), ok = monitors.reduce((a, m) => a + m.ok, 0), lat = monitors.filter(m => m.avgMs != null).reduce((a, m) => a + m.avgMs * m.ok, 0), latN = monitors.filter(m => m.avgMs != null).reduce((a, m) => a + m.ok, 0);
  const recent = []; for (const m of cfg.monitors) for (const x of ensure(m).history) if (x.t >= cut) recent.push({ ...x, id: m.id, name: m.name });
  recent.sort((a, b) => b.t - a.t);
  res.json({ days, overall: { n, ok, fail: n - ok, uptime: n ? +(ok / n * 100).toFixed(3) : null, avgMs: latN ? Math.round(lat / latN) : null }, monitors, recent: recent.slice(0, 150) });
});
function reportData(period) {
  const days = period === 'weekly' ? 7 : period === 'monthly' ? 30 : 365, end = Date.now(), start = end - days * DAYMS;
  const incs = incidentsFromLogs(365).filter(i => (i.end || end) >= start && i.start <= end);
  const rows = cfg.monitors.map(m => { const st = rangeStats(ensure(m), days), related = incs.filter(i => i.mid === m.id);
    const downtime = related.reduce((sum, i) => sum + Math.max(0, Math.min(i.end || end, end) - Math.max(i.start, start)), 0);
    return { id: m.id, name: m.name, target: m.target, type: m.type, checks: st.n, successful: st.ok, failed: st.fail, uptime: st.uptime, avgMs: st.avgMs, maxMs: st.maxMs, downtimeMs: downtime, incidents: related.length }; });
  const sum = k => rows.reduce((a, r) => a + r[k], 0);
  return { period, days, start, end, generatedAt: end, summary: { monitors: rows.length, checks: sum('checks'), successful: sum('successful'), failed: sum('failed'), downtimeMs: sum('downtimeMs'), incidents: incs.length }, monitors: rows,
    incidents: incs.map(i => ({ ...i, durationMs: Math.max(0, Math.min(i.end || end, end) - Math.max(i.start, start)), ongoing: !i.end })) };
}
const periodOf = req => ['weekly', 'monthly', 'yearly'].includes(req.query.period) ? req.query.period : 'weekly';
app.get('/api/reports', (req, res) => res.json(reportData(periodOf(req))));
app.get('/api/reports.csv', (req, res) => {
  const period = periodOf(req), r = reportData(period), iso = t => new Date(t).toISOString();
  const q = v => { let t = String(v ?? ''); if (typeof v === 'string' && /^[=+\-@\t\r]/.test(t)) t = "'" + t; return '"' + t.replace(/"/g, '""') + '"'; }; // stops spreadsheet formula injection
  const lines = [['NexusWatch report', period], ['Generated at', iso(r.generatedAt)], ['Period start', iso(r.start)], ['Period end', iso(r.end)], [],
    ['Monitor', 'Target', 'Checks', 'Successful', 'Failed', 'Observed uptime %', 'Average ms', 'Slowest ms', 'Actual downtime ms', 'Incidents'],
    ...r.monitors.map(m => [m.name, m.target, m.checks, m.successful, m.failed, m.uptime, m.avgMs, m.maxMs, m.downtimeMs, m.incidents]), [],
    ['Incident', 'Monitor', 'Start', 'End', 'Duration ms', 'Status', 'Reason'],
    ...r.incidents.map(i => [i.id, i.name, iso(i.start), i.end ? iso(i.end) : 'Ongoing', i.durationMs, i.ongoing ? 'Ongoing' : 'Resolved', i.reason])];
  res.setHeader('Content-Type', 'text/csv; charset=utf-8'); res.setHeader('Content-Disposition', `attachment; filename=nexuswatch-${period}-report.csv`);
  res.send('\ufeff' + lines.map(row => row.map(q).join(',')).join('\r\n'));
});
app.get('/api/events', requireRole('admin'), (req, res) => res.json(store.events(Math.min(400, Number(req.query.days) || 365), Math.min(1000, Number(req.query.limit) || 300))));

// ---------- data and backup (admin only) ----------
const archiveList = () => { try { return fs.readdirSync(ARCHIVE_DIR).filter(f => /^checks-\d{4}-\d\d\.csv\.gz$/.test(f)).sort().map(f => ({ name: f, size: fs.statSync(path.join(ARCHIVE_DIR, f)).size })); } catch { return []; } };
app.get('/api/data/info', requireRole('admin'), (req, res) => res.json({ ...store.info(), retentionDays: RETENTION_DAYS, backupKeep: BACKUP_KEEP, backups: listBackups(BACKUP_DIR), archive: archiveList(),
  checksPerDay: Math.round(cfg.monitors.filter(m => !m.paused).reduce((a, m) => a + 86400 / m.interval, 0)) }));
app.get('/api/data/count', requireRole('admin'), (req, res) => { const rg = exporter.rangeOf(req.query); if (!rg) return res.status(400).json({ error: 'Choose a valid date range.' });
  res.json(Object.fromEntries(['checks', 'events', 'incidents', 'monitors'].map(k => [k, exporter.count(store, k, rg.from, rg.to)]))); });
app.post('/api/data/backups', requireRole('admin'), async (req, res) => {
  try { const name = `nexuswatch-${new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)}.db.gz`; fs.mkdirSync(BACKUP_DIR, { recursive: true, mode: 0o700 });
    await store.backupGz(path.join(BACKUP_DIR, name)); pruneBackups(BACKUP_DIR, BACKUP_KEEP); logEvent({ type: 'backup_created', file: name, by: who(req) }); res.json({ ok: true, name }); }
  catch (e) { res.status(500).json({ error: 'The backup failed: ' + e.message }); } });
app.get('/api/data/backups/:name', requireRole('admin'), (req, res) => { const n = req.params.name, f = path.join(BACKUP_DIR, n);
  if (!/^nexuswatch-[\w.-]+\.db\.gz$/.test(n) || !fs.existsSync(f)) return res.status(404).end(); logEvent({ type: 'backup_downloaded', file: n, by: who(req) }); res.download(f); });
app.get('/api/data/backup.db.gz', requireRole('admin'), async (req, res) => { // a fresh backup of everything, made now
  const tmp = path.join(DATA, `download-${Date.now()}.db.gz`);
  try { await store.backupGz(tmp); logEvent({ type: 'backup_downloaded', file: 'fresh backup', by: who(req) });
    res.setHeader('Content-Type', 'application/gzip'); res.setHeader('Content-Disposition', `attachment; filename=nexuswatch-backup-${new Date().toISOString().slice(0, 10)}.db.gz`);
    fs.createReadStream(tmp).pipe(res).on('close', () => fs.rmSync(tmp, { force: true })); }
  catch (e) { fs.rmSync(tmp, { force: true }); res.status(500).json({ error: 'The backup failed: ' + e.message }); } });
app.get('/api/data/export', requireRole('admin'), async (req, res) => {
  const set = ['all', 'checks', 'events', 'incidents', 'monitors'].includes(req.query.set) ? req.query.set : 'all', rg = exporter.rangeOf(req.query);
  if (!rg) return res.status(400).json({ error: 'Choose a valid date range.' });
  const fmt = req.query.format === 'jsonl' ? 'jsonl' : 'csv', ext = fmt === 'csv' ? 'csv' : 'jsonl', base = `nexuswatch-${set}-${rg.label}-${new Date().toISOString().slice(0, 10)}`;
  logEvent({ type: 'data_export', set, range: rg.label, format: fmt, by: who(req) });
  try {
    if (set === 'all') {
      res.setHeader('Content-Type', 'application/zip'); res.setHeader('Content-Disposition', `attachment; filename=${base}.zip`);
      const ar = archiver('zip', { zlib: { level: 6 } }); ar.on('error', e => res.destroy(e)); ar.pipe(res);
      ar.append(exporter.readme(store.info(), rg, who(req)), { name: 'README.txt' });
      for (const k of ['checks', 'events', 'incidents', 'monitors']) ar.append(exporter.stream(store, k, fmt, rg.from, rg.to), { name: `${k}.${ext}` });
      if (rg.from === 0) for (const f of archiveList()) ar.file(path.join(ARCHIVE_DIR, f.name), { name: 'archive/' + f.name, store: true });
      await ar.finalize();
    } else {
      const gz = req.query.gz === '1'; res.setHeader('Content-Type', fmt === 'csv' ? 'text/csv; charset=utf-8' : 'application/x-ndjson');
      res.setHeader('Content-Disposition', `attachment; filename=${base}.${ext}${gz ? '.gz' : ''}`);
      await pipeline(exporter.stream(store, set, fmt, rg.from, rg.to), ...(gz ? [zlib.createGzip()] : []), res);
    }
  } catch (e) { if (!res.headersSent) res.status(500).json({ error: e.message }); else res.destroy(); }
});
// ---------- Locations: managing the agents ----------
const agentView = (a, admin) => { const now = Date.now(); return { id: a.id, name: a.name, region: a.region || '', country: a.country || '', kind: a.kind || 'agent', paused: !!a.paused, lastSeen: a.last_seen || null, version: a.version || '', ...(admin ? { ip: a.last_ip || '' } : {}),
  status: a.paused ? 'paused' : !a.last_seen ? 'never' : now - a.last_seen < 180000 ? 'online' : 'offline', monitors: cfg.monitors.filter(m => assigned(m, a)).length }; };
const newAgentToken = () => crypto.randomBytes(24).toString('base64url');
const cleanCountry = v => { const c = String(v ?? '').trim().toUpperCase(); return /^[A-Z]{2}$/.test(c) ? c : ''; };
const cleanLabel = (v, n) => String(v ?? '').replace(/[\u0000-\u001f\u007f<>]/g, ' ').trim().slice(0, n);
app.get('/api/agents', (req, res) => res.json({ agents: store.agents().map(a => agentView(a, roleOf(req) === 'admin')), confirm: AGENT_CONFIRM, home: cleanCountry(cfg.settings.homeCountry) }));
app.put('/api/locations/home', requireRole('admin'), (req, res) => { cfg.settings.homeCountry = cleanCountry(req.body?.country); saveCfg(); res.json({ home: cfg.settings.homeCountry }); });
app.post('/api/agents', requireRole('admin'), (req, res) => {
  const name = cleanLabel(req.body?.name, 40), region = cleanLabel(req.body?.region, 40), country = cleanCountry(req.body?.country);
  if (!name) return res.status(400).json({ error: 'Give the location a name, for example "Frankfurt".' });
  if (store.agents().length >= 30) return res.status(400).json({ error: 'That is the maximum of 30 locations.' });
  if (store.agents().some(a => a.name.toLowerCase() === name.toLowerCase())) return res.status(400).json({ error: 'A location with that name exists.' });
  const token = newAgentToken(), id = crypto.randomBytes(6).toString('hex'); store.addAgent({ id, name, region, country, tokenHash: hmac('agent', token) }); agentsChanged();
  logEvent({ type: 'agent_add', name, by: who(req) }); res.json({ agent: agentView({ id, name, region, country, paused: 0 }, true), token });
});
const findAgent = (req, res) => { const a = store.agents().find(x => x.id === req.params.id); if (!a) res.status(404).json({ error: 'Unknown location.' }); return a; };
app.put('/api/agents/:id', requireRole('admin'), (req, res) => {
  const a = findAgent(req, res); if (!a) return; const b = req.body || {}, f = {};
  if (b.name !== undefined) { f.name = cleanLabel(b.name, 40); if (!f.name) return res.status(400).json({ error: 'The name cannot be empty.' }); }
  if (b.region !== undefined) f.region = cleanLabel(b.region, 40); if (b.country !== undefined) f.country = cleanCountry(b.country); if (b.paused !== undefined) f.paused = !!b.paused;
  store.editAgent(a.id, f); agentsChanged(); logEvent({ type: 'agent_edit', name: f.name || a.name, by: who(req) }); res.json(agentView({ ...a, ...{ name: f.name ?? a.name, region: f.region ?? a.region, country: f.country ?? a.country, paused: f.paused ?? a.paused } }, true));
});
app.post('/api/agents/:id/token', requireRole('admin'), (req, res) => { // a new token; the old one stops working at once
  const a = findAgent(req, res); if (!a) return; if (a.kind === 'public') return res.status(400).json({ error: 'The public network has no token.' }); const token = newAgentToken(); store.editAgent(a.id, { tokenHash: hmac('agent', token) }); agentsChanged();
  logEvent({ type: 'agent_token', name: a.name, by: who(req) }); res.json({ token });
});
app.delete('/api/agents/:id', requireRole('admin'), (req, res) => {
  const a = findAgent(req, res); if (!a) return; store.removeAgent(a.id); agentsChanged(); for (const k of [...RS.keys()]) if (k.startsWith(a.id + '|')) RS.delete(k);
  logEvent({ type: 'agent_remove', name: a.name, by: who(req) }); res.json({ ok: true });
});
const regionDetail = m => { // for the monitor page: Home, plus what every location last said
  if (!['http', 'tcp'].includes(m.type)) return [];
  const av = new Map(store.agentAvail(Date.now() - DAYMS).filter(r => r.monitor_id === m.id).map(r => [r.agent_id, r]));
  return agentsNow().map(a => { const on = assigned(m, a), st = on ? effStatus(a, m) : {}, v = av.get(a.id);
    return { id: a.id, name: a.name, region: a.region || '', country: a.country || '', kind: a.kind || 'agent', assigned: on, paused: !!a.paused, status: on ? st.status : 'off', since: st.since || null, lastMs: st.lastMs ?? null, lastErr: st.lastErr || '', lastCheck: st.lastCheck || 0, n24: v?.n || 0, u24: v?.n ? +(v.ok / v.n * 100).toFixed(2) : null, ms24: v?.ms ?? null }; });
};
const regionSummary = m => { if (!['http', 'tcp'].includes(m.type)) return undefined; const ags = agentsNow().filter(a => assigned(m, a)); if (!ags.length) return undefined;
  const st = ags.map(a => effStatus(a, m).status); return { total: ags.length, down: st.filter(x => x === 'down').length, up: st.filter(x => x === 'up').length }; };
const cleanRegions = v => Array.isArray(v) ? [...new Set(v.map(String))].filter(id => agentsNow().some(a => a.id === id)) : undefined;

// ---------- alert delivery: what is stuck, retry, dismiss ----------
app.get('/api/alerts/outbox', (req, res) => { const since = Date.now() - 7 * 864e5, c = store.outboxCounts(since) || {};
  res.json({ retrying: c.retrying || 0, failed: c.failed || 0, items: store.outboxProblems(since).map(r => ({ id: r.id, created: r.created, channel: r.channel, subject: r.subject, attempts: r.attempts, state: r.state === 'pending' ? 'retrying' : r.state, error: r.last_error || '', nextTry: r.state === 'pending' ? r.next_try : null })) }); });
app.post('/api/alerts/outbox/retry', (req, res) => { const r = store.outboxRetryNow(Date.now(), OUTBOX_MAX_AGE); logEvent({ type: 'alert_retry', by: who(req), detail: `${r.changes} alert(s) queued for another try` }); setTimeout(outboxTick, 50); res.json({ queued: r.changes }); });
app.post('/api/alerts/outbox/dismiss', (req, res) => { const r = store.outboxDismiss(); logEvent({ type: 'alert_dismiss', by: who(req), detail: `${r.changes} undelivered alert(s) dismissed` }); res.json({ dismissed: r.changes }); });
app.get('/api/public-network', ah(async (req, res) => {
  const c = await loadCatalog();
  res.json({ enabled: store.agents().filter(a => a.kind === 'public').map(a => a.country), catalog: c.v.map(({ cc, name, cities, nodes }) => ({ cc, name, cities: [...new Set(cities)].slice(0, 5), nodes: nodes.length })), catalogError: c.err, status: PUBSTAT, max: PUB_MAX, minInterval: PUB_MIN_S });
}));
app.put('/api/public-network', requireRole('admin'), ah(async (req, res) => {
  const want = [...new Set((Array.isArray(req.body?.countries) ? req.body.countries : []).map(cleanCountry).filter(Boolean))];
  if (want.length > PUB_MAX) return res.status(400).json({ error: `Choose at most ${PUB_MAX} countries.` });
  const cat = await loadCatalog(), have = store.agents().filter(a => a.kind === 'public'), haveCc = new Set(have.map(a => a.country)), adding = want.filter(c => !haveCc.has(c));
  if (adding.length && req.body?.consent !== true) return res.status(400).json({ error: 'Please confirm that the addresses of your monitored sites may be sent to check-host.net.' });
  for (const c of adding) if (!cat.v.some(x => x.cc === c)) return res.status(400).json({ error: `The public network has no probe in ${c} right now.` + (cat.err ? ' ' + cat.err : '') });
  for (const a of have) if (!want.includes(a.country)) { store.removeAgent(a.id); for (const k of [...RS.keys()]) if (k.startsWith(a.id + '|')) RS.delete(k); }
  for (const c of adding) store.addAgent({ id: 'pub-' + c.toLowerCase(), name: cat.v.find(x => x.cc === c).name, region: 'Public network', country: c, kind: 'public', tokenHash: crypto.randomBytes(32).toString('hex') });
  agentsChanged(); logEvent({ type: 'public_network', by: who(req), detail: want.length ? 'Public probe countries: ' + want.join(', ') : 'Public probe network switched off' }); res.json({ enabled: want });
}));
// ---------- Attack watch routes ----------
app.get('/api/attack/status', (req, res) => res.json({ ...ATTACK, sites: cfg.monitors.filter(m => ['http', 'tcp'].includes(m.type)).map(m => ({ id: m.id, name: m.name, gaps: m.type === 'http' ? S[m.id]?.gaps : undefined, muteUntil: muted(m.id) ? S[m.id].muteUntil : 0 })) }));
app.get('/api/attack/history', (req, res) => res.json(store.events(30, 50, { types: ['attack_suspected', 'attack_cleared'] })));
app.post('/api/monitors/:id/mute', (req, res) => { const m = find(req); if (!m) return res.status(404).end(); const h = Number(req.body?.hours);
  if (![0, 1, 24].includes(h)) return res.status(400).json({ error: 'Choose 1 or 24 hours.' });
  ensure(m).muteUntil = h ? Date.now() + h * 36e5 : 0; saveStats(); logEvent({ type: 'attack_mute', mid: m.id, name: m.name, by: who(req), detail: h ? `Attack alerts muted for ${h} h` : 'Attack alerts unmuted' }); res.json({ muteUntil: S[m.id].muteUntil }); });
app.get('/api/attack/advice', (req, res) => res.json(AW.adviceAll()));
let analyzing = false; const WHO = new Map();
app.post('/api/attack/analyze-log', requireRole('admin'), express.text({ type: () => true, limit: '26mb' }), ah(async (req, res) => { // the log is read in memory and never stored
  if (typeof req.body !== 'string' || req.body.length < 50) return res.status(400).json({ error: 'Send the access log as plain text.' });
  if (analyzing) return res.status(429).json({ error: 'Another analysis is still running. Try again in a moment.' });
  analyzing = true;
  try {
    const own = [clientIp(req), ...list(req.query.own)].filter(net.isIP), r = await AW.analyzeLog(req.body, { ownIps: own });
    logEvent({ type: 'attack_log_analyzed', by: who(req), detail: r.ok ? `${r.kind}: ${r.parsed.toLocaleString()} requests from ${r.traffic.distinctIps.toLocaleString()} addresses read` : 'log could not be read' }); // counts only, no addresses are kept
    res.json(r);
  } finally { analyzing = false; }
}));
app.post('/api/attack/whois', requireRole('admin'), ah(async (req, res) => {
  const ips = [...new Set((Array.isArray(req.body?.ips) ? req.body.ips : []).map(String))].filter(i => net.isIP(i) && !AW.isPrivate(i)).slice(0, 10);
  if (!ips.length) return res.status(400).json({ error: 'Give one to ten public IP addresses.' });
  const out = await Promise.all(ips.map(async ip => {
    const c = WHO.get(ip); if (c && Date.now() - c.t < 6 * HOUR) return c.v;
    const v = { ip, rdns: null, owner: null };
    try { v.rdns = (await Promise.race([dns.promises.reverse(ip), sleep(4000).then(() => { throw 0; })]))[0] || null; } catch {}
    try { const r = await guard.gfetch('https://rdap.org/ip/' + ip, { timeout: 9000, maxBytes: 2e6, headers: { Accept: 'application/rdap+json, application/json', 'User-Agent': UA } });
      if (r.status === 200) v.owner = AW.parseRdapIp(await r.json()); else v.error = 'The registry answered ' + r.status + '.'; } catch (e) { v.error = 'Lookup failed (' + errCode(e) + ').'; }
    if (WHO.size > 500) WHO.clear(); WHO.set(ip, { t: Date.now(), v }); return v;
  }));
  res.json(out);
}));
app.post('/api/incidents/ack', (req, res) => { // silences the alarm on every screen. Only the incidents named: one that opened a moment ago keeps ringing
  const ids = Array.isArray(req.body?.ids) ? req.body.ids.map(String).slice(0, 500) : [], by = who(req), t = Date.now(); let n = 0;
  for (const i of incidents) if (!i.end && !i.ackAt && ids.includes(i.id)) { i.ackBy = by; i.ackAt = t; store.ackIncident(i.id, by, t); logEvent({ type: 'incident_ack', id: i.id, mid: i.mid, name: i.name, by }); n++; }
  incCache.t = 0; res.json({ acked: n });
});
app.get('/api/live-alerts', (req, res) => { // polled by the dashboard for voice alerts: what just happened, and what is still down
  const since = Number(req.query.since) || 0, now = Date.now();
  const say = e => e.type === 'incident_open' ? `${e.name} is down${e.reason ? '. Reason: ' + e.reason : ''}` : e.type === 'incident_close' ? `${e.name} is back up` : e.type === 'dns_change' ? `DNS ${e.record} records changed for ${e.name}` : `${e.name}: ${e.detail}`;
  res.json({ now, open: incidents.filter(i => !i.end).map(i => ({ id: i.id, acked: !!i.ackAt, name: i.name, since: i.start, reason: i.reason })),
    events: since ? recentAlerts.filter(e => e.t > since).map(e => ({ t: e.t, id: e.id || String(e.t), kind: LIVE[e.type], name: e.name, text: say(e) })) : [] });
});
async function readFields(b, type) { // what a monitor's settings must look like; used when creating and when editing
  const target = cleanTarget(type, b.target); if (!target) return { error: 'That address is not valid.' };
  if (type === 'tcp' && !(Number(b.port) > 0 && Number(b.port) < 65536)) return { error: 'TCP needs a port (1-65535).' };
  if (!list(b.email).every(isEmail)) return { error: 'One of the alert emails is not a valid address.' };
  const host = hostOf(type, target);
  if (host) { try { await guard.assertAllowed(host); } catch { return { error: 'That address is not allowed: it is a cloud metadata address.' }; } }
  const extra = {};
  if (type === 'http') { if (b.keyword) extra.keyword = String(b.keyword).slice(0, 120); const ex = list(b.expect).map(Number); if (ex.length && ex.every(n => n >= 100 && n < 600)) extra.expect = ex.join(', '); }
  if ([1, 2, 3, 4, 5].includes(Number(b.confirm))) extra.confirm = Number(b.confirm);
  if (type === 'http' || type === 'tcp') { const wd = parseWarn(b.warn); if (!wd) return { error: 'Warning days must be whole numbers from 1 to 365 (up to 8).' }; extra.warn = wd.join(', '); }
  return { target, port: type === 'tcp' ? Number(b.port) : null, email: list(b.email).join(', '), extra };
}
app.post('/api/monitors', ah(async (req, res) => {
  const b = req.body || {}, interval = INTERVALS.includes(Number(b.interval)) ? Number(b.interval) : 300;
  if (!checkers[b.type] || b.type === 'ssl' || b.type === 'domain' || b.type === 'dns' || !String(b.name || '').trim()) return res.status(400).json({ error: 'Enter a name and choose a type.' });
  const f = await readFields(b, b.type); if (f.error) return res.status(400).json({ error: f.error });
  const extra = f.extra; if (['http', 'tcp'].includes(b.type) && Array.isArray(b.regions)) extra.regions = cleanRegions(b.regions);
  const m = { id: Date.now().toString(36) + crypto.randomBytes(2).toString('hex'), name: String(b.name).trim().slice(0, 80), type: b.type, target: f.target,
    port: f.port, interval, email: f.email, paused: false, ...extra };
  cfg.monitors.push(m); ensure(m); saveCfg(); saveStats(); logEvent({ type: 'monitor_add', name: m.name, by: who(req) }); run(m); res.json(view(m));
}));
app.put('/api/monitors/:id', ah(async (req, res) => {
  const m = find(req); if (!m) return res.status(404).end(); const b = req.body || {};
  if (b.target !== undefined) { // the whole form from the Edit dialog: every setting except the type can be changed
    if (!String(b.name || '').trim()) return res.status(400).json({ error: 'Enter a name.' });
    const f = await readFields(b, m.type); if (f.error) return res.status(400).json({ error: f.error });
    const moved = f.target !== m.target || f.port !== m.port || (f.extra.record ?? '') !== (m.record ?? '') || (f.extra.resolver ?? '') !== (m.resolver ?? '');
    for (const k of ['keyword', 'expect', 'confirm', 'record', 'resolver', 'warn', 'strict']) delete m[k];
    Object.assign(m, { name: String(b.name).trim().slice(0, 80), target: f.target, port: f.port, email: f.email, ...f.extra });
    if (INTERVALS.includes(Number(b.interval))) m.interval = Number(b.interval);
    if (moved) { const st = ensure(m); st.fails = 0; st.baseline = undefined; st.info = undefined; st.ssl = st.domain = st.dns = st.issue = undefined; st.issueN = 0; HOLD.delete(m.id); PUBT.clear(); } // a new address starts with a clean slate
    saveCfg(); logEvent({ type: 'monitor_edit', name: m.name, by: who(req), detail: moved ? 'address or target changed' : undefined }); if (!m.paused) run(m); return res.json(view(m));
  }
  if (INTERVALS.includes(Number(b.interval))) m.interval = Number(b.interval);
  if (b.name) m.name = String(b.name).trim().slice(0, 80);
  if ([1, 2, 3, 4, 5].includes(Number(b.confirm))) m.confirm = Number(b.confirm);
  if (m.type === 'http' && b.keyword !== undefined) m.keyword = String(b.keyword).slice(0, 120);
  if (['http', 'tcp'].includes(m.type) && b.regions !== undefined) { if (b.regions === null) delete m.regions; else if (Array.isArray(b.regions)) m.regions = cleanRegions(b.regions); else return res.status(400).json({ error: 'Choose locations from the list.' }); }
  if (b.warn !== undefined && (m.type === 'http' || m.type === 'tcp')) { const wd = parseWarn(b.warn); if (!wd) return res.status(400).json({ error: 'Warning days must be whole numbers from 1 to 365.' }); m.warn = wd.join(', '); }
  if (b.email !== undefined) { if (!list(b.email).every(isEmail)) return res.status(400).json({ error: 'Invalid email.' }); m.email = list(b.email).join(', '); }
  saveCfg(); logEvent({ type: 'monitor_edit', name: m.name, by: who(req) }); res.json(view(m));
}));
const lastManual = new Map();
app.post('/api/monitors/:id/check', ah(async (req, res) => { const m = find(req); if (!m) return res.status(404).end();
  if (m.paused) return res.status(400).json({ error: 'Resume the monitor first.' });
  if (running.has(m.id) || Date.now() - (lastManual.get(m.id) || 0) < 10000) return res.status(429).json({ error: 'A check ran a moment ago. Try again in a few seconds.' });
  lastManual.set(m.id, Date.now()); const s = ensure(m); if (s.ssl) s.ssl.at = 0; if (s.domain?.failed) s.domain.at = 0; if (s.dns) s.dns.at = 0;
  await run(m); res.json(view(m)); }));
app.post('/api/monitors/:id/pause', (req, res) => { const m = find(req); if (!m) return res.status(404).end();
  m.paused = !m.paused; saveCfg(); logEvent({ type: m.paused ? 'monitor_pause' : 'monitor_resume', name: m.name, by: who(req) }); res.json(view(m)); });
app.delete('/api/monitors/:id', (req, res) => { const m = find(req); if (!m) return res.status(404).end();
  cfg.monitors = cfg.monitors.filter(x => x !== m); delete S[m.id]; saveCfg(); saveStats(); logEvent({ type: 'monitor_delete', name: m.name, by: who(req) }); res.end(); });
app.get('/api/settings', requireRole('admin'), (req, res) => res.json(Object.fromEntries(KEYS.map(k => [k, SECRET.includes(k) ? (cfg.settings[k] ? '********' : '') : (cfg.settings[k] ?? '')]))));
app.put('/api/settings', requireRole('admin'), ah(async (req, res) => {
  const b = req.body || {}, next = { ...cfg.settings };
  for (const k of KEYS) {
    if (b[k] === undefined) continue; let v = String(b[k]).trim();
    if (k === 'mailMode' && !['graph', 'smtp', 'gmail'].includes(v)) return res.status(400).json({ error: 'Unknown email method.' });
    if (SECRET.includes(k)) { if (v === '********') continue; if (k === 'hookUrl' && v && !/^https:\/\//i.test(v)) return res.status(400).json({ error: 'The webhook URL must start with https://' });
      if (k === 'hookUrl' && v) { let host = ''; try { host = new URL(v).hostname; } catch { return res.status(400).json({ error: 'The webhook URL is not valid.' }); } try { await guard.assertAllowed(host); } catch { return res.status(400).json({ error: 'That address is not allowed: it is a cloud metadata address.' }); } }
      v = enc(v); }
    next[k] = v;
  }
  if (!list(next.to).every(isEmail)) return res.status(400).json({ error: 'One of the default alert emails is not a valid address.' });
  if (!list(next.secTo).every(isEmail)) return res.status(400).json({ error: 'One of the security alert emails is not a valid address.' });
  cfg.settings = next; msTok.exp = 0; saveCfg(); logEvent({ type: 'settings_saved', by: who(req) });
  const s = cfgs(); let email = 'off', emailError = '';
  if (emailReady(s)) { // does the mail server accept these details? (no message is sent; "Send test" proves delivery)
    try { await Promise.race([checkEmail(s), new Promise((_, no) => setTimeout(() => no(new Error('The mail server did not answer in time.')), 20000).unref())]); stampEmail(); email = 'verified'; }
    catch (e) { delete cfg.settings.mailVerified; saveCfg(); email = 'failed'; emailError = String(e.message || e).slice(0, 200); logEvent({ type: 'email_check_failed', by: who(req), err: emailError }); }
  } else if (cfg.settings.mailVerified) { delete cfg.settings.mailVerified; saveCfg(); }
  res.json({ ok: true, email, emailError });
}));
app.post('/api/test-alert', requireRole('admin'), async (req, res) => {
  const ch = req.body?.channel, s = cfgs(), msg = `[${NAME}] Test alert - if you can read this, ${ch} alerts are working.`;
  try {
    if (ch === 'email') { const to = list(s.to); if (!to.length) throw new Error('Add at least one default alert email first.'); await sendEmail(to, `[${NAME}] Test alert`, msg); stampEmail(); }
    else if (channels[ch]) { if (!enabled(s, ch)) throw new Error('Fill in every field for this channel first.'); await channels[ch](s, msg, { test: true, spoken: 'This is a test call from NexusWatch. If you can hear this, voice call alerts are working.' }); }
    else throw new Error('Unknown channel.');
    logEvent({ type: 'test_alert', channel: ch, ok: true, by: who(req) }); res.json({ ok: true });
  } catch (e) { logEvent({ type: 'test_alert', channel: ch, ok: false, err: e.message, by: who(req) }); res.status(400).json({ error: e.message }); }
});

// ---------- start, and shut down cleanly ----------
app.use('/api', (req, res) => res.status(404).json({ error: 'Not found.' }));   // our own 404s, so Express's default page cannot replace the security headers
app.use((req, res) => res.status(404).type('text/plain').send('Not found'));
app.use((err, req, res, next) => { // no stack traces or internal messages leave the server
  if (res.headersSent) return next(err);
  const bad = err.type === 'entity.parse.failed' || err.type === 'entity.too.large' || err.status === 400;
  if (!bad) console.error(err);
  res.status(bad ? 400 : 500).json({ error: bad ? 'Bad request.' : 'Something went wrong.' });
});
const tls = process.env.TLS_CERT && process.env.TLS_KEY;
function startupWarnings() { // loud, because these are the settings that decide whether the login protections work
  const loud = lines => console.error('\n' + '!'.repeat(76) + '\n' + lines.map(l => '!!  ' + l).join('\n') + '\n' + '!'.repeat(76) + '\n');
  const local = ['127.0.0.1', '::1', 'localhost'].includes(HOST);
  if (PROD && !TRUST && !tls) loud(['WARNING: NexusWatch is in production mode (NODE_ENV=production) but it is not behind a trusted proxy', 'and it is not serving HTTPS itself (TLS_CERT / TLS_KEY).', '',
    'Session cookies are marked Secure, so browsers will not keep them over plain http: sign-in will not work,', 'and passwords would cross the network unprotected.', '',
    'Put NexusWatch behind a reverse proxy that handles HTTPS (Caddy, nginx) and set TRUST_PROXY=loopback,', 'or set TLS_CERT and TLS_KEY. If a proxy is already in front, set TRUST_PROXY, otherwise every visitor', 'looks like the proxy and one attacker can lock everybody out.']);
  if (TRUST && !local) loud([`WARNING: TRUST_PROXY=${TRUST} but NexusWatch listens on ${HOST}, so it can be reached without the proxy.`, 'Anyone who connects directly can forge X-Forwarded-For, pretend to be any address and dodge the rate limits.', '',
    'Bind to 127.0.0.1 (HOST=127.0.0.1) and let only the proxy reach it, or block direct access with the firewall.']);
  if (TRUST && (/^\d+$/.test(TRUST) || TRUST === 'true')) console.error(`[security] TRUST_PROXY=${TRUST} trusts whatever connects. If the proxy runs on this machine, TRUST_PROXY=loopback is safer: forwarded addresses are then believed only from the proxy itself.`);
  if (!PROD && !local) loud([`WARNING: NexusWatch is listening on ${HOST} without NODE_ENV=production.`, 'Cookies are not marked Secure and the HSTS header is off. Set NODE_ENV=production for any real deployment.']);
  if (!REQ2FA.has('admin')) console.error('[security] Two-step login is NOT required for administrators (REQUIRE_2FA). Leave it at the default for a public server.');
  if (!emailReady(cfgs())) console.error('[security] Email is not set up: new-browser sign-in codes and security alert emails are off until Alert settings has working email.');
  else if (!emailVerified(cfgs())) { // an install from before this check: try the saved settings once, so sign-in codes carry on if they work
    const s = cfgs(); checkEmail(s).then(() => { stampEmail(); console.log('[security] Email settings checked: new-browser sign-in codes are on.'); })
      .catch(e => console.error('[security] Email is filled in but does not work (' + String(e.message || e).slice(0, 120) + '), so new-browser sign-in codes are off. Open Alert settings, Email, fix it and press Send test.')); }
}
try { fs.writeFileSync(lockFile, String(process.pid), { mode: 0o600 }); } catch {}
process.on('exit', () => { try { if (fs.readFileSync(lockFile, 'utf8') === String(process.pid)) fs.unlinkSync(lockFile); } catch {} });
(tls ? https.createServer({ cert: fs.readFileSync(process.env.TLS_CERT), key: fs.readFileSync(process.env.TLS_KEY) }, app) : http.createServer(app))
  .listen(PORT, HOST, () => { console.log(`${NAME} running on ${tls ? 'https' : 'http'}://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}  (data in ${DATA})`); startupWarnings(); });
if (process.env.RESET_2FA || process.env.RESET_PASSWORD) (async () => { // emergency recovery for a locked-out admin: run once, then remove the variable
  const t = cfg.users.find(u => u.email === String(process.env.RESET_2FA || '').toLowerCase());
  if (t) { t.totpOn = false; t.totp = ''; store.run('DELETE FROM recovery_codes WHERE email=?', t.email); logEvent({ type: '2fa_reset', email: t.email, by: 'server console' }); console.log('Two-step login turned off for', t.email, REQ2FA.has(t.role) ? '(it must be set up again at the next sign-in)' : ''); securityAlert('2fa_disabled', `Two-step login was reset for ${t.email}`, `Two-step login for ${t.email} was turned off from the server console.`, [t.email]); }
  const i = String(process.env.RESET_PASSWORD || '').indexOf(':'), pe = String(process.env.RESET_PASSWORD || '').slice(0, i).toLowerCase(), pw = String(process.env.RESET_PASSWORD || '').slice(i + 1), pu = cfg.users.find(u => u.email === pe);
  if (pu && sec.passwordOk(pw)) { pu.hash = await sec.hashPassword(pw); pu.salt = ''; pu.mustChange = true; cfg.sessions = {}; store.run('DELETE FROM trusted_browsers WHERE email=?', pu.email); logEvent({ type: 'password_reset', email: pu.email, by: 'server console' }); console.log('Password reset for', pu.email); securityAlert('password_changed', `Password reset for ${pu.email}`, `The password for ${pu.email} was reset from the server console.`, [pu.email]); }
  saveCfg();
})().catch(e => console.error('reset failed:', e.message));
const bye = () => { try { saveStats(); saveCfg(); store.close(); } catch {} process.exit(0); };  // the lock file is removed by the exit handler above
process.on('SIGINT', bye); process.on('SIGTERM', bye);
process.on('uncaughtException', e => { logEvent({ type: 'crash', err: e.message }); console.error(e); try { saveStats(); } catch {} process.exit(1); });
process.on('unhandledRejection', e => { logEvent({ type: 'error', err: String(e?.message || e) }); console.error(e); });
