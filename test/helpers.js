'use strict';
// Shared helpers for the NexusWatch tests. Nothing here changes the app: every test starts the real
// server.js as a separate process on a free port, with its own empty data folder, and talks to it over HTTP.
const { spawn, execFileSync } = require('node:child_process');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), net = require('node:net'), tls = require('node:tls'), crypto = require('node:crypto'), https = require('node:https'), zlib = require('node:zlib');

const ROOT = path.join(__dirname, '..');
const PASSWORD = 'Correct-Horse-42';   // meets the app's rule: 10+ characters, a letter and a number
const sleep = ms => new Promise(r => setTimeout(r, ms));

const tmpDir = prefix => fs.mkdtempSync(path.join(os.tmpdir(), prefix || 'nw-test-'));
const rmDir = d => { try { fs.rmSync(d, { recursive: true, force: true }); } catch {} };
const freePort = () => new Promise((res, rej) => { const s = net.createServer(); s.on('error', rej); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)); }); });

async function waitFor(fn, { timeout = 15000, interval = 150, label = 'condition' } = {}) {
  const end = Date.now() + timeout; let last;
  for (;;) {
    try { last = await fn(); if (last) return last; } catch (e) { last = e; }
    if (Date.now() > end) throw new Error(`Timed out after ${timeout} ms waiting for ${label}` + (last instanceof Error ? ': ' + last.message : ''));
    await sleep(interval);
  }
}

// ---------- a running NexusWatch server ----------
function cleanEnv(extra) {
  // Most tests do not need the extra sign-in steps, so they are off unless a test asks for them (REQUIRE_2FA, EMAIL_LOGIN_CODE).
  const env = { ...process.env, HOST: '127.0.0.1', NEXUSWATCH_KEY: 'test-key-not-a-real-secret', REQUIRE_2FA: 'none', EMAIL_LOGIN_CODE: 'off', ...extra };
  delete env.NODE_TEST_CONTEXT; // otherwise a child node process thinks it is part of this test run
  for (const k of ['RESET_2FA', 'RESET_PASSWORD', 'ALLOW_SIGNUP', 'TRUST_PROXY', 'TLS_CERT', 'TLS_KEY', 'CHECK_RETENTION_DAYS', 'BACKUP_KEEP', 'NODE_ENV', 'NODE_OPTIONS', 'FAKE_DNS', 'HASH_PARALLEL']) if (!(extra && k in extra)) delete env[k];
  return env;
}
async function startServer({ dir, env } = {}) {
  const dataDir = dir || tmpDir(), port = await freePort(), out = [];
  const child = spawn(process.execPath, [path.join(ROOT, 'server.js')], { cwd: ROOT, env: cleanEnv({ PORT: String(port), DATA_DIR: dataDir, ...env }), stdio: ['ignore', 'pipe', 'pipe'] });
  child.stdout.on('data', d => out.push(String(d))); child.stderr.on('data', d => out.push(String(d)));
  let exited = null; const done = new Promise(r => child.on('exit', (code, sig) => { exited = { code, sig }; r(exited); }));
  const srv = {
    dir: dataDir, port, url: `http://127.0.0.1:${port}`, output: () => out.join(''), child,
    async stop() { if (exited) return exited; child.kill('SIGTERM'); const t = setTimeout(() => child.kill('SIGKILL'), 8000); const r = await done; clearTimeout(t); return r; },
    client: () => new Client(srv.url),
  };
  try { await waitFor(() => { if (exited) throw new Error('server exited early (code ' + exited.code + '):\n' + srv.output()); return /running on/.test(srv.output()); }, { timeout: 20000, interval: 50, label: 'the server to start' }); }
  catch (e) { child.kill('SIGKILL'); throw e; }
  return srv;
}

// ---------- an HTTP client that keeps its sign-in cookie, like a browser ----------
class Client {
  constructor(base) { this.base = base; this.cookie = ''; this.jar = {}; this.headers = { 'X-Requested-With': 'NexusWatch' }; }
  async raw(method, p, body, headers = {}) {
    const h = { ...this.headers, ...headers }; for (const k of Object.keys(h)) if (h[k] === null) delete h[k];   // pass { 'X-Requested-With': null } to leave a header out
    const jar = { ...this.jar }; if (this.cookie) jar.sid = this.cookie.replace(/^sid=/, ''); const ck = Object.entries(jar).filter(([, v]) => v).map(([k, v]) => k + '=' + v).join('; '); if (ck) h.cookie = ck;
    let b; if (body !== undefined) { h['content-type'] = 'application/json'; b = JSON.stringify(body); }
    const r = await fetch(this.base + p, { method, headers: h, body: b, redirect: 'manual' });
    this.setCookies = r.headers.getSetCookie?.() || [];
    for (const c of this.setCookies) { const [k, ...v] = c.split(';')[0].split('='), val = v.join('='); if (k.trim() === 'sid') this.cookie = val ? 'sid=' + val : ''; else this.jar[k.trim()] = val; }
    return r;
  }
  async call(method, p, body, headers) {
    const r = await this.raw(method, p, body, headers), buf = Buffer.from(await r.arrayBuffer()), text = buf.toString('utf8'); let data = null; try { data = JSON.parse(text); } catch {}
    return { status: r.status, ok: r.ok, data, text, buf, headers: r.headers };
  }
  get(p, h) { return this.call('GET', p, undefined, h); }
  post(p, body, h) { return this.call('POST', p, body === undefined ? {} : body, h); }
  put(p, body, h) { return this.call('PUT', p, body, h); }
  del(p, h) { return this.call('DELETE', p, undefined, h); }
  login(email, password = PASSWORD, code) { return this.post('/api/auth/login', { email, password, ...(code ? { code } : {}) }); }
  signup(name, email, password = PASSWORD) { return this.post('/api/auth/signup', { name, email, password }); }
  // a new browser: same sign-in cookies, nothing else
  clone() { const c = new Client(this.base); c.cookie = this.cookie; c.jar = { ...this.jar }; c.headers = { ...this.headers }; return c; }
}

// ---------- the one-time-password (authenticator app) algorithm, written separately from the server's ----------
const A32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function totpCode(secret, offsetSteps = 0) {
  let bits = ''; for (const ch of secret) bits += A32.indexOf(ch).toString(2).padStart(5, '0'); const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
  const step = Math.floor(Date.now() / 30000) + offsetSteps, msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac('sha1', key).update(msg).digest(), o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0');
}
// sets up the authenticator app for a signed-in client; returns { secret, recoveryCodes }
async function enroll2fa(client) {
  const s = await client.post('/api/2fa/setup'); if (s.status !== 200) throw new Error('2fa setup failed: ' + s.text);
  const e = await client.post('/api/2fa/enable', { code: totpCode(s.data.secret) }); if (e.status !== 200) throw new Error('2fa enable failed: ' + e.text);
  return { secret: s.data.secret, recoveryCodes: e.data.recoveryCodes };
}
// waits for the next 30-second code (a code may only be used once)
async function nextTotp(secret, usedCode) { for (let i = 0; i < 70; i++) { const c = totpCode(secret); if (c !== usedCode) return c; await sleep(500); } throw new Error('no new code'); }

// `npm run create-admin -- email`, as an administrator would run it before the first start. Returns { code, output, password }.
function runCli(args, dataDir, env) {
  return new Promise(res => {
    const out = []; const c = spawn(process.execPath, [path.join(ROOT, 'server.js'), ...args], { cwd: ROOT, env: cleanEnv({ DATA_DIR: dataDir, ...env }), stdio: ['ignore', 'pipe', 'pipe'] });
    c.stdout.on('data', d => out.push(String(d))); c.stderr.on('data', d => out.push(String(d))); c.on('exit', code => { const output = out.join(''); res({ code, output, password: (/One-time password:\s+(\S+)/.exec(output) || [])[1] }); });
  });
}
const createAdmin = (dataDir, email = 'admin@example.test', env) => runCli(['--create-admin', email], dataDir, env);
// A running server with one administrator who has already chosen the usual test password.
async function startWithAdmin(opts = {}) {
  const dir = opts.dir || tmpDir(), made = await createAdmin(dir); if (made.code !== 0) throw new Error('create-admin failed: ' + made.output);
  const srv = await startServer({ ...opts, dir }), admin = srv.client();
  const l = await admin.login('admin@example.test', made.password); if (l.status !== 200) throw new Error('first sign-in failed: ' + l.text);
  const c = await admin.post('/api/account/password', { current: made.password, next: PASSWORD }); if (c.status !== 200) throw new Error('password change failed: ' + c.text);
  return { srv, admin, oneTimePassword: made.password };
}
// Admin adds a person; the new person signs in and chooses their own password (the app forces that first).
async function addUser(srv, admin, role, email = role + '@example.test') {
  const temp = 'Temp-Pass-12345';
  const r = await admin.post('/api/team', { name: role[0].toUpperCase() + role.slice(1) + ' User', email, password: temp, role }); if (r.status !== 200) throw new Error('add user failed: ' + r.text);
  const c = srv.client(); if ((await c.login(email, temp)).status !== 200) throw new Error('first login failed');
  const ch = await c.post('/api/account/password', { current: temp, next: PASSWORD }); if (ch.status !== 200) throw new Error('password change failed: ' + ch.text);
  return c;
}

// ---------- small fake network services ----------
const listen = (server, host = '127.0.0.1', port = 0) => new Promise((res, rej) => { server.once('error', rej); server.listen(port, host, () => res(server.address().port)); });
const closeServer = s => new Promise(r => { try { s.close(() => r()); s.closeAllConnections?.(); } catch { r(); } });
async function tcpListener(port = 0) { // accepts a connection and hangs up; reads the other side's hang-up so the connection can finish closing
  const conns = new Set(), s = net.createServer(c => { conns.add(c); c.on('close', () => conns.delete(c)); c.on('error', () => {}); c.resume(); c.end(); });
  const p = await listen(s, '127.0.0.1', port); return { port: p, close: () => { for (const c of conns) c.destroy(); return closeServer(s); } };
}

// A throw-away self-signed certificate (the webhook channel only accepts https:// addresses).
// The server under test is told to trust it with NODE_EXTRA_CA_CERTS. Needs the openssl command.
function makeCert(dir) {
  const key = path.join(dir, 'fake-key.pem'), cert = path.join(dir, 'fake-cert.pem');
  try { execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', key, '-out', cert, '-days', '2', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'], { stdio: 'pipe' }); }
  catch (e) { throw new Error('The alert tests need the "openssl" command to make a temporary test certificate: ' + (e.stderr || e.message)); }
  return { key, cert };
}
// A fake alert channel: an https endpoint that records every webhook call.
// failFor[monitorName] = n makes the first n calls about that monitor answer HTTP 500 (to test retries).
async function fakeWebhook(certFiles) {
  const calls = [], me = { calls, failFor: {} };
  const server = https.createServer({ key: fs.readFileSync(certFiles.key), cert: fs.readFileSync(certFiles.cert) }, (req, res) => {
    let body = ''; req.on('data', d => body += d); req.on('end', () => {
      let json = null; try { json = JSON.parse(body); } catch {}
      calls.push({ t: Date.now(), method: req.method, url: req.url, body: json, raw: body });
      const who = json && json.monitor; if (who && me.failFor[who] > 0) { me.failFor[who]--; res.statusCode = 500; return res.end('simulated outage'); }
      res.statusCode = 200; res.end('ok');
    });
  });
  const port = await listen(server); me.url = `https://127.0.0.1:${port}/hook`; me.close = () => closeServer(server);
  return me;
}

// A fake mail server: speaks enough SMTP with STARTTLS (what the app requires on port 587-style connections) and records each message.
async function fakeSmtp(certFiles) {
  const messages = [], me = { messages, reject: false }, ctx = tls.createSecureContext({ key: fs.readFileSync(certFiles.key), cert: fs.readFileSync(certFiles.cert) });
  const qp = t => t.replace(/=\r?\n/g, '').replace(/=([0-9A-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  const parse = m => { const raw = m.data.join('\r\n'), i = raw.indexOf('\r\n\r\n'), head = raw.slice(0, i).replace(/\r\n[ \t]+/g, ' '), body = raw.slice(i + 4), hd = n => (new RegExp('^' + n + ':\\s*(.*)$', 'im').exec(head) || [])[1] || '';
    return { from: m.from, to: m.to, subject: hd('Subject'), text: /quoted-printable/i.test(hd('Content-Transfer-Encoding')) ? qp(body) : body }; };
  const server = net.createServer(sock => {
    let io = sock, buf = '', inData = false, msg = null; const send = l => io.write(l + '\r\n');
    const handle = line => {
      if (inData) { if (line === '.') { inData = false; if (me.reject) return send('554 rejected'); messages.push(parse(msg)); return send('250 queued'); } msg.data.push(line.startsWith('..') ? line.slice(1) : line); return; }
      const u = line.toUpperCase();
      if (u.startsWith('EHLO') || u.startsWith('HELO')) { send('250-localhost'); if (io === sock) send('250-STARTTLS'); send('250 AUTH PLAIN'); }
      else if (u === 'STARTTLS') { send('220 ready'); const t = new tls.TLSSocket(sock, { isServer: true, secureContext: ctx }); io = t; t.on('data', onData); t.on('error', () => {}); }
      else if (u.startsWith('AUTH')) send('235 ok');
      else if (u.startsWith('MAIL FROM')) { msg = { from: line.slice(10).replace(/[<>]/g, '').trim(), to: [], data: [] }; send('250 ok'); }
      else if (u.startsWith('RCPT TO')) { msg.to.push(line.slice(8).replace(/[<>]/g, '').trim()); send('250 ok'); }
      else if (u === 'DATA') { inData = true; send('354 go'); }
      else if (u === 'QUIT') { send('221 bye'); io.end(); }
      else send('250 ok');
    };
    const onData = d => { buf += d.toString('utf8'); let i; while ((i = buf.indexOf('\r\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 2); handle(l); } };
    sock.on('data', d => { if (io === sock) onData(d); }); sock.on('error', () => {}); send('220 localhost ESMTP');
  });
  me.port = await listen(server); me.close = () => closeServer(server);
  me.waitFor = (pred, label = 'an email', timeout = 15000) => waitFor(() => messages.find(pred), { timeout, label });
  me.code = m => (/\b(\d{6})\b/.exec(m.subject + ' ' + m.text) || [])[1];
  return me;
}
// point the app's email settings at the fake mail server
const configureSmtp = (admin, smtp, extra = {}) => admin.put('/api/settings', { mailMode: 'smtp', smtpHost: '127.0.0.1', smtpPort: String(smtp.port), smtpUser: 'mailer', smtpPass: 'mailer-secret', from: 'nexuswatch@example.test', ...extra });
// environment that makes the server under test see made-up DNS answers (see test/fake-dns.js)
const fakeDns = map => ({ FAKE_DNS: JSON.stringify(map), NODE_OPTIONS: '--require=' + path.join(__dirname, 'fake-dns.js') });

// ---------- reading the files the app writes ----------
function parseCsv(text) { // small RFC 4180 reader; drops the byte-order mark
  const rows = []; let row = [], cell = '', q = false; const t = text.replace(/^\ufeff/, '');
  for (let i = 0; i < t.length; i++) { const c = t[i];
    if (q) { if (c === '"') { if (t[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += c; }
    else if (c === '"') q = true; else if (c === ',') { row.push(cell); cell = ''; }
    else if (c === '\n' || c === '\r') { if (c === '\r' && t[i + 1] === '\n') i++; row.push(cell); cell = ''; rows.push(row); row = []; }
    else cell += c; }
  if (cell !== '' || row.length) { row.push(cell); rows.push(row); }
  return rows;
}
const { openDriver } = require('../db');
function readDb(file, fn) { const { db } = openDriver(file); try { return fn(q => db.prepare(q).all(), q => db.prepare(q).get()); } finally { db.close(); } }
function writeDb(file, sql, ...params) { const { db } = openDriver(file); try { return db.prepare(sql).run(...params); } finally { db.close(); } }
const sha256 = t => crypto.createHash('sha256').update(t).digest('hex');
const gunzipFile = (src, dest) => fs.writeFileSync(dest, zlib.gunzipSync(fs.readFileSync(src)));
const isSqlite = buf => buf.subarray(0, 15).toString('latin1') === 'SQLite format 3';
// the file names stored in a ZIP, read from its central directory
function zipNames(buf) {
  const names = []; let i = buf.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06])); if (i < 0) return names;
  let n = buf.readUInt16LE(i + 10), off = buf.readUInt32LE(i + 16);
  while (n-- > 0 && buf.readUInt32LE(off) === 0x02014b50) { const len = buf.readUInt16LE(off + 28), extra = buf.readUInt16LE(off + 30), cm = buf.readUInt16LE(off + 32); names.push(buf.toString('utf8', off + 46, off + 46 + len)); off += 46 + len + extra + cm; }
  return names;
}
// run `node server.js --restore <file>` exactly as `npm run restore -- <file>` does, with the app stopped
function runRestore(file, dataDir) {
  return new Promise(res => {
    const out = []; const c = spawn(process.execPath, [path.join(ROOT, 'server.js'), '--restore', file], { cwd: ROOT, env: cleanEnv({ DATA_DIR: dataDir }), stdio: ['ignore', 'pipe', 'pipe'] });
    c.stdout.on('data', d => out.push(String(d))); c.stderr.on('data', d => out.push(String(d))); c.on('exit', code => res({ code, output: out.join('') }));
  });
}

module.exports = { runCli, createAdmin, totpCode, enroll2fa, nextTotp, fakeSmtp, configureSmtp, fakeDns, ROOT, PASSWORD, sleep, tmpDir, rmDir, freePort, waitFor, startServer, startWithAdmin, addUser, Client, tcpListener, makeCert, fakeWebhook, readDb, writeDb, sha256, parseCsv, gunzipFile, isSqlite, zipNames, runRestore, closeServer };
