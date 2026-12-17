'use strict';
// Item 5: sessions. New id at every sign-in, 12-hour idle and 14-day absolute limits, a list of my sessions, sign out everywhere.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const h = require('./helpers');

let srv, admin, db; const E = 'admin@example.test', DAY = 864e5, HOUR = 36e5;
const browser = (ua, srvx = srv) => { const c = srvx.client(); c.headers['User-Agent'] = ua; return c; };
const again = (c, to = srv) => { const x = to.client(); x.cookie = c.cookie; x.headers = { ...c.headers }; return x; };   // the same browser, talking to the restarted server
const FIREFOX = 'Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0', CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36';
before(async () => { ({ srv, admin } = await h.startWithAdmin()); db = path.join(srv.dir, 'nexuswatch.db'); });
after(async () => { await srv.stop(); h.rmDir(srv.dir); });

test('every sign-in gets a brand-new session id, and the old one is destroyed', async () => {
  const c = srv.client(); await c.login(E); const first = c.cookie;
  await c.login(E); assert.notEqual(c.cookie, first, 'signing in again replaces the id');
  const old = srv.client(); old.cookie = first; assert.equal((await old.get('/api/monitors')).status, 401, 'the previous id no longer works');
  const planted = srv.client(); planted.cookie = 'sid=' + 'ab'.repeat(24);   // an id chosen by someone else
  await planted.login(E); assert.notEqual(planted.cookie, 'sid=' + 'ab'.repeat(24)); assert.match(planted.cookie, /^sid=[0-9a-f]{48}$/); assert.equal((await planted.get('/api/monitors')).status, 200);
  const x = srv.client(); x.cookie = 'sid=' + 'ab'.repeat(24); assert.equal((await x.get('/api/monitors')).status, 401, 'the planted id never became valid');
});

test('the id also changes when the password changes and when two-step login is switched on', async () => {
  const u = await h.addUser(srv, admin, 'editor', 'rotate@example.test'), before = u.cookie;
  assert.equal((await u.post('/api/account/password', { current: h.PASSWORD, next: 'Rotated-Pass-55' })).status, 200); assert.notEqual(u.cookie, before);
  const mid = u.cookie, { secret } = await h.enroll2fa(u); assert.notEqual(u.cookie, mid); assert.ok(secret);
  assert.equal((await u.get('/api/monitors')).status, 200);
});

test('the list shows browser, address and last use, and marks the current session', async () => {
  const a = browser(FIREFOX), b = browser(CHROME); await a.login(E); await b.login(E);
  const list = (await a.get('/api/account/sessions')).data, mine = list.find(s => s.current), other = list.find(s => /Chrome/.test(s.browser));
  assert.ok(mine && other); assert.equal(mine.browser, 'Firefox on Linux'); assert.equal(other.browser, 'Chrome on Windows'); assert.equal(mine.ip, '127.0.0.1'); assert.equal(other.current, false);
  assert.match(mine.id, /^[0-9a-f]{16}$/); assert.ok(Math.abs(mine.lastUsed - Date.now()) < 10000 && Math.abs(mine.created - Date.now()) < 10000);
  assert.ok(mine.expires > Date.now() + 11 * HOUR && mine.expires <= Date.now() + 12 * HOUR + 5000, 'idle limit is what ends it first');
  assert.ok(!JSON.stringify(list).includes(a.cookie.slice(4)), 'the list never shows a session token');
  for (const s of list) assert.deepEqual(Object.keys(s).sort(), ['browser', 'created', 'current', 'expires', 'id', 'ip', 'lastUsed']);
});

test('a person only ever sees and ends their own sessions', async () => {
  const viewer = await h.addUser(srv, admin, 'viewer', 'viewer1@example.test'); const mine = (await viewer.get('/api/account/sessions')).data;
  assert.equal(mine.length, 1); assert.equal(mine[0].current, true);
  const adminId = (await admin.get('/api/account/sessions')).data[0].id;
  assert.equal((await viewer.del('/api/account/sessions/' + adminId)).status, 404); assert.equal((await admin.get('/api/monitors')).status, 200);
  assert.equal((await viewer.del('/api/account/sessions/abc')).status, 404, 'short or made-up ids do nothing');
});

test('one session can be ended from another', async () => {
  const a = browser(FIREFOX), b = browser(CHROME); await a.login(E); await b.login(E);
  const id = (await a.get('/api/account/sessions')).data.find(s => /Chrome/.test(s.browser) && !s.current).id;
  const r = await a.del('/api/account/sessions/' + id); assert.equal(r.status, 200); assert.equal(r.data.current, false);
  assert.equal((await b.get('/api/monitors')).status, 401); assert.equal((await a.get('/api/monitors')).status, 200);
  assert.equal((await a.del('/api/account/sessions/' + id)).status, 404);
});

test('sign out everywhere ends every session including this one, and forgets trusted browsers', async () => {
  const a = browser(FIREFOX), b = browser(CHROME), c = browser(CHROME); await a.login(E); await b.login(E); await c.login(E);
  h.writeDb(db, 'INSERT INTO trusted_browsers(token_hash,email,created,last_used,exp,ip,ua) VALUES(?,?,?,?,?,?,?)', h.sha256('t1'), E, Date.now(), Date.now(), Date.now() + DAY, '1.1.1.1', 'x');
  const r = await a.post('/api/account/sign-out-everywhere'); assert.equal(r.status, 200); assert.equal(r.data.signedOut, true);
  assert.ok(r.headers.getSetCookie().some(x => /^sid=;.*Max-Age=0/.test(x)), 'the cookie is cleared');
  for (const x of [a, b, c]) assert.equal((await x.get('/api/monitors')).status, 401);
  assert.equal(h.readDb(db, q => q("SELECT COUNT(*) c FROM trusted_browsers WHERE email='" + E + "'"))[0].c, 0);
  assert.equal(h.readDb(db, q => q("SELECT COUNT(*) c FROM sessions WHERE email='" + E + "'"))[0].c, 0);
  const again = srv.client(); assert.equal((await again.login(E)).status, 200); admin = again;
  assert.ok((await admin.get('/api/events?limit=500')).data.some(e => e.type === 'sign_out_everywhere'));
});

test('"sign out other sessions" keeps this one', async () => {
  const a = browser(FIREFOX), b = browser(CHROME); await a.login(E); await b.login(E);
  const r = await a.post('/api/account/sign-out-everywhere', { others: true }); assert.equal(r.data.signedOut, false);
  assert.equal((await a.get('/api/monitors')).status, 200); assert.equal((await b.get('/api/monitors')).status, 401);
});

test('a session ends after 12 hours without use, but activity keeps it going', async () => {
  const a = browser(FIREFOX), b = browser(CHROME), dir = srv.dir; await a.login(E); await b.login(E);
  const ids = async c => (await c.get('/api/account/sessions')).data.find(s => s.current).id;
  const idleKey = (await ids(a)), liveKey = (await ids(b)); await srv.stop();
  h.writeDb(db, 'UPDATE sessions SET last_used=? WHERE substr(token_hash,1,16)=?', Date.now() - 13 * HOUR, idleKey);
  h.writeDb(db, 'UPDATE sessions SET last_used=? WHERE substr(token_hash,1,16)=?', Date.now() - 11 * HOUR, liveKey);
  srv = await h.startServer({ dir }); const a2 = again(a), b2 = again(b);
  assert.equal((await a2.get('/api/monitors')).status, 401, 'idle for 13 hours: ended'); assert.equal(h.readDb(db, q => q('SELECT COUNT(*) c FROM sessions WHERE substr(token_hash,1,16)=\'' + idleKey + '\''))[0].c, 0, 'and removed');
  assert.equal((await b2.get('/api/monitors')).status, 200, 'idle for 11 hours: still valid');
  const now = (await b2.get('/api/account/sessions')).data.find(s => s.current); assert.ok(Date.now() - now.lastUsed < 10000, 'using it moved the idle clock forward');
  assert.ok(now.expires > Date.now() + 11 * HOUR);
});

test('a session ends 14 days after sign-in however much it is used', async () => {
  const c = browser(FIREFOX), dir = srv.dir; await c.login(E);
  const key = (await c.get('/api/account/sessions')).data.find(s => s.current).id, row = () => h.readDb(db, q => q(`SELECT exp, created_at FROM sessions WHERE substr(token_hash,1,16)='${key}'`))[0];
  await c.get('/api/monitors'); await c.get('/api/monitors'); await srv.stop();
  const r = row(); assert.ok(Math.abs(r.exp - (r.created_at + 14 * DAY)) < 2000, 'the end date is fixed at sign-in: created + 14 days'); assert.ok(Math.abs(r.created_at - Date.now()) < 120000);
  h.writeDb(db, 'UPDATE sessions SET exp=? WHERE substr(token_hash,1,16)=?', Date.now() - 1000, key);   // as if the 14 days had passed
  srv = await h.startServer({ dir }); assert.equal((await again(c).get('/api/monitors')).status, 401);
});

test('a person can hold at most 20 sessions; the least recently used is dropped', async () => {
  const first = srv.client(); await first.login(E); const clients = [];
  for (let i = 0; i < 20; i++) { const c = srv.client(); await c.login(E); clients.push(c); }
  assert.equal((await first.get('/api/monitors')).status, 401, 'the oldest session was removed');
  assert.equal((await clients.at(-1).get('/api/account/sessions')).data.length, 20);
});
