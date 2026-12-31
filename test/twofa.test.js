'use strict';
// Item 6a/6b: authenticator 2FA required for admins and editors (configurable), one-time recovery codes stored hashed.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const h = require('./helpers');

let srv, admin, editor, db, enrolled, codes; const E = 'admin@example.test', RC = /^[A-HJ-NP-Z2-9]{5}-[A-HJ-NP-Z2-9]{5}$/;
const kept = []; const boot = async env => { const r = await h.startWithAdmin({ env }); kept.push(r.srv); return r; };
before(async () => { ({ srv, admin } = await boot({ REQUIRE_2FA: 'admin,editor' })); kept.pop(); kept.push(srv); db = path.join(srv.dir, 'nexuswatch.db'); });
after(async () => { for (const s of kept) { await s.stop(); h.rmDir(s.dir); } });

test('an administrator cannot use anything except the 2-step setup until it is done', async () => {
  const st = (await admin.get('/api/auth/state')).data; assert.equal(st.need2faSetup, true); assert.equal(st.totpOn, false);
  for (const [m, p] of [['GET', '/api/monitors'], ['GET', '/api/settings'], ['GET', '/api/team'], ['POST', '/api/monitors'], ['GET', '/api/data/info'], ['GET', '/api/incidents']]) {
    const r = await admin.call(m, p, m === 'POST' ? {} : undefined); assert.equal(r.status, 403, p); assert.equal(r.data.need2faSetup, true);
  }
  assert.equal((await admin.get('/api/account/security')).status, 200, 'the setup screen can read its own status'); assert.equal((await admin.get('/api/auth/state')).status, 200);
  assert.equal((await admin.get('/api/account/sessions')).status, 403);
  assert.equal((await admin.post('/api/2fa/disable', { password: h.PASSWORD })).status, 403, 'cannot be switched off before it is on, either');
});

test('setting it up needs a correct code, then returns ten one-time recovery codes', async () => {
  const s = await admin.post('/api/2fa/setup'); assert.equal(s.status, 200); assert.match(s.data.secret, /^[A-Z2-7]{32}$/); assert.match(s.data.qr, /^data:image\/png/);
  assert.equal((await admin.post('/api/2fa/enable', { code: '000000' })).status, 400); assert.equal((await admin.post('/api/2fa/enable', { code: 'abcdef' })).status, 400);
  const before = admin.cookie, e = await admin.post('/api/2fa/enable', { code: h.totpCode(s.data.secret) });
  assert.equal(e.status, 200); codes = e.data.recoveryCodes; enrolled = s.data.secret;
  assert.equal(codes.length, 10); assert.equal(new Set(codes).size, 10); for (const c of codes) assert.match(c, RC);
  assert.notEqual(admin.cookie, before, 'a fresh session id once 2-step login is on'); assert.equal((await admin.get('/api/monitors')).status, 200, 'and the app now works');
  assert.equal((await admin.get('/api/auth/state')).data.need2faSetup, false);
});

test('recovery codes are stored only as hashes and are never shown again', async () => {
  const rows = h.readDb(db, q => q(`SELECT * FROM recovery_codes WHERE email='${E}'`)); assert.equal(rows.length, 10);
  for (const r of rows) { assert.match(r.code_hash, /^[0-9a-f]{64}$/); assert.equal(r.used_at, null); for (const c of codes) assert.ok(!r.code_hash.includes(c.replace('-', '')) && r.code_hash !== c); }
  assert.ok(!require('node:fs').readFileSync(db).includes(codes[0]), 'the plain code is not in the database file');
  const sec = await admin.get('/api/account/security'); assert.equal(sec.data.recoveryRemaining, 10); assert.equal(sec.data.totpOn, true); assert.equal(sec.data.requires2fa, true);
  for (const c of codes) for (const p of ['/api/account/security', '/api/auth/state', '/api/events?limit=500', '/api/team']) assert.ok(!(await admin.get(p)).text.includes(c), p + ' does not reveal a recovery code');
});

test('sign-in then needs the authenticator code; a code works once', async () => {
  const c = srv.client(); const r1 = await c.login(E); assert.equal(r1.status, 401); assert.equal(r1.data.need2fa, true); assert.equal(c.cookie, '', 'no session without the code');
  assert.equal((await c.login(E, h.PASSWORD, '123456')).status, 401); assert.equal((await c.login(E, h.PASSWORD, 'not a code')).status, 401);
  const next = h.totpCode(enrolled, +1), ok = await c.login(E, h.PASSWORD, next); assert.equal(ok.status, 200); assert.equal((await c.get('/api/monitors')).status, 200);
  const replay = await srv.client().login(E, h.PASSWORD, next); assert.equal(replay.status, 401); assert.match(replay.data.error, /already used/);
  for (const off of [0, -1]) assert.equal((await srv.client().login(E, h.PASSWORD, h.totpCode(enrolled, off))).status, 401, 'older codes (including the one used to set up) cannot be replayed');
  assert.equal((await srv.client().login(E, 'Wrong-Password-1', h.totpCode(enrolled, +1))).status, 401, 'the code alone is not enough');
});

test('a recovery code signs in once, in any spelling, and is then used up', async () => {
  const c = srv.client(), plain = codes[0], spelled = plain.toLowerCase().replace('-', ' ');
  assert.equal((await c.login(E, h.PASSWORD, spelled)).status, 200); assert.equal((await c.get('/api/monitors')).status, 200);
  assert.equal((await srv.client().login(E, h.PASSWORD, plain)).status, 401, 'the same code cannot be used twice');
  assert.equal((await srv.client().login(E, h.PASSWORD, 'AAAAA-AAAAA')).status, 401);
  assert.equal((await c.get('/api/account/security')).data.recoveryRemaining, 9);
  assert.equal(h.readDb(db, q => q('SELECT COUNT(*) c FROM recovery_codes WHERE used_at IS NOT NULL'))[0].c, 1);
  assert.ok((await c.get('/api/events?limit=500')).data.some(e => e.type === 'login' && e.via === 'recovery code'));
});

test('new recovery codes replace the old ones and need the password', async () => {
  assert.equal((await admin.post('/api/2fa/recovery', { password: 'Wrong-Password-1' })).status, 400);
  const r = await admin.post('/api/2fa/recovery', { password: h.PASSWORD }); assert.equal(r.status, 200); assert.equal(r.data.recoveryCodes.length, 10); for (const c of r.data.recoveryCodes) assert.match(c, RC);
  assert.equal((await srv.client().login(E, h.PASSWORD, codes[1])).status, 401, 'an old unused code no longer works');
  assert.equal((await srv.client().login(E, h.PASSWORD, r.data.recoveryCodes[0])).status, 200);
  assert.equal(h.readDb(db, q => q('SELECT COUNT(*) c FROM recovery_codes'))[0].c, 10);
});

test('two-step login cannot be turned off by a role that requires it', async () => {
  const r = await admin.post('/api/2fa/disable', { password: h.PASSWORD }); assert.equal(r.status, 400); assert.match(r.data.error, /required/);
  assert.equal((await admin.get('/api/account/security')).data.totpOn, true);
});

test('editors are required too; viewers are not; an admin reset sends the person back to setup', async () => {
  editor = await h.addUser(srv, admin, 'editor', 'editor@example.test'); const viewer = await h.addUser(srv, admin, 'viewer', 'viewer@example.test');
  assert.equal((await editor.get('/api/monitors')).status, 403); assert.equal((await editor.get('/api/monitors')).data.need2faSetup, true);
  assert.equal((await viewer.get('/api/monitors')).status, 200, 'viewers are not required to'); assert.equal((await viewer.get('/api/auth/state')).data.need2faSetup, false);
  await h.enroll2fa(editor); assert.equal((await editor.get('/api/monitors')).status, 200);
  assert.equal(h.readDb(db, q => q("SELECT COUNT(*) c FROM recovery_codes WHERE email='editor@example.test'"))[0].c, 10);
  assert.equal((await admin.post('/api/team/editor@example.test/reset-2fa')).status, 200);
  assert.equal((await editor.get('/api/monitors')).status, 403, 'back to the setup screen'); assert.equal(h.readDb(db, q => q("SELECT COUNT(*) c FROM recovery_codes WHERE email='editor@example.test'"))[0].c, 0);
  assert.equal((await srv.client().login('editor@example.test')).status, 200, 'with 2-step reset they sign in with the password, then must set it up again');
  await h.enroll2fa(editor); assert.equal((await editor.get('/api/monitors')).status, 200);
  const promoted = await admin.put('/api/team/viewer@example.test', { role: 'editor' }); assert.equal(promoted.status, 200);
  assert.equal((await viewer.get('/api/monitors')).status, 403, 'promoting someone to editor makes them set it up'); 
});

test('REQUIRE_2FA is configurable: all, none, and a list', async () => {
  const all = await boot({ REQUIRE_2FA: 'all' }); await h.enroll2fa(all.admin); const v = await h.addUser(all.srv, all.admin, 'viewer', 'v@example.test');
  assert.equal((await v.get('/api/monitors')).status, 403, 'viewers must too when the setting is "all"');
  const none = await boot({ REQUIRE_2FA: 'none' }); assert.equal((await none.admin.get('/api/monitors')).status, 200); assert.equal((await none.admin.get('/api/auth/state')).data.need2faSetup, false);
  assert.equal((await none.admin.post('/api/2fa/disable', { password: h.PASSWORD })).status, 200, 'optional 2-step login can be turned off with the password');
  const only = await boot({ REQUIRE_2FA: 'admin' }); await h.enroll2fa(only.admin); const ed = await h.addUser(only.srv, only.admin, 'editor', 'e@example.test'); assert.equal((await ed.get('/api/monitors')).status, 200, 'editors are not required when only "admin" is listed');
  const junk = await boot({ REQUIRE_2FA: 'sometimes' }); assert.equal((await junk.admin.get('/api/monitors')).status, 403, 'a value that is not understood falls back to the safe default');
  assert.match(junk.srv.output(), /REQUIRE_2FA="sometimes" is not understood/);
});

test('guessing authenticator codes is slowed down', async () => {
  const c = srv.client(); let limited = 0;
  for (let i = 0; i < 9; i++) { const r = await c.login(E, h.PASSWORD, String(100000 + i)); if (r.status === 429) limited++; else assert.equal(r.status, 401); }
  assert.ok(limited >= 1, 'a lock-out kicks in before ten wrong codes');
});
