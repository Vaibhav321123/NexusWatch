'use strict';
// Item 6c: a 6-digit code by email for sign-ins from a new browser (10 minutes, 5 attempts, hashed, resend after 60 s, trust for 30 days).
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path'), fs = require('node:fs');
const h = require('./helpers');

let srv, admin, smtp, certs, db, dir; const E = 'admin@example.test', DAY = 864e5;
const login = (c = srv.client(), email = E, pw = h.PASSWORD, code) => c.login(email, pw, code);
const codes = () => h.readDb(db, q => q('SELECT * FROM login_codes'));
const codeMsgs = () => smtp.messages.filter(m => /sign-in code/i.test(m.subject)), lastCode = () => smtp.code(codeMsgs().at(-1));   // security notices arrive on the same mail server; only count the code emails
const resetMailLimit = () => h.writeDb(db, "DELETE FROM rate_limits WHERE key LIKE 'mail:%'");   // the per-account limit on codes sent has its own test below
async function begin(c = srv.client(), email = E) { resetMailLimit(); const n = codeMsgs().length, r = await login(c, email); assert.equal(r.status, 401); assert.equal(r.data.needEmailCode, true, JSON.stringify(r.data)); await h.waitFor(() => codeMsgs().length > n, { label: 'the code email' }); return { c, r, code: lastCode(), id: r.data.challenge }; }
// a new member: the admin creates the account, the member's first sign-in (a new browser) needs its code, then they choose their own password
async function member(role, email) {
  if (!(await admin.get('/api/auth/state')).data.authed) { const b = await begin(); assert.equal((await verify(b.c, b.id, b.code)).status, 200); admin = b.c; }   // an earlier test signed everybody out
  assert.equal((await admin.post('/api/team', { name: role, email, password: 'Temp-Pass-12345', role })).status, 200);
  const c = srv.client(); resetMailLimit(); const n = codeMsgs().length, r = await c.login(email, 'Temp-Pass-12345'); assert.equal(r.data.needEmailCode, true, JSON.stringify(r.data));
  await h.waitFor(() => codeMsgs().length > n, { label: 'the code email' }); assert.equal((await verify(c, r.data.challenge, lastCode())).status, 200);
  assert.equal((await c.post('/api/account/password', { current: 'Temp-Pass-12345', next: h.PASSWORD })).status, 200); return c;
}
const verify = (c, id, code, trust) => c.post('/api/auth/email-code', { challenge: id, code, trust });

before(async () => {
  dir = h.tmpDir(); certs = h.makeCert(dir); smtp = await h.fakeSmtp(certs);
  ({ srv, admin } = await h.startWithAdmin({ dir, env: { EMAIL_LOGIN_CODE: 'on', NODE_EXTRA_CA_CERTS: certs.cert } })); db = path.join(dir, 'nexuswatch.db');
  assert.equal((await admin.get('/api/monitors')).status, 200, 'with email not set up yet the first administrator could sign in (no code step)');
  assert.equal((await h.configureSmtp(admin, smtp)).status, 200);
});
after(async () => { await srv.stop(); await smtp.close(); h.rmDir(dir); });

test('a sign-in from a new browser emails a 6-digit code and does not start a session yet', async () => {
  const { c, r, code } = await begin();
  assert.match(code, /^\d{6}$/); assert.equal(r.data.sentTo, 'a***@example.test'); assert.match(r.data.challenge, /^[0-9a-f]{32}$/); assert.equal(c.cookie, ''); assert.equal((await c.get('/api/monitors')).status, 401);
  const m = codeMsgs().at(-1); assert.deepEqual(m.to, [E]); assert.match(m.subject, /sign-in code/i); assert.match(m.text, /expires in 10 minutes/); assert.match(m.text, /127\.0\.0\.1/);
  assert.ok(!JSON.stringify(r.data).includes(code), 'the code is not in the HTTP response');
});

test('the code is stored only as a hash', async () => {
  const { code, id } = await begin(); const row = codes().find(x => x.id === id);
  assert.match(row.code_hash, /^[0-9a-f]{64}$/); assert.ok(!row.code_hash.includes(code)); assert.ok(!fs.readFileSync(db).includes(Buffer.from('"' + code + '"')));
  assert.ok(Math.abs(row.exp - (Date.now() + 600e3)) < 15000, 'expires in 10 minutes'); assert.equal(row.attempts, 0); assert.equal(codes().filter(x => x.email === E).length, 1, 'one live code per account');
});

test('the right code finishes the sign-in once; a wrong or reused code does not', async () => {
  const { c, id, code } = await begin(); const wrong = code === '000000' ? '111111' : '000000';
  const bad = await verify(c, id, wrong); assert.equal(bad.status, 401); assert.equal(bad.data.attemptsLeft, 4); assert.equal(c.cookie, '');
  const ok = await verify(c, id, code); assert.equal(ok.status, 200); assert.equal((await c.get('/api/monitors')).status, 200);
  assert.equal((await verify(srv.client(), id, code)).status, 401, 'a code works only once'); assert.equal(codes().some(x => x.id === id), false);
  assert.ok((await c.get('/api/events?limit=500')).data.some(e => e.type === 'login' && e.via === 'email code'));
});

test('five wrong guesses cancel the code, even if the right code is entered afterwards', async () => {
  const { c, id, code } = await begin(); const wrong = code === '123456' ? '654321' : '123456';
  for (let i = 1; i <= 4; i++) { const r = await verify(c, id, wrong); assert.equal(r.status, 401); assert.equal(r.data.attemptsLeft, 5 - i); }
  const last = await verify(c, id, wrong); assert.equal(last.data.expired, true);
  const late = await verify(c, id, code); assert.equal(late.status, 401); assert.equal(late.data.expired, true); assert.equal(c.cookie, '');
});

test('a code stops working after 10 minutes', async () => {
  const { c, id, code } = await begin(); h.writeDb(db, 'UPDATE login_codes SET exp=? WHERE id=?', Date.now() - 1000, id);
  const r = await verify(c, id, code); assert.equal(r.status, 401); assert.equal(r.data.expired, true); assert.equal(codes().some(x => x.id === id), false, 'and it is deleted');
});

test('a new code can be requested only after 60 seconds, replaces the old one, and is limited', async () => {
  const { c, id, code } = await begin(), early = await c.post('/api/auth/email-code/resend', { challenge: id });
  assert.equal(early.status, 429); assert.ok(early.data.retryAfter > 0 && early.data.retryAfter <= 60); assert.ok(Number(early.headers.get('retry-after')) <= 60);
  h.writeDb(db, 'UPDATE login_codes SET sent_at=? WHERE id=?', Date.now() - 61e3, id); const n = codeMsgs().length;
  const ok = await c.post('/api/auth/email-code/resend', { challenge: id }); assert.equal(ok.status, 200); await h.waitFor(() => codeMsgs().length > n, { label: 'the new code' });
  const fresh = lastCode(); assert.equal(codes().find(x => x.id === id).sends, 2);
  if (fresh !== code) assert.equal((await verify(c, id, code)).status, 401, 'the old code is dead');
  assert.equal((await verify(c, id, fresh)).status, 200);
  const cap = await begin(); h.writeDb(db, 'UPDATE login_codes SET sent_at=?, sends=5 WHERE id=?', Date.now() - 61e3, cap.id);
  const over = await cap.c.post('/api/auth/email-code/resend', { challenge: cap.id }); assert.equal(over.status, 429); assert.equal(over.data.expired, true);
  assert.equal((await srv.client().post('/api/auth/email-code/resend', { challenge: 'f'.repeat(32) })).status, 401);
});

test('"trust this browser" skips the code for 30 days, for that person and that browser only', async () => {
  const { c, id, code } = await begin(); const ok = await verify(c, id, code, true); assert.equal(ok.status, 200);
  const cookie = ok.headers.getSetCookie().find(x => x.startsWith('nwtb=')); assert.match(cookie, /HttpOnly/); assert.match(cookie, /SameSite=Lax/); assert.match(cookie, /Max-Age=2592000/);
  const row = h.readDb(db, q => q("SELECT * FROM trusted_browsers WHERE email='" + E + "' ORDER BY created DESC"))[0]; assert.match(row.token_hash, /^[0-9a-f]{64}$/); assert.ok(Math.abs(row.exp - (Date.now() + 30 * DAY)) < 20000); assert.ok(!cookie.includes(row.token_hash));
  const n = codeMsgs().length; const again = c.clone(); again.cookie = ''; const r = await login(again);
  assert.equal(r.status, 200, 'same browser: straight in'); await h.sleep(300); assert.equal(codeMsgs().length, n, 'no code was emailed');
  assert.equal((await login(srv.client())).status, 401, 'another browser still needs a code');
  const other = await member('viewer', 'other@example.test'); const stolen = srv.client(); stolen.jar = { ...c.jar };
  const o = await login(stolen, 'other@example.test'); assert.equal(o.status, 401); assert.equal(o.data.needEmailCode, true, 'a trust cookie only works for the account it was issued to'); assert.ok(other);
});

test('changing the password or "sign out everywhere" forgets trusted browsers', async () => {
  const mk = async () => { const { c, id, code } = await begin(); await verify(c, id, code, true); const keep = c.clone(); keep.cookie = ''; return keep; };
  const a = await mk(); assert.equal((await login(a)).status, 200);
  const user = await member('viewer', 'pw@example.test'); const { c, id, code } = await begin(srv.client(), 'pw@example.test'); await verify(c, id, code, true);
  const trusted = c.clone(); trusted.cookie = ''; assert.equal((await login(trusted, 'pw@example.test')).status, 200);
  assert.equal((await user.post('/api/account/password', { current: h.PASSWORD, next: 'Changed-Pass-88' })).status, 200);
  const r = await login(trusted, 'pw@example.test', 'Changed-Pass-88'); assert.equal(r.status, 401); assert.equal(r.data.needEmailCode, true, 'after a password change every browser must prove itself again');
  const b = await mk(); assert.equal((await login(b)).status, 200); const s = (await begin()); assert.equal((await verify(s.c, s.id, s.code)).status, 200);
  assert.equal((await s.c.post('/api/account/sign-out-everywhere')).status, 200); const after = await login(b); assert.equal(after.status, 401); assert.equal(after.data.needEmailCode, true, 'a browser trusted before "sign out everywhere" must prove itself again');
});

test('if the code cannot be emailed the sign-in fails closed and leaves nothing behind', async () => {
  resetMailLimit(); smtp.reject = true; try { const c = srv.client(), r = await login(c); assert.equal(r.status, 503); assert.match(r.data.error, /could not be emailed/); assert.equal(c.cookie, ''); assert.equal(codes().filter(x => x.email === E).length, 0);
    assert.ok(h.readDb(db, q => q("SELECT * FROM events WHERE type='login_code_failed'")).length >= 1, 'the failure is in the activity log'); } finally { smtp.reject = false; }
});

test('at most 10 codes an hour are emailed to one account', async () => {
  h.writeDb(db, "INSERT OR REPLACE INTO rate_limits(key,n,first_t,last_t,locked_until) VALUES(?,?,?,?,?)", 'mail:' + E, 10, Date.now(), Date.now(), Date.now() + 3600e3);
  const n = codeMsgs().length, r = await login(srv.client()); assert.equal(r.status, 429); assert.match(r.data.error, /Too many sign-in codes/); await h.sleep(300); assert.equal(codeMsgs().length, n); resetMailLimit();
});

test('a wrong password never sends an email', async () => {
  const n = codeMsgs().length; assert.equal((await login(srv.client(), E, 'Wrong-Password-1')).status, 401); assert.equal((await login(srv.client(), 'nobody@example.test')).status, 401);
  await h.sleep(500); assert.equal(codeMsgs().length, n);
});

test('authenticator code first, then the email code', async () => {
  const u = await member('viewer', 'both@example.test'); const { secret } = await h.enroll2fa(u);
  const had = codeMsgs().length, c = srv.client(), first = await login(c, 'both@example.test'); assert.equal(first.data.need2fa, true); await h.sleep(300); assert.equal(codeMsgs().length, had, 'no code email until the first step is right');
  const n = codeMsgs().length, second = await login(c, 'both@example.test', h.PASSWORD, h.totpCode(secret, +1)); assert.equal(second.status, 401); assert.equal(second.data.needEmailCode, true);
  await h.waitFor(() => codeMsgs().length > n, { label: 'the code email' }); assert.equal((await verify(c, second.data.challenge, lastCode())).status, 200); assert.equal((await c.get('/api/monitors')).status, 200);
});

test('EMAIL_LOGIN_CODE=off turns the step off even when email works', async () => {
  const off = await h.startWithAdmin({ env: { EMAIL_LOGIN_CODE: 'off', NODE_EXTRA_CA_CERTS: certs.cert } }); try {
    await h.configureSmtp(off.admin, smtp); const n = codeMsgs().length; assert.equal((await off.srv.client().login(E)).status, 200); await h.sleep(300); assert.equal(codeMsgs().length, n, 'never a code');
  } finally { await off.srv.stop(); h.rmDir(off.srv.dir); }
});
