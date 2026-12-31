'use strict';
// Item 9: security events are emailed: administrator sign-in from a new address, 2-step login turned off, password changed, 5+ failed sign-ins.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const h = require('./helpers');

let srv, admin, smtp, dir, db; const E = 'admin@example.test';
const alerts = () => smtp.messages.filter(m => /\[NexusWatch security\]/.test(m.subject));
const about = re => alerts().filter(m => re.test(m.subject));
const events = () => h.readDb(db, q => q("SELECT * FROM events WHERE type='security_alert' ORDER BY id")).map(e => JSON.parse(e.data));   // { kind, sent, why?, to? }
const ip = (c, addr) => { c.headers['X-Forwarded-For'] = addr; return c; };
before(async () => {
  dir = h.tmpDir(); const certs = h.makeCert(dir); smtp = await h.fakeSmtp(certs);
  ({ srv, admin } = await h.startWithAdmin({ dir, env: { TRUST_PROXY: 'loopback', NODE_EXTRA_CA_CERTS: certs.cert } })); db = path.join(dir, 'nexuswatch.db');
  await h.waitFor(() => events().length >= 1, { label: 'the first sign-in to be logged' });
  assert.equal((await h.configureSmtp(admin, smtp)).status, 200);
});
after(async () => { await srv.stop(); await smtp.close(); h.rmDir(dir); });

test('without email set up an alert is only logged, and says why', async () => {
  const first = events()[0]; assert.equal(first.kind, 'admin_new_ip'); assert.equal(first.sent, false); assert.equal(first.why, 'email is not set up'); assert.equal(alerts().length, 0);
});

test('an administrator signing in from a new address triggers an email; the same address again does not', async () => {
  const c = ip(srv.client(), '203.0.113.7'); assert.equal((await c.login(E)).status, 200);
  const m = await smtp.waitFor(x => /new address/.test(x.subject), 'the new-address email');
  assert.ok(m.to.includes(E)); assert.match(m.subject, /^\[NexusWatch security\] Administrator sign-in from a new address: admin@example\.test/); assert.match(m.text, /203\.0\.113\.7/); assert.match(m.text, /If it was not you, change your password/);
  const n = alerts().length; assert.equal((await ip(srv.client(), '203.0.113.7').login(E)).status, 200); assert.equal((await srv.client().login(E)).status, 200, 'the first address (127.0.0.1) was already known');
  await h.sleep(600); assert.equal(about(/new address/).length, 1); assert.equal(alerts().length, n);
  const second = ip(srv.client(), '198.51.100.8'); await second.login(E); await smtp.waitFor(x => /new address/.test(x.subject) && x.text.includes('198.51.100.8'), 'a second new address');
});

test('only administrators trigger the new-address alert', async () => {
  const ed = await h.addUser(srv, admin, 'editor', 'ed@example.test'); const n = alerts().length; assert.equal((await ip(srv.client(), '192.0.2.99').login('ed@example.test')).status, 200); await h.sleep(600);
  assert.equal(about(/ed@example\.test/).filter(m => /new address/.test(m.subject)).length, 0); assert.ok(ed);
  assert.ok(alerts().length >= n);
});

test('a changed password triggers an email to the administrators and to the person, without the password in it', async () => {
  const u = await h.addUser(srv, admin, 'editor', 'chg@example.test'), before = alerts().length;
  assert.equal((await u.post('/api/account/password', { current: h.PASSWORD, next: 'Brand-New-Pass-31' })).status, 200);
  const m = await smtp.waitFor(x => /Password changed for chg@example\.test/.test(x.subject), 'the password-changed email'); assert.ok(m.to.includes(E) && m.to.includes('chg@example.test'));
  for (const t of [m.subject, m.text]) { assert.ok(!t.includes('Brand-New-Pass-31') && !t.includes(h.PASSWORD)); }
  assert.ok(alerts().length > before);
  assert.equal((await admin.post('/api/team/chg@example.test/reset-password', { password: 'Reset-By-Admin-77' })).status, 200);
  const r = await smtp.waitFor(x => /Password reset for chg@example\.test/.test(x.subject), 'the reset email'); assert.match(r.text, /admin@example\.test/); assert.ok(!r.text.includes('Reset-By-Admin-77'));
});

test('turning two-step login off, or an admin resetting it, triggers an email', async () => {
  const u = await h.addUser(srv, admin, 'viewer', 'tf@example.test'); await h.enroll2fa(u);
  assert.equal((await u.post('/api/2fa/disable', { password: 'wrong-one-1A' })).status, 400); await h.sleep(300); assert.equal(about(/Two-step login was turned off for tf@/).length, 0, 'a refused attempt sends nothing');
  assert.equal((await u.post('/api/2fa/disable', { password: h.PASSWORD })).status, 200);
  const m = await smtp.waitFor(x => /Two-step login was turned off for tf@example\.test/.test(x.subject), 'the 2FA-off email'); assert.ok(m.to.includes(E) && m.to.includes('tf@example.test'));
  const v = await h.addUser(srv, admin, 'viewer', 'tf2@example.test'); await h.enroll2fa(v);
  assert.equal((await admin.post('/api/team/tf2@example.test/reset-2fa')).status, 200);
  const r = await smtp.waitFor(x => /Two-step login was reset for tf2@example\.test/.test(x.subject), 'the reset email'); assert.match(r.text, /administrator \(admin@example\.test\)/);
});

test('five failed sign-ins for an account trigger one email, not one per attempt, and unknown names trigger none', async () => {
  const bad = (addr, email = E) => ip(srv.client(), addr).login(email, 'Wrong-Password-1');
  for (let i = 0; i < 4; i++) await bad('198.51.100.50'); await h.sleep(500); assert.equal(about(/failed sign-ins for admin/).length, 0, 'four is not enough');
  await bad('198.51.100.50'); const m = await smtp.waitFor(x => /5 failed sign-ins for admin@example\.test/.test(x.subject), 'the failed-sign-ins email');
  assert.ok(m.to.includes(E)); assert.match(m.text, /198\.51\.100\.50/); assert.match(m.text, /last 24 hours/);
  for (const a of ['198.51.100.51', '198.51.100.52']) for (let i = 0; i < 3; i++) await bad(a); await h.sleep(800);
  assert.equal(about(/failed sign-ins for admin/).length, 1, 'the account is only reported once an hour');
  for (let i = 0; i < 6; i++) await bad('198.51.100.60', 'ghost@example.test'); await h.sleep(500); assert.equal(about(/ghost@/).length, 0);
});

test('extra recipients can be added in Alert settings; the list is validated', async () => {
  assert.equal((await admin.put('/api/settings', { secTo: 'not-an-address' })).status, 400); assert.equal((await admin.put('/api/settings', { secTo: 'security@example.test, soc@example.test' })).status, 200);
  assert.equal((await admin.get('/api/settings')).data.secTo, 'security@example.test, soc@example.test');
  const u = await h.addUser(srv, admin, 'editor', 'extra@example.test'); await u.post('/api/account/password', { current: h.PASSWORD, next: 'Another-Pass-99' });
  const m = await smtp.waitFor(x => /Password changed for extra@example\.test/.test(x.subject), 'the email'); for (const a of [E, 'security@example.test', 'soc@example.test', 'extra@example.test']) assert.ok(m.to.includes(a), a);
  assert.equal(new Set(m.to).size, m.to.length, 'no address twice');
});

test('a recovery code sign-in is reported too', async () => {
  const u = await h.addUser(srv, admin, 'viewer', 'rc@example.test'), { recoveryCodes } = await h.enroll2fa(u); assert.equal((await srv.client().login('rc@example.test', h.PASSWORD, recoveryCodes[0])).status, 200);
  const m = await smtp.waitFor(x => /recovery code was used to sign in: rc@example\.test/.test(x.subject), 'the recovery email'); assert.match(m.text, /9 recovery code\(s\) are left/);
});

test('every alert is in the activity log, and a mail failure does not break the action', async () => {
  const kinds = new Set(events().filter(e => e.sent === true).map(e => e.kind));
  for (const k of ['admin_new_ip', 'password_changed', '2fa_disabled', 'failed_logins', 'recovery_code_used']) assert.ok(kinds.has(k), k + ' was logged as sent');
  assert.ok(events().filter(e => e.sent === true).every(e => e.to >= 1), 'with the number of recipients');
  const before = events().length; smtp.reject = true;
  try {
    const u = await h.addUser(srv, admin, 'viewer', 'fail@example.test'); assert.equal((await u.post('/api/account/password', { current: h.PASSWORD, next: 'Fine-Anyway-123' })).status, 200, 'the password change itself works');
    const e = await h.waitFor(() => events().slice(before).find(x => x.kind === 'password_changed' && x.sent === false), { label: 'the failure to be logged' }); assert.ok(e.why && e.why.length > 0);
  } finally { smtp.reject = false; }
});
