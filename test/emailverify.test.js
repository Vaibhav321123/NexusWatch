'use strict';
// Sign-in codes by email must never lock the administrator out because of mistyped mail settings:
// they are asked for only once the saved email settings have been shown to work.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const h = require('./helpers');

let srv, admin, smtp, certs, dir, smtpOpen = true; const E = 'admin@example.test';
const codeMsgs = () => smtp.messages.filter(m => /sign-in code/i.test(m.subject));
before(async () => {
  dir = h.tmpDir(); certs = h.makeCert(dir); smtp = await h.fakeSmtp(certs);
  ({ srv, admin } = await h.startWithAdmin({ dir, env: { EMAIL_LOGIN_CODE: 'on', NODE_EXTRA_CA_CERTS: certs.cert } }));
});
after(async () => { await srv.stop(); if (smtpOpen) await smtp.close(); h.rmDir(dir); });

test('email settings that do not work leave sign-in as it was, and say so when saved', async () => {
  const dead = await h.freePort();
  const r = await admin.put('/api/settings', { mailMode: 'smtp', smtpHost: '127.0.0.1', smtpPort: String(dead), smtpUser: 'mailer', smtpPass: 'x', from: 'nexuswatch@example.test' });
  assert.equal(r.status, 200); assert.equal(r.data.email, 'failed'); assert.ok(r.data.emailError.length > 0);
  const c = srv.client(), l = await c.login(E, h.PASSWORD);
  assert.equal(l.status, 200, 'a new browser is not asked for a code that could never arrive: ' + JSON.stringify(l.data));
  assert.equal((await c.get('/api/monitors')).status, 200);
  assert.ok((await admin.get('/api/events?limit=500')).data.some(e => e.type === 'email_check_failed'));
});

test('once the settings work, a new browser is asked for the emailed code', async () => {
  const r = await h.configureSmtp(admin, smtp); assert.equal(r.status, 200); assert.equal(r.data.email, 'verified');
  const c = srv.client(), n = codeMsgs().length, l = await c.login(E, h.PASSWORD);
  assert.equal(l.status, 401); assert.equal(l.data.needEmailCode, true, JSON.stringify(l.data));
  await h.waitFor(() => codeMsgs().length > n, { label: 'the code email' });
});

test('a later change to the mail settings that breaks them turns the code step off again', async () => {
  const dead = await h.freePort();
  const r = await h.configureSmtp(admin, smtp, { smtpPort: String(dead) }); assert.equal(r.data.email, 'failed');
  assert.equal((await srv.client().login(E, h.PASSWORD)).status, 200);
  assert.equal((await h.configureSmtp(admin, smtp)).data.email, 'verified', 'fixing them turns it back on');
  assert.equal((await srv.client().login(E, h.PASSWORD)).data.needEmailCode, true);
});

test('if the working mail server goes away later, the failure is closed and the administrator is told what to do', async () => {
  smtpOpen = false; await smtp.close();
  const r = await srv.client().login(E, h.PASSWORD);
  assert.equal(r.status, 503, JSON.stringify(r.data)); assert.match(r.data.error, /could not be emailed/); assert.match(r.data.error, /EMAIL_LOGIN_CODE=off/);
  const wrong = await srv.client().login(E, 'Wrong-Password-1'); assert.equal(wrong.status, 401); assert.doesNotMatch(wrong.data.error, /EMAIL_LOGIN_CODE/, 'the hint is shown only after the password was right');
});
