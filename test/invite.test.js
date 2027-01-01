'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path');
const h = require('./helpers');
let srv, admin, dir, certs, smtp;
before(async () => {
  dir = h.tmpDir(); certs = h.makeCert(dir); smtp = await h.fakeSmtp(certs);
  ({ srv, admin } = await h.startWithAdmin({ dir, env: { EMAIL_LOGIN_CODE: 'off', NODE_EXTRA_CA_CERTS: certs.cert } }));
});
after(async () => { await srv.stop(); await smtp.close(); h.rmDir(dir); });
const add = (email, extra) => admin.post('/api/team', { name: 'New Person', email, role: 'viewer', ...extra });
const token = () => /\/invite#([0-9a-f]{64})/.exec(smtp.messages.at(-1).text)[1];
const accept = (t, password = h.PASSWORD) => srv.client().post('/api/invite/accept', { token: t, password });
const db = () => path.join(dir, 'nexuswatch.db');

test('without working email an invitation is refused', async () => {
  const r = await add('a@gmail.example'); assert.equal(r.status, 400); assert.match(r.data.error, /email/i);
});
test('the invited person gets a 24-hour link that sets a password once', async () => {
  assert.equal((await h.configureSmtp(admin, smtp)).status, 200);
  assert.equal((await add('b@outlook.example')).data.invited, true);
  assert.deepEqual(smtp.messages.at(-1).to, ['b@outlook.example']);
  const t = token(), row = h.readDb(db(), q => q('SELECT * FROM invites'))[0];
  assert.ok(Math.abs(row.exp - Date.now() - 864e5) < 60000); assert.notEqual(row.token_hash, t);
  assert.equal((await accept(t, 'short')).status, 400);
  assert.equal((await accept(t)).status, 200); assert.equal((await accept(t)).status, 400);
  assert.equal((await srv.client().login('b@outlook.example', h.PASSWORD)).status, 200);
});
test('an expired link fails, and resending replaces it', async () => {
  await add('c@gmail.example'); const old = token();
  h.writeDb(db(), 'UPDATE invites SET exp=? WHERE email=?', Date.now() - 1, 'c@gmail.example');
  assert.equal((await accept(old)).status, 400);
  assert.equal((await admin.post('/api/team/c%40gmail.example/invite')).status, 200);
  assert.equal((await accept(token())).status, 200);
});
