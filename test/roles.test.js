'use strict';
// Roles: admin (everything), editor (manage monitors), viewer (read only); forced password change; role changes and removal.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const h = require('./helpers');

let srv, admin, editor, viewer, live, mid;
before(async () => {
  ({ srv, admin } = await h.startWithAdmin());
  live = await h.tcpListener();
  editor = await h.addUser(srv, admin, 'editor'); viewer = await h.addUser(srv, admin, 'viewer');
  const m = await admin.post('/api/monitors', { name: 'Shared monitor', type: 'tcp', target: '127.0.0.1', port: live.port, interval: 300 });
  assert.equal(m.status, 200); mid = m.data.id;
});
after(async () => { await live.close(); await srv.stop(); h.rmDir(srv.dir); });

const ADMIN_ONLY = [['GET', '/api/settings'], ['PUT', '/api/settings', { to: 'x@example.test' }], ['GET', '/api/events'], ['GET', '/api/team'], ['POST', '/api/team', { name: 'N', email: 'n@example.test', password: 'Abcdefghij12', role: 'viewer' }],
  ['POST', '/api/test-alert', { channel: 'webhook' }], ['GET', '/api/data/info'], ['GET', '/api/data/count'], ['POST', '/api/data/backups'], ['GET', '/api/data/backup.db.gz'], ['GET', '/api/data/export?set=checks'],
  ['GET', '/api/data/backups/nexuswatch-x.db.gz'], ['POST', '/api/team/viewer@example.test/reset-password', { password: 'Abcdefghij12' }], ['POST', '/api/team/viewer@example.test/reset-2fa'], ['PUT', '/api/team/viewer@example.test', { role: 'admin' }], ['DELETE', '/api/team/viewer@example.test']];

test('a new account must choose its own password before it can use anything', async () => {
  const r = await admin.post('/api/team', { name: 'Newbie', email: 'newbie@example.test', password: 'Temp-Pass-12345', role: 'viewer' }); assert.equal(r.status, 200);
  const c = srv.client(); assert.equal((await c.login('newbie@example.test', 'Temp-Pass-12345')).status, 200);
  assert.equal((await c.get('/api/auth/state')).data.mustChange, true);
  const blocked = await c.get('/api/monitors'); assert.equal(blocked.status, 403); assert.equal(blocked.data.mustChange, true);
  assert.equal((await c.post('/api/account/password', { current: 'Temp-Pass-12345', next: 'My-Own-Pass-99' })).status, 200);
  assert.equal((await c.get('/api/monitors')).status, 200);
});

test('an admin password reset signs the person out and forces a new password', async () => {
  const victim = await h.addUser(srv, admin, 'viewer', 'reset-me@example.test');
  assert.equal((await victim.get('/api/monitors')).status, 200);
  assert.equal((await admin.post('/api/team/reset-me@example.test/reset-password', { password: 'weak' })).status, 400);
  assert.equal((await admin.post('/api/team/reset-me@example.test/reset-password', { password: 'Reset-Temp-555' })).status, 200);
  assert.equal((await victim.get('/api/monitors')).status, 401, 'old session ended');
  const again = srv.client(); assert.equal((await again.login('reset-me@example.test', h.PASSWORD)).status, 401, 'old password no longer works');
  assert.equal((await again.login('reset-me@example.test', 'Reset-Temp-555')).status, 200);
  assert.equal((await again.get('/api/monitors')).status, 403, 'must change the temporary password first');
  assert.equal((await admin.post('/api/team/nobody@example.test/reset-password', { password: 'Reset-Temp-555' })).status, 404);
});

test('viewer: can read everything on the dashboard, can change nothing', async () => {
  for (const p of ['/api/monitors', `/api/monitors/${mid}`, `/api/monitors/${mid}/series?days=1`, '/api/incidents', '/api/history?days=7', '/api/reports?period=weekly', '/api/reports.csv?period=weekly', '/api/live-alerts', '/api/auth/state'])
    assert.equal((await viewer.get(p)).status, 200, 'GET ' + p);
  const writes = [['POST', '/api/monitors', { name: 'X', type: 'tcp', target: '127.0.0.1', port: 80 }], ['PUT', `/api/monitors/${mid}`, { name: 'Renamed' }], ['POST', `/api/monitors/${mid}/pause`], ['DELETE', `/api/monitors/${mid}`]];
  for (const [m, p, b] of writes) assert.equal((await viewer.call(m, p, b)).status, 403, m + ' ' + p);
  const after = (await admin.get(`/api/monitors/${mid}`)).data; assert.equal(after.name, 'Shared monitor'); assert.equal(after.paused, false);
});

test('viewer and editor are both locked out of every admin-only area', async () => {
  for (const [who, c] of [['viewer', viewer], ['editor', editor]])
    for (const [m, p, b] of ADMIN_ONLY) assert.equal((await c.call(m, p, b)).status, 403, `${who} ${m} ${p}`);
  assert.equal((await admin.get('/api/team')).data.length >= 3, true, 'nothing above changed the team');
});

test('editor: can add, edit, pause and delete monitors', async () => {
  const c = await editor.post('/api/monitors', { name: 'Editor monitor', type: 'tcp', target: '127.0.0.1', port: live.port }); assert.equal(c.status, 200);
  const id = c.data.id;
  assert.equal((await editor.put(`/api/monitors/${id}`, { name: 'Editor monitor 2', interval: 600 })).data.name, 'Editor monitor 2');
  assert.equal((await editor.post(`/api/monitors/${id}/pause`)).data.paused, true);
  assert.equal((await editor.del(`/api/monitors/${id}`)).status, 200);
  assert.equal((await editor.get(`/api/monitors/${id}`)).status, 404);
});

test('admin: can use every admin area', async () => {
  for (const p of ['/api/settings', '/api/events', '/api/team', '/api/data/info', '/api/data/count']) assert.equal((await admin.get(p)).status, 200, p);
});

test('team rules: valid roles only, no duplicates, no self-demotion or self-removal', async () => {
  const add = b => admin.post('/api/team', { name: 'T', email: 'rules@example.test', password: 'Abcdefghij12', role: 'viewer', ...b });
  assert.equal((await add({ role: 'superuser' })).status, 400); assert.equal((await add({ password: 'short' })).status, 400); assert.equal((await add({ email: 'bad' })).status, 400);
  assert.equal((await add({})).status, 200); assert.equal((await add({})).status, 409);
  assert.equal((await admin.put('/api/team/rules@example.test', { role: 'owner' })).status, 400);
  assert.equal((await admin.put('/api/team/ghost@example.test', { role: 'viewer' })).status, 404);
  assert.equal((await admin.put('/api/team/admin@example.test', { role: 'viewer' })).status, 400, 'cannot remove own admin access');
  assert.equal((await admin.del('/api/team/admin@example.test')).status, 400, 'cannot remove own account');
  assert.equal((await admin.get('/api/auth/state')).data.role, 'admin');
});

test('a role change takes effect on the very next request', async () => {
  const c = await h.addUser(srv, admin, 'viewer', 'promoted@example.test');
  const probe = () => c.post('/api/monitors', { name: 'Promoted ' + Math.random(), type: 'tcp', target: '127.0.0.1', port: live.port });
  assert.equal((await probe()).status, 403);
  assert.equal((await admin.put('/api/team/promoted@example.test', { role: 'editor' })).status, 200);
  const ok = await probe(); assert.equal(ok.status, 200);
  assert.equal((await admin.put('/api/team/promoted@example.test', { role: 'viewer' })).status, 200);
  assert.equal((await probe()).status, 403);
  assert.equal((await c.get('/api/settings')).status, 403);
  assert.equal((await admin.put('/api/team/promoted@example.test', { role: 'admin' })).status, 200);
  assert.equal((await c.get('/api/settings')).status, 200, 'promoted to admin');
});

test('removing a person ends their sessions and blocks new sign-ins', async () => {
  const c = await h.addUser(srv, admin, 'editor', 'leaver@example.test');
  assert.equal((await c.get('/api/monitors')).status, 200);
  assert.equal((await admin.del('/api/team/leaver@example.test')).status, 200);
  assert.equal((await c.get('/api/monitors')).status, 401);
  assert.equal((await srv.client().login('leaver@example.test')).status, 401);
  assert.equal((await admin.del('/api/team/leaver@example.test')).status, 404);
  const ev = (await admin.get('/api/events')).data; assert.ok(ev.some(e => e.type === 'team_member_removed' && e.email === 'leaver@example.test' && e.by === 'admin@example.test'));
});
