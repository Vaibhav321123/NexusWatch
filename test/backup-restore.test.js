'use strict';
// Backups (manual, download, pruning) and restoring them with the app stopped, exactly as `npm run restore -- <file>` does.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), zlib = require('node:zlib'), crypto = require('node:crypto');
const h = require('./helpers');

let srv, admin, live, oldCookie, backupName;
const dbFile = () => path.join(srv.dir, 'nexuswatch.db');
const backups = () => fs.existsSync(path.join(srv.dir, 'backups')) ? fs.readdirSync(path.join(srv.dir, 'backups')).filter(f => f.endsWith('.db.gz')).sort() : [];
const sha = f => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
const names = c => c.call('GET', '/api/monitors').then(r => r.data.map(m => m.name).sort());

before(async () => {
  live = await h.tcpListener();
  ({ srv, admin } = await h.startWithAdmin({ env: { BACKUP_KEEP: '2' } }));
  await admin.put('/api/settings', { to: 'ops@example.test', hookUrl: 'https://example.test/hook-secret-value' });
  await admin.post('/api/monitors', { name: 'Kept monitor', type: 'tcp', target: '127.0.0.1', port: live.port });
  await h.waitFor(async () => (await admin.get('/api/data/count?range=all')).data.checks >= 1, { label: 'a stored check result' });
});
after(async () => { await live.close(); await srv.stop(); h.rmDir(srv.dir); });

test('backup now creates a compressed copy, lists it and logs it', async () => {
  const r = await admin.post('/api/data/backups'); assert.equal(r.status, 200); backupName = r.data.name;
  assert.match(backupName, /^nexuswatch-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d\.db\.gz$/);
  assert.ok(backups().includes(backupName));
  const info = (await admin.get('/api/data/info')).data; assert.ok(info.backups.some(b => b.name === backupName && b.size > 0)); assert.equal(info.backupKeep, 2); assert.ok(info.checks >= 1);
  assert.ok((await admin.get('/api/events')).data.some(e => e.type === 'backup_created' && e.file === backupName && e.by === 'admin@example.test'));
});

test('a downloaded backup is a healthy database with everything except sessions', async () => {
  const d = await admin.get('/api/data/backups/' + backupName); assert.equal(d.status, 200);
  const raw = zlib.gunzipSync(d.buf); assert.ok(h.isSqlite(raw), 'starts with the SQLite header');
  const f = path.join(srv.dir, 'inspect.db'); fs.writeFileSync(f, raw);
  h.readDb(f, (q) => {
    assert.deepEqual(q('PRAGMA integrity_check').map(r => Object.values(r)[0]), ['ok']);
    assert.deepEqual(q('SELECT name FROM monitors').map(r => r.name), ['Kept monitor']); assert.equal(q('SELECT email FROM users')[0].email, 'admin@example.test');
    assert.ok(q('SELECT COUNT(*) c FROM checks')[0].c >= 1); assert.ok(q('SELECT COUNT(*) c FROM events')[0].c >= 1);
    assert.equal(q('SELECT COUNT(*) c FROM sessions')[0].c, 0, 'live sign-ins are not copied into backups');
    const hook = q("SELECT value FROM settings WHERE key='hookUrl'")[0].value; assert.match(hook, /^enc:/); assert.ok(!hook.includes('hook-secret-value'));
  });
  h.readDb(dbFile(), q => assert.ok(q('SELECT COUNT(*) c FROM sessions')[0].c >= 1, 'the live database still has the admin session'));
  fs.rmSync(f);
  assert.ok(!raw.includes('hook-secret-value'));
});

test('backup downloads: unknown names and path tricks get 404, fresh backup works and leaves no temp file', async () => {
  for (const n of ['nexuswatch-missing.db.gz', '..%2F..%2Fsecret.key', '..%2Fnexuswatch.db', 'secret.key', 'nexuswatch-%2e%2e%2f%2e%2e%2fsecret.key'])
    assert.equal((await admin.get('/api/data/backups/' + n)).status, 404, n);
  const fresh = await admin.get('/api/data/backup.db.gz'); assert.equal(fresh.status, 200);
  assert.match(fresh.headers.get('content-type'), /gzip/); assert.match(fresh.headers.get('content-disposition'), /nexuswatch-backup-\d{4}-\d\d-\d\d\.db\.gz/);
  assert.ok(h.isSqlite(zlib.gunzipSync(fresh.buf)));
  await h.waitFor(() => !fs.readdirSync(srv.dir).some(f => f.startsWith('download-')), { label: 'the temporary download file to be removed' });
  const dl = (await admin.get('/api/events?limit=1000')).data.filter(e => e.type === 'backup_downloaded'); assert.ok(dl.length >= 1);
});

test('only the newest BACKUP_KEEP backups are kept', async () => {
  await h.sleep(1100); await admin.post('/api/data/backups'); await h.sleep(1100); const last = (await admin.post('/api/data/backups')).data.name;
  const left = backups(); assert.equal(left.length, 2); assert.ok(left.includes(last)); assert.ok(!left.includes(backupName), 'the oldest was removed');
  backupName = last;
});

test('restore puts the backed-up state back, keeps the old database aside, and signs everyone out', async () => {
  oldCookie = admin.cookie; assert.equal((await admin.get('/api/monitors')).status, 200);
  await admin.post('/api/monitors', { name: 'Added after backup', type: 'tcp', target: '127.0.0.1', port: live.port });
  await h.addUser(srv, admin, 'viewer', 'later@example.test');
  assert.deepEqual(await names(admin), ['Added after backup', 'Kept monitor']);
  const dir = srv.dir; await srv.stop();

  const r = await h.runRestore(path.join(dir, 'backups', backupName), dir);
  assert.equal(r.code, 0, r.output); assert.match(r.output, /Restored: 1 monitors, 1 users/); assert.match(r.output, /kept at .*before-restore-/);
  const kept = fs.readdirSync(dir).filter(f => f.startsWith('before-restore-')); assert.equal(kept.length, 1);
  h.readDb(path.join(dir, kept[0]), q => assert.equal(q('SELECT COUNT(*) c FROM monitors')[0].c, 2, 'the replaced database is intact'));
  assert.ok(!fs.existsSync(path.join(dir, 'nexuswatch.db-wal')) && !fs.existsSync(path.join(dir, 'restore-check.db')));

  srv = await h.startServer({ dir });
  const stale = srv.client(); stale.cookie = oldCookie; assert.equal((await stale.get('/api/monitors')).status, 401, 'old sessions are gone');
  admin = srv.client(); assert.equal((await admin.login('admin@example.test')).status, 200, 'same password still works');
  assert.deepEqual(await names(admin), ['Kept monitor']);
  assert.equal((await srv.client().login('later@example.test', h.PASSWORD)).status, 401, 'an account made after the backup is gone');
  assert.equal((await admin.get('/api/settings')).data.to, 'ops@example.test');
  assert.equal((await admin.get('/api/settings')).data.hookUrl, '********', 'encrypted settings are still readable with the same key');
  assert.ok((await admin.get('/api/data/count?range=all')).data.checks >= 1, 'check history came back');
});

test('an unpacked .db file can be restored too', async () => {
  const dir = srv.dir; await srv.stop();
  const plain = path.join(dir, 'plain-copy.db'); fs.writeFileSync(plain, zlib.gunzipSync(fs.readFileSync(path.join(dir, 'backups', backupName))));
  const r = await h.runRestore(plain, dir); assert.equal(r.code, 0, r.output); assert.match(r.output, /Restored: 1 monitors/);
  srv = await h.startServer({ dir }); admin = srv.client(); assert.equal((await admin.login('admin@example.test')).status, 200);
});

test('a bad backup is refused with a clear message and the live database is not touched', async () => {
  const dir = srv.dir; await srv.stop(); const before = sha(dbFile()), kept = () => fs.readdirSync(dir).filter(f => f.startsWith('before-restore-')).length, nKept = kept();
  const junk = path.join(dir, 'junk'); fs.mkdirSync(junk);
  const good = zlib.gunzipSync(fs.readFileSync(path.join(dir, 'backups', backupName)));
  fs.writeFileSync(path.join(junk, 'notes.txt'), 'this is not a database at all, just some text '.repeat(50));
  fs.writeFileSync(path.join(junk, 'notes.txt.gz'), zlib.gzipSync('text inside a gzip file'));
  fs.writeFileSync(path.join(junk, 'half.db'), good.subarray(0, Math.floor(good.length / 2)));
  { const f = path.join(junk, 'other.db'); const { db } = require('../db').openDriver(f); db.exec('CREATE TABLE unrelated (x TEXT); INSERT INTO unrelated VALUES (1)'); db.close(); }
  const cases = [[path.join(junk, 'nope.db.gz'), /not found/i], [path.join(junk, 'notes.txt'), /not a NexusWatch backup/i], [path.join(junk, 'notes.txt.gz'), /not a NexusWatch backup/i],
    [path.join(junk, 'other.db'), /missing tables/i], [path.join(junk, 'half.db'), /damaged|malformed|not a database|disk image/i]];
  for (const [file, re] of cases) { const r = await h.runRestore(file, dir); assert.equal(r.code, 1, file + '\n' + r.output); assert.match(r.output, /Restore failed/); assert.match(r.output, re, file); }
  assert.equal(sha(dbFile()), before, 'the live database is byte-for-byte unchanged'); assert.equal(kept(), nKept, 'no before-restore copy was made');
  srv = await h.startServer({ dir }); admin = srv.client(); assert.equal((await admin.login('admin@example.test')).status, 200, 'the app still starts normally');
});
