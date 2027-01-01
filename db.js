'use strict';
// NexusWatch storage layer: everything lives in one SQLite database (data/nexuswatch.db).
// Uses better-sqlite3 when it is installed, otherwise Node's built-in node:sqlite (Node 22.13 or newer).
const fs = require('fs'), path = require('path'), zlib = require('zlib'), { once } = require('events'), { pipeline } = require('stream/promises'), { StringDecoder } = require('string_decoder');

const SCHEMA_VERSION = 1;
const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS invites (email TEXT PRIMARY KEY, token_hash TEXT NOT NULL, exp INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS users (email TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL,
  must_change INTEGER NOT NULL DEFAULT 0, totp_on INTEGER NOT NULL DEFAULT 0, totp TEXT, totp_pending TEXT, created_at INTEGER, totp_last INTEGER);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, email TEXT NOT NULL, exp INTEGER NOT NULL, created_at INTEGER, last_used INTEGER, ip TEXT, ua TEXT);
CREATE TABLE IF NOT EXISTS monitors (id TEXT PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL, target TEXT NOT NULL, port INTEGER, interval_s INTEGER NOT NULL,
  email TEXT, paused INTEGER NOT NULL DEFAULT 0, record TEXT, resolver TEXT, warn TEXT, strict INTEGER, created_at INTEGER);
CREATE TABLE IF NOT EXISTS monitor_archive (id TEXT PRIMARY KEY, name TEXT, type TEXT, target TEXT, deleted_at INTEGER);
CREATE TABLE IF NOT EXISTS monitor_state (monitor_id TEXT PRIMARY KEY, state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS checks (monitor_id TEXT NOT NULL, t INTEGER NOT NULL, ok INTEGER NOT NULL, ms INTEGER, err TEXT, PRIMARY KEY (monitor_id, t)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS rollup_hourly (monitor_id TEXT NOT NULL, hour TEXT NOT NULL, n INTEGER NOT NULL, ok INTEGER NOT NULL, sum_ms INTEGER NOT NULL, max_ms INTEGER NOT NULL, PRIMARY KEY (monitor_id, hour)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS rollup_daily (monitor_id TEXT NOT NULL, day TEXT NOT NULL, n INTEGER NOT NULL, ok INTEGER NOT NULL, sum_ms INTEGER NOT NULL, max_ms INTEGER NOT NULL, PRIMARY KEY (monitor_id, day)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, monitor_id TEXT, name TEXT, start_t INTEGER NOT NULL, end_t INTEGER, reason TEXT);
CREATE INDEX IF NOT EXISTS incidents_start ON incidents (start_t);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER NOT NULL, type TEXT NOT NULL, monitor_id TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS events_t ON events (t);
CREATE INDEX IF NOT EXISTS events_monitor ON events (monitor_id, t);
CREATE TABLE IF NOT EXISTS rate_limits (key TEXT PRIMARY KEY, n INTEGER NOT NULL, first_t INTEGER NOT NULL, last_t INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS recovery_codes (email TEXT NOT NULL, code_hash TEXT NOT NULL, used_at INTEGER, PRIMARY KEY (email, code_hash));
CREATE TABLE IF NOT EXISTS login_codes (id TEXT PRIMARY KEY, email TEXT NOT NULL, code_hash TEXT NOT NULL, exp INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, sends INTEGER NOT NULL DEFAULT 1, sent_at INTEGER NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS trusted_browsers (token_hash TEXT PRIMARY KEY, email TEXT NOT NULL, created INTEGER NOT NULL, last_used INTEGER NOT NULL, exp INTEGER NOT NULL, ip TEXT, ua TEXT);
CREATE TABLE IF NOT EXISTS known_ips (email TEXT NOT NULL, ip TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, PRIMARY KEY (email, ip));
CREATE TABLE IF NOT EXISTS probes (monitor_id TEXT NOT NULL, t INTEGER NOT NULL, ok INTEGER NOT NULL, ms INTEGER, status INTEGER, err TEXT, phase TEXT, dns INTEGER, conn INTEGER, tls INTEGER, ttfb INTEGER, ip TEXT, edge TEXT, PRIMARY KEY (monitor_id, t)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS agents (id TEXT PRIMARY KEY, name TEXT NOT NULL, region TEXT, token_hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, last_seen INTEGER, last_ip TEXT, version TEXT, paused INTEGER NOT NULL DEFAULT 0, offline_alerted INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS agent_checks (agent_id TEXT NOT NULL, monitor_id TEXT NOT NULL, t INTEGER NOT NULL, ok INTEGER NOT NULL, ms INTEGER, err TEXT, PRIMARY KEY (agent_id, monitor_id, t)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS agent_checks_t ON agent_checks (t);
CREATE TABLE IF NOT EXISTS agent_state (agent_id TEXT NOT NULL, monitor_id TEXT NOT NULL, state TEXT NOT NULL, PRIMARY KEY (agent_id, monitor_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, created INTEGER NOT NULL, channel TEXT NOT NULL, subject TEXT, body TEXT, meta TEXT, urgent INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0, next_try INTEGER, state TEXT NOT NULL DEFAULT 'pending', last_error TEXT, done_at INTEGER, mid TEXT);
CREATE INDEX IF NOT EXISTS outbox_due ON outbox (state, next_try);`;
const REQUIRED = ['meta', 'settings', 'users', 'sessions', 'monitors', 'monitor_state', 'checks', 'rollup_hourly', 'rollup_daily', 'incidents', 'events'];

function openDriver(file) {
  if (process.env.NEXUSWATCH_SQLITE !== 'builtin') {
    try { const D = require('better-sqlite3'); return { db: new D(file), driver: 'better-sqlite3' }; }
    catch (e) { if (!(e.code === 'MODULE_NOT_FOUND' || /bindings|NODE_MODULE_VERSION|invalid ELF|not a valid Win32/i.test(String(e.message)))) throw e; }
  }
  try { const { DatabaseSync } = require('node:sqlite'); return { db: new DatabaseSync(file), driver: 'node:sqlite' }; }
  catch (e) { throw new Error('NexusWatch needs SQLite. Run "npm install" (installs better-sqlite3), or use Node 22.13 or newer, which has it built in. (' + e.message + ')'); }
}
const ymd = t => new Date(t).toISOString().slice(0, 10);
const sqlStr = s => "'" + String(s).replace(/'/g, "''") + "'";

function createStore(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, 'nexuswatch.db'), fresh = !fs.existsSync(file);
  const { db, driver } = openDriver(file);
  if (fresh) db.exec('PRAGMA auto_vacuum = INCREMENTAL');
  db.exec('PRAGMA journal_mode = WAL'); db.exec('PRAGMA synchronous = NORMAL'); db.exec('PRAGMA busy_timeout = 5000');
  db.exec(SCHEMA); db.exec('PRAGMA user_version = ' + SCHEMA_VERSION);
  const cache = new Map(), P = sql => { let s = cache.get(sql); if (!s) cache.set(sql, s = db.prepare(sql)); return s; };
  const run = (sql, ...a) => P(sql).run(...a), get = (sql, ...a) => P(sql).get(...a), all = (sql, ...a) => P(sql).all(...a);
  let depth = 0;
  const tx = fn => { if (depth) return fn(); depth++; db.exec('BEGIN IMMEDIATE'); try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { try { db.exec('ROLLBACK'); } catch {} throw e; } finally { depth--; } };
  const addCol = (tbl, col, def) => { if (!all(`PRAGMA table_info(${tbl})`).some(c => c.name === col)) db.exec(`ALTER TABLE ${tbl} ADD COLUMN ${col} ${def}`); }; // databases made before v3.3 get the new columns
  addCol('sessions', 'created_at', 'INTEGER'); addCol('sessions', 'last_used', 'INTEGER'); addCol('sessions', 'ip', 'TEXT'); addCol('sessions', 'ua', 'TEXT'); addCol('users', 'totp_last', 'INTEGER');
  addCol('incidents', 'ack_by', 'TEXT'); addCol('incidents', 'ack_t', 'INTEGER'); addCol('agents', 'country', 'TEXT'); addCol('agents', 'kind', "TEXT NOT NULL DEFAULT 'agent'"); addCol('monitors', 'regions', 'TEXT'); addCol('monitors', 'keyword', 'TEXT'); addCol('monitors', 'expect', 'TEXT'); addCol('monitors', 'confirm', 'INTEGER');
  const i = v => (v === undefined || v === null ? null : v === true ? 1 : v === false ? 0 : v);
  const strip = s => { const { history, hourly, daily, ...st } = s; return JSON.stringify(st); };
  const cnt = {}; const counted = (k, sql, ttl = 60000) => { const c = cnt[k]; if (c && Date.now() - c.t < ttl) return c.v; const v = get(sql).c; cnt[k] = { t: Date.now(), v }; return v; };
  if (!get("SELECT 1 x FROM meta WHERE key='created_at'")) run("INSERT INTO meta(key,value) VALUES('created_at',?)", String(Date.now()));

  const store = {
    file, driver, tx, all, get, run, SCHEMA_VERSION,
    isEmpty: () => !get('SELECT COUNT(*) c FROM monitors').c && !get('SELECT COUNT(*) c FROM users').c && !get("SELECT 1 x FROM meta WHERE key='imported'"),
    meta: (k, v) => v === undefined ? get('SELECT value FROM meta WHERE key=?', k)?.value : run('INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', k, String(v)),

    // ---- configuration: monitors, users, settings, sessions ----
    loadConfig() {
      return {
        settings: Object.fromEntries(all('SELECT key,value FROM settings').map(r => [r.key, r.value])),
        users: all('SELECT * FROM users ORDER BY created_at, rowid').map(u => ({ name: u.name, email: u.email, role: u.role, salt: u.salt, hash: u.hash, mustChange: !!u.must_change, totpOn: !!u.totp_on, totp: u.totp || '', totpPending: u.totp_pending || '', totpLast: u.totp_last || 0, createdAt: u.created_at })),
        monitors: all('SELECT * FROM monitors ORDER BY created_at, rowid').map(m => { const o = { id: m.id, name: m.name, type: m.type, target: m.target, port: m.port, interval: m.interval_s, email: m.email || '', paused: !!m.paused };
          if (m.record) o.record = m.record; if (m.resolver) o.resolver = m.resolver; if (m.warn != null) o.warn = m.warn; if (m.strict != null) o.strict = !!m.strict;
          if (m.keyword) o.keyword = m.keyword; if (m.expect) o.expect = m.expect; if (m.confirm != null) o.confirm = m.confirm; if (m.regions != null) { try { o.regions = JSON.parse(m.regions); } catch {} } return o; }),
        sessions: Object.fromEntries(all('SELECT * FROM sessions').map(s => [s.token_hash, { email: s.email, exp: s.exp, created: s.created_at || 0, last: s.last_used || 0, ip: s.ip || '', ua: s.ua || '' }]))
      };
    },
    saveConfig(cfg) {
      tx(() => {
        run('DELETE FROM settings'); for (const [k, v] of Object.entries(cfg.settings || {})) run('INSERT INTO settings(key,value) VALUES(?,?)', k, String(v ?? ''));
        for (const u of cfg.users || []) run(`INSERT INTO users(email,name,role,salt,hash,must_change,totp_on,totp,totp_pending,created_at,totp_last) VALUES(?,?,?,?,?,?,?,?,?,?,?)
          ON CONFLICT(email) DO UPDATE SET name=excluded.name, role=excluded.role, salt=excluded.salt, hash=excluded.hash, must_change=excluded.must_change, totp_on=excluded.totp_on, totp=excluded.totp, totp_pending=excluded.totp_pending, totp_last=excluded.totp_last`,
          u.email, u.name, u.role || 'viewer', u.salt, u.hash, i(!!u.mustChange), i(!!u.totpOn), u.totp || '', u.totpPending || '', i(u.createdAt) ?? Date.now(), i(u.totpLast) ?? 0);
        const keep = new Set((cfg.users || []).map(u => u.email)); for (const r of all('SELECT email FROM users')) if (!keep.has(r.email)) for (const q of ['DELETE FROM users WHERE email=?', 'DELETE FROM recovery_codes WHERE email=?', 'DELETE FROM trusted_browsers WHERE email=?', 'DELETE FROM known_ips WHERE email=?', 'DELETE FROM login_codes WHERE email=?']) run(q, r.email);
        const ids = new Set((cfg.monitors || []).map(m => m.id));
        for (const r of all('SELECT id,name,type,target FROM monitors')) if (!ids.has(r.id)) { // a deleted monitor keeps its history; remember who it was
          run('INSERT OR REPLACE INTO monitor_archive(id,name,type,target,deleted_at) VALUES(?,?,?,?,?)', r.id, r.name, r.type, r.target, Date.now()); run('DELETE FROM monitors WHERE id=?', r.id); run('DELETE FROM monitor_state WHERE monitor_id=?', r.id); }
        for (const m of cfg.monitors || []) run(`INSERT INTO monitors(id,name,type,target,port,interval_s,email,paused,record,resolver,warn,strict,created_at,regions,keyword,expect,confirm) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
          ON CONFLICT(id) DO UPDATE SET name=excluded.name, type=excluded.type, target=excluded.target, port=excluded.port, interval_s=excluded.interval_s, email=excluded.email, paused=excluded.paused, record=excluded.record, resolver=excluded.resolver, warn=excluded.warn, strict=excluded.strict, regions=excluded.regions, keyword=excluded.keyword, expect=excluded.expect, confirm=excluded.confirm`,
          m.id, m.name, m.type, m.target, i(m.port), m.interval, m.email || '', i(!!m.paused), m.record ?? null, m.resolver ?? null, m.warn ?? null, i(m.strict), Date.now(), Array.isArray(m.regions) ? JSON.stringify(m.regions) : null, m.keyword || null, m.expect || null, i(m.confirm));
        run('DELETE FROM sessions'); const now = Date.now(); for (const [h, s] of Object.entries(cfg.sessions || {})) if (s.exp > now) run('INSERT INTO sessions(token_hash,email,exp,created_at,last_used,ip,ua) VALUES(?,?,?,?,?,?,?)', h, s.email, s.exp, s.created || now, s.last || s.created || now, s.ip || null, s.ua || null);
      });
    },

    // ---- live state, check results and statistics ----
    loadState(monitors) {
      const S = {};
      for (const m of monitors) {
        let st = {}; try { st = JSON.parse(get('SELECT state FROM monitor_state WHERE monitor_id=?', m.id)?.state || '{}'); } catch {}
        const s = { status: 'pending', since: 0, fails: 0, lastCheck: 0, lastMs: null, lastErr: '', ...st, history: [], hourly: {}, daily: {} };
        s.history = all('SELECT t,ok,ms FROM checks WHERE monitor_id=? ORDER BY t DESC LIMIT 300', m.id).reverse().map(r => ({ t: r.t, ok: !!r.ok, ms: r.ms }));
        for (const r of all('SELECT hour,n,ok,sum_ms,max_ms FROM rollup_hourly WHERE monitor_id=? ORDER BY hour DESC LIMIT 744', m.id)) s.hourly[r.hour] = [r.n, r.ok, r.sum_ms, r.max_ms];
        for (const r of all('SELECT day,n,ok,sum_ms,max_ms FROM rollup_daily WHERE monitor_id=? ORDER BY day DESC LIMIT 366', m.id)) s.daily[r.day] = [r.n, r.ok, r.sum_ms, r.max_ms];
        if (s.history.length && s.lastCheck < s.history.at(-1).t) s.lastCheck = s.history.at(-1).t;
        S[m.id] = s;
      }
      return { S, incidents: store.incidents(36500, 500) };
    },
    commitCheck(id, r, s, hourKey, dayKey) { // one transaction: the result, the statistics it changes, and the monitor's state
      tx(() => {
        run('INSERT OR IGNORE INTO checks(monitor_id,t,ok,ms,err) VALUES(?,?,?,?,?)', id, r.t, r.ok ? 1 : 0, r.ms ?? null, r.err ? String(r.err).slice(0, 80) : null);
        const up = (tbl, col, key, b) => run(`INSERT INTO ${tbl}(monitor_id,${col},n,ok,sum_ms,max_ms) VALUES(?,?,?,?,?,?) ON CONFLICT(monitor_id,${col}) DO UPDATE SET n=excluded.n, ok=excluded.ok, sum_ms=excluded.sum_ms, max_ms=excluded.max_ms`, id, key, b[0], b[1], b[2] || 0, b[3] || 0);
        if (s.hourly[hourKey]) up('rollup_hourly', 'hour', hourKey, s.hourly[hourKey]); if (s.daily[dayKey]) up('rollup_daily', 'day', dayKey, s.daily[dayKey]);
        run('INSERT INTO monitor_state(monitor_id,state) VALUES(?,?) ON CONFLICT(monitor_id) DO UPDATE SET state=excluded.state', id, strip(s));
      });
    },
    saveAllState(S) { tx(() => { for (const [id, s] of Object.entries(S)) run('INSERT INTO monitor_state(monitor_id,state) VALUES(?,?) ON CONFLICT(monitor_id) DO UPDATE SET state=excluded.state', id, strip(s)); }); },
    saveStates(states) { tx(() => { for (const [id, st] of Object.entries(states)) run('INSERT INTO monitor_state(monitor_id,state) VALUES(?,?) ON CONFLICT(monitor_id) DO UPDATE SET state=excluded.state', id, JSON.stringify(st)); }); },

    // ---- probe details (where each check spent its time or failed); short-lived, used by Attack watch ----
    addProbe(id, t, ok, ms, p) { run('INSERT OR IGNORE INTO probes(monitor_id,t,ok,ms,status,err,phase,dns,conn,tls,ttfb,ip,edge) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)', id, t, ok ? 1 : 0, i(ms), i(p.status), p.err ? String(p.err).slice(0, 60) : null, p.phase ?? null, i(p.dns), i(p.conn), i(p.tls), i(p.ttfb), p.ip ?? null, p.edge || null); },
    probes(id, since) { return all('SELECT t,ok,ms,status,err,phase,dns,conn,tls,ttfb,ip,edge FROM probes WHERE monitor_id=? AND t>=? ORDER BY t', id, since); },
    pruneProbes(days) { return run('DELETE FROM probes WHERE t < ?', Date.now() - days * 864e5); },
    dropProbes(id) { run('DELETE FROM probes WHERE monitor_id=?', id); },

    // ---- locations: probe agents in other places, and what they report ----
    agents: () => all('SELECT id,name,region,country,kind,created_at,last_seen,last_ip,version,paused,offline_alerted FROM agents ORDER BY created_at, rowid'),
    agentByToken: h => get('SELECT id,name,region,paused FROM agents WHERE token_hash=?', h),
    addAgent(a) { run('INSERT INTO agents(id,name,region,country,kind,token_hash,created_at) VALUES(?,?,?,?,?,?,?)', a.id, a.name, a.region || '', a.country || null, a.kind || 'agent', a.tokenHash, Date.now()); },
    editAgent(id, f) { if (f.name !== undefined) run('UPDATE agents SET name=? WHERE id=?', f.name, id); if (f.region !== undefined) run('UPDATE agents SET region=? WHERE id=?', f.region, id); if (f.country !== undefined) run('UPDATE agents SET country=? WHERE id=?', f.country || null, id); if (f.paused !== undefined) run('UPDATE agents SET paused=? WHERE id=?', f.paused ? 1 : 0, id); if (f.tokenHash) run('UPDATE agents SET token_hash=? WHERE id=?', f.tokenHash, id); if (f.offlineAlerted !== undefined) run('UPDATE agents SET offline_alerted=? WHERE id=?', f.offlineAlerted ? 1 : 0, id); },
    seenAgent(id, t, ip, version) { run('UPDATE agents SET last_seen=?, last_ip=?, version=? WHERE id=?', t, ip || null, version || null, id); },
    removeAgent(id) { tx(() => { run('DELETE FROM agents WHERE id=?', id); run('DELETE FROM agent_checks WHERE agent_id=?', id); run('DELETE FROM agent_state WHERE agent_id=?', id); }); },
    addAgentChecks(id, rows) { tx(() => { for (const r of rows) run('INSERT OR IGNORE INTO agent_checks(agent_id,monitor_id,t,ok,ms,err) VALUES(?,?,?,?,?,?)', id, r.mid, r.t, r.ok ? 1 : 0, i(r.ms), r.err ? String(r.err).slice(0, 60) : null); }); },
    agentAvail(since) { return all('SELECT agent_id, monitor_id, COUNT(*) n, SUM(ok) ok, ROUND(AVG(CASE WHEN ok=1 THEN ms END)) ms FROM agent_checks WHERE t>=? GROUP BY agent_id, monitor_id', since); },
    agentRecent(id, mid, n = 20) { return all('SELECT t,ok,ms,err FROM agent_checks WHERE agent_id=? AND monitor_id=? ORDER BY t DESC LIMIT ?', id, mid, n); },
    agentStates: () => all('SELECT agent_id,monitor_id,state FROM agent_state'),
    setAgentState(id, mid, st) { run('INSERT INTO agent_state(agent_id,monitor_id,state) VALUES(?,?,?) ON CONFLICT(agent_id,monitor_id) DO UPDATE SET state=excluded.state', id, mid, JSON.stringify(st)); },
    pruneAgentChecks(days) { return run('DELETE FROM agent_checks WHERE t < ?', Date.now() - days * 864e5); },

    // ---- alert outbox: every alert is written down before it is sent, and kept until it is delivered ----
    outboxAdd(r) { return Number(run("INSERT INTO outbox(created,channel,subject,body,meta,urgent,attempts,next_try,state,mid) VALUES(?,?,?,?,?,?,0,?,'pending',?)", r.created, r.channel, r.subject, r.body, r.meta, r.urgent ? 1 : 0, r.created + 300000, r.mid ?? null).lastInsertRowid); },
    outboxDone(id, state, attempts, err) { run('UPDATE outbox SET state=?, attempts=?, last_error=?, done_at=?, next_try=NULL WHERE id=?', state, attempts, err ? String(err).slice(0, 200) : null, Date.now(), id); },
    outboxFail(id, attempts, err, next) { run('UPDATE outbox SET attempts=?, last_error=?, next_try=? WHERE id=?', attempts, String(err).slice(0, 200), next, id); },
    outboxDue: (now, n) => all("SELECT id,created,channel,subject,body,meta,urgent,attempts,mid FROM outbox WHERE state='pending' AND next_try<=? ORDER BY next_try LIMIT ?", now, n),
    outboxProblems(since, n = 25) { return all("SELECT id,created,channel,subject,attempts,state,last_error,next_try FROM outbox WHERE created>=? AND ((state='pending' AND attempts>=3) OR state IN ('failed','expired')) ORDER BY created DESC LIMIT ?", since, n); },
    outboxCounts(since) { return get("SELECT SUM(CASE WHEN state='pending' AND attempts>=3 THEN 1 ELSE 0 END) retrying, SUM(CASE WHEN state IN ('failed','expired') THEN 1 ELSE 0 END) failed FROM outbox WHERE created>=?", since); },
    outboxRetryNow(now, maxAge) { return run("UPDATE outbox SET state='pending', attempts=CASE WHEN attempts<3 THEN 3 ELSE attempts END, next_try=? WHERE created>=? AND (state='failed' OR (state='pending' AND attempts>=3))", now, now - maxAge); },
    outboxDismiss() { return run("UPDATE outbox SET state='dismissed' WHERE state IN ('failed','expired')"); },
    pruneOutbox() { run("DELETE FROM outbox WHERE state IN ('sent','dismissed') AND created < ?", Date.now() - 7 * 864e5); run('DELETE FROM outbox WHERE created < ?', Date.now() - 30 * 864e5); },

    // ---- incidents and events ----
    openIncident(x) { run('INSERT OR REPLACE INTO incidents(id,monitor_id,name,start_t,end_t,reason) VALUES(?,?,?,?,?,?)', x.id, x.mid, x.name, x.start, i(x.end), x.reason ?? null); },
    ackIncident(id, by, t) { run('UPDATE incidents SET ack_by=?, ack_t=? WHERE id=?', by, t, id); },
    closeIncident(id, t) { run('UPDATE incidents SET end_t=? WHERE id=?', t, id); },
    incidents(days = 365, limit = 5000) {
      return all('SELECT id, monitor_id, name, start_t, end_t, reason, ack_by, ack_t FROM incidents WHERE start_t >= ? OR end_t IS NULL ORDER BY start_t DESC LIMIT ?', Date.now() - days * 864e5, limit)
        .map(r => ({ id: r.id, mid: r.monitor_id, name: r.name, start: r.start_t, end: r.end_t, reason: r.reason, ackBy: r.ack_by, ackAt: r.ack_t }));
    },
    addEvent(ev) { const { t, type, ...rest } = ev; run('INSERT INTO events(t,type,monitor_id,data) VALUES(?,?,?,?)', t, type, rest.mid ?? null, JSON.stringify(rest)); },
    events(days = 365, limit = 300, o = {}) {
      const where = ['t >= ?'], args = [Date.now() - days * 864e5];
      if (o.types) { where.push(`type IN (${o.types.map(() => '?').join(',')})`); args.push(...o.types); }
      if (o.mid) { where.push('monitor_id = ?'); args.push(o.mid); }
      args.push(limit === Infinity ? -1 : limit);
      return all(`SELECT t, type, data FROM events WHERE ${where.join(' AND ')} ORDER BY t DESC, id DESC LIMIT ?`, ...args).map(r => ({ t: r.t, type: r.type, ...JSON.parse(r.data || '{}') }));
    },

    // ---- upkeep ----
    async purgeOld(days, archiveDir) { // whole months older than the retention period are written to a compressed CSV in archive/, then removed from the database
      const cutoff = Date.now() - days * 864e5; let deleted = 0; const months = [];
      run('DELETE FROM rollup_hourly WHERE hour < ?', new Date(cutoff).toISOString().slice(0, 13));
      const oldest = get('SELECT MIN(day) d FROM rollup_daily')?.d; if (!oldest) return { deleted, months };
      fs.mkdirSync(archiveDir, { recursive: true, mode: 0o700 });
      const names = new Map([...all('SELECT id,name FROM monitors'), ...all('SELECT id,name FROM monitor_archive')].map(r => [r.id, r.name]));
      const ids = all('SELECT DISTINCT monitor_id FROM rollup_daily').map(r => r.monitor_id);
      let [y, m] = oldest.slice(0, 7).split('-').map(Number);
      for (;; m++) { if (m > 12) { m = 1; y++; } const a = Date.UTC(y, m - 1, 1), b = Date.UTC(y, m, 1); if (b > cutoff) break;
        const label = `${y}-${String(m).padStart(2, '0')}`; let n = 0; const final = path.join(archiveDir, `checks-${label}.csv.gz`), tmp = final + '.tmp';
        const gz = zlib.createGzip({ level: 9 }), out = fs.createWriteStream(tmp); gz.pipe(out); const write = async s => { if (!gz.write(s)) await once(gz, 'drain'); };
        let head = false;
        for (const id of ids) for (const rows of store.checkBatches(id, a, b - 1)) { if (!head) { await write('time_iso,time_ms,monitor_id,monitor_name,result,response_ms,error\n'); head = true; }
          await write(rows.map(r => `${new Date(r.t).toISOString()},${r.t},${id},"${String(names.get(id) || '').replace(/"/g, '""')}",${r.ok ? 'success' : 'failed'},${r.ms ?? ''},${r.err ?? ''}`).join('\n') + '\n'); n += rows.length; }
        gz.end(); await once(out, 'finish');
        if (!n) { fs.rmSync(tmp, { force: true }); continue; }
        fs.renameSync(tmp, final); for (const id of ids) run('DELETE FROM checks WHERE monitor_id=? AND t>=? AND t<?', id, a, b); deleted += n; months.push({ month: label, rows: n });
      }
      if (deleted) { db.exec('PRAGMA incremental_vacuum'); db.exec('PRAGMA wal_checkpoint(TRUNCATE)'); cnt.checks = null; }
      return { deleted, months };
    },
    *checkBatches(id, from, to, size = 5000) { // keeps memory flat: results are read 5,000 at a time
      let last = from - 1; for (;;) { const rows = all('SELECT t,ok,ms,err FROM checks WHERE monitor_id=? AND t>? AND t<=? ORDER BY t LIMIT ?', id, last, to, size); if (!rows.length) return; yield rows; last = rows.at(-1).t; if (rows.length < size) return; }
    },
    monitorIds: () => [...new Set([...all('SELECT id FROM monitors'), ...all('SELECT id FROM monitor_archive'), ...all('SELECT DISTINCT monitor_id id FROM rollup_daily')].map(r => r.id))],
    monitorNames() { return new Map([...all('SELECT id,name,type,target FROM monitor_archive'), ...all('SELECT id,name,type,target FROM monitors')].map(r => [r.id, r])); },
    countChecks(from, to, ids) { let n = 0; for (const id of ids || store.monitorIds()) n += get('SELECT COUNT(*) c FROM checks WHERE monitor_id=? AND t>=? AND t<=?', id, from, to).c; return n; },
    rebuildRollups() {
      tx(() => {
        run('DELETE FROM rollup_hourly'); run('DELETE FROM rollup_daily'); const cut = Date.now() - 400 * 864e5;
        const agg = (fmt, tbl, col, where) => run(`INSERT INTO ${tbl}(monitor_id,${col},n,ok,sum_ms,max_ms) SELECT monitor_id, strftime('${fmt}', t/1000, 'unixepoch') k, COUNT(*), SUM(ok), COALESCE(SUM(CASE WHEN ok=1 AND ms IS NOT NULL THEN ms ELSE 0 END),0), COALESCE(MAX(CASE WHEN ok=1 THEN ms END),0) FROM checks ${where} GROUP BY monitor_id, k`, ...(where ? [cut] : []));
        agg('%Y-%m-%dT%H', 'rollup_hourly', 'hour', 'WHERE t >= ?'); agg('%Y-%m-%d', 'rollup_daily', 'day', '');
      });
    },
    info() {
      const sz = f => { try { return fs.statSync(f).size; } catch { return 0; } };
      return { driver, schema: SCHEMA_VERSION, dbBytes: sz(file), walBytes: sz(file + '-wal'), checks: counted('checks', 'SELECT COUNT(*) c FROM checks'), events: counted('events', 'SELECT COUNT(*) c FROM events', 5000),
        incidents: counted('inc', 'SELECT COUNT(*) c FROM incidents', 5000), monitors: get('SELECT COUNT(*) c FROM monitors').c, users: get('SELECT COUNT(*) c FROM users').c, oldest: get('SELECT MIN(day) d FROM rollup_daily')?.d || null };
    },
    async backupGz(dest) { // a consistent copy of the whole database, compressed; live sessions, pending sign-in codes, rate-limit counters and remembered browsers are removed from the copy
      const tmp = dest + '.copy.db'; fs.rmSync(tmp, { force: true });
      try {
        db.exec('VACUUM INTO ' + sqlStr(tmp));
        const c = openDriver(tmp).db; try { for (const t of ['sessions', 'login_codes', 'rate_limits', 'trusted_browsers']) c.exec('DELETE FROM ' + t); c.exec('PRAGMA journal_mode = DELETE'); } finally { c.close(); }
        await pipeline(fs.createReadStream(tmp), zlib.createGzip({ level: 6 }), fs.createWriteStream(dest + '.tmp')); fs.renameSync(dest + '.tmp', dest);
      } finally { fs.rmSync(tmp, { force: true }); fs.rmSync(dest + '.tmp', { force: true }); }
    },
    close() { try { db.exec('PRAGMA wal_checkpoint(TRUNCATE)'); } catch {} try { db.close(); } catch {} }
  };
  return store;
}

// ---------- backups on disk ----------
function listBackups(dir) {
  try { return fs.readdirSync(dir).filter(f => /^nexuswatch-[\w.-]+\.db\.gz$/.test(f)).map(f => { const s = fs.statSync(path.join(dir, f)); return { name: f, size: s.size, t: s.mtimeMs }; }).sort((a, b) => b.t - a.t); } catch { return []; }
}
function pruneBackups(dir, keep) { for (const b of listBackups(dir).slice(keep)) fs.rmSync(path.join(dir, b.name), { force: true }); }

// ---------- restore (run with the app stopped: npm run restore -- <backup file>) ----------
async function restoreFromBackup(src, dir) {
  if (!src || !fs.existsSync(src)) throw new Error('Backup file not found: ' + src);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = path.join(dir, 'restore-check.db'); fs.rmSync(tmp, { force: true });
  if (/\.gz$/i.test(src)) await pipeline(fs.createReadStream(src), zlib.createGunzip(), fs.createWriteStream(tmp)); else fs.copyFileSync(src, tmp);
  const head = Buffer.alloc(16); const fd = fs.openSync(tmp, 'r'); fs.readSync(fd, head, 0, 16, 0); fs.closeSync(fd);
  if (head.toString('latin1', 0, 15) !== 'SQLite format 3') { fs.rmSync(tmp, { force: true }); throw new Error('That file is not a NexusWatch backup (not an SQLite database).'); }
  const c = openDriver(tmp).db; let counts;
  try {
    const ok = c.prepare('PRAGMA integrity_check').all().map(r => Object.values(r)[0]);
    if (ok.length !== 1 || ok[0] !== 'ok') throw new Error('The backup is damaged: ' + ok.slice(0, 3).join('; '));
    const tables = new Set(c.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(r => r.name)), missing = REQUIRED.filter(t => !tables.has(t));
    if (missing.length) throw new Error('This does not look like a NexusWatch backup (missing tables: ' + missing.join(', ') + ').');
    counts = { monitors: c.prepare('SELECT COUNT(*) c FROM monitors').get().c, users: c.prepare('SELECT COUNT(*) c FROM users').get().c, checks: c.prepare('SELECT COUNT(*) c FROM checks').get().c, events: c.prepare('SELECT COUNT(*) c FROM events').get().c };
    c.exec('PRAGMA journal_mode = DELETE');
  } finally { c.close(); }
  const live = path.join(dir, 'nexuswatch.db'), stamp = new Date().toISOString().replace(/[:.]/g, '-'); let kept = null;
  if (fs.existsSync(live)) { kept = path.join(dir, `before-restore-${stamp}.db`); fs.renameSync(live, kept); for (const x of ['-wal', '-shm']) fs.rmSync(live + x, { force: true }); }
  fs.renameSync(tmp, live);
  return { counts, kept };
}

// ---------- one-time import of the file-based storage used before v3 (config.json, stats.json, logs/) ----------
function importLegacy(store, dir, log = () => {}) {
  const readJson = f => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return null; } };
  const cfgF = path.join(dir, 'config.json'), logsDir = path.join(dir, 'logs');
  const cfg = readJson(cfgF) || readJson(cfgF + '.bak'), logNames = fs.existsSync(logsDir) ? fs.readdirSync(logsDir).filter(f => /^(checks|events)-\d{4}-\d\d\.log(\.gz)?$/.test(f)) : [];
  if (!cfg && !logNames.length) return null;
  const snap = readJson(path.join(dir, 'stats.json')) || readJson(path.join(dir, 'stats.json.bak')), sum = { monitors: 0, users: 0, checks: 0, events: 0, incidents: 0 };
  if (cfg) { store.saveConfig({ monitors: cfg.monitors || [], settings: cfg.settings || {}, users: cfg.users || [], sessions: cfg.sessions || {} }); sum.monitors = (cfg.monitors || []).length; sum.users = (cfg.users || []).length; }
  const eachLine = (f, fn) => {
    if (f.endsWith('.gz')) { for (const l of zlib.gunzipSync(fs.readFileSync(f)).toString('utf8').split('\n')) if (l) fn(l); return; }
    const fd = fs.openSync(f, 'r'), buf = Buffer.alloc(1 << 20), dec = new StringDecoder('utf8'); let rest = '';
    try { for (;;) { const n = fs.readSync(fd, buf, 0, buf.length, null); if (!n) break; const parts = (rest + dec.write(buf.subarray(0, n))).split('\n'); rest = parts.pop(); for (const l of parts) if (l) fn(l); } } finally { fs.closeSync(fd); }
    if (rest) fn(rest);
  };
  const parseCheck = line => { if (line.charCodeAt(0) === 123) { try { return JSON.parse(line); } catch { return null; } } const p = line.split('\t'), t = +p[0]; return t ? { t, m: p[1], ok: p[2] === '1', ms: p[3] === '' || p[3] === undefined ? null : +p[3], err: p[4] || '' } : null; };
  const sorted = kind => logNames.filter(f => f.startsWith(kind + '-')).sort(), relevant = [];
  let batch = []; const flush = () => { if (!batch.length) return; const b = batch; batch = []; store.tx(() => { for (const r of b) store.run('INSERT OR IGNORE INTO checks(monitor_id,t,ok,ms,err) VALUES(?,?,?,?,?)', r.m, r.t, r.ok ? 1 : 0, r.ms ?? null, r.err ? String(r.err).slice(0, 80) : null); }); };
  for (const f of sorted('checks')) eachLine(path.join(logsDir, f), l => { const r = parseCheck(l); if (!r || !r.m || !(r.t > 0)) return; batch.push(r); sum.checks++; if (batch.length >= 20000) flush(); });
  flush();
  const ev = []; const flushEv = () => { const b = ev.splice(0); if (b.length) store.tx(() => { for (const e of b) store.addEvent(e); }); };
  const KEEP = new Set(['dns_baseline', 'dns_change', 'expiry_alert', 'expiry_renewed', 'cert_issuer_changed', 'incident_open', 'incident_close']);
  for (const f of sorted('events')) eachLine(path.join(logsDir, f), l => { let e; try { e = JSON.parse(l); } catch { return; } if (!e || !e.type || !(e.t > 0)) return; ev.push(e); sum.events++; if (KEEP.has(e.type)) relevant.push(e); if (ev.length >= 20000) flushEv(); });
  flushEv(); relevant.sort((a, b) => a.t - b.t);
  const since = snap?.t || 0, states = {}, inc = new Map();
  for (const [id, s] of Object.entries(snap?.state || {})) { const { history, hourly, daily, ...st } = s; states[id] = st; }
  for (const x of snap?.incidents || []) inc.set(x.id, { id: x.id, mid: x.mid, name: x.name, start: x.start, end: x.end, reason: x.reason });
  for (const e of relevant) {
    if (e.type === 'incident_open') { if (!inc.has(e.id)) inc.set(e.id, { id: e.id, mid: e.mid, name: e.name, start: e.t, end: null, reason: e.reason }); continue; }
    if (e.type === 'incident_close') { const x = inc.get(e.id); if (x && !x.end) x.end = e.t; continue; }
    if (e.t <= since || !e.mid) continue; const s = states[e.mid] ||= {};
    if (e.type === 'dns_baseline' || e.type === 'dns_change') { if (e.known) s.dns = { ...s.dns, baseline: e.records, known: e.known, ...(e.type === 'dns_change' ? { lastChange: { t: e.t, added: e.added, removed: e.removed } } : {}) }; else s.baseline = e.records; }
    else if (e.type === 'expiry_alert') s.alertedAt = Math.min(e.threshold, s.alertedAt ?? Infinity); else if (e.type === 'expiry_renewed') delete s.alertedAt; else if (e.type === 'cert_issuer_changed') s.issuer = e.to;
  }
  const ids = new Set((cfg?.monitors || []).map(m => m.id)); for (const id of Object.keys(states)) if (!ids.has(id)) delete states[id];
  store.saveStates(states); store.tx(() => { for (const x of inc.values()) store.openIncident(x); }); sum.incidents = inc.size;
  store.rebuildRollups(); store.meta('imported', JSON.stringify({ at: Date.now(), from: 'file storage', ...sum }));
  const dest = path.join(dir, 'legacy-files-' + new Date().toISOString().replace(/[:.]/g, '-')); fs.mkdirSync(dest, { recursive: true, mode: 0o700 });
  for (const f of ['config.json', 'config.json.bak', 'stats.json', 'stats.json.bak']) if (fs.existsSync(path.join(dir, f))) fs.renameSync(path.join(dir, f), path.join(dest, f));
  if (fs.existsSync(logsDir)) fs.renameSync(logsDir, path.join(dest, 'logs'));
  log(`Imported ${sum.monitors} monitors, ${sum.users} users, ${sum.checks.toLocaleString()} check results and ${sum.events.toLocaleString()} events. The old files were moved to ${dest}`);
  return { ...sum, moved: dest };
}

module.exports = { createStore, importLegacy, restoreFromBackup, listBackups, pruneBackups, openDriver, ymd, REQUIRED };
