'use strict';
// Data extraction: streams check results, events, incidents and monitors as CSV or JSON Lines. Memory stays flat however much data there is.
const { Readable } = require('stream');

const COLS = {
  checks: ['time_iso', 'time_ms', 'monitor_id', 'monitor_name', 'type', 'target', 'result', 'response_ms', 'error'],
  events: ['time_iso', 'time_ms', 'event', 'monitor_id', 'monitor_name', 'details'],
  incidents: ['incident_id', 'monitor_id', 'monitor_name', 'started_iso', 'ended_iso', 'duration_ms', 'status', 'reason'],
  monitors: ['monitor_id', 'name', 'type', 'target', 'port', 'interval_seconds', 'alert_emails', 'paused', 'dns_record', 'dns_server', 'warning_days', 'strict_certificate_check', 'deleted']
};
const iso = t => (t == null ? '' : new Date(t).toISOString());
const cell = v => { if (v === null || v === undefined) return ''; let s = String(v); if (typeof v === 'string' && /^[=+\-@\t\r]/.test(s)) s = "'" + s; return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; }; // the apostrophe stops spreadsheet formula injection
const csvLine = (cols, row) => cols.map(c => cell(row[c])).join(',') + '\n';

function* rows(store, set, from, to) {
  const names = store.monitorNames();
  if (set === 'checks') {
    for (const id of store.monitorIds()) { const m = names.get(id) || {};
      for (const batch of store.checkBatches(id, from, to)) for (const r of batch) yield { time_iso: iso(r.t), time_ms: r.t, monitor_id: id, monitor_name: m.name || '', type: m.type || '', target: m.target || '', result: r.ok ? 'success' : 'failed', response_ms: r.ms, error: r.err || '' }; }
  } else if (set === 'events') {
    let last = 0; for (;;) { const b = store.all('SELECT id,t,type,monitor_id,data FROM events WHERE id>? AND t>=? AND t<=? ORDER BY id LIMIT 5000', last, from, to); if (!b.length) return;
      for (const e of b) yield { time_iso: iso(e.t), time_ms: e.t, event: e.type, monitor_id: e.monitor_id || '', monitor_name: names.get(e.monitor_id)?.name || '', details: e.data && e.data !== '{}' ? e.data : '' };
      last = b.at(-1).id; if (b.length < 5000) return; }
  } else if (set === 'incidents') {
    for (const r of store.all('SELECT id,monitor_id,name,start_t,end_t,reason FROM incidents WHERE start_t>=? AND start_t<=? ORDER BY start_t', from, to))
      yield { incident_id: r.id, monitor_id: r.monitor_id, monitor_name: r.name, started_iso: iso(r.start_t), ended_iso: iso(r.end_t), duration_ms: (r.end_t || Date.now()) - r.start_t, status: r.end_t ? 'resolved' : 'ongoing', reason: r.reason || '' };
  } else if (set === 'monitors') {
    for (const m of store.all('SELECT * FROM monitors ORDER BY created_at')) yield { monitor_id: m.id, name: m.name, type: m.type, target: m.target, port: m.port, interval_seconds: m.interval_s, alert_emails: m.email, paused: m.paused ? 'yes' : 'no', dns_record: m.record, dns_server: m.resolver, warning_days: m.warn, strict_certificate_check: m.strict == null ? '' : m.strict ? 'yes' : 'no', deleted: 'no' };
    for (const m of store.all('SELECT * FROM monitor_archive ORDER BY deleted_at')) yield { monitor_id: m.id, name: m.name, type: m.type, target: m.target, deleted: iso(m.deleted_at) };
  }
}

// a Readable of text chunks (about 2,000 rows each) in the chosen format
function stream(store, set, fmt, from, to) {
  const cols = COLS[set];
  return Readable.from((function* () {
    if (fmt === 'csv') yield '\ufeff' + cols.join(',') + '\n'; // the byte-order mark makes Excel read UTF-8 correctly
    let buf = [], n = 0;
    for (const r of rows(store, set, from, to)) { buf.push(fmt === 'csv' ? csvLine(cols, r) : JSON.stringify(r) + '\n'); if (++n % 2000 === 0) { yield buf.join(''); buf = []; } }
    if (buf.length) yield buf.join('');
  })());
}
function count(store, set, from, to) {
  if (set === 'checks') return store.countChecks(from, to);
  if (set === 'events') return store.get('SELECT COUNT(*) c FROM events WHERE t>=? AND t<=?', from, to).c;
  if (set === 'incidents') return store.get('SELECT COUNT(*) c FROM incidents WHERE start_t>=? AND start_t<=?', from, to).c;
  return store.get('SELECT COUNT(*) c FROM monitors').c + store.get('SELECT COUNT(*) c FROM monitor_archive').c;
}
function rangeOf(q) {
  const r = String(q.range || 'all'), now = Date.now();
  if (/^\d+$/.test(r)) return { from: now - Math.min(Number(r), 3650) * 864e5, to: now, label: 'last-' + r + '-days' };
  if (r === 'custom') { const f = Date.parse(String(q.from) + 'T00:00:00Z'), t = Date.parse(String(q.to) + 'T23:59:59.999Z'); if (!(f > 0) || !(t > 0) || t < f) return null; return { from: f, to: t, label: `${q.from}_to_${q.to}` }; }
  return { from: 0, to: 8.64e15, label: 'all-time' };
}
const readme = (info, range, by) => `NexusWatch data export
Created: ${new Date().toISOString()} by ${by}
Range: ${range.from ? iso(range.from) : 'the beginning'} to ${range.to > 8e15 ? 'now' : iso(range.to)}
All times are UTC (ISO 8601). The *_ms columns are milliseconds since 1 January 1970.

checks.csv      one row per check: result is success or failed, response_ms is empty when a check failed
events.csv      the audit trail: incidents, alerts sent, sign-ins, changes. details holds extra fields as JSON
incidents.csv   every outage with its start, end and reason
monitors.csv    the monitors that exist now, and those that were deleted
archive/        older check results that were moved out of the database, one compressed file per month (all-time exports only)

Rows in the database now: ${info.checks.toLocaleString()} check results, ${info.events.toLocaleString()} events, ${info.incidents.toLocaleString()} incidents.
`;
module.exports = { COLS, stream, count, rangeOf, readme };
