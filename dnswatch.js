'use strict';
// Every DNS record type of a website, watched together. Records are kept as "TYPE value" strings.
const FN = { NS: 'resolveNs', MX: 'resolveMx', A: 'resolve4', AAAA: 'resolve6', TXT: 'resolveTxt', CNAME: 'resolveCname' };
const dot = x => String(x).toLowerCase().replace(/\.$/, '');
const NORM = { NS: a => a.map(dot), MX: a => a.map(x => `${x.priority} ${dot(x.exchange)}`), A: a => a, AAAA: a => a.map(x => x.toLowerCase()), TXT: a => a.map(x => x.join('')), CNAME: a => a.map(dot) };
const TYPES = Object.keys(FN);
const ROTATES = ['A', 'AAAA']; // CDNs change these all the time: they are recorded, but do not send an alert
const typeOf = r => r.slice(0, r.indexOf(' '));

// A, AAAA and CNAME belong to the host; NS, MX and TXT to the registered domain.
async function lookupAll(resolver, host, zone) {
  const records = [], types = [];
  await Promise.all(TYPES.map(async t => {
    try { records.push(...NORM[t](await resolver[FN[t]](['NS', 'MX', 'TXT'].includes(t) ? zone : host)).map(v => `${t} ${v}`)); types.push(t); }
    catch (e) { if (e.code === 'ENODATA' || e.code === 'ENOTFOUND') types.push(t); } // "none" is an answer; a timeout is not
  }));
  return { records: records.sort(), types };
}
// Compares with what was known. A type seen for the first time, or not answered now, is never reported as a change.
function compare(prev, now) {
  const had = prev?.baseline || [], known = prev?.known || [];
  const both = now.types.filter(t => known.includes(t));
  const added = now.records.filter(r => both.includes(typeOf(r)) && !had.includes(r));
  const removed = had.filter(r => both.includes(typeOf(r)) && !now.records.includes(r));
  const baseline = [...had.filter(r => !now.types.includes(typeOf(r))), ...now.records].sort();
  return { added, removed, baseline, known: [...new Set([...known, ...now.types])], alert: [...added, ...removed].some(r => !ROTATES.includes(typeOf(r))) };
}
module.exports = { lookupAll, compare, TYPES };
