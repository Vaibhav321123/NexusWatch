'use strict';
// NexusWatch security helpers: password hashing, rate limits kept in the database, recovery codes, small utilities.
const crypto = require('crypto');

// ---------- passwords: scrypt, run on worker threads, a few at a time ----------
// OWASP's scrypt minimum is N=2^17, r=8, p=1 (about 128 MiB of memory per hash). Node 22 has no built-in argon2, so scrypt is used.
const COST = { logN: 17, r: 8, p: 1, keylen: 32 };
const LEGACY_PREFIX = 's2$';
const MAX_PASSWORD = 256;
const scryptAsync = (pw, salt, keylen, o) => new Promise((res, rej) => crypto.scrypt(pw, salt, keylen, o, (e, k) => (e ? rej(e) : res(k))));
const MAX_PARALLEL = Math.max(1, Number(process.env.HASH_PARALLEL) || 2), MAX_WAITING = 40;
let active = 0; const waiting = [];
const slot = () => new Promise((res, rej) => { if (active < MAX_PARALLEL) { active++; return res(); } if (waiting.length >= MAX_WAITING) return rej(Object.assign(new Error('Too many sign-ins at once.'), { code: 'BUSY' })); waiting.push(res); });
const release = () => { const next = waiting.shift(); if (next) next(); else active--; }; // hands the slot straight to the next in line
async function derive(pw, salt, logN, r, p, keylen, normalize = true) {
  await slot();
  try { return await scryptAsync(normalize ? String(pw).normalize('NFKC') : String(pw), salt, keylen, { N: 2 ** logN, r, p, maxmem: 256 * 1024 * 1024 }); } finally { release(); }
}
async function hashPassword(pw) {
  const salt = crypto.randomBytes(16), key = await derive(pw, salt, COST.logN, COST.r, COST.p, COST.keylen);
  return `${LEGACY_PREFIX}${COST.logN}$${COST.r}$${COST.p}$${salt.toString('hex')}$${key.toString('hex')}`;
}
const eq = (a, b) => a.length === b.length && crypto.timingSafeEqual(a, b);
// stored = the hash column. legacySalt = the old salt column (versions before 3.3 stored a bare scrypt hash and a separate salt).
async function verifyPassword(pw, stored, legacySalt) {
  pw = typeof pw === 'string' ? pw : ''; if (pw.length > MAX_PASSWORD) return { ok: false, rehash: false };
  stored = String(stored || '');
  if (stored.startsWith(LEGACY_PREFIX)) {
    const [logN, r, p, salt, hash] = stored.slice(LEGACY_PREFIX.length).split('$'), want = Buffer.from(hash || '', 'hex');
    if (!want.length) return { ok: false, rehash: false };
    const got = await derive(pw, Buffer.from(salt, 'hex'), Number(logN), Number(r), Number(p), want.length);
    return { ok: eq(got, want), rehash: Number(logN) < COST.logN || Number(r) < COST.r || Number(p) < COST.p };
  }
  const want = Buffer.from(stored, 'hex'), got = await derive(pw, String(legacySalt || ''), 14, 8, 1, 32, false); // the old format: scrypt(password, salt as text, 32) with Node's defaults
  return { ok: want.length === 32 && eq(got, want), rehash: true };
}
let dummy; const dummyHash = () => dummy ||= hashPassword(crypto.randomBytes(12).toString('hex')); // so an unknown email takes as long as a real one
const passwordOk = pw => typeof pw === 'string' && pw.length >= 10 && pw.length <= MAX_PASSWORD && /[A-Za-z]/.test(pw) && /\d/.test(pw);

// ---------- rate limits and lock-outs, kept in the database so a restart does not reset them ----------
const MIN = 60e3, HOUR = 36e5, DAY = 864e5;
// steps: [failures reached, lock length]. Locks grow with repeated failures and are capped, never permanent.
const RULES = {
  ip:     { window: 15 * MIN, steps: [[20, 15 * MIN]] },                                          // all failed sign-ins from one address
  pair:   { window: DAY, steps: [[5, MIN], [8, 5 * MIN], [11, 15 * MIN], [14, HOUR]] },           // one account from one address
  acct:   { window: DAY, steps: [[10, 5 * MIN], [20, 30 * MIN], [40, HOUR]] },                    // one account from anywhere; only applies to addresses and browsers it has never seen succeed
  pw:     { window: 15 * MIN, steps: [[5, 15 * MIN]] },                                           // wrong "current password" when changing it
  code:   { window: 15 * MIN, steps: [[8, 15 * MIN]] },                                           // wrong second-step codes
  signup: { window: HOUR, steps: [[5, HOUR]] },
  mail:   { window: HOUR, steps: [[10, HOUR]] },                                                  // sign-in codes sent by email to one account
};
function createLimiter(store) {
  const rule = key => RULES[String(key).split(':')[0]];
  const row = key => store.get('SELECT n, first_t, last_t, locked_until FROM rate_limits WHERE key=?', key);
  return {
    RULES,
    // seconds left on a lock, or 0
    blocked(key) { const r = row(key); return r && r.locked_until > Date.now() ? Math.ceil((r.locked_until - Date.now()) / 1000) : 0; },
    // count one failure; returns { n, lockMs }
    fail(key) {
      const rl = rule(key), now = Date.now(), r = row(key), n = r && now - r.last_t <= rl.window ? r.n + 1 : 1; let lockMs = 0;
      for (const [at, ms] of rl.steps) if (n >= at) lockMs = ms;
      store.run('INSERT INTO rate_limits(key,n,first_t,last_t,locked_until) VALUES(?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET n=excluded.n, first_t=?, last_t=excluded.last_t, locked_until=excluded.locked_until',
        key, n, now, now, lockMs ? now + lockMs : 0, r && n > 1 ? r.first_t : now);
      return { n, lockMs };
    },
    count(key) { const r = row(key), rl = rule(key); return r && Date.now() - r.last_t <= rl.window ? r.n : 0; },
    clear(key) { store.run('DELETE FROM rate_limits WHERE key=?', key); },
    // true once per period for this key (used to avoid sending the same alert email again and again)
    throttle(key, ms) { const now = Date.now(), r = row(key); if (r && r.locked_until > now) return false; store.run('INSERT INTO rate_limits(key,n,first_t,last_t,locked_until) VALUES(?,0,?,?,?) ON CONFLICT(key) DO UPDATE SET last_t=excluded.last_t, locked_until=excluded.locked_until', key, now, now, now + ms); return true; },
    prune() { store.run('DELETE FROM rate_limits WHERE locked_until < ? AND last_t < ?', Date.now(), Date.now() - DAY); },
  };
}

// ---------- tokens, codes ----------
const newToken = (bytes = 24) => crypto.randomBytes(bytes).toString('hex');
const makeHmac = key => (purpose, value) => crypto.createHmac('sha256', key).update(purpose + ':' + value).digest('hex');
const safeEq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const RC_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // no 0/O/1/I
const newRecoveryCodes = (n = 10) => Array.from({ length: n }, () => { const c = Array.from({ length: 10 }, () => RC_ALPHABET[crypto.randomInt(RC_ALPHABET.length)]).join(''); return c.slice(0, 5) + '-' + c.slice(5); });
const normalizeRecovery = s => String(s || '').toUpperCase().replace(/[\s-]/g, '');
const isRecoveryShape = s => /^[A-HJ-NP-Z2-9]{10}$/.test(normalizeRecovery(s));
const newEmailCode = () => String(crypto.randomInt(0, 1e6)).padStart(6, '0');

// ---------- readable browser name for the "my sessions" list ----------
function describeUA(ua) {
  const s = String(ua || ''); let b = 'Unknown browser';
  if (/Edg\//.test(s)) b = 'Edge'; else if (/OPR\/|Opera/.test(s)) b = 'Opera'; else if (/Firefox\/|FxiOS\//.test(s)) b = 'Firefox'; else if (/Chrome\/|CriOS\//.test(s)) b = 'Chrome'; else if (/Safari\//.test(s)) b = 'Safari'; else if (/curl\//i.test(s)) b = 'curl'; else if (/node|undici/i.test(s)) b = 'Node.js';
  const os = /Windows/.test(s) ? 'Windows' : /Android/.test(s) ? 'Android' : /iPhone|iPad|iOS/.test(s) ? 'iOS' : /Mac OS X|Macintosh/.test(s) ? 'macOS' : /Linux|X11/.test(s) ? 'Linux' : '';
  return os ? `${b} on ${os}` : b;
}
const normalizeIp = ip => String(ip || '').replace(/^::ffff:/i, '');

module.exports = { COST, MAX_PASSWORD, hashPassword, verifyPassword, dummyHash, passwordOk, createLimiter, newToken, makeHmac, safeEq, newRecoveryCodes, normalizeRecovery, isRecoveryShape, newEmailCode, describeUA, normalizeIp };
