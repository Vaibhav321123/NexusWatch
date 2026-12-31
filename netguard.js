'use strict';
// Outbound-request guard. NexusWatch monitors internal servers, so private addresses (10.x, 192.168.x, 127.x, fd00::/8 ...) stay allowed.
// What is refused: cloud metadata services, which hand out credentials to anyone who can make the VM call them.
// Every name is resolved here, the answers are checked, and the connection is made to the checked address itself,
// so a DNS answer cannot change between the check and the connection. The same check is made again on every redirect.
const net = require('net'), dns = require('dns'), http = require('http'), https = require('https');

const BLOCKED_NAMES = new Set(['metadata.google.internal', 'metadata.goog', 'metadata', 'instance-data', 'instance-data.ec2.internal', 'metadata.azure.com', 'metadata.tencentyun.com', 'metadata.platformequinix.com']);
const blockedErr = why => Object.assign(new Error('blocked address (' + why + ')'), { code: 'EBLOCKED' });

// IPv4 the way the operating system reads it: 169.254.169.254, 2852039166, 0xA9FEA9FE, 0251.0376.0251.0376, 169.254.43518 ...
function parseIPv4Loose(host) {
  if (typeof host !== 'string' || !host) return null;
  const parts = host.split('.'); if (parts.length > 4 || parts.some(p => p === '')) return null;
  const nums = [];
  for (const p of parts) {
    let v; if (/^0[xX][0-9a-fA-F]+$/.test(p)) v = parseInt(p, 16); else if (/^0[0-7]*$/.test(p)) v = parseInt(p, 8); else if (/^[1-9][0-9]*$/.test(p)) v = parseInt(p, 10); else return null;
    if (!Number.isSafeInteger(v)) return null; nums.push(v);
  }
  const k = nums.length; for (let i = 0; i < k - 1; i++) if (nums[i] > 255) return null;
  if (nums[k - 1] >= 256 ** (5 - k)) return null;
  let v = nums[k - 1]; for (let i = 0; i < k - 1; i++) v += nums[i] * 256 ** (3 - i);
  return [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];
}
function parseIPv6(str) {
  let s = String(str).replace(/^\[|\]$/g, '').split('%')[0].toLowerCase(); if (!net.isIPv6(s)) return null;
  const m = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (m) { const v = m[1].split('.').map(Number); s = s.slice(0, -m[1].length) + ((v[0] << 8) | v[1]).toString(16) + ':' + ((v[2] << 8) | v[3]).toString(16); }
  const [head, rest] = s.split('::'), h = head ? head.split(':') : [], t = rest === undefined ? [] : rest ? rest.split(':') : [];
  const groups = rest === undefined ? h : [...h, ...Array(8 - h.length - t.length).fill('0'), ...t]; if (groups.length !== 8) return null;
  return groups.flatMap(g => { const v = parseInt(g || '0', 16); return [v >> 8, v & 255]; });
}
// bytes (4 or 16) for anything that is an IP address in any spelling, otherwise null
function literalBytes(host) {
  const h = String(host).replace(/^\[|\]$/g, '');
  if (net.isIPv4(h)) return h.split('.').map(Number);
  if (net.isIPv6(h.split('%')[0])) return parseIPv6(h);
  return parseIPv4Loose(h);
}
const dotted = b => b.join('.');
function v4Blocked(b) {
  if (b[0] === 169 && b[1] === 254) return 'link-local / cloud metadata';
  if (dotted(b) === '100.100.100.200') return 'Alibaba Cloud metadata';
  if (dotted(b) === '192.0.0.192') return 'Oracle Cloud metadata';
  if (dotted(b) === '168.63.129.16') return 'Azure platform service';
  return null;
}
// returns the reason when the address (as bytes) must not be contacted, otherwise null
function checkBytes(b) {
  if (b.length === 4) return v4Blocked(b);
  const z = n => b.slice(0, n).every(x => x === 0);
  if (z(10) && b[10] === 0xff && b[11] === 0xff) return v4Blocked(b.slice(12));                      // ::ffff:a.b.c.d (IPv4 inside IPv6)
  if (z(12) && b.slice(12).some(x => x)) return v4Blocked(b.slice(12));                              // ::a.b.c.d (old IPv4-compatible form)
  if (b[0] === 0 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b && b.slice(4, 12).every(x => x === 0)) return v4Blocked(b.slice(12)); // 64:ff9b::/96 (NAT64)
  if (b[0] === 0x20 && b[1] === 0x02) return v4Blocked(b.slice(2, 6));                               // 2002::/16 (6to4)
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0 && b[3] === 0) return v4Blocked(b.slice(12).map(x => x ^ 0xff)); // Teredo hides the IPv4 address by inverting it
  if (b[0] === 0xfd && b[1] === 0x00 && b[2] === 0x0e && b[3] === 0xc2) return 'AWS IPv6 metadata';  // fd00:ec2::/32
  if (b[0] === 0xfd && b[1] === 0x20 && b[2] === 0x00 && b[3] === 0xce) return 'Google Cloud IPv6 metadata'; // fd20:ce::/32
  return null;
}
const checkAddress = ip => { const b = literalBytes(ip); return b ? checkBytes(b) : null; };

// Resolve a host name or address and refuse it when any answer is a blocked address. Returns [{address, family}].
async function resolveAllowed(host) {
  const h = String(host || '').replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase(); if (!h) throw Object.assign(new Error('no host'), { code: 'ENOTFOUND' });
  if (BLOCKED_NAMES.has(h)) throw blockedErr('cloud metadata name');
  const lit = literalBytes(h); let addrs;
  if (lit) addrs = [{ address: lit.length === 4 ? dotted(lit) : h.split('%')[0], family: lit.length === 4 ? 4 : 6 }];
  else addrs = await new Promise((res, rej) => dns.lookup(h, { all: true, verbatim: true }, (e, a) => (e ? rej(e) : res(a))));  // looked up through the dns module each time
  for (const a of addrs) { const why = checkAddress(a.address); if (why) throw blockedErr(why); }
  return addrs;
}
// Used when a monitor or setting is saved: only a blocked answer is an error (a name that does not resolve yet is fine).
async function assertAllowed(host) {
  try { await resolveAllowed(host); } catch (e) { if (e.code === 'EBLOCKED') throw e; }
}

// ---------- a small HTTP client: pinned addresses, checked redirects, size and time limits ----------
async function gfetch(url, { method = 'GET', headers = {}, body, timeout = 15000, maxRedirects = 5, maxBytes = 1e6, insecure = false } = {}) {
  const started = Date.now(); let current = new URL(url), redirects = 0, payload = body, hdr = { 'Accept-Encoding': 'identity', ...headers };
  if (payload instanceof URLSearchParams) { payload = payload.toString(); if (!Object.keys(hdr).some(k => k.toLowerCase() === 'content-type')) hdr['Content-Type'] = 'application/x-www-form-urlencoded;charset=UTF-8'; }
  for (;;) {
    if (current.protocol !== 'http:' && current.protocol !== 'https:') throw Object.assign(new Error('only http and https addresses are allowed'), { code: 'EPROTOCOL' });
    const left = timeout - (Date.now() - started); if (left <= 0) throw Object.assign(new Error('timed out'), { name: 'TimeoutError' });
    const host = current.hostname.replace(/^\[|\]$/g, ''), dnsStart = Date.now();
    let addrs; try { addrs = await resolveAllowed(host); } catch (e) { if (e.code !== 'EBLOCKED') e.phase = 'dns'; e.timing = { dns: Date.now() - dnsStart }; throw e; }
    const pick = addrs[0], tm = { ip: pick.address, dns: Date.now() - dnsStart, conn: null, tls: null, ttfb: null }, hopStart = Date.now(), https_ = current.protocol === 'https:';
    const res = await new Promise((resolve, reject) => {
      const lib = current.protocol === 'https:' ? https : http, h = { ...hdr, Host: current.host };
      if (payload !== undefined && method !== 'GET' && method !== 'HEAD') h['Content-Length'] = Buffer.byteLength(payload);
      const opts = { host: pick.address, family: pick.family, port: current.port || (current.protocol === 'https:' ? 443 : 80), path: current.pathname + current.search, method, headers: h, agent: false };
      if (current.protocol === 'https:' && !net.isIP(host)) opts.servername = host;                   // the certificate is checked against the name, the connection goes to the checked address
      if (insecure) opts.rejectUnauthorized = false; // only for monitors, to see whether a site with a bad certificate still answers
      const req = lib.request(opts, resolve), timer = setTimeout(() => req.destroy(Object.assign(new Error('timed out'), { name: 'TimeoutError' })), left);
      req.on('socket', sock => { sock.once('connect', () => { tm.conn = Date.now() - hopStart; }); sock.once('secureConnect', () => { tm.tls = Date.now() - hopStart - (tm.conn || 0); }); });
      req.on('response', () => { tm.ttfb = Date.now() - hopStart - (tm.conn || 0) - (tm.tls || 0); });
      req.on('error', e => { clearTimeout(timer); e.phase = tm.conn == null ? 'connect' : (https_ && tm.tls == null ? 'tls' : 'wait'); e.timing = { ...tm }; try { req.destroy(); req.socket?.destroy(); } catch {} reject(e); }); req.on('response', () => clearTimeout(timer)); // never leave a socket open after a failure
      if (payload !== undefined && method !== 'GET' && method !== 'HEAD') req.write(payload); req.end();
    });
    const status = res.statusCode;
    if ([301, 302, 303, 307, 308].includes(status) && res.headers.location && (method === 'GET' || method === 'HEAD')) { // only safe requests follow redirects
      res.resume(); if (++redirects > maxRedirects) throw Object.assign(new Error('too many redirects'), { code: 'EREDIRECTS' });
      try { current = new URL(res.headers.location, current); } catch { throw Object.assign(new Error('bad redirect'), { code: 'EREDIRECT' }); }
      continue;
    }
    const chunks = []; let size = 0;
    if (maxBytes > 0 && method !== 'HEAD') await new Promise(resolve => { res.on('data', c => { if (size < maxBytes) { chunks.push(c); size += c.length; } else res.destroy(); }); res.on('end', resolve); res.on('close', resolve); res.on('error', resolve); }); else res.destroy();
    const text = Buffer.concat(chunks).toString('utf8').slice(0, maxBytes);
    return { status, ok: status >= 200 && status < 300, headers: res.headers, url: current.href, redirects, timing: tm, text: async () => text, json: async () => JSON.parse(text) };
  }
}

// A connected socket to a checked address, for TCP and TLS monitors.
async function connectAddress(host) { const a = (await resolveAllowed(host))[0]; return a; }

module.exports = { parseIPv4Loose, parseIPv6, literalBytes, checkAddress, resolveAllowed, assertAllowed, connectAddress, gfetch, BLOCKED_NAMES };
