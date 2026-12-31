'use strict';
// Attack watch. Two jobs:
//  1. diagnose(): reads the recent probes of one monitor (where each check spent its time, or where it failed) and says what the pattern looks like.
//  2. analyzeLog(): reads a web server access log and lists who is sending the traffic.
// From the outside nobody can PROVE an attack: slow pages also come from a busy day, a bad deploy or a backup. Every verdict is worded as "looks like", with its evidence.
const net = require('net');
const { literalBytes } = require('./netguard');

const median = a => { if (!a.length) return null; const s = [...a].sort((x, y) => x - y), k = s.length >> 1; return s.length % 2 ? s[k] : (s[k - 1] + s[k]) / 2; };
const nums = (rows, k) => rows.map(r => r[k]).filter(v => typeof v === 'number');

// ---------- what sits in front of a site ----------
function edgeOf(h = {}) {
  const g = k => String(h[k] ?? '').toLowerCase(), server = g('server');
  if (h['cf-ray'] || server.includes('cloudflare')) return 'cloudflare';
  if (h['x-sucuri-id'] || h['x-sucuri-cache']) return 'sucuri';
  if (h['x-amz-cf-id'] || g('via').includes('cloudfront')) return 'cloudfront';
  if (server.includes('akamai') || h['x-akamai-transformed']) return 'akamai';
  if (server.includes('ddos-guard')) return 'ddos-guard';
  if (h['x-iinfo'] || g('x-cdn') === 'incapsula') return 'incapsula';
  if (h['x-fastly-request-id'] || g('x-served-by').includes('cache-')) return 'fastly';
  return '';
}
const mitigated = h => String(h?.['cf-mitigated'] ?? '').toLowerCase() === 'challenge';

// What a monitor stores about one check. `r` is what the HTTP client returned (or the error it threw).
function probeFrom({ res, err, ip }) {
  if (res) { const t = res.timing || {}; return { status: res.status, phase: null, dns: t.dns ?? null, conn: t.conn ?? null, tls: t.tls ?? null, ttfb: t.ttfb ?? null, ip: t.ip || ip || null, edge: edgeOf(res.headers) + (mitigated(res.headers) ? '+challenge' : '') }; }
  const t = err?.timing || {};
  return { status: null, phase: err?.phase || null, dns: t.dns ?? null, conn: t.conn ?? null, tls: t.tls ?? null, ttfb: t.ttfb ?? null, ip: t.ip || ip || null, edge: '' };
}

// ---------- advice ----------
const SNIP = {
  nginx: `# in the http { } block
limit_req_zone  $binary_remote_addr zone=perip:10m rate=10r/s;
limit_conn_zone $binary_remote_addr zone=connperip:10m;
# in each server { } block
limit_req  zone=perip burst=20 nodelay;
limit_conn connperip 20;
limit_req_status 429;
client_header_timeout 10s;
client_body_timeout   10s;
send_timeout          10s;
keepalive_timeout     15s;`,
  fail2ban: `# /etc/fail2ban/jail.local
[nginx-limit-req]
enabled  = true
port     = http,https
logpath  = /var/log/nginx/error.log
maxretry = 10
findtime = 60
bantime  = 3600`,
  sysctl: `# /etc/sysctl.d/99-ddos.conf   (then: sysctl --system)
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
net.core.somaxconn = 4096
net.ipv4.tcp_synack_retries = 3`,
  realip: `# nginx behind Cloudflare: log the real visitor address, not Cloudflare's
# (add one set_real_ip_from line for every range on https://www.cloudflare.com/ips/)
set_real_ip_from 173.245.48.0/20;
real_ip_header   CF-Connecting-IP;`,
  logfmt: `# keep time and speed in the log so the next analysis can name the slow pages
log_format nw '$remote_addr - - [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" $request_time';
access_log /var/log/nginx/access.log nw;`,
};
const COMMON_PREVENT = [
  'Put each public site behind a CDN or DDoS-protection service (Cloudflare, AWS Shield/CloudFront, Akamai, Sucuri, DDoS-Guard). This is the single biggest protection against floods, because the traffic is absorbed at their edge and not at your server.',
  'Hide the real server address: once a CDN is in front, allow web traffic to the server only from the CDN\'s address ranges (firewall allow-list). Check that mail., ftp., cpanel. and old DNS records do not still point at the real IP, and change the server IP if it was already exposed.',
  'Rate-limit per visitor at the web server (nginx limit_req / limit_conn, or Apache mod_evasive / mod_qos) and shorten the header and body timeouts, which stops slow-connection attacks. A ready snippet is below.',
  'Cache pages. A cached page costs the server almost nothing; a page that runs PHP and the database for every request is what a small flood can knock over. Even a 10-60 second micro-cache helps. Protect search, login, xmlrpc.php, wp-cron and other expensive URLs with a challenge or CAPTCHA.',
  'Ban abusers automatically (fail2ban or CrowdSec) instead of by hand.',
  'Keep the useful log: real client IP, response time and user agent, kept for at least 30 days. Without it nobody can trace who did what afterwards.',
  'Write down who to call: the hosting provider\'s abuse/NOC line. Upstream providers can null-route or scrub traffic that your own server can never filter out.',
];
const LAYERS = {
  ok: { label: 'Healthy' },
  dns: {
    label: 'DNS', short: 'name lookup',
    why: 'The site name could not be turned into an address. That points at the DNS provider (possibly being flooded), a DNS record that was changed or removed, or an expired domain.',
    confirm: ['Check the site\'s domain renewal date and any DNS monitor: a recent change or an expiry date in the past explains it.', 'dig +short A yoursite.com @8.8.8.8 and dig +short NS yoursite.com — compare with what you expect.', 'Check the DNS provider\'s status page.'],
    prevent: ['Use a DNS provider with built-in DDoS protection and several name servers (Cloudflare, Route 53, NS1).', 'Turn on registrar lock and two-step login at the registrar so nobody can change the records.', 'Add DNS-record monitors in NexusWatch for the domain (they alert on any change).'],
  },
  network: {
    label: 'Network / connection layer (L3-L4)', short: 'connections',
    why: 'Connections to the server time out, are refused or reset, or take far longer than usual to open, while DNS is fine. That is what a connection flood (SYN or connection-table exhaustion) or a saturated internet link looks like. It is also what a firewall block, a crashed web server or a full connection table looks like.',
    confirm: ['On the server: ss -s   (a huge number of "synrecv" or "estab" is the sign)', "ss -Htn state established '( sport = :80 or sport = :443 )' | awk '{print $4}' | sed 's/:[0-9]*$//' | sort | uniq -c | sort -rn | head -20   (connections per visitor address)", 'ss -Htn state syn-recv | wc -l   (half-open connections)', 'Check the traffic graph of the server or the hosting panel: a flat line at the link speed means the pipe is full.', 'Check that the web server process is running and not out of workers or file descriptors.'],
    prevent: ['Turn on SYN cookies and raise the backlog (sysctl snippet below).', 'Limit connections per address (nginx limit_conn, or iptables connlimit).', 'Ask the hosting provider for network-level DDoS protection or upstream filtering; a flood that fills the internet link can only be stopped before it reaches you.', 'Put a CDN or scrubbing service in front and allow only its ranges (see the list above).'],
    snippets: ['sysctl', 'nginx'],
  },
  tls: {
    label: 'TLS handshake', short: 'HTTPS handshake',
    why: 'The connection opens but the HTTPS handshake is slow or fails. A flood of handshakes or renegotiations makes the server burn CPU on encryption. A bad or expired certificate fails here too.',
    confirm: ['Check the certificate on the site\'s page: an expired or mismatched certificate is the usual cause.', 'openssl s_client -connect yoursite.com:443 -servername yoursite.com </dev/null   (time it with: time ...)', 'On the server: top — look for the web server or TLS terminator using all CPU.'],
    prevent: ['Terminate TLS at a CDN or load balancer, not on the small origin server.', 'Disable TLS renegotiation and enable session resumption (ssl_session_cache shared:SSL:10m; ssl_session_timeout 10m; in nginx).', 'Limit new connections per address (limit_conn).'],
    snippets: ['nginx'],
  },
  application: {
    label: 'Web application (L7)', short: 'web requests',
    why: 'The network connection and HTTPS handshake are normal, but the server is slow to answer or returns 502/503/504, or never answers. That is what a request flood (HTTP GET/POST flood, slow-request attack, a hammered search or login page) looks like. It is also what an overloaded database, a runaway script, a backup job or an honest traffic peak looks like.',
    confirm: ['Run the access-log analysis below on the web server log. It shows the busiest addresses, pages and user agents in the minutes of the problem.', "On the server: awk '{print $1}' /var/log/nginx/access.log | tail -n 50000 | sort | uniq -c | sort -rn | head -20", 'top / htop — is the CPU taken by php-fpm, the web server or the database? Check slow-query logs and the number of PHP workers in use.', 'Ask the people who run the site whether a campaign, newsletter or deployment started at that minute.'],
    prevent: ['Rate-limit and time-limit requests at the web server (snippet below) and ban repeat offenders automatically (fail2ban snippet).', 'Cache pages, and put a CDN with a web application firewall in front. Turn on its "under attack" / challenge mode while the flood lasts.', 'Challenge or limit the expensive URLs: search, login, xmlrpc.php, wp-json, checkout.', 'Block by country or network only if the site has no visitors from there; it is a stop-gap, not a fix.', 'Give the application room: more PHP workers or a bigger instance, database indexes, and a queue for heavy jobs.'],
    snippets: ['nginx', 'fail2ban', 'logfmt'],
  },
  edge: {
    label: 'CDN / protection service in front of the site', short: 'CDN',
    why: 'The CDN or protection service answers, but with an error or a challenge page (for example Cloudflare 520-527), or NexusWatch\'s own check is being challenged or rate-limited. 52x errors usually mean the CDN cannot reach the real server (it may be down, overloaded or blocking the CDN); a challenge or 403/429 means the protection is active, possibly because of an attack, possibly because it considers NexusWatch\'s checks suspicious.',
    confirm: ['Open the CDN dashboard: security events, traffic analytics and the "under attack" setting show what it is filtering.', '521/522/523/524 from Cloudflare: the origin server is down, firewalled against the CDN or too slow. Check it directly.', 'If the CDN challenges NexusWatch itself, add the monitoring server\'s address to its allow-list so you do not get false alarms.'],
    prevent: ['Allow only the CDN\'s ranges at the origin firewall, so attackers cannot bypass it.', 'Add a firewall rule that skips challenges for the NexusWatch server\'s address.', 'Turn on caching and rate-limiting rules at the edge.'],
    snippets: ['realip'],
  },
  blocked: {
    label: 'NexusWatch is being blocked', short: 'blocked',
    why: 'Every check gets the same refusal (403 or 429) although the site was fine before. That is usually a firewall, WAF or rate limit that has started blocking the monitoring server, not an attack on the site.',
    confirm: ['Look in the site\'s firewall or WAF log for the monitoring server\'s address.', 'Open the site in a browser: if it works, the monitor is blocked, not the site.'],
    prevent: ['Allow-list the NexusWatch server\'s address in the firewall, WAF and fail2ban (ignoreip).', 'Lengthen the check interval if a rate limit is hit.'],
  },
  monitor: {
    label: 'NexusWatch\'s own connection', short: 'monitoring server',
    why: 'NexusWatch could not reach well-known public servers either, so the problem is probably on the network of the machine running NexusWatch, and not on your sites.',
    confirm: ['From the NexusWatch machine: ping 1.1.1.1 and curl -I https://example.com', 'Check the machine\'s own internet link, DNS settings and firewall.'],
    prevent: ['Run NexusWatch on a network that is independent from the sites it watches, so an attack on your link does not blind the monitor.'],
  },
};
const adviceFor = layer => {
  const L = LAYERS[layer] || {};
  return { layer, label: L.label || '', why: L.why || '', confirm: L.confirm || [], prevent: L.prevent || [], snippets: Object.fromEntries((L.snippets || []).map(k => [k, SNIP[k]])) };
};
const adviceAll = () => ({ layers: Object.fromEntries(Object.keys(LAYERS).map(k => [k, adviceFor(k)])), common: COMMON_PREVENT, snippets: SNIP });

// ---------- 1. diagnosis from probes ----------
const DNS_ERR = new Set(['ENOTFOUND', 'EAI_AGAIN', 'ESERVFAIL', 'ENODATA', 'ECONNREFUSED_DNS']);
const NET_ERR = new Set(['ETIMEDOUT', 'ECONNREFUSED', 'ECONNRESET', 'EHOSTUNREACH', 'ENETUNREACH', 'EPIPE', 'EADDRNOTAVAIL', 'timeout', 'TimeoutError']);
const isFail = r => !r.ok;
const isDnsFail = r => r.phase === 'dns' || DNS_ERR.has(r.err);
const is52x = r => r.status >= 520 && r.status <= 527;

// What "normal" looks like for one monitor: medians of its older, healthy probes.
function baselineOf(rows) {
  const good = rows.filter(r => r.ok && r.status !== 429 && !(r.status >= 500));
  if (rows.length < 8 || good.length < 5) return null;
  return { n: rows.length, failRate: (rows.length - good.length) / rows.length, ms: median(nums(good, 'ms')), conn: median(nums(good, 'conn')), tls: median(nums(good, 'tls')), ttfb: median(nums(good, 'ttfb')) };
}
const factor = (now, base, floor) => (now == null || base == null) ? null : now / Math.max(base, floor);

// rows: the probes inside the window (oldest first). Returns a plain object, never throws.
function diagnose(rows, base, { minSamples = 3 } = {}) {
  rows = rows.filter(r => !/CERT|SELF_SIGNED|UNABLE_TO_(VERIFY|GET)|certificate/i.test(String(r.err || ''))); // a certificate problem is not an attack
  const n = rows.length;
  if (n < minSamples) return { state: 'unknown', degraded: false, headline: 'Not enough checks yet to judge (needs ' + minSamples + ' in the window).', evidence: [], n };
  const fails = rows.filter(isFail), failRate = fails.length / n, ok = rows.filter(r => r.ok);
  const last = rows[rows.length - 1], ip = [...rows].reverse().find(r => r.ip)?.ip || null;
  const w = { ms: median(nums(ok, 'ms')), conn: median(nums(rows, 'conn')), tls: median(nums(rows, 'tls')), ttfb: median(nums(ok, 'ttfb')) };
  const fMs = factor(w.ms, base?.ms, 300), fConn = factor(w.conn, base?.conn, 100), fTls = factor(w.tls, base?.tls, 150), fTtfb = factor(w.ttfb, base?.ttfb, 300);
  // slow means slow compared with this site's own normal; without a normal yet, only extreme slowness counts
  const slowAbs = (w.ms ?? 0) >= 8000, slow = (fMs != null && fMs >= 3 && (w.ms ?? 0) >= 2000) || slowAbs;
  const count = f => rows.filter(f).length;
  const dnsF = count(isDnsFail), connF = count(r => !r.ok && r.phase === 'connect' && !isDnsFail(r)), tlsF = count(r => !r.ok && r.phase === 'tls'), waitF = count(r => !r.ok && (r.phase === 'wait' || r.phase === 'body'));
  const s5 = count(r => r.status >= 500 && r.status < 520), s52 = count(is52x), s429 = count(r => r.status === 429), s403 = count(r => r.status === 403);
  const challenged = count(r => String(r.edge || '').includes('challenge'));
  const edge = [...rows].reverse().map(r => String(r.edge || '').replace('+challenge', '')).find(Boolean) || '';
  const ev = [], pct = x => Math.round(x * 100) + '%', sec = v => v >= 1000 ? (v / 1000).toFixed(1) + ' s' : Math.round(v) + ' ms';
  ev.push(`${fails.length} of the last ${n} checks failed (${pct(failRate)})` + (base ? `; before this it was ${pct(base.failRate)}` : ''));
  if (w.ms != null) ev.push(`Typical response time now ${sec(w.ms)}` + (base?.ms != null ? `, normally ${sec(base.ms)}` + (fMs && fMs >= 1.5 ? ` (${fMs.toFixed(1)}× slower)` : '') : ''));

  let layer = 'ok', score = 0, title = '';
  const degraded = (fails.length >= 3 && failRate >= 0.3) || slow || s5 >= Math.max(3, n * 0.3) || s52 >= 3;
  if (!degraded) return { state: 'ok', degraded: false, layer: 'ok', headline: 'Responding normally.', evidence: ev.slice(1), n, ip, failRate, ms: w.ms };

  if (dnsF >= Math.max(2, fails.length * 0.5)) { layer = 'dns'; title = 'The site name is not resolving.'; ev.push(`${dnsF} lookups failed (${[...new Set(rows.filter(isDnsFail).map(r => r.err))].join(', ') || 'DNS error'})`); score += 2 + (failRate >= 0.8 ? 1 : 0); }
  else if (challenged >= 2 || s52 >= 2 || ((s429 + s403) >= Math.max(2, n * 0.6) && edge)) {
    layer = 'edge'; title = `The ${edge || 'protection service'} in front of the site is returning errors or challenges.`;
    if (s52) ev.push(`${s52} responses were 52x errors (the CDN cannot get an answer from the real server)`); if (challenged) ev.push(`${challenged} responses were security challenges`); if (s429 + s403) ev.push(`${s429 + s403} responses were 403/429 refusals`); score += 2;
    if (s52) score += 1;
  }
  else if ((s429 + s403) >= Math.max(3, n * 0.8) && (base?.failRate ?? 1) < 0.1 && count(r => r.status === 429 || r.status === 403) === fails.length) { layer = 'blocked'; title = 'Every check is refused (403/429); the site itself may be fine.'; ev.push(`${s429} × 429 (rate limited), ${s403} × 403 (forbidden)`); score += 1; }
  else if (connF >= Math.max(2, fails.length * 0.5) || (fConn != null && fConn >= 4 && (w.conn ?? 0) >= 500)) {
    layer = 'network'; title = 'Connections to the server are failing or very slow to open.';
    if (connF) ev.push(`${connF} checks could not open a connection (${[...new Set(rows.filter(r => !r.ok && r.phase === 'connect').map(r => r.err))].join(', ')})`);
    if (fConn != null && fConn >= 2) ev.push(`Opening a connection takes ${sec(w.conn)}, normally ${sec(base.conn)}`);
    score += 2 + (connF >= n * 0.5 ? 1 : 0) + (fConn >= 4 ? 1 : 0);
  }
  else if (tlsF >= 2 || (fTls != null && fTls >= 4 && (w.tls ?? 0) >= 600)) {
    layer = 'tls'; title = 'The HTTPS handshake is failing or slow.'; if (tlsF) ev.push(`${tlsF} handshakes failed`); if (fTls >= 2) ev.push(`Handshake takes ${sec(w.tls)}, normally ${sec(base.tls)}`); score += 2 + (tlsF >= n * 0.4 ? 1 : 0);
  }
  else { layer = 'application'; title = 'The connection is fine, but the server is slow or failing to answer.';
    if (waitF) ev.push(`${waitF} checks connected but got no answer in time`); if (s5) ev.push(`${s5} responses were 5xx server errors (${[...new Set(rows.filter(r => r.status >= 500 && r.status < 520).map(r => r.status))].join(', ')})`);
    if (fTtfb != null && fTtfb >= 2) ev.push(`Time to first byte ${sec(w.ttfb)}, normally ${sec(base.ttfb)}`);
    score += 1 + (waitF + s5 >= n * 0.4 ? 1 : 0) + (fTtfb >= 3 || slowAbs ? 1 : 0) + (failRate >= 0.5 ? 1 : 0); }
  if (base && base.failRate < 0.05) { score += 1; ev.push('It was healthy before, so the change was sudden'); }
  if (failRate >= 0.8) score += 1;
  if (n >= 6) score += 1;
  const confidence = score >= 5 ? 'high' : score >= 3 ? 'medium' : 'low';
  // refusals and challenges aimed at NexusWatch, and a server that simply is not listening, are not signs of an attack
  const stopped = fails.length > 0 && fails.every(r => r.err === 'ECONNREFUSED') && !slow;
  const attackLike = !stopped && (['network', 'tls', 'application'].includes(layer) || (layer === 'edge' && s52 >= 3));
  return { state: 'degraded', degraded: true, layer, confidence, score, attackLike, headline: title, evidence: ev, n, ip, failRate, ms: w.ms, edge, lastOk: last.ok };
}

// Look at all monitors together. results: [{id, name, degraded, layer, ip}], control: {ok, total} or null
function correlate(results, control) {
  const bad = results.filter(r => r.degraded), out = { degraded: bad.length, total: results.length, sharedIps: [], monitorSide: false, wide: false, notes: [] };
  if (control && control.total && control.ok === 0 && bad.length) { out.monitorSide = true; out.notes.push('NexusWatch could not reach any of the public control servers, so its own internet connection is the likely problem.'); }
  const byIp = new Map(); for (const r of bad) if (r.ip) byIp.set(r.ip, [...(byIp.get(r.ip) || []), r.name]);
  for (const [ip, names] of byIp) if (names.length >= 2) out.sharedIps.push({ ip, monitors: names });
  if (out.sharedIps.length) out.notes.push('Several sites on the same server address went bad together: that server (or the link in front of it) is the target or the bottleneck, and the one flood hits them all.');
  const ips = new Set(results.filter(r => r.ip).map(r => r.ip));
  if (results.length >= 3 && bad.length >= results.length * 0.8 && ips.size >= 2 && !out.monitorSide) { out.wide = true; out.notes.push('Almost everything you watch is affected, on different servers. That fits a problem near NexusWatch or a shared upstream network more than separate attacks.'); }
  return out;
}

// ---------- 2. access log ----------
const MONTH = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
const RE_COMBINED = /^(\S+) \S+ \S+ \[(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})\] "([A-Z]+) (\S+)[^"]*" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?/;
const TOOL_UA = /python-requests|python-urllib|aiohttp|curl\/|wget|go-http-client|libwww|java\/|okhttp|apache-httpclient|masscan|nikto|sqlmap|zgrab|hydra|apachebench|\bab\/|\bwrk\b|slowloris|siege|scrapy|httpx|node-fetch|axios|havij|nmap|netcraft|hping/i;
const PROBE_PATH = /\/\.env|\/\.git\/|wp-login\.php|xmlrpc\.php|phpmyadmin|\/cgi-bin|\/admin\b|\/wp-admin|\.\.\/|\/vendor\/phpunit|\/actuator|\/boaform|\/setup\.cgi/i;
const LOGIN_PATH = /wp-login\.php|xmlrpc\.php|\/login\b|\/signin\b|\/user\/login|\/admin\/?(?:login)?$/i;
const CF_V4 = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22']
  .map(c => { const [a, l] = c.split('/'), b = a.split('.').map(Number), base = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0, mask = l == 0 ? 0 : (~0 << (32 - l)) >>> 0; return [(base & mask) >>> 0, mask]; });
const v4int = ip => { const b = literalBytes(ip); return b && b.length === 4 ? ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0 : null; };
const isCloudflare = ip => { const v = v4int(ip); return v != null && CF_V4.some(([base, mask]) => ((v & mask) >>> 0) === base); };
function isPrivate(ip) {
  const b = literalBytes(ip); if (!b) return true;
  if (b.length === 4) return b[0] === 10 || b[0] === 127 || b[0] === 0 || (b[0] === 172 && b[1] >= 16 && b[1] <= 31) || (b[0] === 192 && b[1] === 168) || (b[0] === 169 && b[1] === 254) || (b[0] === 100 && b[1] >= 64 && b[1] <= 127) || b[0] >= 224;
  return b.every((x, i) => x === (i === 15 ? 1 : 0)) || (b[0] & 0xfe) === 0xfc || (b[0] === 0xfe && (b[1] & 0xc0) === 0x80);
}
const subnetOf = ip => { const b = literalBytes(ip); if (!b) return null; if (b.length === 4) return `${b[0]}.${b[1]}.${b[2]}.0/24`; const g = i => ((b[i] << 8) | b[i + 1]).toString(16); return `${g(0)}:${g(2)}:${g(4)}::/48`; };
const intern = () => { const m = new Map(), a = []; return { id: s => { let k = m.get(s); if (k === undefined) { k = a.length; m.set(s, k); a.push(s); } return k; }, at: i => a[i], size: () => a.length }; };
const yieldLoop = () => new Promise(r => setImmediate(r));

// text: the log. opts: { maxLines, ownIps: [] }.  Returns the analysis; nothing is stored.
async function analyzeLog(text, { maxLines = 300000, ownIps = [] } = {}) {
  const all = String(text).split('\n'); const lines = all.length > maxLines ? all.slice(-maxLines) : all;
  const IP = intern(), PATH = intern(), UA = intern();
  const N = lines.length, T = new Float64Array(N), I = new Uint32Array(N), P = new Uint32Array(N), U = new Uint32Array(N), ST = new Uint16Array(N), POST = new Uint8Array(N);
  let n = 0, skipped = 0, query = 0;
  for (let k = 0; k < N; k++) {
    if (k % 20000 === 0 && k) await yieldLoop();
    const line = lines[k]; if (!line || line.length > 4000) { if (line) skipped++; continue; }
    const m = RE_COMBINED.exec(line); if (!m || !net.isIP(m[1])) { if (line.trim()) skipped++; continue; }
    const t = Date.UTC(+m[4], MONTH[m[3]], +m[2], +m[5], +m[6], +m[7]) - ((m[8][0] === '-' ? -1 : 1) * (+m[8].slice(1, 3) * 60 + +m[8].slice(3, 5)) * 60000);
    if (!Number.isFinite(t)) { skipped++; continue; }
    const full = m[10], path = full.split('?')[0].slice(0, 120);
    if (full.includes('?')) query++;
    T[n] = t; I[n] = IP.id(m[1]); P[n] = PATH.id(path); U[n] = UA.id((m[12] ?? '-').slice(0, 160)); ST[n] = +m[11]; POST[n] = m[9] === 'POST' ? 1 : 0; n++;
  }
  if (n < 20) return { ok: false, error: n ? 'Only ' + n + ' lines could be read. Use the combined log format (the default of nginx and Apache).' : 'No lines in the combined log format were found. NexusWatch reads the default nginx and Apache access log format.', lines: N, parsed: n, skipped };
  let t0 = Infinity, t1 = -Infinity; for (let k = 0; k < n; k++) { if (T[k] < t0) t0 = T[k]; if (T[k] > t1) t1 = T[k]; }
  // requests per minute
  const perMin = new Map(); for (let k = 0; k < n; k++) { const mk = Math.floor(T[k] / 60000); perMin.set(mk, (perMin.get(mk) || 0) + 1); }
  const mins = [...perMin.entries()].sort((a, b) => a[0] - b[0]), counts = mins.map(x => x[1]), typical = median(counts) || 1, peakMin = mins.reduce((a, b) => (b[1] > a[1] ? b : a), mins[0]);
  const spike = peakMin[1] / typical, haveSpike = mins.length >= 5 && spike >= 3 && peakMin[1] >= 200;
  const hot = new Set(haveSpike ? mins.filter(([, c]) => c >= Math.max(typical * 3, peakMin[1] * 0.3)).map(x => x[0]) : mins.map(x => x[0]));
  // who, inside the busy minutes
  const per = new Map(); let W = 0, errW = 0; const uaW = new Map(), pathW = new Map(), nets = new Map(); let postLogin = 0, probeHits = 0, queryW = 0;
  for (let k = 0; k < n; k++) {
    if (k % 50000 === 0 && k) await yieldLoop();
    const mk = Math.floor(T[k] / 60000); if (!hot.has(mk)) continue;
    W++; const st = ST[k], bad = st >= 400; if (bad) errW++;
    let r = per.get(I[k]); if (!r) per.set(I[k], r = { n: 0, e4: 0, e5: 0, sec: 0, cur: 0, peak: 0, paths: new Map(), uas: new Map(), probe: 0, login: 0 });
    r.n++; if (st >= 500) r.e5++; else if (st >= 400) r.e4++;
    const s = Math.floor(T[k] / 1000); if (s === r.sec) r.cur++; else { r.sec = s; r.cur = 1; } if (r.cur > r.peak) r.peak = r.cur;
    r.paths.set(P[k], (r.paths.get(P[k]) || 0) + 1); r.uas.set(U[k], (r.uas.get(U[k]) || 0) + 1);
    const pa = PATH.at(P[k]); if (PROBE_PATH.test(pa)) { r.probe++; probeHits++; } if (POST[k] && LOGIN_PATH.test(pa)) { r.login++; postLogin++; }
    uaW.set(U[k], (uaW.get(U[k]) || 0) + 1); pathW.set(P[k], (pathW.get(P[k]) || 0) + 1);
  }
  const seconds = Math.max(60, hot.size * 60), own = new Set(ownIps.filter(net.isIP));
  const top = a => [...a].sort((x, y) => y[1] - x[1]);
  let cfReq = 0; const rows = [];
  for (const [id, r] of per) {
    const ip = IP.at(id), share = r.n / W, ua = top(r.uas)[0], uaName = UA.at(ua[0]), flags = [];
    if (isCloudflare(ip)) cfReq += r.n;
    if (r.n >= 100 && (share >= 0.05 || r.peak >= 20 || r.n / seconds >= 5)) flags.push('high volume');
    if (r.n >= 50 && (r.e4 + r.e5) / r.n >= 0.8) flags.push('mostly errors');
    if (r.n >= 30 && (uaName === '-' || TOOL_UA.test(uaName))) flags.push('automation user agent');
    if (r.n >= 20 && r.probe / r.n >= 0.3) flags.push('probing sensitive paths');
    if (r.login >= 20) flags.push('login attempts');
    const dominant = top(r.paths)[0];
    rows.push({ ip, n: r.n, share: +(share * 100).toFixed(2), perSec: +(r.n / seconds).toFixed(2), peakPerSec: r.peak, errors: r.e4 + r.e5, errPct: Math.round((r.e4 + r.e5) / r.n * 100), ua: uaName, path: PATH.at(dominant[0]), pathPct: Math.round(dominant[1] / r.n * 100), flags, private: isPrivate(ip), own: own.has(ip), cdn: isCloudflare(ip) });
  }
  rows.sort((a, b) => b.n - a.n);
  for (const r of rows) { const s = subnetOf(r.ip); if (!s) continue; const x = nets.get(s) || { net: s, n: 0, ips: 0, flagged: 0 }; x.n += r.n; x.ips++; if (r.flags.length) x.flagged++; nets.set(s, x); }
  const distinct = rows.length, top10 = rows.slice(0, 10).reduce((s, r) => s + r.n, 0) / W, flagged = rows.filter(r => r.flags.length);
  const topUa = top(uaW)[0], topPath = top(pathW)[0], uaPct = Math.round(topUa[1] / W * 100), pathPct = Math.round(topPath[1] / W * 100);
  const behindCdn = cfReq / W >= 0.6 ? 'cloudflare' : '';
  const distributed = distinct >= 100 && top10 < 0.3;
  let kind, headline;
  if (behindCdn) { kind = 'cdn-addresses'; headline = 'Most requests come from Cloudflare\'s own addresses, so this log cannot show the real visitors. Log the real client address (snippet below) and analyse again.'; }
  else if (!haveSpike && !flagged.length) { kind = 'normal'; headline = 'No flood pattern in this log: traffic is steady and no address stands out.'; }
  else if (distributed && (uaPct >= 40 || pathPct >= 40)) { kind = 'distributed'; headline = `Looks like a distributed request flood (botnet-style): ${distinct.toLocaleString()} different addresses, none dominant, ${uaPct >= 40 ? uaPct + '% with the same user agent' : ''}${uaPct >= 40 && pathPct >= 40 ? ' and ' : ''}${pathPct >= 40 ? pathPct + '% hitting the same page' : ''}. Blocking single addresses will not be enough: use a CDN or WAF with challenges and rate limits.`; }
  else if (flagged.filter(r => r.flags.includes('high volume')).length) { const h = flagged.filter(r => r.flags.includes('high volume')); kind = h.length <= 3 ? 'single-source' : 'few-sources'; headline = `Looks like a request flood from ${h.length} address${h.length > 1 ? 'es' : ''}: ${h.slice(0, 3).map(r => r.ip).join(', ')} sent ${Math.round(h.reduce((s, r) => s + r.n, 0) / W * 100)}% of the requests in the busy minutes. These can be blocked now.`; }
  else if (probeHits / W >= 0.2) { kind = 'probing'; headline = 'Mostly scanners probing for weak spots (login pages, .env, phpMyAdmin). That is constant background noise on the internet, and a sign you should lock those paths, not necessarily the cause of the slowdown.'; }
  else if (postLogin / W >= 0.2) { kind = 'login-attack'; headline = 'Many login attempts (password guessing). Add rate limiting and two-step login to the login page.'; }
  else if (haveSpike) { kind = 'spike'; headline = `Traffic jumped ${spike.toFixed(1)}× above normal but no single address or pattern explains it. It could be a real traffic peak (campaign, newsletter, news mention) or a widely spread flood.`; }
  else { kind = 'mixed'; headline = 'Some addresses behave abnormally (see the flags) but there is no clear flood.'; }
  const blockable = rows.filter(r => r.flags.length && !r.private && !r.own && !r.cdn && r.n >= 50).slice(0, 200).map(r => r.ip);
  const subnetsHot = [...nets.values()].filter(x => x.ips >= 5 && x.flagged >= 3).sort((a, b) => b.n - a.n).slice(0, 10);
  return {
    ok: true, kind, headline, lines: N, parsed: n, skipped, from: t0, to: t1, window: { busy: haveSpike, minutes: hot.size, requests: W, from: Math.min(...hot) * 60000, to: Math.max(...hot) * 60000 + 59999 },
    traffic: { typicalPerMin: Math.round(typical), peakPerMin: peakMin[1], peakAt: peakMin[0] * 60000, spike: +spike.toFixed(1), errorPct: Math.round(errW / W * 100), distinctIps: distinct, top10Pct: Math.round(top10 * 100), queryPct: Math.round(query / n * 100) },
    timeline: mins.length > 240 ? mins.filter((_, i) => i % Math.ceil(mins.length / 240) === 0).map(([m, c]) => [m * 60000, c]) : mins.map(([m, c]) => [m * 60000, c]),
    sources: rows.slice(0, 25), subnets: [...nets.values()].sort((a, b) => b.n - a.n).slice(0, 8), subnetsHot,
    agents: top(uaW).slice(0, 6).map(([i, c]) => ({ ua: UA.at(i), n: c, pct: Math.round(c / W * 100) })), paths: top(pathW).slice(0, 8).map(([i, c]) => ({ path: PATH.at(i), n: c, pct: Math.round(c / W * 100) })),
    behindCdn, blockable, blocklists: blocklists(blockable, subnetsHot.map(x => x.net)),
  };
}

function blocklists(ips, subnets = []) {
  const v4 = ips.filter(i => net.isIPv4(i)), all = ips.filter(i => net.isIP(i));
  const chunks = (a, k) => Array.from({ length: Math.ceil(a.length / k) }, (_, i) => a.slice(i * k, i * k + k));
  return {
    plain: all.join('\n'),
    nginx: all.map(i => `deny ${i};`).join('\n'),
    ufw: all.map(i => `ufw deny from ${i}`).join('\n'),
    iptables: all.map(i => `${net.isIPv6(i) ? 'ip6tables' : 'iptables'} -I INPUT -s ${i} -j DROP`).join('\n'),
    cloudflare: chunks(all, 50).map(c => `(ip.src in {${c.join(' ')}})`).join('\nor\n'),
    subnets: subnets.join('\n'), v4: v4.length,
  };
}

// ---------- who owns an address (RDAP) ----------
const clean = (s, k = 160) => String(s ?? '').replace(/[\u0000-\u001f\u007f<>]/g, ' ').trim().slice(0, k);
function vcardField(e, name) { const f = e?.vcardArray?.[1]?.find(x => x[0] === name); return f ? (Array.isArray(f[3]) ? f[3].join(' ') : f[3]) : null; }
function findEntity(list, role, depth = 0) { for (const e of list || []) { if ((e.roles || []).includes(role)) return e; if (depth < 3) { const x = findEntity(e.entities, role, depth + 1); if (x) return x; } } return null; }
function parseRdapIp(j) {
  if (!j || typeof j !== 'object') return null;
  const cidr = (j.cidr0_cidrs || []).map(c => `${c.v4prefix || c.v6prefix}/${c.length}`).slice(0, 4).join(', ');
  const org = findEntity(j.entities, 'registrant') || findEntity(j.entities, 'administrative') || findEntity(j.entities, 'technical'), abuse = findEntity(j.entities, 'abuse');
  const abuseMail = vcardField(abuse, 'email');
  return { name: clean(j.name), handle: clean(j.handle, 60), country: clean(j.country, 4), range: cidr || (j.startAddress ? `${clean(j.startAddress, 45)} - ${clean(j.endAddress, 45)}` : ''), org: clean(vcardField(org, 'fn') || vcardField(org, 'org')), abuse: abuseMail && /^[^\s@<>]+@[^\s@<>]+$/.test(abuseMail) ? clean(abuseMail, 100) : null };
}

module.exports = { edgeOf, mitigated, probeFrom, baselineOf, diagnose, correlate, adviceFor, adviceAll, analyzeLog, blocklists, parseRdapIp, isPrivate, isCloudflare, subnetOf, median, LAYERS };
