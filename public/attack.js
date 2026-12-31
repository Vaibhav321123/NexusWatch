// Attack watch page: what the recent checks look like, where the traffic comes from, and what to do about it.
// Uses the helpers of app.js ($, V, api, esc, ago, canEdit, isAdmin). Everything that comes from a server or a log goes through esc().
let awAdvice = null, awTimer = null, awCopy = { s: [], l: [], r: [] }; // copy buttons: s = fixed page, l = live part (rebuilt every 15 s), r = log result
const awChip = { suspected: ['Possible attack or overload', 'down'], watching: ['Degraded, watching', 'pend'], ok: ['Healthy', 'up'], unknown: ['Too early to tell', 'pend'] };
const awTime = t => new Date(t).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
const awMs = v => v == null ? '·' : v >= 1000 ? (v / 1000).toFixed(1) + ' s' : Math.round(v) + ' ms';
const awPre = (txt, b = 's') => { awCopy[b].push(txt); return `<div class="aw-code"><button class="btn sm" data-c="${b}:${awCopy[b].length - 1}">Copy</button><pre>${esc(txt)}</pre></div>`; };
function awWire(root) {
  root.querySelectorAll('[data-c]').forEach(b => b.onclick = async () => { const [k, i] = b.dataset.c.split(':'), t = awCopy[k][+i]; try { await navigator.clipboard.writeText(t); } catch { const a = document.createElement('textarea'); a.value = t; document.body.append(a); a.select(); document.execCommand('copy'); a.remove(); } b.textContent = 'Copied'; setTimeout(() => b.textContent = 'Copy', 1500); });
}
function awMonitor(m) {
  const adv = awAdvice?.layers?.[m.layer] || {}, [label, cls] = awChip[m.state] || awChip.unknown, snips = adv.snippets || {};
  const rec = m.recent.slice().reverse().map(r => `<tr><td>${esc(awTime(r.t))}</td><td>${r.ok ? 'OK' : '<b>Failed</b>'}</td><td>${r.status ?? '·'}</td><td>${esc(r.err || '')}${r.phase && !r.ok ? ' <span class="sm">(at ' + esc(r.phase) + ')</span>' : ''}</td><td>${awMs(r.conn)}</td><td>${awMs(r.tls)}</td><td>${awMs(r.ttfb)}</td><td>${awMs(r.ms)}</td></tr>`).join('');
  return `<div class="card aw-mon aw-${esc(m.state)}"><div class="top"><div><b><a href="#/m/${esc(m.id)}">${esc(m.name)}</a></b><div class="sm">${esc(m.target)}${m.ip ? ' · ' + esc(m.ip) : ''}${m.edge ? ' · behind ' + esc(m.edge) : ''}</div></div><span class="aw-state ${cls}">${esc(label)}</span></div>
  <p class="aw-head">${esc(m.headline)}</p>
  ${m.layer && m.layer !== 'ok' ? `<div class="sm">Looks like: <b>${esc(adv.label || m.layer)}</b>${m.confidence ? ' · confidence ' + esc(m.confidence) : ''}${m.since ? ' · since ' + esc(awTime(m.since)) : ''}</div>` : ''}
  ${m.evidence.length ? `<ul class="aw-ev">${m.evidence.map(e => `<li>${esc(e)}</li>`).join('')}</ul>` : ''}
  ${adv.why ? `<details><summary>What this pattern means</summary><p>${esc(adv.why)}</p><p class="sm">NexusWatch sees only what an outside visitor sees. It cannot prove an attack: a busy day, a bad deployment or a backup job look the same from here. Confirm on the server with the steps below.</p></details>` : ''}
  ${adv.confirm?.length ? `<details><summary>How to confirm on the server</summary><ul>${adv.confirm.map(c => `<li>${/^(ss |dig |awk |openssl |ping |curl |top|sysctl)/.test(c) ? '<code>' + esc(c) + '</code>' : esc(c)}</li>`).join('')}</ul></details>` : ''}
  ${adv.prevent?.length ? `<details><summary>How to reduce the damage and prevent it</summary><ul>${adv.prevent.map(c => `<li>${esc(c)}</li>`).join('')}</ul>${Object.entries(snips).map(([k, v]) => awPre(v, 'l')).join('')}</details>` : ''}
  <details><summary>Last ${m.recent.length} checks (${m.windowMin}-minute window)</summary><div class="aw-scroll"><table><tr><th>Time</th><th>Result</th><th>Status</th><th>Error</th><th>Connect</th><th>TLS</th><th>First byte</th><th>Total</th></tr>${rec}</table></div></details></div>`;
}
function awLive(s) {
  const o = s.overall, bad = s.monitors.filter(m => m.state !== 'ok'), good = s.monitors.filter(m => m.state === 'ok');
  const order = { suspected: 0, watching: 1, unknown: 2 };
  let h = `<div class="aw-banner aw-b-${esc(o.state)}"><b>${esc(o.headline)}</b><div class="sm">${s.t ? 'Updated ' + esc(ago(s.t)) + '. ' : ''}Looks at the last few checks of every website and TCP monitor, every 30 seconds.</div></div>`;
  if (s.control && s.control.ok === 0) h += `<div class="card aw-note"><b>NexusWatch's own connection looks broken.</b> It could not reach any of the public control servers, so these results may not describe your sites at all.</div>`;
  for (const n of s.corr?.notes || []) h += `<div class="card aw-note">${esc(n)}</div>`;
  for (const x of s.corr?.sharedIps || []) h += `<div class="card aw-note">Same server address <b>${esc(x.ip)}</b> is degraded for: ${x.monitors.map(esc).join(', ')}.</div>`;
  h += bad.sort((a, b) => (order[a.state] ?? 9) - (order[b.state] ?? 9)).map(awMonitor).join('');
  if (good.length) h += `<div class="card"><div class="lbl">Responding normally (${good.length})</div><div class="chips">${good.map(m => `<a class="chip" href="#/m/${esc(m.id)}">${esc(m.name)}</a>`).join('')}</div></div>`;
  if (s.sites?.length) h += `<div class="card list"><div style="padding:14px 16px 6px"><b>Your sites: hardening and alerts</b><div class="sm">Protections missing from each site's answer. Muting stops attack alerts only; DOWN alerts still go out.</div></div><div class="aw-scroll"><table><tr><th>Site</th><th>Missing protections</th><th>Attack alerts</th></tr>${s.sites.map(x => `<tr><td><a href="#/m/${esc(x.id)}">${esc(x.name)}</a></td><td>${!x.gaps ? '<span class="sm">Not read</span>' : x.gaps.length ? x.gaps.map(g => `<span class="pill warn">${esc(g)}</span>`).join(' ') : '<span class="pill ok">None found</span>'}</td><td>${x.muteUntil ? '<span class="sm">Muted until ' + esc(awTime(x.muteUntil)) + '</span> ' : ''}${canEdit() ? (x.muteUntil ? `<button class="btn sm" data-mute="${esc(x.id)}" data-h="0">Unmute</button>` : `<button class="btn sm" data-mute="${esc(x.id)}" data-h="1">Mute 1 h</button> <button class="btn sm" data-mute="${esc(x.id)}" data-h="24">24 h</button>`) : ''}</td></tr>`).join('')}</table></div></div>`;
  h += `<div class="card list"><div style="padding:14px 16px 6px"><b>Past episodes (30 days)</b></div><table><tr><th>Time</th><th>Site</th><th>What happened</th></tr>${(s.past || []).map(e => `<tr><td>${esc(awTime(e.t))}</td><td>${esc(e.name)}</td><td>${esc(e.detail || '')}</td></tr>`).join('') || '<tr><td colspan="3" class="empty">No episodes recorded.</td></tr>'}</table></div>`;
  return h;
}
async function awRefresh() {
  if (location.hash !== '#/attack') { clearInterval(awTimer); awTimer = null; return; }
  const box = $('#awlive'); if (!box) return;
  try { const s = await (await api('/api/attack/status')).json(), past = s.past = await (await api('/api/attack/history')).json(), open = [...box.querySelectorAll('details[open]')].map(d => d.closest('.aw-mon')?.querySelector('a')?.getAttribute('href') + '|' + d.querySelector('summary').textContent);
    awCopy.l = []; box.innerHTML = awLive(s); awWire(box);
    box.querySelectorAll('details').forEach(d => { if (open.includes(d.closest('.aw-mon')?.querySelector('a')?.getAttribute('href') + '|' + d.querySelector('summary').textContent)) d.open = true; }); } catch {}
}
function awBars(tl, hot) {
  if (!tl.length) return ''; const max = Math.max(...tl.map(x => x[1])), w = 600, h = 70, bw = w / tl.length;
  return `<svg viewBox="0 0 ${w} ${h}" class="aw-spark" role="img" aria-label="Requests per minute">${tl.map(([t, c], i) => { const bh = Math.max(1, c / max * (h - 4)), isHot = hot && t >= hot[0] && t <= hot[1]; return `<rect x="${(i * bw).toFixed(1)}" y="${(h - bh).toFixed(1)}" width="${Math.max(1, bw - 1).toFixed(1)}" height="${bh.toFixed(1)}" class="${isHot ? 'hot' : ''}"><title>${esc(awTime(t))}: ${c} requests</title></rect>`; }).join('')}</svg>`;
}
function awResult(r) {
  if (!r.ok) return `<div class="aw-banner aw-b-watching"><b>${esc(r.error)}</b><div class="sm">${r.lines ? r.lines.toLocaleString() + ' lines received, ' + (r.skipped || 0).toLocaleString() + ' not readable.' : ''}</div></div>`;
  const t = r.traffic, bl = r.blocklists, kindCls = ['single-source', 'few-sources', 'distributed'].includes(r.kind) ? 'suspected' : r.kind === 'normal' ? 'ok' : 'watching';
  const srcRows = r.sources.map(x => `<tr data-ip="${esc(x.ip)}"><td><code>${esc(x.ip)}</code>${x.own ? ' <span class="sm">(you)</span>' : ''}${x.cdn ? ' <span class="sm">(Cloudflare)</span>' : ''}<div class="sm aw-owner"></div></td><td>${x.n.toLocaleString()}<div class="sm">${x.share}%</div></td><td>${x.peakPerSec}/s</td><td>${x.errPct}%</td><td class="aw-ua">${esc(x.ua)}<div class="sm">${esc(x.path)} (${x.pathPct}%)</div></td><td>${x.flags.map(f => `<span class="aw-flag">${esc(f)}</span>`).join('') || '<span class="sm">·</span>'}</td><td>${x.private ? '' : '<button class="btn sm aw-who">Owner</button>'}</td></tr>`).join('');
  const fmts = { nginx: 'nginx: deny lines', ufw: 'ufw commands', iptables: 'iptables / ip6tables', cloudflare: 'Cloudflare firewall rule', plain: 'Plain list', subnets: 'Networks with many flagged addresses' };
  return `<div class="aw-banner aw-b-${kindCls}"><b>${esc(r.headline)}</b><div class="sm">${r.parsed.toLocaleString()} requests read (${r.skipped.toLocaleString()} lines skipped) from ${esc(awTime(r.from))} to ${esc(awTime(r.to))}. Nothing was stored.</div></div>
  ${r.behindCdn ? `<div class="card aw-note">The addresses below belong to ${esc(r.behindCdn)}, not to visitors. Log the real client address (see "Protect your sites" below) to trace them.</div>` : ''}
  <div class="history-grid"><div class="history-cell"><div class="lbl">Busiest minute</div><b>${t.peakPerMin.toLocaleString()}</b><div class="sm">typical ${t.typicalPerMin.toLocaleString()}/min${t.spike >= 2 ? ', ' + t.spike + '× normal' : ''}</div></div>
  <div class="history-cell"><div class="lbl">Different addresses</div><b>${t.distinctIps.toLocaleString()}</b><div class="sm">top 10 sent ${t.top10Pct}%</div></div>
  <div class="history-cell"><div class="lbl">Errors (4xx/5xx)</div><b>${t.errorPct}%</b><div class="sm">in the ${r.window.busy ? 'busy ' + r.window.minutes + ' minutes' : 'whole log'}</div></div>
  <div class="history-cell"><div class="lbl">With a query string</div><b>${t.queryPct}%</b><div class="sm">searches are costly for the server</div></div></div>
  <div class="card"><div class="lbl">Requests per minute${r.window.busy ? ' (busy period marked)' : ''}</div>${awBars(r.timeline, r.window.busy ? [r.window.from, r.window.to] : null)}</div>
  <div class="card list"><div class="top" style="padding:14px 16px 6px"><b>Top sources${r.window.busy ? ' during the busy period' : ''}</b><button class="btn sm" id="awwho10">Look up owners of the top 10</button></div><div class="aw-scroll"><table><tr><th>Address</th><th>Requests</th><th>Peak</th><th>Errors</th><th>Browser / main page</th><th>Flags</th><th></th></tr>${srcRows}</table></div></div>
  <div class="aw-two"><div class="card list"><table><tr><th>Most requested pages</th><th>Share</th></tr>${r.paths.map(p => `<tr><td><code>${esc(p.path)}</code></td><td>${p.pct}%</td></tr>`).join('')}</table></div>
  <div class="card list"><table><tr><th>Most common user agents</th><th>Share</th></tr>${r.agents.map(p => `<tr><td class="aw-ua">${esc(p.ua)}</td><td>${p.pct}%</td></tr>`).join('')}</table></div></div>
  ${r.blockable.length ? `<div class="card"><b>Block list (${r.blockable.length} address${r.blockable.length > 1 ? 'es' : ''})</b><div class="sm">Addresses with flags and at least 50 requests. Your own address, private ranges and Cloudflare are left out. Read the list before you apply it.</div>
   <div class="btnrow"><select id="awfmt">${Object.entries(fmts).filter(([k]) => bl[k]).map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join('')}</select><button class="btn" id="awcopy">Copy</button></div><textarea id="awbl" readonly rows="6" class="aw-ta"></textarea></div>` : ''}
  <div class="card aw-note"><b>What this does and does not tell you.</b> It names the <i>addresses</i> that sent the traffic and, with "Owner", the network operator and its abuse contact. It does not name a person. Floods usually come from hijacked computers, rented servers or proxies, and one address can hide many users (offices, mobile networks), so check the list before blocking. To report: send the abuse contact the log lines with the times and your time zone. To find a real person you need the hosting provider and the police.</div>`;
}
function awOwnerHtml(v) {
  if (v.owner) { const o = v.owner; return `${esc(o.org || o.name)}${o.country ? ' · ' + esc(o.country) : ''}${o.range ? ' · ' + esc(o.range) : ''}${o.abuse ? ' · abuse: ' + esc(o.abuse) : ''}${v.rdns ? ' · ' + esc(v.rdns) : ''}`; }
  return esc(v.error || 'No owner data') + (v.rdns ? ' · ' + esc(v.rdns) : '');
}
async function awWho(ips, root) {
  const x = await api('/api/attack/whois', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ips }) }); const j = await x.json();
  if (!x.ok) return alert(j.error || 'Lookup failed');
  for (const v of j) { const row = [...root.querySelectorAll('tr[data-ip]')].find(r => r.dataset.ip === v.ip); if (row) row.querySelector('.aw-owner').innerHTML = awOwnerHtml(v); }
}
function awLogTool(adv) {
  if (!isAdmin()) return `<div class="card">Only administrators can analyse access logs.</div>`;
  return `<div class="card"><b>Find who is sending the traffic</b>
  <p class="sm">Checks from outside cannot see who is attacking. The web server's access log can. Copy the last part of the log from the server, then load it here. It is read in memory and not stored; only counts are written to the activity log.</p>
  ${awPre('sudo tail -n 300000 /var/log/nginx/access.log > access-recent.log')}
  <p class="sm">Apache: <code>/var/log/apache2/access.log</code> or <code>/var/log/httpd/access_log</code>. Needs the usual "combined" format. If the sites sit behind a CDN, log the real visitor address first (see below), or every request will look like it comes from the CDN.</p>
  <div class="btnrow"><input type="file" id="awfile"><button class="btn pri" id="awgo">Analyse</button><span class="sm" id="awmsg"></span></div>
  <details><summary>or paste log lines</summary><textarea id="awpaste" rows="5" class="aw-ta" placeholder="203.0.113.7 - - [16/Dec/2026:10:05:01 +0000] &quot;GET / HTTP/1.1&quot; 200 512 &quot;-&quot; &quot;Mozilla/5.0&quot;"></textarea></details></div><div id="awres"></div>`;
}
async function attackPage() {
  cur = 'attack'; clearInterval(awTimer);
  if (!awAdvice) { try { awAdvice = await (await api('/api/attack/advice')).json(); } catch { awAdvice = { layers: {}, common: [], snippets: {} }; } }
  awCopy = { s: [], l: [], r: [] };
  V.innerHTML = `<div class="top"><div><h2>Attack watch</h2><div class="sub">Spots patterns that look like DoS/DDoS or overload, helps trace the traffic, and lists what to do about it</div></div></div>
  <div id="awlive"><div class="card">Loading…</div></div>
  <h3 class="aw-h">Find the source</h3>${awLogTool(awAdvice)}
  <h3 class="aw-h">Protect your sites</h3>
  <div class="card"><ul class="aw-ev">${awAdvice.common.map(c => `<li>${esc(c)}</li>`).join('')}</ul>
  <details><summary>Ready-made settings</summary><div class="sm">nginx limits and timeouts</div>${awPre(awAdvice.snippets.nginx)}<div class="sm">fail2ban</div>${awPre(awAdvice.snippets.fail2ban)}<div class="sm">Linux kernel (SYN flood)</div>${awPre(awAdvice.snippets.sysctl)}<div class="sm">Real visitor address behind Cloudflare</div>${awPre(awAdvice.snippets.realip)}<div class="sm">Log response time too</div>${awPre(awAdvice.snippets.logfmt)}</details>
  <p class="sm">Alerts: NexusWatch sends "Possible attack or overload" when a site stays degraded for about 90 seconds in a pattern like the ones above, and "Back to normal" afterwards. Set <code>ATTACK_ALERTS=off</code> to switch them off.</p></div>`;
  awWire(V); $('#awlive').onclick = async e => { const b = e.target.closest('[data-mute]'); if (!b) return; b.disabled = true; await api('/api/monitors/' + b.dataset.mute + '/mute', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ hours: Number(b.dataset.h) }) }); awRefresh(); };
  await awRefresh(); awTimer = setInterval(awRefresh, 15000);
  if (!isAdmin()) return;
  $('#awgo').onclick = async () => {
    const f = $('#awfile').files[0], pasted = $('#awpaste').value, msg = $('#awmsg'), out = $('#awres');
    if (!f && pasted.length < 50) { msg.textContent = 'Choose a log file or paste some lines first.'; return; }
    $('#awgo').disabled = true; msg.textContent = 'Reading…';
    try {
      const MAX = 24e6, text = f ? await (f.size > MAX ? f.slice(f.size - MAX) : f).text() : pasted; // only the newest part of a big file
      msg.textContent = 'Analysing ' + (text.length / 1e6).toFixed(1) + ' MB…';
      const x = await api('/api/attack/analyze-log', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: text }), r = await x.json();
      if (!x.ok) { msg.textContent = r.error || 'Failed'; return; }
      msg.textContent = ''; awCopy.r = []; out.innerHTML = awResult(r); awWire(out);
      if (r.ok) {
        const ta = $('#awbl'), sel = $('#awfmt'); if (ta) { const show = () => ta.value = r.blocklists[sel.value] || ''; sel.onchange = show; show(); $('#awcopy').onclick = async () => { try { await navigator.clipboard.writeText(ta.value); } catch { ta.select(); document.execCommand('copy'); } $('#awcopy').textContent = 'Copied'; setTimeout(() => $('#awcopy').textContent = 'Copy', 1500); }; }
        out.querySelectorAll('.aw-who').forEach(b => b.onclick = async () => { b.disabled = true; b.textContent = '…'; try { await awWho([b.closest('tr').dataset.ip], out); } finally { b.remove(); } });
        $('#awwho10').onclick = async e => { e.target.disabled = true; e.target.textContent = 'Looking up…'; try { await awWho(r.sources.filter(s => !s.private).slice(0, 10).map(s => s.ip), out); e.target.textContent = 'Done'; } catch { e.target.disabled = false; e.target.textContent = 'Try again'; } };
      }
    } catch (e) { if (e) msg.textContent = 'Failed: ' + (e.message || e); } finally { $('#awgo').disabled = false; }
  };
}
if (location.hash === '#/attack') route();
