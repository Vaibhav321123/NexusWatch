// Locations: probe agents in other places, and what each location says about a monitor.
// Uses the helpers of app.js ($, V, api, J, esc, ago, dur, canEdit, isAdmin). Everything that comes from the server goes through esc().
let locCopy = [], locTimer = null;
const locPre = txt => { locCopy.push(txt); return `<div class="aw-code"><button class="btn sm" data-lc="${locCopy.length - 1}">Copy</button><pre>${esc(txt)}</pre></div>`; };
function locWireCopy(root) {
  root.querySelectorAll('[data-lc]').forEach(b => b.onclick = async () => { const t = locCopy[+b.dataset.lc]; try { await navigator.clipboard.writeText(t); } catch { const a = document.createElement('textarea'); a.value = t; document.body.append(a); a.select(); document.execCommand('copy'); a.remove(); } b.textContent = 'Copied'; setTimeout(() => b.textContent = 'Copy', 1500); });
}
const locChip = { up: ['Up', 'up'], down: ['Down', 'down'], pending: ['Waiting for first check', 'pend'], stale: ['No recent report', 'pend'], off: ['Not used for this monitor', 'pend'], online: ['Online', 'up'], offline: ['Not reporting', 'down'], never: ['Never connected', 'pend'], paused: ['Paused', 'pend'] };
const locState = k => { const [l, c] = locChip[k] || locChip.pending; return `<span class="aw-state ${c}">${esc(l)}</span>`; };
const locMs = v => v == null ? '–' : v + ' ms';
const locPct = v => v == null ? '–' : v + '%';

// ---- the card on a monitor's page ----
function locCard(m) {
  const L = m.locations || []; if (!L.length) return '';
  const used = L.filter(x => x.assigned), down = used.filter(x => x.status === 'down'), upN = used.filter(x => x.status === 'up').length + (m.status === 'down' ? 0 : 1);
  const homeRow = `<tr><td><b>Home</b><div class="sm">the server NexusWatch runs on</div></td><td>${locState(m.paused ? 'paused' : m.status === 'down' ? 'down' : m.status === 'up' ? 'up' : 'pending')}</td><td>${locMs(m.lastMs)}</td><td>${locPct(m.u24)}</td><td>${esc(ago(m.lastCheck))}</td></tr>`;
  const rows = L.map(x => `<tr class="${x.assigned ? '' : 'loc-off'}"><td><b>${esc(x.name)}</b><div class="sm">${esc(x.region)}</div></td><td>${locState(x.paused ? 'paused' : x.status)}${x.status === 'down' && x.lastErr ? `<div class="sm">${esc(x.lastErr)}</div>` : ''}</td><td>${x.assigned ? locMs(x.lastMs) : '–'}</td><td>${x.assigned ? locPct(x.u24) : '–'}</td><td>${x.assigned && x.lastCheck ? esc(ago(x.lastCheck)) : '–'}</td></tr>`).join('');
  const banner = down.length && m.status !== 'down' ? `<div class="aw-banner aw-b-suspected"><b>Unreachable from ${down.map(x => esc(x.name)).join(', ')}</b> but reachable from ${upN} other location${upN === 1 ? '' : 's'}.<div class="sm">That points to a routing, ISP, regional CDN/DNS or firewall problem in that area, not to the site being down for everyone.</div></div>` : '';
  const edit = canEdit() ? `<details><summary>Choose which locations check this monitor</summary><div class="chips" id="locpick">${L.map(x => `<label class="chip"><input type="checkbox" value="${esc(x.id)}" ${x.assigned ? 'checked' : ''} ${x.paused ? 'disabled' : ''}> ${esc(x.name)}</label>`).join('')}</div><div class="btnrow"><button class="btn" id="locsave">Save</button><span class="sm" id="locmsg"></span></div></details>` : '';
  return `<div class="card list" style="margin-bottom:14px"><div style="padding:14px 18px 0"><b>Locations</b><div class="sm">The same check, run from each place. Last 24 hours.</div></div>${banner}<div class="aw-scroll"><table><tr><th>Location</th><th>Status</th><th>Last response</th><th>Uptime</th><th>Last check</th></tr>${homeRow}${rows}</table></div><div style="padding:0 18px 14px">${edit}</div></div>`;
}
function locWire(m, id) {
  const b = $('#locsave'); if (!b) return;
  b.onclick = async () => {
    const boxes = [...document.querySelectorAll('#locpick input:not(:disabled)')], picked = boxes.filter(x => x.checked).map(x => x.value);
    const r = await api('/api/monitors/' + id, { ...J({ regions: picked.length === boxes.length ? null : picked }), method: 'PUT' });
    $('#locmsg').textContent = r.ok ? 'Saved.' : 'Could not save.'; if (r.ok) setTimeout(() => detail(id), 600);
  };
}

// ---- the Locations page ----
function locInstall(token) {
  const server = location.origin;
  return `<div class="card aw-note"><b>Install the agent on the server in that location</b>
  <p class="sm">Copy this token now. It is shown only once. Needs Node 18 or newer on that machine, and that machine must be able to reach <code>${esc(server)}</code>.</p>
  ${locPre(`curl -fsS -H "Authorization: Bearer ${token}" ${server}/api/agent/agent.js -o nexuswatch-agent.js\nNEXUSWATCH_SERVER=${server} NEXUSWATCH_TOKEN=${token} node nexuswatch-agent.js`)}
  <details><summary>Keep it running (systemd)</summary>${locPre(`# /etc/systemd/system/nexuswatch-agent.service\n[Unit]\nDescription=NexusWatch probe agent\nAfter=network-online.target\n\n[Service]\nEnvironment=NEXUSWATCH_SERVER=${server}\nEnvironment=NEXUSWATCH_TOKEN=${token}\nExecStart=/usr/bin/node /opt/nexuswatch-agent/nexuswatch-agent.js\nRestart=always\nUser=nobody\n\n[Install]\nWantedBy=multi-user.target\n\n# then: systemctl daemon-reload && systemctl enable --now nexuswatch-agent`)}</details>
  <details><summary>or with Docker</summary>${locPre(`docker run -d --restart always --name nexuswatch-agent -e NEXUSWATCH_SERVER=${server} -e NEXUSWATCH_TOKEN=${token} -v "$PWD/nexuswatch-agent.js:/agent.js:ro" node:22-alpine node /agent.js`)}</details>
  ${/^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(location.hostname) ? `<p class="sm"><b>Note:</b> you opened NexusWatch on a private address. Agents in other places cannot reach that. Publish NexusWatch over https (reverse proxy) or connect the machines with a VPN such as Tailscale, then open it by that address.</p>` : ''}</div>`;
}
async function locRender() {
  const box = $('#locbox'); if (!box) return;
  const d = await (await api('/api/agents')).json(), admin = isAdmin();
  box.innerHTML = d.agents.length ? `<div class="card list"><div class="aw-scroll"><table><tr><th>Location</th><th>Status</th><th>Last report</th><th>Checks</th>${admin ? '<th>Address</th><th></th>' : ''}</tr>${d.agents.map(a => `<tr data-id="${esc(a.id)}"><td><b>${esc(a.name)}</b><div class="sm">${esc(a.region)}</div></td><td>${locState(a.status)}</td><td>${a.lastSeen ? esc(ago(a.lastSeen)) : '–'}<div class="sm">${a.version ? 'agent ' + esc(a.version) : ''}</div></td><td>${a.monitors} monitor${a.monitors === 1 ? '' : 's'}</td>${admin ? `<td class="sm">${esc(a.ip)}</td><td><div class="btnrow"><button class="btn sm loc-pause">${a.paused ? 'Resume' : 'Pause'}</button><button class="btn sm loc-ren">Rename</button><button class="btn sm loc-tok">New token</button><button class="btn sm dng loc-del">Delete</button></div></td>` : ''}</tr>`).join('')}</table></div></div>`
    : `<div class="card">No locations yet. ${admin ? 'Add the first one below.' : 'An administrator can add them.'}</div>`;
  if (!admin) return;
  const byId = id => d.agents.find(a => a.id === id);
  box.querySelectorAll('tr[data-id]').forEach(tr => { const id = tr.dataset.id, a = byId(id);
    tr.querySelector('.loc-pause').onclick = async () => { await api('/api/agents/' + id, { ...J({ paused: !a.paused }), method: 'PUT' }); locRender(); };
    tr.querySelector('.loc-ren').onclick = async () => { const n = prompt('Name of this location', a.name); if (n === null) return; const g = prompt('Where it is (shown beside the name)', a.region); if (g === null) return; const r = await api('/api/agents/' + id, { ...J({ name: n, region: g }), method: 'PUT' }); if (!r.ok) alert((await r.json()).error || 'Failed'); locRender(); };
    tr.querySelector('.loc-tok').onclick = async () => { if (!confirm('Make a new token? The agent in ' + a.name + ' stops working until you give it the new one.')) return; const r = await api('/api/agents/' + id + '/token', { method: 'POST' }), j = await r.json(); if (r.ok) { locCopy = []; $('#locnew').innerHTML = locInstall(j.token); locWireCopy($('#locnew')); } };
    tr.querySelector('.loc-del').onclick = async () => { if (confirm('Delete the location ' + a.name + ' and its stored results?')) { await api('/api/agents/' + id, { method: 'DELETE' }); locRender(); } };
  });
}
async function locationsPage() {
  cur = 'loc'; clearInterval(locTimer); locCopy = [];
  V.innerHTML = `<div class="top"><div><h2>Locations</h2><div class="sub">Check your sites from other places. Know when a site is down in one region but fine everywhere else.</div></div></div>
  <div class="card aw-note"><b>How it works.</b> A small agent runs on a cheap server in each place you care about (for example Frankfurt, Singapore, New York). It asks NexusWatch which website and TCP monitors to check, runs them, and reports back. Nothing is opened on that server: it only connects out. When a site fails from a location several times in a row while it works from others, you get a <i>partial outage</i> alert naming the places. Monitors on private addresses are checked from here only.</div>
  <div id="locbox"><div class="card">Loading…</div></div><div id="locnew"></div>
  ${isAdmin() ? `<div class="card"><b>Add a location</b><div class="btnrow" style="margin-top:8px"><input id="locname" placeholder="Name, e.g. Frankfurt" maxlength="40"><input id="locregion" placeholder="Where, e.g. DE (optional)" maxlength="40"><button class="btn pri" id="locadd">Add</button><span class="sm" id="locmsg"></span></div></div>` : ''}`;
  await locRender(); locTimer = setInterval(() => { if (location.hash === '#/locations' && !$('#locnew').innerHTML) locRender(); else if (location.hash !== '#/locations') clearInterval(locTimer); }, 15000);
  if (isAdmin()) $('#locadd').onclick = async () => {
    const r = await api('/api/agents', J({ name: $('#locname').value, region: $('#locregion').value })), j = await r.json();
    if (!r.ok) { $('#locmsg').textContent = j.error || 'Failed'; return; }
    $('#locname').value = ''; $('#locregion').value = ''; $('#locmsg').textContent = ''; locCopy = []; $('#locnew').innerHTML = locInstall(j.token); locWireCopy($('#locnew')); locRender();
  };
}
if (location.hash === '#/locations') route();
