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


// ---- the world map on a monitor's page: where it is reachable from, live ----
const wmRank = { down: 3, wait: 2, up: 1 }, wmSt = s => s === 'up' ? 'up' : s === 'down' ? 'down' : 'wait';
function locMap(m) {
  if (typeof NW_WORLD === 'undefined') return '';
  const pts = [], L = m.locations || [];
  if (m.homeCountry) pts.push({ cc: m.homeCountry, label: 'Home (this server)', st: m.paused || m.held ? 'wait' : wmSt(m.status), home: true });
  for (const x of L) if (x.assigned && x.country && !x.paused) pts.push({ cc: x.country, label: x.name, st: wmSt(x.status) });
  const unplaced = L.filter(x => x.assigned && !x.country && !x.paused && x.kind !== 'public');
  if (!pts.length) return unplaced.length ? `<div class="sm" style="padding:0 18px 10px">Set a country for ${unplaced.map(x => esc(x.name)).join(', ')} on the Locations page to see it on the map.</div>` : '';
  const per = {}; for (const p of pts) { const c = per[p.cc] ||= { st: 'up', items: [] }; c.items.push(p); if (wmRank[p.st] > wmRank[c.st]) c.st = p.st; }
  const land = [], colored = [], pins = [], names = { up: 'reachable', down: 'NOT reachable', wait: 'waiting for a result' };
  for (const c of NW_WORLD) { const e = c.i && per[c.i]; if (e) colored.push(`<path class="wm-c wm-${e.st}" d="${c.d}"><title>${esc(c.n)}: ${e.items.map(i => esc(i.label) + ' ' + names[i.st]).join('; ')}</title></path>`); else land.push(c.d); }
  for (const [cc, e] of Object.entries(per)) { const c = NW_WORLD.find(x => x.i === cc); if (!c) continue; const home = e.items.some(i => i.home);
    pins.push(`<g class="wm-pin wm-${e.st}" transform="translate(${c.x} ${c.y})">${e.st === 'down' ? '<circle class="wm-pulse" r="7"/>' : ''}${home ? '<rect x="-6" y="-6" width="12" height="12" rx="3"/>' : '<circle r="5.5"/>'}${e.items.length > 1 ? `<text y="3.5">${e.items.length}</text>` : ''}</g>`); }
  const chips = pts.map(p => `<span class="wm-chip wm-${p.st}"><i></i>${esc(p.label)} <span class="sm">${esc(p.cc)}</span></span>`).join('');
  return `<div class="wm-box"><svg class="wm" viewBox="0 0 1000 500" role="img" aria-label="World map: where this monitor is reachable from"><path class="wm-land" d="${land.join('')}"/>${colored.join('')}${pins.join('')}</svg>
  <div class="wm-leg"><span class="wm-chip wm-up"><i></i>Reachable</span><span class="wm-chip wm-down"><i></i>Not reachable</span><span class="wm-chip wm-wait"><i></i>Waiting / no recent result</span><span class="sm">Square = this server</span></div><div class="wm-chips">${chips}</div>${unplaced.length ? `<div class="sm" style="margin-top:6px">Not on the map (no country set): ${unplaced.map(x => esc(x.name)).join(', ')}</div>` : ''}</div>`;
}
const locCountrySelect = (id, val = '') => `<select id="${id}"><option value="">Country (for the map)</option>${(typeof NW_WORLD === 'undefined' ? [] : NW_WORLD.filter(c => c.i).sort((a, b) => a.n.localeCompare(b.n))).map(c => `<option value="${c.i}" ${c.i === val ? 'selected' : ''}>${esc(c.n)}</option>`).join('')}</select>`;

// ---- the card on a monitor's page ----
function locCard(m) {
  const L = m.locations || []; if (!L.length) return '';
  const used = L.filter(x => x.assigned), down = used.filter(x => x.status === 'down'), upN = used.filter(x => x.status === 'up').length + (m.status === 'down' ? 0 : 1);
  const homeRow = `<tr><td><b>Home</b><div class="sm">the server NexusWatch runs on</div></td><td>${locState(m.paused ? 'paused' : m.status === 'down' ? 'down' : m.status === 'up' ? 'up' : 'pending')}</td><td>${locMs(m.lastMs)}</td><td>${locPct(m.u24)}</td><td>${esc(ago(m.lastCheck))}</td></tr>`;
  const rows = L.map(x => `<tr class="${x.assigned ? '' : 'loc-off'}"><td><b>${esc(x.name)}</b><div class="sm">${esc(x.region)}</div></td><td>${locState(x.paused ? 'paused' : x.status)}${x.status === 'down' && x.lastErr ? `<div class="sm">${esc(x.lastErr)}</div>` : ''}</td><td>${x.assigned ? locMs(x.lastMs) : '–'}</td><td>${x.assigned ? locPct(x.u24) : '–'}</td><td>${x.assigned && x.lastCheck ? esc(ago(x.lastCheck)) : '–'}</td></tr>`).join('');
  const heldBanner = m.held ? `<div class="aw-banner aw-b-watching"><b>Failing from the NexusWatch server only. The DOWN alert is on hold.</b><div class="sm">${used.filter(x => x.status === 'up').map(x => esc(x.name)).join(', ') || 'Other locations'} can still reach it. NexusWatch keeps checking and alerts at once if another location loses it too, or after ${m.held.maxMin} minutes (since ${esc(ago(m.held.since))}).</div></div>` : '';
  const banner = heldBanner + (down.length && m.status !== 'down' ? `<div class="aw-banner aw-b-suspected"><b>Unreachable from ${down.map(x => esc(x.name)).join(', ')}</b> but reachable from ${upN} other location${upN === 1 ? '' : 's'}.<div class="sm">That points to a routing, ISP, regional CDN/DNS or firewall problem in that area, not to the site being down for everyone.</div></div>` : '');
  const edit = canEdit() ? `<details><summary>Choose which locations check this monitor</summary><div class="chips" id="locpick">${L.map(x => `<label class="chip"><input type="checkbox" value="${esc(x.id)}" ${x.assigned ? 'checked' : ''} ${x.paused ? 'disabled' : ''}> ${esc(x.name)}</label>`).join('')}</div><div class="btnrow"><button class="btn" id="locsave">Save</button><span class="sm" id="locmsg"></span></div></details>` : '';
  return `<div class="card list" style="margin-bottom:14px"><div style="padding:14px 18px 0"><b>Locations</b><div class="sm">The same check, run from each place. Last 24 hours.</div></div>${banner}${locMap(m)}<div class="aw-scroll"><table><tr><th>Location</th><th>Status</th><th>Last response</th><th>Uptime</th><th>Last check</th></tr>${homeRow}${rows}</table></div><div style="padding:0 18px 14px">${edit}</div></div>`;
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
  const d = await (await api('/api/agents')).json(), admin = isAdmin(), own = d.agents.filter(a => a.kind !== 'public');
  box.innerHTML = own.length ? `<div class="card list"><div class="aw-scroll"><table><tr><th>Location</th><th>Status</th><th>Last report</th><th>Checks</th>${admin ? '<th>Address</th><th></th>' : ''}</tr>${own.map(a => `<tr data-id="${esc(a.id)}"><td><b>${esc(a.name)}</b><div class="sm">${esc(a.region)}${a.country ? ' · ' + esc(a.country) : ' · no country set'}</div></td><td>${locState(a.status)}</td><td>${a.lastSeen ? esc(ago(a.lastSeen)) : '–'}<div class="sm">${a.version ? 'agent ' + esc(a.version) : ''}</div></td><td>${a.monitors} monitor${a.monitors === 1 ? '' : 's'}</td>${admin ? `<td class="sm">${esc(a.ip)}</td><td><div class="btnrow"><button class="btn sm loc-pause">${a.paused ? 'Resume' : 'Pause'}</button><button class="btn sm loc-ren">Edit</button><button class="btn sm loc-tok">New token</button><button class="btn sm dng loc-del">Delete</button></div></td>` : ''}</tr>`).join('')}</table></div></div>`
    : `<div class="card">No agents of your own yet. ${admin ? 'Add one below if you need a place the public network does not cover.' : 'An administrator can add them.'}</div>`;
  const home = $('#lochomesel'); if (home && !home.dataset.set) { home.value = d.home || ''; home.dataset.set = '1'; }
  if (!admin) return;
  const byId = id => d.agents.find(a => a.id === id);
  box.querySelectorAll('tr[data-id]').forEach(tr => { const id = tr.dataset.id, a = byId(id);
    tr.querySelector('.loc-pause').onclick = async () => { await api('/api/agents/' + id, { ...J({ paused: !a.paused }), method: 'PUT' }); locRender(); };
    tr.querySelector('.loc-ren').onclick = async () => { const n = prompt('Name of this location', a.name); if (n === null) return; const g = prompt('Where it is (shown beside the name)', a.region); if (g === null) return; const c = prompt('Country code for the map, 2 letters (for example DE, US, IN). Leave empty for none.', a.country); if (c === null) return;
      const r = await api('/api/agents/' + id, { ...J({ name: n, region: g, country: c }), method: 'PUT' }); if (!r.ok) alert((await r.json()).error || 'Failed'); locRender(); };
    tr.querySelector('.loc-tok').onclick = async () => { if (!confirm('Make a new token? The agent in ' + a.name + ' stops working until you give it the new one.')) return; const r = await api('/api/agents/' + id + '/token', { method: 'POST' }), j = await r.json(); if (r.ok) { locCopy = []; $('#locnew').innerHTML = locInstall(j.token); locWireCopy($('#locnew')); } };
    tr.querySelector('.loc-del').onclick = async () => { if (confirm('Delete the location ' + a.name + ' and its stored results?')) { await api('/api/agents/' + id, { method: 'DELETE' }); locRender(); } };
  });
}
async function locPublic() {
  const box = $('#locpub'); if (!box) return;
  let d; try { d = await (await api('/api/public-network')).json(); } catch { box.innerHTML = '<div class="card">Could not load the public network.</div>'; return; }
  const admin = isAdmin(), on = new Set(d.enabled), st = d.status.t ? (d.status.ok ? 'Last round of checks finished ' + ago(d.status.t) + '.' : 'Last round of checks failed ' + ago(d.status.t) + ': ' + d.status.err) : 'No public checks have run yet.';
  box.innerHTML = `<div class="card"><b>Public probe network</b> <span class="sm">nothing to install</span>
  <p class="sm">Pick countries and NexusWatch has the free check-host.net service check your websites and TCP ports from probes there. Each country then behaves like any other location: a "partial outage" alert when a site is down in some countries but not others, confirmation before a DOWN alert, and a colour on the map. Each site is checked every ${Math.round(d.minInterval / 60)} minutes or slower, so this suits your most important sites, not hundreds. The address of each monitored site is sent to check-host.net, which publishes the results on its own pages. Sites on private addresses are never sent, and a page keyword cannot be checked this way. For a place that is not listed (for example mainland China or your own office), run your own agent below.</p>
  ${d.catalogError ? `<div class="aw-banner aw-b-watching"><b>${esc(d.catalogError)}</b></div>` : ''}
  <div class="loc-grid">${d.catalog.map(c => `<label class="chip"><input type="checkbox" value="${esc(c.cc)}" ${on.has(c.cc) ? 'checked' : ''} ${admin ? '' : 'disabled'}> ${esc(c.name)} <span class="sm">${esc(c.cc)}${c.nodes > 1 ? ' · ' + c.nodes + ' probes' : ''}</span></label>`).join('') || '<span class="sm">No list of probe locations is available right now.</span>'}</div>
  ${admin ? `<label class="chip loc-ok"><input type="checkbox" id="locpubok"> I understand that the addresses of the sites I monitor are sent to check-host.net.</label><div class="btnrow"><button class="btn pri" id="locpubsave">Save countries</button><span class="sm" id="locpubmsg"></span></div>` : ''}
  <div class="sm" style="margin-top:8px">${esc(st)} ${on.size ? 'Choose which monitors use these countries on each monitor\'s page.' : ''}</div></div>`;
  if (admin) $('#locpubsave').onclick = async () => {
    const countries = [...box.querySelectorAll('.loc-grid input:checked')].map(x => x.value), msg = $('#locpubmsg');
    const r = await api('/api/public-network', { ...J({ countries, consent: $('#locpubok').checked }), method: 'PUT' }), j = await r.json();
    msg.textContent = r.ok ? 'Saved. The first results arrive within a few minutes.' : (j.error || 'Failed'); if (r.ok) locRender();
  };
}
async function locationsPage() {
  cur = 'loc'; clearInterval(locTimer); locCopy = [];
  V.innerHTML = `<div class="top"><div><h2>Locations</h2><div class="sub">Check your sites from other regions. Know when a site is down in one part of the world but fine everywhere else.</div></div></div>
  <div class="card aw-note"><b>How it works.</b> A location is a place your sites are checked from, besides this server ("Home"). Choose countries from the public probe network (nothing to install), or run your own small agent anywhere. When a site fails from a location twice in a row while it works from others, you get a <i>partial outage</i> alert naming the places, and the map on the monitor's page turns those countries red. Monitors on private addresses are checked from here only.</div>
  ${isAdmin() ? `<div class="card"><b>Where is this server?</b><div class="btnrow" style="margin-top:8px">${locCountrySelect('lochomesel')}<button class="btn" id="lochomesave">Save</button><span class="sm" id="lochomemsg"></span></div><div class="sm">Shown as the square on every monitor's map.</div></div>` : ''}
  <div id="locpub"><div class="card">Loading…</div></div>
  <h3 class="aw-h">Your own agents</h3>
  <div id="locbox"><div class="card">Loading…</div></div><div id="locnew"></div>
  ${isAdmin() ? `<div class="card"><b>Add an agent</b><div class="btnrow" style="margin-top:8px"><input id="locname" placeholder="Name, e.g. Frankfurt" maxlength="40"><input id="locregion" placeholder="Where, e.g. Hetzner (optional)" maxlength="40">${locCountrySelect('loccountry')}<button class="btn pri" id="locadd">Add</button><span class="sm" id="locmsg"></span></div></div>` : ''}`;
  await Promise.all([locRender(), locPublic()]); locTimer = setInterval(() => { if (location.hash === '#/locations' && !$('#locnew').innerHTML) locRender(); else if (location.hash !== '#/locations') clearInterval(locTimer); }, 15000);
  if (isAdmin()) {
    $('#lochomesave').onclick = async () => { const r = await api('/api/locations/home', { ...J({ country: $('#lochomesel').value }), method: 'PUT' }); $('#lochomemsg').textContent = r.ok ? 'Saved.' : 'Failed'; };
    $('#locadd').onclick = async () => {
      const r = await api('/api/agents', J({ name: $('#locname').value, region: $('#locregion').value, country: $('#loccountry').value })), j = await r.json();
      if (!r.ok) { $('#locmsg').textContent = j.error || 'Failed'; return; }
      $('#locname').value = ''; $('#locregion').value = ''; $('#locmsg').textContent = ''; locCopy = []; $('#locnew').innerHTML = locInstall(j.token); locWireCopy($('#locnew')); locRender();
    };
  }
}
if (location.hash === '#/locations') route();
