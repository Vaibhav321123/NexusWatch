(()=>{const f=window.fetch;window.fetch=(u,o={})=>{const m=(o.method||'GET').toUpperCase();if(m!=='GET'&&m!=='HEAD')o={...o,headers:{...(o.headers||{}),'X-Requested-With':'NexusWatch'}};return f(u,o)}})();
const $=s=>document.querySelector(s),V=$('#view');
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const api=async(u,o)=>{const r=await fetch(u,o);if(r.status===401){location='/login';throw 0}if(r.status===403)r.clone().json().then(j=>{if((j.mustChange||j.need2faSetup)&&!$('#ad').open){if(j.need2faSetup)auth.need2faSetup=true;openAccount(true)}}).catch(()=>{});return r};
const J=b=>({method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});
const IV={30:'30 sec',60:'1 min',300:'5 min',600:'10 min',900:'15 min',1800:'30 min',3600:'1 hour',21600:'6 hours',86400:'24 hours'},TY={http:'HTTP',tcp:'TCP',ping:'Ping',ssl:'SSL',domain:'Domain',dns:'DNS'};
const P=v=>v==null?'–':v+'%',cls=m=>m.paused?'p':m.status==='up'?'u':m.status==='down'?'d':'p';
const dur=ms=>{const m=Math.round(ms/60000);return m<1?'under 1 min':m<60?m+' min':m<1440?Math.floor(m/60)+'h '+m%60+'m':Math.floor(m/1440)+'d '+Math.floor(m%1440/60)+'h'};
const ago=t=>{if(!t)return'never';const s=Math.round((Date.now()-t)/1e3);return s<60?s+'s ago':s<3600?Math.round(s/60)+'m ago':Math.round(s/3600)+'h ago'};
const tgt=m=>esc(m.target)+(m.type==='tcp'?':'+esc(m.port):'');
const word=m=>m.paused?'Paused':m.held?'Checking…':m.status==='up'?'Up':m.status==='down'?'Down':'Checking…';
const bars=h=>(h||[]).map(x=>`<i class="${x.ok?'':'f'}"></i>`).join('');
let list=[],flt='all',q='',cur='',auth={role:'viewer',name:'User'};
const canEdit=()=>['admin','editor'].includes(auth.role),isAdmin=()=>auth.role==='admin';

function chart(h){const pts=h.filter(x=>x.ms!=null);if(pts.length<2)return'<div class="empty">Collecting response-time data…</div>';
 const W=800,H=170,mx=Math.max(...pts.map(x=>x.ms))*1.15||1,t0=h[0].t,t1=h[h.length-1].t;
 const X=t=>(t-t0)/((t1-t0)||1)*W,Y=v=>H-8-(v/mx)*(H-24);
 const d=pts.map((p,i)=>(i?'L':'M')+X(p.t).toFixed(1)+' '+Y(p.ms).toFixed(1)).join('');
 const f=h.filter(x=>!x.ok).map(x=>`<rect x="${X(x.t)-2}" y="0" width="4" height="${H}" fill="#ff5d5d" opacity=".35"/>`).join('');
 return`<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" class="chart"><defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2fd37f" stop-opacity=".35"/><stop offset="1" stop-color="#2fd37f" stop-opacity="0"/></linearGradient></defs>${f}<path d="${d}L${W} ${H}L0 ${H}Z" fill="url(#g)"/><path d="${d}" fill="none" stroke="#2fd37f" stroke-width="2" vector-effect="non-scaling-stroke"/></svg>`}

const KINDS=[['avail','Websites & servers'],['dns','DNS records']];
const kindOf=m=>m.type==='dns'?'dns':'avail';
const tyl=m=>m.type==='dns'?'DNS '+m.record:TY[m.type];
let kf=sessionStorage.getItem('nw-kind')||'all',inc=[];
const warnMax=m=>Math.max(1,...String(m.warn||'30').split(/[,\s]+/).map(Number).filter(n=>n>0));
// certificate and domain renewal of one site. Days are counted from the expiry date each time, so the countdown moves every day.
const expOf=m=>[['SSL',m.ssl],['Domain',m.domain]].filter(([,i])=>i&&i.expires).map(([k,i])=>({k,i,d:Math.floor((i.expires-Date.now())/864e5)}));
const lvOf=(m,d)=>d<0||d<=Math.min(7,warnMax(m))?'bad':d<=warnMax(m)?'warn':'ok';
const expLevel=m=>{const l=expOf(m).map(x=>lvOf(m,x.d));return l.includes('bad')?'bad':l.includes('warn')?'warn':l.length?'ok':null};
const nextDays=m=>Math.min(9e9,...expOf(m).map(x=>x.d));
const problem=m=>m.issue?(m.issue.kind==='dns'?'DNS problem':'Check refused'):m.ssl&&(!m.ssl.trusted||m.ssl.daysLeft<0)?'Certificate problem':'';
const countdown=m=>(problem(m)?`<span class="pill warn">${problem(m)}</span>`:'')+expOf(m).map(x=>`<span class="pill ${lvOf(m,x.d)}">${x.k}: ${x.d<0?'expired':x.d+' days'}</span>`).join('');
// the two lines on a website card: SSL and domain, days left
const expCol=m=>{if(!['http','tcp'].includes(m.type))return'<div class="exp"></div>';
 const line=(k,i)=>{if(!i)return'';const d=i.expires?Math.floor((i.expires-Date.now())/864e5):null;
  return `<div title="${esc(i.expires?new Date(i.expires).toLocaleDateString():i.note||'')}"><span>${k}</span><b class="${d==null?'p':{ok:'u',warn:'w',bad:'d'}[lvOf(m,d)]}">${d==null?'not available':d<0?'expired':d+(d===1?' day':' days')}</b></div>`};
 return `<div class="exp">${line('SSL',m.ssl)}${line('Domain',m.domain)}${problem(m)?`<span class="pill warn">${problem(m)}</span>`:''}</div>`};
const WHY={ETIMEDOUT:'The server did not answer in time',timeout:'The server did not answer in time',TimeoutError:'The server did not answer in time',ECONNREFUSED:'The server refused the connection',ECONNRESET:'The server dropped the connection',EHOSTUNREACH:'The server could not be reached',ENETUNREACH:'The network could not be reached',ENOTFOUND:'The name does not resolve','keyword not found':'The page loaded but the required text is missing','no reply':'No reply to ping'};
const why=e=>{if(!e)return'No response';const h=/^HTTP (\d{3})/.exec(e);if(h)return `The server answered with ${e}${h[1]>=500?' (server error)':h[1]==404?' (page not found)':''}`;return WHY[e]?`${WHY[e]} (${e})`:e};
const dayWord=d=>d<0?'expired':d===0?'today':d+' day'+(d===1?'':'s');
const recentChange=m=>m.lastChange&&Date.now()-m.lastChange.t<7*864e5;
function attention(){const out=[];
 for(const m of list){if(m.paused)continue;
  if(m.status==='down')out.push({lv:3,id:m.id,t:`${m.name} is down`,s:`${tyl(m)} · ${m.lastErr||'no response'}${m.since?' · for '+dur(Date.now()-m.since):''}`});
  else if(problem(m))out.push({lv:2,id:m.id,d:-1,t:`${m.name}: ${problem(m).toLowerCase()}`,s:'Not counted as downtime'+(m.issue?' · '+m.issue.err:'')});
  for(const x of expOf(m)){const lv=lvOf(m,x.d);if(lv!=='ok')out.push({lv:lv==='bad'?3:2,id:m.id,d:x.d,t:`${x.k==='SSL'?'SSL certificate':'Domain'} for ${m.name} ${x.d<0?'has expired':'expires in '+dayWord(x.d)}`,s:`${m.target} · ${new Date(x.i.expires).toLocaleDateString()}`})}
  if(m.held)out.push({lv:2,id:m.id,d:-1,t:`${m.name}: failing from here, reachable from other locations`,s:`Alert on hold up to ${m.held.maxMin} min while it is checked again`});
  if(m.rg&&m.rg.down&&m.status!=='down')out.push({lv:2,id:m.id,d:-1,t:`${m.name}: unreachable from ${m.rg.down} of ${m.rg.total} location${m.rg.total>1?'s':''}`,s:'Partial outage: up at home, down in some places'});
  if(m.attack)out.push({lv:3,id:m.id,href:'#/attack',d:-1,t:`${m.name}: pattern that fits an attack or overload`,s:`Since ${ago(m.attack.since)} · open Attack watch to see the evidence and what to do`});
  if(m.type==='dns'&&recentChange(m))out.push({lv:1,id:m.id,t:`${m.record} records for ${m.target} changed ${ago(m.lastChange.t)}`,s:[m.lastChange.removed.length?'Removed '+m.lastChange.removed.join(', '):'',m.lastChange.added.length?'Added '+m.lastChange.added.join(', '):''].filter(Boolean).join('. ')})}
 return out.sort((a,b)=>b.lv-a.lv||(a.d??9e9)-(b.d??9e9))}
async function home(){
 if(cur!=='home'){cur='home';V.innerHTML=`<div class="top"><div><h2>Overview</h2><div class="sub">Everything you watch, with what needs attention first</div></div><button class="btn pri" id="nb">+ New monitor</button></div>
 <div class="history-grid" id="kpis"></div><div id="attn"></div>
 <div class="tools2"><div class="chips" id="chips"></div><div class="tools"><input id="q" placeholder="Search name or address" value="${esc(q)}"><select id="flt"><option value="all">All statuses</option><option value="attention">Needs attention</option><option value="down">Down</option><option value="up">Up</option><option value="paused">Paused</option></select></div></div>
 <div id="groups"></div>`;
 if(!canEdit())$('#nb').hidden=true;else $('#nb').onclick=()=>$('#nd').showModal();
 $('#q').oninput=e=>{q=e.target.value;paint()};$('#flt').onchange=e=>{flt=e.target.value;paint();e.target.blur()};$('#flt').value=flt;
 $('#chips').onclick=e=>{const b=e.target.closest('.chip');if(b){kf=b.dataset.k;sessionStorage.setItem('nw-kind',kf);paint()}};
 $('#groups').onclick=e=>{const r=e.target.closest('.row');if(r)location.hash='#/m/'+r.dataset.id}}
 list=await (await api('/api/monitors')).json();inc=await (await api('/api/incidents')).json();
 const n=k=>list.filter(m=>k==='paused'?m.paused:!m.paused&&m.status===k).length,av=list.filter(m=>kindOf(m)==='avail'&&m.u24!=null).map(m=>m.u24),
  exps=list.filter(m=>!m.paused&&['bad','warn'].includes(expLevel(m))),nextExp=list.filter(m=>!m.paused&&expOf(m).length).sort((a,b)=>nextDays(a)-nextDays(b))[0],
  dc=list.filter(recentChange).sort((a,b)=>b.lastChange.t-a.lastChange.t),hasDns=list.some(m=>m.type==='dns'),hasExp=list.some(m=>expOf(m).length);
 $('#kpis').innerHTML=`<div class="history-cell"><div class="lbl">Monitors</div><b>${list.length}</b><div class="sm"><span class="u">${n('up')} up</span> · <span class="${n('down')?'d':''}">${n('down')} down</span> · ${n('paused')} paused</div></div>
 <div class="history-cell"><div class="lbl">Uptime, last 24 hours</div><b class="${av.length?'u':'p'}">${av.length?(av.reduce((a,b)=>a+b,0)/av.length).toFixed(2)+'%':'–'}</b><div class="sm">${(k=>k+' incident'+(k===1?'':'s'))(inc.filter(i=>Date.now()-i.start<864e5).length)} · ${inc.filter(i=>!i.end).length} ongoing</div></div>
 <div class="history-cell"><div class="lbl">Expiring soon</div><b class="${exps.some(m=>expLevel(m)==='bad')?'d':exps.length?'w':hasExp?'u':'p'}">${hasExp?exps.length:'–'}</b><div class="sm">${!hasExp?'No certificates or domains watched':nextExp?`Next: ${esc(nextExp.name)}, ${dayWord(nextDays(nextExp))}`:'Waiting for the first check'}</div></div>
 <div class="history-cell"><div class="lbl">DNS changes, 7 days</div><b class="${dc.length?'w':hasDns?'u':'p'}">${hasDns?dc.length:'–'}</b><div class="sm">${!hasDns?'No DNS records watched':dc.length?`Latest: ${esc(dc[0].record)} for ${esc(dc[0].target)}, ${ago(dc[0].lastChange.t)}`:'No changes'}</div></div>`;
 const a=attention();
 let min=false;try{min=localStorage.getItem('nw-attn-min')==='1'}catch{}
 $('#attn').onclick=e=>{if(!e.target.closest('#attnmin'))return;try{localStorage.setItem('nw-attn-min',min?'0':'1')}catch{}home()};
 $('#attn').innerHTML=a.length?`<div class="card attn"><div class="top" style="margin-bottom:${min?0:6}px"><b>Needs attention</b><span style="display:flex;gap:10px;align-items:center"><span class="sm">${a.length} item${a.length>1?'s':''}</span><button type="button" class="btn sm" id="attnmin" aria-expanded="${!min}">${min?'Maximize ▾':'Minimize ▴'}</button></span></div>${min?'':a.slice(0,8).map(x=>`<a class="attn-row lv${x.lv}" href="${x.href||'#/m/'+x.id}"><span class="attn-dot"></span><div><div class="nm">${esc(x.t)}</div><div class="sub">${esc(x.s)}</div></div><span class="sm">${x.href?'Open →':'View →'}</span></a>`).join('')}${!min&&a.length>8?`<div class="sm" style="padding:8px 6px 0">and ${a.length-8} more</div>`:''}</div>`
  :`<div class="card allclear"><span class="attn-dot ok"></span><div><b>${list.length?'All clear':'Nothing to watch yet'}</b><div class="sm">${list.length?'Everything you watch is healthy and nothing is about to expire.':'Add a monitor to start watching websites, servers, certificates, domains and DNS records.'}</div></div></div>`;
 paint()}
function rowHtml(m){const k=kindOf(m),lv=expLevel(m);let st=m.paused?'':m.status;if(!m.paused&&m.status!=='down'){if(lv==='bad')st='bad';else if(lv==='warn'||problem(m))st='warn'}
 let mid,right;
 if(k==='avail'){mid=`<div class="bars">${bars(m.history)}</div>`;right=`<div><b class="${cls(m)}">${P(m.u24)}</b><div class="sub">24h</div><div class="sub">365d ${P(m.u365)}</div></div>`}
 else if(k==='dns'){const r=m.info?.records,c=recentChange(m);mid=`<div class="mid sub">${r?(r.length+' record'+(r.length===1?'':'s')+': '+esc(r.slice(0,2).join(', ')||'none')+(r.length>2?' …':'')):'Checking…'}</div>`;right=`<div>${c?`<span class="pill warn">Changed</span><div class="sub">${ago(m.lastChange.t)}</div>`:`<span class="pill ok">No change</span>`}</div>`}
 return `<div class="row ${st}" data-id="${m.id}"><span class="dot"></span><div><div class="nm">${esc(m.name)}</div><div class="sub">${tyl(m)} · ${tgt(m)}</div></div>${expCol(m)}<div class="iv sub">${IV[m.interval]||''}</div>${mid}${right}</div>`}
function paintChips(){const cnt=k=>list.filter(m=>kindOf(m)===k).length;
 $('#chips').innerHTML=[['all','All',list.length],...KINDS.map(([k,l])=>[k,l,cnt(k)])].filter(([k,,c])=>k==='all'||c>0).map(([k,l,c])=>`<button class="chip ${kf===k?'on':''}" data-k="${k}">${l}<span>${c}</span></button>`).join('')}
function paint(){paintChips();
 if(kf!=='all'&&!list.some(m=>kindOf(m)===kf))kf='all';
 const needs=m=>!m.paused&&(m.status==='down'||['bad','warn'].includes(expLevel(m))||problem(m)||recentChange(m));
 const match=m=>(kf==='all'||kindOf(m)===kf)&&(flt==='all'||(flt==='paused'?m.paused:flt==='attention'?needs(m):!m.paused&&m.status===flt))&&(m.name+' '+m.target+' '+tyl(m)).toLowerCase().includes(q.toLowerCase());
 const sev=m=>m.paused?5:m.status==='down'?0:expLevel(m)==='bad'?1:expLevel(m)==='warn'?2:recentChange(m)?3:4;
 const r=list.filter(match).sort((a,b)=>sev(a)-sev(b)||nextDays(a)-nextDays(b)||a.name.localeCompare(b.name));
 const gs=KINDS.map(([k,l])=>[l,r.filter(m=>kindOf(m)===k)]).filter(g=>g[1].length);
 $('#groups').innerHTML=gs.length?gs.map(([l,ms])=>`<div class="grp"><div class="grp-h"><b>${l}</b><span class="sm">${ms.length}</span></div><div class="card list">${ms.map(rowHtml).join('')}</div></div>`).join(''):`<div class="card"><div class="empty">${list.length?'No monitors match.':'No monitors yet. Click “New monitor” to begin.'}</div></div>`}

const IVOPT={avail:[[30,'Every 30 seconds'],[60,'Every 1 minute'],[300,'Every 5 minutes'],[600,'Every 10 minutes'],[1800,'Every 30 minutes'],[3600,'Every 1 hour']],
 ssl:[[900,'Every 15 minutes'],[3600,'Every hour'],[21600,'Every 6 hours'],[86400,'Every 24 hours']],domain:[[21600,'Every 6 hours'],[86400,'Every 24 hours']],dns:[[300,'Every 5 minutes'],[600,'Every 10 minutes'],[1800,'Every 30 minutes'],[3600,'Every hour'],[21600,'Every 6 hours']]};
const TYPEUI={http:{tl:'URL',ph:'https://example.com',iv:'avail',d:300},tcp:{tl:'Hostname or IP',ph:'10.0.0.5',iv:'avail',d:300},ping:{tl:'Hostname or IP',ph:'192.168.1.1',iv:'avail',d:300},
 dns:{tl:'Domain name',ph:'company.com',iv:'dns',d:600}};
function setType(){const t=$('#type').value,u=TYPEUI[t];$('#tl').textContent=u.tl;$('#target').placeholder=u.ph;$('#pw').hidden=t!=='tcp';$('#pw input').required=t==='tcp';
 $('#dnsf').hidden=t!=='dns';$('#httpf').hidden=t!=='http';$('#warnf').hidden=!(t==='http'||t==='tcp');
 $('#ivsel').innerHTML=IVOPT[u.iv].map(([v,l])=>`<option value="${v}" ${v===u.d?'selected':''}>${l}</option>`).join('')}
const RANGES=[['recent','Latest checks'],['1','24 hours'],['7','7 days'],['30','30 days'],['365','1 year']];
let dRange=sessionStorage.getItem('nw-detail-range')||'recent';
const msTxt=v=>v==null?'–':v+' ms';
const chRows=(l,dns)=>l.map(e=>dns?`<tr><td>${new Date(e.t).toLocaleString()}</td><td class="d">${esc((e.removed||[]).join(', ')||'–')}</td><td class="u">${esc((e.added||[]).join(', ')||'–')}</td></tr>`
 :`<tr><td>${new Date(e.t).toLocaleString()}</td><td>${e.type==='expiry_renewed'?'Renewed':'Warning'}</td><td>${esc(e.detail||'')}</td></tr>`).join('');
function expirySection(m,ssl){const i=(ssl?m.ssl:m.domain)||{},d=i.expires?Math.floor((i.expires-Date.now())/864e5):null,lv=d==null?null:lvOf(m,d);
 return `<div class="grid g3"><div class="card"><div class="lbl">${ssl?'Certificate expires':'Domain expires'}</div><div class="big ${lv==='ok'?'u':lv==='warn'?'w':lv==='bad'?'d':'p'}">${i.unsupported?'Not available':d==null?'–':d<0?'Expired':dayWord(d)}</div><div class="sm">${i.expires?new Date(i.expires).toLocaleDateString(undefined,{year:'numeric',month:'long',day:'numeric'}):esc(i.note||'Not read yet')}</div></div>
 <div class="card"><div class="lbl">${ssl?'Issued by':'Registrar'}</div><div class="big" style="font-size:18px;word-break:break-word">${esc((ssl?i.issuer:i.registrar)||'–')}</div><div class="sm">${ssl?'For '+esc(i.subject||'–'):esc((i.status||[]).join(', '))||'&nbsp;'}</div></div>
 <div class="card"><div class="lbl">${ssl?'Trusted by this machine':'Warnings sent at'}</div><div class="big ${ssl?(i.trusted?'u':'p'):''}" style="${ssl?'':'font-size:18px'}">${ssl?(i.trusted?'Yes':'No'):esc((m.warn||'30, 15, 7, 3, 1')+' days')}</div><div class="sm">${ssl?esc(i.trustError||(i.trusted?'Certificate chain is valid':'')):'before the expiry date'}</div></div></div>
 ${ssl?`<div class="sm" style="margin:-4px 2px 14px">Warnings are sent ${esc((m.warn||'30, 15, 7, 3, 1'))} days before the certificate expires, once for each step.</div>`:''}
 ${ssl&&i.expires?`<div class="card" style="margin-bottom:14px"><div class="lbl">Certificate details</div><div class="sm" style="margin:6px 0 10px">Valid ${i.validFrom?'from '+new Date(i.validFrom).toLocaleDateString()+' ':''}until ${new Date(i.expires).toLocaleDateString()}</div><div class="lbl">Covers these names</div><div style="margin:6px 0 8px">${(i.sans||[]).map(x=>`<span class="rec">${esc(x)}</span>`).join('')||'<span class="sm">No alternative names listed</span>'}</div><div class="lbl">SHA-256 fingerprint</div><div class="rec" style="margin-top:6px">${esc(i.fingerprint||'–')}</div></div>`:''}`}
function expirySections(m){if(!['http','tcp'].includes(m.type))return'';const ch=(m.changes||[]).filter(e=>e.type!=='dns_change');
 return (m.ssl?expirySection(m,true):'')+(m.domain?expirySection(m,false):'')+`<div class="card list" style="margin-bottom:14px"><div style="padding:14px 18px 0"><b>Renewal alert history</b></div><table><tr><th>Time</th><th>Type</th><th>Details</th></tr>${chRows(ch)||'<tr><td colspan="3" class="empty">No expiry alerts so far.</td></tr>'}</table></div>`}
function dnsSections(m){const i=m.info||{},rec=i.records,ch=(m.changes||[]).filter(e=>e.type==='dns_change');
 return `<div class="grid g3"><div class="card"><div class="lbl">Watching</div><div class="big" style="font-size:20px">${esc(m.record)} records</div><div class="sm">${esc(m.target)}${m.resolver?' via '+esc(m.resolver):''}</div></div>
 <div class="card"><div class="lbl">Records now</div><div class="big">${rec?rec.length:'–'}</div><div class="sm">${esc(i.note||'')||'&nbsp;'}</div></div>
 <div class="card"><div class="lbl">Last change</div><div class="big ${m.lastChange?'w':'u'}" style="font-size:20px">${m.lastChange?ago(m.lastChange.t):'No changes'}</div><div class="sm">${m.lastChange?new Date(m.lastChange.t).toLocaleString():'Since monitoring began'}</div></div></div>
 <div class="card" style="margin-bottom:14px"><div class="lbl">Current ${esc(m.record)} records</div><div style="margin-top:6px">${rec&&rec.length?rec.map(x=>`<span class="rec">${esc(x)}</span>`).join(''):`<div class="sm">${rec?'No records are published.':'Waiting for the first lookup.'}</div>`}</div><div class="sm">An alert is sent when this list changes. Name server changes can take up to the record's cache time (often hours) to show.</div></div>
 <div class="card list" style="margin-bottom:14px"><div style="padding:14px 18px 0"><b>Change history</b><div class="sm">Each row is one change that was detected and alerted</div></div><table><tr><th>Detected</th><th>Removed</th><th>Added</th></tr>${chRows(ch,true)||'<tr><td colspan="3" class="empty">No changes detected yet.</td></tr>'}</table></div>`}
async function detail(id){
 const r=await api('/api/monitors/'+id);if(!r.ok){location.hash='#/';return}const m=await r.json(),kind=kindOf(m);
 let pts=m.history,st=null;
 if(kind==='avail'&&dRange!=='recent'){const sr=await api('/api/monitors/'+id+'/series?days='+dRange);if(sr.ok){const d=await sr.json();pts=d.points.map(p=>({t:p.t,ok:p.n===p.ok,ms:p.avg}));st=d.stats}}
 cur='m';
 const raw=m.history.filter(x=>x.ms!=null).map(x=>x.ms),avg=st?st.avgMs:(raw.length?Math.round(raw.reduce((a,b)=>a+b,0)/raw.length):null),mx=st?st.maxMs:(raw.length?raw.reduce((a,b)=>Math.max(a,b),0):null),mn=raw.length?raw.reduce((a,b)=>Math.min(a,b),Infinity):null;
 const ivs=IVOPT[TYPEUI[m.type].iv].slice();if(!ivs.some(x=>x[0]==m.interval))ivs.push([m.interval,'Every '+(IV[m.interval]||m.interval+' sec')]);
 const avail=`<div class="grid g4">${[['Last 24 hours',m.u24],['Last 7 days',m.u7],['Last 30 days',m.u30],['Last 365 days',m.u365]].map(([l,v])=>`<div class="card"><div class="lbl">${l}</div><div class="big ${v==null?'p':v>=99.9?'u':v>=99?'':'d'}">${P(v)}</div><div class="sm">uptime</div></div>`).join('')}</div>
 <div class="card" style="margin-bottom:14px"><div class="top" style="margin-bottom:6px"><div class="lbl" style="margin:0">Response time</div><select id="rng">${RANGES.map(([v,l])=>`<option value="${v}" ${v===dRange?'selected':''}>${l}</option>`).join('')}</select></div>${chart(pts)}
 <div class="stats"><div><b>${msTxt(avg)}</b>Average</div>${st?'':`<div><b>${msTxt(mn)}</b>Minimum</div>`}<div><b>${msTxt(mx)}</b>${st?'Slowest':'Maximum'}</div>${st?`<div><b>${st.n}</b>Checks</div><div><b>${P(st.uptime)}</b>Uptime</div>`:''}</div></div>
 <div class="card" style="margin-bottom:14px"><div class="top"><div><b>Recent checks</b><div class="sm">Latest ${Math.min(m.history.length,50)} checks</div></div></div><div class="list check-list"><table><tr><th>Result</th><th>Checked at</th><th>Response</th></tr>${m.history.slice(-50).reverse().map(x=>`<tr><td><span class="check-pill ${x.ok?'':'fail'}">${x.ok?'● Success':'● Failed'}</span></td><td>${new Date(x.t).toLocaleString()}</td><td>${x.ms==null?'–':x.ms+' ms'}</td></tr>`).join('')||'<tr><td colspan="3" class="empty">No check history yet.</td></tr>'}</table></div></div>`;
 V.innerHTML=`<a class="back" href="#/">‹ Overview</a>
 <div class="top" style="margin-top:10px"><div><h2>${esc(m.name)}</h2><div class="sub">${tyl(m)} · ${tgt(m)}</div></div>
 <div style="display:flex;gap:8px;flex-wrap:wrap">${canEdit()?`<button class="btn pri" id="cn" ${m.paused?'disabled':''}>Check now</button><select id="iv">${ivs.map(([v,l])=>`<option value="${v}" ${v==m.interval?'selected':''}>${l}</option>`).join('')}</select><button class="btn" id="ed">Edit</button><button class="btn" id="pa">${m.paused?'Resume':'Pause'}</button><button class="btn dng" id="de">Delete</button>`:''}</div></div>
 <div class="grid g3"><div class="card"><div class="lbl">Current status</div><div class="big ${cls(m)}">${word(m)}</div><div class="sm">${m.since&&!m.paused?(m.status==='down'?'Down for ':'Up for ')+dur(Date.now()-m.since):'&nbsp;'}</div></div>
 <div class="card"><div class="lbl">Last check</div><div class="big">${m.lastMs!=null?m.lastMs+' ms':esc(m.lastErr||'–')}</div><div class="sm">${ago(m.lastCheck)} · every ${IV[m.interval]||m.interval+' sec'}</div></div>
 <div class="card"><div class="lbl">Alerts go to</div><div class="big" style="font-size:17px;word-break:break-all">${esc(m.email||'Default email')}</div><div class="sm">${kind==='avail'?'after 2 failed checks':'plus any chat or phone channels'}</div></div></div>
 ${!m.paused&&m.status==='down'?`<div class="card why d-why"><div class="lbl">Why it is marked down</div><b>${esc(why(m.lastErr||m.incidents.find(i=>!i.end)?.reason))}</b></div>`:!m.paused&&(m.issue||m.fails>0)?`<div class="card why"><div class="lbl">${m.issue?'Problem (not counted as downtime)':'Last check failed, waiting to confirm'}</div><b>${esc(why(m.issue?m.issue.err:m.lastErr))}</b></div>`:''}
 ${kind==='avail'?(problem(m)||expOf(m).length?`<div class="exp" style="margin-bottom:14px">${countdown(m)}</div>`:'')+avail+expirySections(m)+(typeof locCard==='function'?locCard(m):''):dnsSections(m)}
 <div class="card list"><div style="padding:14px 18px 0"><b>Incidents</b></div><table><tr><th>Status</th><th>Started</th><th>Duration</th><th>Reason</th></tr>${incRows(m.incidents,false)||'<tr><td colspan="4" class="empty">No incidents recorded.</td></tr>'}</table></div>`;
 if(kind==='avail'&&typeof locWire==='function')locWire(m,id);
 if(kind==='avail')$('#rng').onchange=e=>{dRange=e.target.value;sessionStorage.setItem('nw-detail-range',dRange);detail(id)};
 if(canEdit()){$('#cn').onclick=async e=>{const b=e.target;b.disabled=true;b.textContent='Checking…';const r=await api('/api/monitors/'+id+'/check',{method:'POST'});if(!r.ok)alert((await r.json().catch(()=>({}))).error||'The check could not be run.');if(location.hash==='#/m/'+id)detail(id)};$('#ed').onclick=()=>openEdit(m);$('#iv').onchange=async e=>{await api('/api/monitors/'+id,{...J({interval:e.target.value}),method:'PUT'});detail(id)};$('#pa').onclick=async()=>{await api('/api/monitors/'+id+'/pause',{method:'POST'});detail(id)};$('#de').onclick=async()=>{if(confirm('Delete this monitor?')){await api('/api/monitors/'+id,{method:'DELETE'});location.hash='#/'}}}}
const incRows=(l,n)=>l.map(i=>`<tr><td><span class="tag ${i.end?'':'o'}">${i.end?'Resolved':'Ongoing'}</span></td>${n?`<td>${esc(i.name)}</td>`:''}<td>${new Date(i.start).toLocaleString()}</td><td>${dur((i.end||Date.now())-i.start)}</td><td>${esc(i.reason||'No response')}</td></tr>`).join('');
async function incidents(){cur='i';const l=await (await api('/api/incidents?days=365')).json();
 V.innerHTML=`<div class="top"><h2>Incidents</h2></div><div class="card list"><table><tr><th>Status</th><th>Monitor</th><th>Started</th><th>Duration</th><th>Reason</th></tr>${incRows(l,true)||'<tr><td colspan="5" class="empty">No incidents yet. Everything has been responding.</td></tr>'}</table></div>`}


async function historyPage(){
 cur='h';
 const days=Number(sessionStorage.getItem('nw-history-days')||7),d=await (await api('/api/history?days='+days)).json(),o=d.overall,groups=d.monitors.slice().sort((a,b)=>b.fail-a.fail);
 V.innerHTML=`<div class="top"><div><h2>Monitor history</h2><div class="sub">Summarised from stored statistics for up to one year. Hourly detail up to 31 days, daily beyond.</div></div><div class="history-toolbar"><label for="hdays" class="sm">Time range</label><select id="hdays">${[[1,'Last 24 hours'],[7,'Last 7 days'],[30,'Last 30 days'],[90,'Last 90 days'],[365,'Last year']].map(([v,l])=>`<option value="${v}" ${days===v?'selected':''}>${l}</option>`).join('')}</select></div></div>
 <div class="history-grid"><div class="history-cell"><div class="lbl">Observed uptime</div><b class="${o.uptime==null?'p':o.uptime>=99?'u':'d'}">${o.uptime==null?'–':o.uptime.toFixed(2)+'%'}</b><div class="sm">Based on recorded checks</div></div><div class="history-cell"><div class="lbl">Checks recorded</div><b>${o.n.toLocaleString()}</b><div class="sm">${o.ok.toLocaleString()} successful · ${o.fail.toLocaleString()} failed</div></div><div class="history-cell"><div class="lbl">Average latency</div><b>${msTxt(o.avgMs)}</b><div class="sm">Successful checks only</div></div><div class="history-cell"><div class="lbl">Monitors tracked</div><b>${d.monitors.length}</b><div class="sm">${groups.filter(x=>x.fail).length} with failures in range</div></div></div>
 <div class="card" style="margin-bottom:16px"><div class="top"><div><b>Monitor reliability</b><div class="sm">Per-monitor uptime for the selected range</div></div></div><div class="list"><table><thead><tr><th>Monitor</th><th>Type</th><th>Checks</th><th>Uptime</th><th>Failed</th><th>Average</th><th></th></tr></thead><tbody>${groups.map(m=>`<tr><td><b>${esc(m.name)}</b><div class="sub">${esc(m.target)}</div></td><td>${TY[m.type]||esc(m.type)}</td><td>${m.n.toLocaleString()}</td><td class="${m.uptime==null?'p':m.uptime>=99?'u':'d'}">${m.uptime==null?'–':m.uptime.toFixed(2)+'%'}</td><td class="${m.fail?'d':'u'}">${m.fail.toLocaleString()}</td><td>${msTxt(m.avgMs)}</td><td><a class="back" href="#/m/${m.id}">View →</a></td></tr>`).join('')||'<tr><td colspan="7" class="empty">Add a monitor to start collecting history.</td></tr>'}</tbody></table></div></div>
 <div class="card"><div class="top"><div><b>Latest checks</b><div class="sm">Most recent results across all monitors in this range</div></div></div><div class="list check-list"><table><thead><tr><th>Result</th><th>Monitor</th><th>Time</th><th>Latency</th></tr></thead><tbody>${d.recent.map(x=>`<tr><td><span class="check-pill ${x.ok?'':'fail'}">${x.ok?'● Success':'● Failed'}</span></td><td>${esc(x.name)}</td><td>${new Date(x.t).toLocaleString()}</td><td>${x.ms==null?'–':x.ms+' ms'}</td></tr>`).join('')||'<tr><td colspan="4" class="empty">No recent checks in this time range.</td></tr>'}</tbody></table></div></div>`;
 $('#hdays').onchange=e=>{sessionStorage.setItem('nw-history-days',e.target.value);historyPage()};
}
async function activity(){cur='a';
 const l=await api('/api/events?limit=300').then(r=>r.json());
 V.innerHTML=`<div class="top"><div><h2>Activity log</h2><div class="sub">Sign-ins, changes, alerts sent, incidents and backups. The full history can be downloaded from <a class="back" href="#/data">Data &amp; backup</a>.</div></div></div>
 <div class="card list"><table><tr><th>Time</th><th>Event</th><th>Details</th></tr>${l.map(e=>`<tr><td>${new Date(e.t).toLocaleString()}</td><td>${esc(e.type.replace(/_/g,' '))}</td><td>${esc([e.name,e.channel,e.email||e.by,e.file,e.detail,e.set&&('export of '+e.set+', '+e.range),e.ok===false?'failed':'',e.err||e.reason,e.subject].filter(Boolean).join(', '))}</td></tr>`).join('')||'<tr><td colspan="3" class="empty">Nothing logged yet.</td></tr>'}</table></div>`}
const mb=b=>b==null?'–':b<1048576?Math.max(1,Math.round(b/1024))+' KB':b<1073741824?(b/1048576).toFixed(b<1.05e7?1:0)+' MB':(b/1073741824).toFixed(2)+' GB';
const BYTES_PER_CHECK=33;
async function dataPage(){cur='data';const d=await (await api('/api/data/info')).json(),last=d.backups[0];
 V.innerHTML=`<div class="top"><div><h2>Data &amp; backup</h2><div class="sub">Everything NexusWatch knows is stored in one SQLite database. Back it up or extract it from here.</div></div></div>
 <div class="history-grid"><div class="history-cell"><div class="lbl">Database size</div><b>${mb(d.dbBytes+d.walBytes)}</b><div class="sm">${esc(d.driver)}, ${d.monitors} monitor${d.monitors===1?'':'s'}, ${d.users} user${d.users===1?'':'s'}</div></div>
 <div class="history-cell"><div class="lbl">Check results stored</div><b>${d.checks.toLocaleString()}</b><div class="sm">${d.oldest?'Since '+esc(d.oldest):'None yet'}</div></div>
 <div class="history-cell"><div class="lbl">Growth</div><b>about ${mb(d.checksPerDay*BYTES_PER_CHECK)} a day</b><div class="sm">${d.checksPerDay.toLocaleString()} checks a day</div></div>
 <div class="history-cell"><div class="lbl">Last backup</div><b>${last?ago(last.t):'None yet'}</b><div class="sm">${d.backups.length} kept, one is made every day</div></div></div>
 <div class="card" style="margin-bottom:16px"><b>Backups</b><div class="sm">A backup is a copy of the whole database: monitors, accounts, settings, every check result and every event.</div>
  <div class="btnrow"><button class="btn pri" id="bknow">Back up now</button><a class="btn" href="/api/data/backup.db.gz">Download a fresh full backup</a></div><div class="sm" id="bkmsg" role="status"></div>
  <div class="list"><table><tr><th>Backup</th><th>Made</th><th>Size</th><th></th></tr>${d.backups.map(b=>`<tr><td>${esc(b.name)}</td><td>${new Date(b.t).toLocaleString()}</td><td>${mb(b.size)}</td><td><a class="back" href="/api/data/backups/${encodeURIComponent(b.name)}">Download</a></td></tr>`).join('')||'<tr><td colspan="4" class="empty">No backups yet. The first one is made automatically, or press Back up now.</td></tr>'}</table></div>
  <div class="sm" style="margin-top:12px">The last ${d.backupKeep} backups are kept in the data/backups folder. Copy them somewhere else too.</div></div>
 <div class="card" style="margin-bottom:16px"><b>Export your data</b><div class="sm" style="margin-bottom:12px">Download check results, events and incidents as files you can open in Excel or load into other tools. "All time" means everything up to today${d.archive.length?', including '+d.archive.length+' archived month'+(d.archive.length>1?'s':''):''}.</div>
  <form id="exf" class="exgrid"><div><label>What to export</label><select name="set"><option value="all">Everything (a ZIP of files)</option><option value="checks">Check results only</option><option value="events">Events and audit log only</option><option value="incidents">Incidents only</option><option value="monitors">Monitors only</option></select></div>
  <div><label>Time range</label><select name="range"><option value="all">All time</option><option value="7">Last 7 days</option><option value="30">Last 30 days</option><option value="90">Last 90 days</option><option value="365">Last year</option><option value="custom">Choose dates…</option></select></div>
  <div id="excu" hidden><label>From</label><input type="date" name="from"></div><div id="excv" hidden><label>To</label><input type="date" name="to"></div>
  <div><label>Format</label><select name="format"><option value="csv">CSV (opens in Excel)</option><option value="jsonl">JSON Lines (for programs)</option></select></div>
  <div id="exgz" hidden><label style="display:flex;gap:8px;align-items:center;color:var(--ink)"><input type="checkbox" name="gz" value="1" style="width:auto"> Compress the download (.gz)</label></div></form>
  <div class="sm" id="excount" style="margin:12px 0 4px"></div><div class="btnrow"><button class="btn pri" id="exgo">Download</button></div></div>
 <div class="card"><b>Restoring a backup</b><div class="sm">Restoring replaces the database, so it is done with NexusWatch stopped. Stop the service, then run:</div><div class="codebox">npm run restore -- data/backups/${esc(last?last.name:'nexuswatch-2026-01-01.db.gz')}</div>
  <div class="sm">Everyone has to sign in again. The saved email and phone settings are encrypted with your key (the secret.key file in the data folder, or NEXUSWATCH_KEY). The backup does not contain the key, so keep a copy of it separately.</div></div>`;
 $('#bknow').onclick=async()=>{$('#bkmsg').textContent='Backing up…';const r=await api('/api/data/backups',{method:'POST'});if(r.ok)dataPage();else $('#bkmsg').textContent=(await r.json()).error};
 const f=$('#exf'),q=()=>new URLSearchParams(Object.fromEntries(new FormData(f)));
 const ok=()=>f.range.value!=='custom'||(f.from.value&&f.to.value&&f.to.value>=f.from.value);
 async function upd(){$('#excu').hidden=$('#excv').hidden=f.range.value!=='custom';$('#exgz').hidden=f.set.value==='all';
  if(!ok()){$('#excount').textContent='Choose a start and an end date.';return}
  const r=await api('/api/data/count?'+q());if(!r.ok){$('#excount').textContent='';return}const c=await r.json(),sel=f.set.value;
  $('#excount').textContent=sel==='all'?`About ${c.checks.toLocaleString()} check results, ${c.events.toLocaleString()} events and ${c.incidents.toLocaleString()} incidents.`:`About ${(c[sel]??0).toLocaleString()} rows.`}
 f.addEventListener('change',upd);upd();
 $('#exgo').onclick=()=>{if(!ok()){alert('Choose a start and an end date.');return}location.href='/api/data/export?'+q()}}
async function reportsPage(){cur='reports';const period=sessionStorage.getItem('nw-report-period')||'weekly';const r=await api('/api/reports?period='+period),d=await r.json();
 const fmt=ms=>{const m=Math.floor(ms/60000),h=Math.floor(m/60),days=Math.floor(h/24);return days?days+'d '+h%24+'h '+m%60+'m':h?h+'h '+m%60+'m':m+'m'};
 V.innerHTML=`<div class="top"><div><h2>Uptime reports</h2><div class="sub">Availability, check outcomes, incidents, and measured downtime</div></div><div style="display:flex;gap:8px;flex-wrap:wrap"><select id="rp"><option value="weekly" ${period==='weekly'?'selected':''}>Weekly · last 7 days</option><option value="monthly" ${period==='monthly'?'selected':''}>Monthly · last 30 days</option><option value="yearly" ${period==='yearly'?'selected':''}>Yearly · last 365 days</option></select><a class="btn" href="/api/reports.csv?period=${period}">Download CSV</a><button class="btn pri" id="printReport">Print / Save PDF</button></div></div>
 <div class="history-grid"><div class="history-cell"><div class="lbl">Monitors</div><b>${d.summary.monitors}</b></div><div class="history-cell"><div class="lbl">Checks</div><b>${d.summary.checks}</b><div class="sm">${d.summary.successful} success · ${d.summary.failed} failed</div></div><div class="history-cell"><div class="lbl">Incident count</div><b>${d.summary.incidents}</b></div><div class="history-cell"><div class="lbl">Recorded downtime</div><b>${fmt(d.summary.downtimeMs)}</b><div class="sm">Sum of incident durations in selected period</div></div></div>
 <div class="card list" style="margin-bottom:16px"><div class="top"><div><b>Monitor availability</b><div class="sm">Observed uptime is calculated from recorded checks. Downtime is calculated from incident start/end timestamps.</div></div></div><table><thead><tr><th>Monitor</th><th>Checks</th><th>Uptime</th><th>Failed</th><th>Incidents</th><th>Actual downtime</th></tr></thead><tbody>${d.monitors.map(m=>`<tr><td><b>${esc(m.name)}</b><div class="sub">${esc(m.target)}</div></td><td>${m.checks}</td><td>${m.uptime==null?'–':m.uptime.toFixed(3)+'%'}</td><td>${m.failed}</td><td>${m.incidents}</td><td>${fmt(m.downtimeMs)}</td></tr>`).join('')||'<tr><td colspan="6">No monitors configured.</td></tr>'}</tbody></table></div>
 <div class="card list"><div class="top"><div><b>Downtime and incident detail</b><div class="sm">Incident timestamps are retained; ongoing incidents are measured through report generation time.</div></div></div><table><thead><tr><th>Monitor</th><th>Started</th><th>Ended</th><th>Duration</th><th>Status</th><th>Reason</th></tr></thead><tbody>${d.incidents.map(i=>`<tr><td>${esc(i.name)}</td><td>${new Date(i.start).toLocaleString()}</td><td>${i.end?new Date(i.end).toLocaleString():'Ongoing'}</td><td>${fmt(i.durationMs)}</td><td>${i.ongoing?'Ongoing':'Resolved'}</td><td>${esc(i.reason||'No response')}</td></tr>`).join('')||'<tr><td colspan="6" class="empty">No incidents in this report period.</td></tr>'}</tbody></table></div><p class="sm" style="margin-top:12px">Generated ${new Date(d.generatedAt).toLocaleString()} · Period ${new Date(d.start).toLocaleDateString()} – ${new Date(d.end).toLocaleDateString()}</p>`;
 $('#rp').onchange=e=>{sessionStorage.setItem('nw-report-period',e.target.value);reportsPage()};$('#printReport').onclick=()=>window.print();
}
async function teamPage(){cur='team'; if(!isAdmin()){V.innerHTML='<div class="card">Only administrators can manage team members.</div>';return} const r=await api('/api/team');if(!r.ok){V.innerHTML='<div class="card">Could not load team members.</div>';return}const users=await r.json();
 V.innerHTML=`<div class="top"><div><h2>Team members</h2><div class="sub">Manage accounts and permissions for this NexusWatch instance</div></div></div>
 <div class="card" style="margin-bottom:16px"><h3 style="margin-top:0">Add a team member</h3><form id="teamAdd" class="team-form"><div><label>Name</label><input name="name" required></div><div><label>Email</label><input name="email" type="email" required></div><div><label>Initial password</label><input name="password" type="password" minlength="10" required></div><div><label>Access level</label><select name="role"><option value="viewer">View only</option><option value="editor">Edit access</option><option value="admin">Administrator</option></select></div><button class="btn pri" style="grid-column:1/-1">Create account</button></form><div class="sm" style="margin-top:8px">Share the initial password securely. The person must choose their own password the first time they sign in.</div></div>
 <div class="card list"><table><thead><tr><th>Member</th><th>Email</th><th>2FA</th><th>Access</th><th></th></tr></thead><tbody>${users.map(u=>`<tr><td><b>${esc(u.name)}</b></td><td>${esc(u.email)}</td><td>${u.totpOn?'Enabled':'Off'}</td><td><select data-role="${esc(u.email)}" ${u.email===auth.email?'disabled':''}><option value="viewer" ${u.role==='viewer'?'selected':''}>View only</option><option value="editor" ${u.role==='editor'?'selected':''}>Edit access</option><option value="admin" ${u.role==='admin'?'selected':''}>Administrator</option></select></td><td style="white-space:nowrap">${u.email===auth.email?'<span class="sm">You</span>':`<button class="btn" data-pw="${esc(u.email)}">Reset password</button> ${u.totpOn?`<button class="btn" data-no2fa="${esc(u.email)}">Reset 2FA</button> `:''}<button class="btn dng" data-remove="${esc(u.email)}">Remove</button>`}</td></tr>`).join('')}</tbody></table></div>`;
 $('#teamAdd').onsubmit=async e=>{e.preventDefault();const b=Object.fromEntries(new FormData(e.target));const x=await api('/api/team',J(b));if(!x.ok)return alert((await x.json()).error);teamPage()};
 V.querySelectorAll('[data-role]').forEach(el=>el.onchange=async()=>{const x=await api('/api/team/'+encodeURIComponent(el.dataset.role),{...J({role:el.value}),method:'PUT'});if(!x.ok){alert((await x.json()).error);teamPage()}});
 V.querySelectorAll('[data-pw]').forEach(el=>el.onclick=async()=>{const p=prompt('New temporary password for '+el.dataset.pw+' (10 or more characters, a letter and a number). They must change it at their next sign-in.');if(!p)return;const x=await api('/api/team/'+encodeURIComponent(el.dataset.pw)+'/reset-password',J({password:p}));alert(x.ok?'Password reset. Share it securely.':(await x.json()).error)});
 V.querySelectorAll('[data-no2fa]').forEach(el=>el.onclick=async()=>{if(!confirm('Turn off two-step login for this person? They can set it up again after signing in.'))return;const x=await api('/api/team/'+encodeURIComponent(el.dataset.no2fa)+'/reset-2fa',{method:'POST'});if(!x.ok)alert((await x.json()).error);teamPage()});
 V.querySelectorAll('[data-remove]').forEach(el=>el.onclick=async()=>{if(!confirm('Remove this team member and revoke their sessions?'))return;const x=await api('/api/team/'+encodeURIComponent(el.dataset.remove),{method:'DELETE'});if(!x.ok)alert((await x.json()).error);teamPage()});
}
function route(){const h=location.hash;$('#n1').classList.toggle('on',h==='#/'||h===''||h.startsWith('#/m/'));$('#n2').classList.toggle('on',h==='#/incidents');$('#n3').classList.toggle('on',h==='#/activity');$('#n4').classList.toggle('on',h==='#/history');$('#n5').classList.toggle('on',h==='#/team');$('#n6').classList.toggle('on',h==='#/reports');$('#n7').classList.toggle('on',h==='#/data');$('#n8').classList.toggle('on',h==='#/attack');$('#n9').classList.toggle('on',h==='#/locations');
 if(h.startsWith('#/m/')){cur='';detail(h.slice(4))}else if(h==='#/incidents'){cur='';incidents()}else if(h==='#/history'){cur='';historyPage()}else if(h==='#/team'){cur='';teamPage()}else if(h==='#/reports'){cur='';reportsPage()}else if(h==='#/data'){cur='';dataPage()}else if(h==='#/activity'){cur='';activity()}else if(h==='#/attack'&&typeof attackPage==='function'){cur='';attackPage()}else if(h==='#/locations'&&typeof locationsPage==='function'){cur='';locationsPage()}else if(h==='#/alerts'){cur='alerts'}else home()}
addEventListener('hashchange',()=>{cur='';route()});
// Live refresh every 8 seconds, but never while someone is typing or choosing, and never on the Team page (it only changes when you change it).
function busy(){const a=document.activeElement;if(a&&a.matches&&a.matches('input:not(#q),textarea,select'))return true;
 return [...V.querySelectorAll('form input,form textarea')].some(i=>i.type!=='hidden'&&i.type!=='checkbox'&&i.value!=='')}
setInterval(()=>{if(document.querySelector('dialog[open]')||location.hash==='#/team'||location.hash==='#/data'||location.hash==='#/attack'||location.hash==='#/locations'||busy())return;route()},8000);

$('#type').onchange=setType;setType();
function openEdit(m){const f=$('#nf'),set=(n,v)=>{const el=f.elements[n];if(el)el.value=v??''};
 f.reset();f.dataset.edit=m.id;$('#nd h3').textContent='Edit monitor';$('#type').value=m.type;$('#type').disabled=true;setType();
 set('name',m.name);set('target',m.target);set('port',m.port);set('record',m.record);set('resolver',m.resolver);set('warn',m.warn||'30, 15, 7, 3, 1');set('expect',m.expect);set('keyword',m.keyword);set('confirm',m.confirm||'');set('email',m.email);
 if([...$('#ivsel').options].some(o=>+o.value===m.interval))$('#ivsel').value=m.interval;
 $('#nf button[value=save]').textContent='Save changes';$('#nd').showModal()}
$('#nd').addEventListener('close',()=>{const f=$('#nf');if(f.dataset.edit){delete f.dataset.edit;f.reset();$('#type').disabled=false;$('#nd h3').textContent='New monitor';$('#nf button[value=save]').textContent='Create monitor';setType()}});
$('#nf').onsubmit=async e=>{if(e.submitter?.value!=='save')return;e.preventDefault();
 const id=e.target.dataset.edit,body=Object.fromEntries(new FormData(e.target)),r=id?await api('/api/monitors/'+id,{...J(body),method:'PUT'}):await api('/api/monitors',J(body));
 if(!r.ok)return alert((await r.json()).error);if(!id){e.target.reset();setType()}$('#nd').close();cur='';route()};
const FIELDS=[
 ['email','mailMode','Send email using','select',[['graph','Microsoft 365 Graph API'],['smtp','Custom SMTP'],['gmail','Gmail (Google SMTP)']]],
 ['email','to','Default alert emails (comma-separated)','text'],['email','secTo','Extra security alert emails (administrators always get them)','text'],
 ['email','msTenant','Directory (tenant) ID','text','graph'],['email','msClient','Application (client) ID','text','graph'],
 ['email','msSecret','Client secret value','password','graph'],['email','msSender','Sender mailbox (for example alerts@yourcompany.com)','text','graph'],
 ['email','smtpHost','SMTP host','text','smtp'],['email','smtpPort','SMTP port','number','smtp'],['email','smtpUser','SMTP username (full email)','text','smtp'],
 ['email','smtpPass','SMTP password / Gmail app password','password','smtp'],['email','from','From address','text','smtp'],
 ['tg','tgToken','Bot token','password'],['tg','tgChats','Chat IDs (comma-separated)','text'],
 ['wa','waToken','Access token','password'],['wa','waPhoneId','Phone number ID','text'],['wa','waTemplate','Approved template name','text'],['wa','waLang','Template language (for example en)','text'],['wa','waTo','Phone numbers with country code (comma-separated)','text'],
 ['sms','smsSid','Twilio account SID','text'],['sms','smsToken','Twilio auth token','password'],['sms','smsFrom','Twilio sender number','text'],['sms','smsTo','Phone numbers with country code (comma-separated)','text'],
 ['call','callTo','Phone numbers to call, with country code (comma-separated)','text'],['hook','hookUrl','Webhook URL (https)','password']];
const GROUPS={email:['Email (Microsoft 365)','email','Choose Microsoft Graph, custom SMTP, or Gmail. Gmail requires a Google App Password with 2-Step Verification enabled.'],
 tg:['Telegram','telegram','Free. Create a bot with @BotFather, add it to your group, and paste its token and the group chat ID.'],
 wa:['WhatsApp','whatsapp','Official WhatsApp Cloud API. Meta charges per message, and it needs an approved template with one variable.'],
 sms:['SMS (Twilio)','sms','Twilio trial accounts only send to verified numbers. Paid after the trial.'],
 call:['Voice call (Twilio)','call','Phones ring and a voice reads the alert twice, for DOWN and urgent expiry alerts only. Uses the Twilio account and number from the SMS section above. Calls are paid by the minute, and trial accounts can only call verified numbers.'],
 hook:['Webhook or Microsoft Teams','webhook','Free. Posts JSON to a URL, for example a Teams workflow, Slack, or an SMS gateway.']};
const tog=()=>{const mode=$('#sf [name=mailMode]').value;document.querySelectorAll('#sf [data-mode]').forEach(el=>el.hidden=mode==='gmail'?el.dataset.mode!=='smtp':el.dataset.mode!==mode);
 if(mode==='gmail'){const host=$('#sf [name=smtpHost]'),port=$('#sf [name=smtpPort]');if(!host.value||host.value==='smtp.office365.com')host.value='smtp.gmail.com';if(!port.value||port.value==='587')port.value='465';$('#sf [name=smtpPass]').placeholder='Google app password';}
 };
function buildSettings(){$('#sfields').innerHTML=Object.entries(GROUPS).map(([g,[t,ch,help]])=>`<fieldset><legend>${t}</legend><p class="sm" style="margin:6px 0 4px">${help}</p>${FIELDS.filter(f=>f[0]===g).map(([,n,l,ty,opt,mode])=>`<div ${mode?`data-mode="${mode}"`:''}><label>${l}</label>${ty==='select'?`<select name="${n}">${opt.map(([v,x])=>`<option value="${v}">${x}</option>`).join('')}</select>`:`<input name="${n}" type="${ty}" autocomplete="off">`}</div>`).join('')}<button type="button" class="btn" data-ch="${ch}" style="margin-top:12px">Send test</button></fieldset>`).join('')}
const sv=async()=>{const r=await api('/api/settings',{...J(Object.fromEntries(new FormData($('#sf')))),method:'PUT'});const x=await r.json().catch(()=>({}));if(!r.ok)throw new Error(x.error||'Could not save.');return x};
$('#setBtn').onclick=async()=>{if(!$('#sfields').innerHTML)buildSettings();const s=await (await api('/api/settings')).json();for(const k in s){const i=$('#sf [name='+k+']');if(i)i.value=s[k]}
 if(!s.mailMode)$('#sf [name=mailMode]').value='graph';tog();$('#tmsg').textContent='';$('#sd').showModal()};
$('#sf').addEventListener('change',e=>{if(e.target.name==='mailMode')tog()});
$('#sf').onsubmit=async e=>{if(e.submitter?.value!=='save')return;e.preventDefault();try{const x=await sv();if(x.email==='failed'){$('#tmsg').textContent='Saved, but the email settings do not work yet: '+x.emailError+'. Sign-in codes by email stay off until they do. Fix them and press Send test.';return}$('#sd').close()}catch(x){$('#tmsg').textContent=x.message}};
$('#sf').addEventListener('click',async e=>{const b=e.target.closest('[data-ch]');if(!b)return;$('#tmsg').textContent='Sending test…';
 try{await sv();const r=await api('/api/test-alert',J({channel:b.dataset.ch}));$('#tmsg').textContent=r.ok?'Test sent. Check the inbox or phone.':(await r.json()).error}catch(x){$('#tmsg').textContent=x.message}});
async function tfRender(codes){const sc=await (await fetch('/api/account/security')).json().catch(()=>({})),b=$('#tfb');
 if(codes){b.innerHTML=`<p class="sm"><b>Save these recovery codes now.</b> Each one works once if you lose your phone. They are shown only this one time and cannot be shown again.</p><div id="rcs" style="font-family:monospace;columns:2;margin:10px 0;line-height:1.8">${codes.map(c=>`<div>${esc(c)}</div>`).join('')}</div><button type="button" class="btn" id="rcc">Copy</button> <button type="button" class="btn pri" id="rcd">I have saved them</button>`;
  $('#rcc').onclick=()=>navigator.clipboard?.writeText(codes.join('\n'));$('#rcd').onclick=()=>{tfRender();if(auth.need2faSetup){auth.need2faSetup=false;$('#acc-force2').hidden=true;if(!auth.mustChange){$('#ad').close();route()}}};return}
 if(sc.totpOn){b.innerHTML=`<p class="sm">Two-step login is on. Signing in needs a code from your authenticator app. Recovery codes left: <b>${sc.recoveryRemaining}</b>.</p><button type="button" class="btn" id="rcn">New recovery codes</button> ${sc.requires2fa?'<span class="sm">Required for your role, so it cannot be turned off.</span>':'<button type="button" class="btn dng" id="tfoff">Turn off</button>'}`;
  $('#rcn').onclick=async()=>{const p=prompt('Enter your password to make new recovery codes (the old ones stop working)');if(!p)return;const r=await api('/api/2fa/recovery',J({password:p}));if(r.ok)tfRender((await r.json()).recoveryCodes);else alert((await r.json()).error)};
  if($('#tfoff'))$('#tfoff').onclick=async()=>{const p=prompt('Enter your password to turn off two-step login');if(!p)return;const r=await api('/api/2fa/disable',J({password:p}));if(r.ok)tfRender();else alert((await r.json()).error)}}
 else{b.innerHTML='<p class="sm">Adds a 6-digit code at sign-in. Works with Microsoft Authenticator and similar apps.</p><button type="button" class="btn" id="tfon">Set up two-step login</button>';
  $('#tfon').onclick=async()=>{const d=await (await api('/api/2fa/setup',{method:'POST'})).json();
   b.innerHTML=`<div class="qr-wrap"><img src="${d.qr}" alt="Authenticator setup QR code"><div><p class="sm">Scan this QR code with Microsoft Authenticator, Google Authenticator, or another TOTP app. If you cannot scan it, use this backup setup key:</p><div class="nm" style="font-family:monospace;word-break:break-all;margin:8px 0">${esc(d.secret||new URL(d.uri).searchParams.get('secret'))}</div></div></div><input id="tfc" inputmode="numeric" maxlength="6" placeholder="6-digit code" autocomplete="off"> <button type="button" class="btn pri" id="tfok">Confirm</button>`;
   $('#tfok').onclick=async()=>{const r=await api('/api/2fa/enable',J({code:$('#tfc').value}));if(r.ok)tfRender((await r.json()).recoveryCodes);else alert((await r.json()).error)}}}}
// where this account is signed in, and sign out of all of it
async function sesRender(){const box=$('#ses');if(!box)return;const [list,sc]=await Promise.all([fetch('/api/account/sessions').then(r=>r.json()).catch(()=>[]),fetch('/api/account/security').then(r=>r.json()).catch(()=>({}))]);
 box.innerHTML=`<p class="sm" style="margin:0 0 8px">A session ends after ${sc.idleHours||12} hours without use, or ${sc.maxDays||14} days after you signed in. Browsers you chose to trust for email codes: ${sc.trustedBrowsers||0}.</p><table style="width:100%"><thead><tr><th>Browser</th><th>Address</th><th>Last used</th><th></th></tr></thead><tbody>${list.map(x=>`<tr><td>${esc(x.browser)}${x.current?' <b>(this one)</b>':''}</td><td>${esc(x.ip)}</td><td>${ago(x.lastUsed)}</td><td>${x.current?'':`<button type="button" class="btn" data-sid="${esc(x.id)}">Sign out</button>`}</td></tr>`).join('')}</tbody></table>`;
 box.querySelectorAll('[data-sid]').forEach(b=>b.onclick=async()=>{await api('/api/account/sessions/'+b.dataset.sid,{method:'DELETE'});sesRender()})}
$('#out').onclick=async()=>{await fetch('/api/auth/logout',{method:'POST'});location='/login'};
// ---------- voice alerts (spoken in this browser) ----------
const VKEY='nw-voice',vDef={on:false,down:true,up:true,expiry:true,dns:true,repeat:60,vol:1,voice:''};
let vc={...vDef,...JSON.parse(localStorage.getItem(VKEY)||'{}')},vSince=0,vReady=false,vLast={},vSeen=new Set(),vAck=new Set();
const vSave=()=>{localStorage.setItem(VKEY,JSON.stringify(vc));$('#voiceBtn').textContent='Voice alerts';$('#voiceBtn').dataset.on=vc.on?'1':''};
function say(text){if(!window.speechSynthesis)return;const u=new SpeechSynthesisUtterance(text);u.volume=vc.vol;u.rate=.95;const v=speechSynthesis.getVoices().find(x=>x.name===vc.voice);if(v)u.voice=v;speechSynthesis.speak(u)}
function siren(){try{const c=new (window.AudioContext||window.webkitAudioContext)(),g=c.createGain();g.gain.value=.12*vc.vol;g.connect(c.destination);[880,660,880,660].forEach((f,i)=>{const o=c.createOscillator();o.type='square';o.frequency.value=f;o.connect(g);o.start(c.currentTime+i*.22);o.stop(c.currentTime+i*.22+.2)});setTimeout(()=>c.close(),1300)}catch{}}
function announce(kind,text){if(!vc.on||!vReady)return;if(kind==='down')setTimeout(()=>say(text),1100);else say(text) /* the buzzer itself is in ux.js */}
function vBar(){const b=$('#vbar');
 if(vc.on&&!vReady){b.hidden=false;b.className='vbar';b.innerHTML='<div>Voice alerts are on. <b>Press any key or click</b> once to allow sound. To make this automatic after every refresh, set Sound to Allow for this site in the browser site settings.</div>'}
 else b.hidden=true}
async function vpoll(){if(!vc.on){$('#vbar').hidden=true;return}
 let d;try{const r=await fetch('/api/live-alerts?since='+vSince);if(!r.ok)return;d=await r.json()}catch{return}
 const first=!vSince,now=Date.now();vSince=d.now;d.open.forEach(i=>{if(i.acked)vAck.add(i.id)});const open=d.open.filter(i=>!vAck.has(i.id));
 if(first){if(open.length&&vc.down){announce('down',open.length===1?`${open[0].name} is down`:`${open.length} monitors are down: ${open.slice(0,4).map(i=>i.name).join(', ')}`);open.forEach(i=>vLast[i.id]=now)}}
 else for(const e of d.events){const k=e.id+e.kind;if(vSeen.has(k))continue;vSeen.add(k);
  if(e.kind==='down'){if(vc.down){announce('down',e.text);vLast[e.id]=now}}else if(e.kind==='up'){if(vc.up)announce('up',e.text)}
  else if(e.kind==='expiry'||e.kind==='cert'){if(vc.expiry)announce('expiry',e.text)}else if(e.kind==='dns'){if(vc.dns)announce('dns',e.text)}}
 if(vc.down&&vc.repeat>0)for(const i of d.open){if(!vAck.has(i.id)&&vLast[i.id]&&now-vLast[i.id]>=vc.repeat*1000){announce('down',`${i.name} is still down`);vLast[i.id]=now}}
 vBar()}
document.addEventListener('click',()=>{if(vc.on&&!vReady){vReady=true;say('Voice alerts are on.');vBar()}},true);
function vFill(){if(!window.speechSynthesis)return;const vs=speechSynthesis.getVoices();$('#v-voice').innerHTML='<option value="">Default voice</option>'+vs.map(v=>`<option value="${esc(v.name)}" ${v.name===vc.voice?'selected':''}>${esc(v.name)} (${esc(v.lang)})</option>`).join('')}
if(window.speechSynthesis)speechSynthesis.onvoiceschanged=vFill;
$('#voiceBtn').onclick=()=>{$('#v-on').checked=vc.on;for(const k of['down','up','expiry','dns'])$('#v-'+k).checked=vc[k];$('#v-rep').value=String(vc.repeat);$('#v-vol').value=vc.vol;vFill();
 $('#v-msg').textContent=window.speechSynthesis?'':'This browser cannot speak. Try Chrome, Edge or Firefox.';$('#vd').showModal()};
$('#vd').addEventListener('change',e=>{const t=e.target.id;
 if(t==='v-on'){vc.on=e.target.checked;if(vc.on){vReady=true;vSince=0;say('Voice alerts are on.')}else{vReady=false;window.speechSynthesis?.cancel()}}
 else if(t==='v-rep')vc.repeat=Number(e.target.value);else if(t==='v-vol')vc.vol=Number(e.target.value);else if(t==='v-voice')vc.voice=e.target.value;else if(t.startsWith('v-'))vc[t.slice(2)]=e.target.checked;
 vSave();if(vc.on)vpoll()});
$('#v-test').onclick=()=>{vReady=true;siren();setTimeout(()=>say('This is a test. NexusWatch voice alerts are working.'),1100)};
$('#v-close').onclick=()=>$('#vd').close();
vSave();setInterval(vpoll,5000);
function openAccount(force){$('#acc-who').textContent=`${auth.name||''} (${auth.email||''}), ${auth.role}`;$('#acc-force').hidden=!(force&&auth.mustChange);$('#acc-force2').hidden=!(force&&auth.need2faSetup&&!auth.mustChange);$('#acc-msg').textContent='';$('#pwf').reset();tfRender();sesRender();if(!$('#ad').open)$('#ad').showModal()}
$('#ses-others').onclick=async()=>{await api('/api/account/sign-out-everywhere',J({others:true}));sesRender()};
$('#ses-all').onclick=async()=>{if(!confirm('Sign out of every browser, including this one, and forget all trusted browsers?'))return;await api('/api/account/sign-out-everywhere',J({}));location='/login'};
$('#accBtn').onclick=()=>openAccount(false);
$('#ad').addEventListener('cancel',e=>{if(auth.mustChange||auth.need2faSetup)e.preventDefault()});
$('#acc-close').onclick=()=>{if(!auth.mustChange&&!auth.need2faSetup)$('#ad').close()};
$('#pwf').onsubmit=async e=>{e.preventDefault();const f=Object.fromEntries(new FormData(e.target));
 if(f.next!==f.again){$('#acc-msg').textContent='The two new passwords do not match.';return}
 const r=await fetch('/api/account/password',J({current:f.current,next:f.next}));
 if(r.ok){auth.mustChange=false;e.target.reset();$('#acc-force').hidden=true;$('#acc-msg').textContent='Password changed. Your other sign-ins were signed out.';setTimeout(()=>{if(auth.need2faSetup){$('#acc-force').hidden=true;$('#acc-force2').hidden=false;$('#acc-msg').textContent='';sesRender()}else{$('#ad').close();route()}},1500)}
 else $('#acc-msg').textContent=(await r.json()).error};
fetch('/api/auth/state').then(r=>r.json()).then(s=>{if(!s.authed){location='/login';return}auth=s;$('#n3').hidden=!isAdmin();$('#n7').hidden=!isAdmin();$('#who').textContent=(s.name||'User')+' · '+(s.role||'viewer');$('#n5').hidden=!isAdmin();$('#setBtn').hidden=!isAdmin();if(s.mustChange||s.need2faSetup)openAccount(true);else route();vpoll()});
