(()=>{const $=s=>document.querySelector(s),RM=matchMedia('(prefers-reduced-motion:reduce)').matches;
// collapsible sidebar (saved per browser) + hover tooltips
const logo=$('aside .logo');if(logo){const b=document.createElement('button');b.className='sbt';b.type='button';b.setAttribute('aria-label','Collapse sidebar');b.textContent='‹';logo.append(b);
 const set=v=>{document.body.classList.toggle('sc',v);try{localStorage.setItem('nw-sc',v?'1':'')}catch{}};try{set(!!localStorage.getItem('nw-sc'))}catch{}
 b.onclick=()=>set(!document.body.classList.contains('sc'));}
document.querySelectorAll('aside a,aside button.nav').forEach(a=>a.title=a.textContent.trim());
{const who=$('#who'),av=$('#av'),role=$('#role'),adm=$('#secAdmin'),sync=()=>{if(adm)adm.hidden=!!($('#n7')&&$('#n7').hidden&&$('#n5')&&$('#n5').hidden)};
 if(who){const split=()=>{const t=who.textContent;if(!t.includes(' · '))return;const i=t.lastIndexOf(' · '),n=t.slice(0,i),r=t.slice(i+3);who.textContent=n;who.title=n;if(role)role.textContent=r;if(av)av.textContent=(n.trim()[0]||'?')};new MutationObserver(split).observe(who,{childList:true,characterData:true,subtree:true});split()}
 for(const id of['#n7','#n5']){const e=$(id);if(e)new MutationObserver(sync).observe(e,{attributes:true,attributeFilter:['hidden']})}sync()}
// page entrance on route change; stat numbers count up once per page, not on every 8 s refresh
let last='';const v=$('#view');
function countUp(root){if(RM)return;root.querySelectorAll('.big').forEach(el=>{const t=el.textContent.trim();if(!/^\d{1,6}$/.test(t)||el.dataset.n)return;el.dataset.n=1;const to=+t,t0=performance.now();
 const f=n=>{const p=Math.min(1,(n-t0)/600);el.textContent=Math.round(to*(1-Math.pow(1-p,3)));if(p<1)requestAnimationFrame(f);else el.textContent=t};requestAnimationFrame(f)})}
if(v)new MutationObserver(()=>{const h=location.hash||'#/';if(h!==last){last=h;v.classList.remove('enter');void v.offsetWidth;v.classList.add('enter');countUp(v)}}).observe(v,{childList:true});
// Ctrl+K command palette
const d=document.createElement('dialog');d.id='cp';d.innerHTML='<input id="cpi" placeholder="Search monitors, pages, actions…" aria-label="Command palette" autocomplete="off"><div id="cpl" role="listbox"></div><div id="cpf"><span class="kbd">↑↓</span> move <span class="kbd">Enter</span> open <span class="kbd">Esc</span> close</div>';document.body.append(d);
const pages=[['Monitoring','#/'],['Incidents','#/incidents'],['History','#/history'],['Activity log','#/activity'],['Reports','#/reports'],['Data & backup','#/data'],['Team members','#/team']];
let items=[],sel=0;
function build(q){q=q.toLowerCase();const a=[];
 const nb=$('#nb');if(nb&&!nb.hidden)a.push({t:'Add monitor',s:'Action',go:()=>nb.click()});
 pages.forEach(([t,h])=>{const el=document.querySelector(`aside a[href="${h}"]`);if(el&&!el.hidden)a.push({t,s:'Page',go:()=>location.hash=h})});
 try{(typeof list!=='undefined'?list:[]).forEach(m=>a.push({t:m.name,s:m.target||m.type,go:()=>location.hash='#/m/'+m.id}))}catch{}
 items=a.filter(x=>!q||(x.t+' '+x.s).toLowerCase().includes(q)).slice(0,30);sel=0;draw()}
function draw(){const l=$('#cpl');l.textContent='';if(!items.length){l.innerHTML='<div class="empty">No match. Try a monitor name or page.</div>';return}
 items.forEach((x,i)=>{const b=document.createElement('button');b.type='button';if(i===sel)b.className='on';const n=document.createElement('span'),s=document.createElement('small');n.textContent=x.t;s.textContent=x.s;b.append(n,s);b.onclick=()=>run(i);l.append(b)})}
function run(i){const x=items[i];if(!x)return;d.close();x.go()}
function open(){build('');$('#cpi').value='';d.showModal();$('#cpi').focus()}
$('#cpi').addEventListener('input',e=>build(e.target.value));
d.addEventListener('keydown',e=>{if(e.key==='ArrowDown'){sel=Math.min(items.length-1,sel+1);draw();e.preventDefault()}else if(e.key==='ArrowUp'){sel=Math.max(0,sel-1);draw();e.preventDefault()}else if(e.key==='Enter'){run(sel);e.preventDefault()}});
d.addEventListener('click',e=>{if(e.target===d)d.close()});
addEventListener('keydown',e=>{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();d.open?d.close():open()}});
})();
// Top bar: greeting, date, search, notification center, quick add. All data comes from the existing APIs.
(()=>{const $=s=>document.querySelector(s),main=$('#view'),app=$('.app');if(!main||!app)return;
const col=document.createElement('div');col.className='col';main.before(col);
const tb=document.createElement('header');tb.id='tb';
tb.innerHTML='<div class="gr"><b id="tbg"></b><span id="tbd"></span></div><div class="tba"><button class="btn" id="tbs" type="button">Search <span class="kbd">Ctrl K</span></button><div class="bw"><button class="btn" id="tbb" type="button" aria-label="Notifications" aria-expanded="false">Alerts<span id="tbn" hidden></span></button><div id="np" hidden role="dialog" aria-label="Notifications"></div></div><button class="btn pri" id="tba" type="button">+ Add monitor</button></div>';
col.append(tb,main);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function greet(){const h=new Date().getHours(),n=(typeof auth!=='undefined'&&auth.name)||'',w=h<12?'Good morning':h<18?'Good afternoon':'Good evening';
 $('#tbg').textContent=n?`${w}, ${n.split(' ')[0]}`:w;$('#tbd').textContent=new Date().toLocaleDateString(undefined,{weekday:'long',day:'numeric',month:'long'})}
$('#tbs').onclick=()=>dispatchEvent(new KeyboardEvent('keydown',{key:'k',ctrlKey:true}));
$('#tba').onclick=()=>{const b=$('#nb');if(b&&!b.hidden)b.click();else{location.hash='#/';setTimeout(()=>{const x=$('#nb');x&&!x.hidden&&x.click()},400)}};
const RK='nw-read',rd=()=>{try{return new Set(JSON.parse(localStorage.getItem(RK)||'[]'))}catch{return new Set}},sv=s=>{try{localStorage.setItem(RK,JSON.stringify([...s].slice(-300)))}catch{}};
const ago=t=>{const m=Math.max(1,Math.round((Date.now()-t)/6e4));return m<60?m+' min ago':m<1440?Math.round(m/60)+' h ago':Math.round(m/1440)+' d ago'};
let ns=[],err=false;
async function load(){try{const[mr,ir]=await Promise.all([fetch('/api/monitors'),fetch('/api/incidents?days=7')]);if(!mr.ok||!ir.ok)throw 0;const ms=await mr.json(),inc=await ir.json(),out=[];
 inc.forEach(i=>{if(!i.end)out.push({k:'d'+i.id,c:'Down',t:`${i.name} is down`,s:i.reason||'No response',ts:i.start,h:'#/m/'+i.mid,lv:3});else out.push({k:'r'+i.id,c:'Recovered',t:`${i.name} recovered`,s:'Was down '+Math.max(1,Math.round((i.end-i.start)/6e4))+' min',ts:i.end,h:'#/m/'+i.mid,lv:0})});
 ms.forEach(m=>{if(m.paused)return;
  for(const [k,i] of [['SSL certificate',m.ssl],['Domain',m.domain]]){if(!i?.expires)continue;const d=Math.floor((i.expires-Date.now())/864e5);
  if(d<=30)out.push({k:'x'+m.id+':'+k+':'+d,c:'Expiry',t:`${k} for ${m.name} ${d<0?'has expired':'expires in '+d+' day'+(d===1?'':'s')}`,s:m.target,ts:null,h:'#/m/'+m.id,lv:d<=7?2:1})}
  if(m.lastChange&&Date.now()-m.lastChange.t<6048e5)out.push({k:'c'+m.id+m.lastChange.t,c:'DNS change',t:`${m.record||'DNS'} records for ${m.target} changed`,s:ago(m.lastChange.t),ts:m.lastChange.t,h:'#/m/'+m.id,lv:1})});
 ns=out.sort((a,b)=>(b.lv>0)-(a.lv>0)||(b.ts||Date.now())-(a.ts||Date.now()));err=false}catch{err=true}draw()}
function draw(){const r=rd(),u=ns.filter(n=>!r.has(n.k)).length,b=$('#tbn');b.hidden=!u;b.textContent=u>99?'99+':u;
 const p=$('#np');if(p.hidden)return;
 p.innerHTML=`<div class="nph"><b>Notifications</b><button class="btn" id="npa" type="button">Mark all read</button></div>`+(err?'<div class="empty">Could not load notifications. Check your connection and try again.</div>':!ns.length?'<div class="empty">Nothing to report. Alerts, recoveries, expiries and DNS changes appear here.</div>':ns.slice(0,40).map(n=>`<a class="ni${r.has(n.k)?'':' un'} l${n.lv}" href="${n.h}" data-k="${esc(n.k)}"><span class="attn-dot"></span><div><div class="nm">${esc(n.t)}</div><div class="sub">${esc(n.c)} · ${esc(n.s)}${n.ts?' · '+ago(n.ts):''}</div></div></a>`).join(''));
 $('#npa')&&($('#npa').onclick=()=>{const s=rd();ns.forEach(n=>s.add(n.k));sv(s);draw()})}
$('#tbb').onclick=e=>{e.stopPropagation();const p=$('#np');p.hidden=!p.hidden;$('#tbb').setAttribute('aria-expanded',!p.hidden);if(!p.hidden){draw();load()}};
$('#np').onclick=e=>{const a=e.target.closest('.ni');if(a){const s=rd();s.add(a.dataset.k);sv(s);$('#np').hidden=true;draw()}};
addEventListener('click',e=>{if(!e.target.closest('.bw'))$('#np').hidden=true});addEventListener('keydown',e=>{if(e.key==='Escape')$('#np').hidden=true});
greet();setTimeout(greet,1500);load();setInterval(load,30000);
})();
// Dialogs, toasts, team page polish, ambient network background
(()=>{const $=s=>document.querySelector(s),esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function toast(m,bad){let h=$('#nwt');if(!h){h=document.createElement('div');h.id='nwt';h.setAttribute('role','status');document.body.append(h)}const t=document.createElement('div');t.className='tt'+(bad?' bad':'');t.textContent=m;h.append(t);setTimeout(()=>{t.classList.add('out');setTimeout(()=>t.remove(),250)},4200)}
window.alert=m=>toast(String(m),!/reset|saved|created|copied/i.test(String(m)));
function dlg(html){const d=document.createElement('dialog');d.className='nwd';d.innerHTML=html;document.body.append(d);d.addEventListener('close',()=>d.remove());d.addEventListener('click',e=>{if(e.target===d)d.close()});d.showModal();return d}
const ini=e=>(e||'?').trim()[0].toUpperCase();
const gen=()=>{const L='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz',D='23456789',A=L+D,r=crypto.getRandomValues(new Uint32Array(14)),s=[...r].map(x=>A[x%A.length]);s[0]=L[r[0]%L.length];s[1]=D[r[1]%D.length];return s.join('')};
function reset(email){const d=dlg(`<form method="dialog" id="rpf" novalidate><div class="hd"><span class="av">${esc(ini(email))}</span><div><h3>Reset password</h3><div class="sm">${esc(email)}</div></div></div>
<div id="rpb"><label for="rpp">New temporary password</label><div class="pw"><input id="rpp" type="password" autocomplete="new-password" spellcheck="false"><button type="button" class="btn" id="rps">Show</button><button type="button" class="btn" id="rpg">Generate</button></div>
<ul class="chk"><li id="c1">At least 10 characters</li><li id="c2">Contains a letter and a number</li></ul><div class="sm">They must choose their own password the next time they sign in.</div><div class="er" id="rpe" role="alert"></div></div>
<div class="ft"><button type="button" class="btn" id="rpx">Cancel</button><button class="btn pri" id="rpo" disabled>Reset password</button></div></form>`);
 const p=d.querySelector('#rpp'),ok=()=>p.value.length>=10&&/[A-Za-z]/.test(p.value)&&/\d/.test(p.value),chk=()=>{d.querySelector('#c1').className=p.value.length>=10?'y':'';d.querySelector('#c2').className=/[A-Za-z]/.test(p.value)&&/\d/.test(p.value)?'y':'';d.querySelector('#rpo').disabled=!ok()};
 p.oninput=chk;p.focus();d.querySelector('#rps').onclick=e=>{const s=p.type==='password';p.type=s?'text':'password';e.target.textContent=s?'Hide':'Show'};
 d.querySelector('#rpg').onclick=()=>{p.value=gen();p.type='text';d.querySelector('#rps').textContent='Hide';chk()};d.querySelector('#rpx').onclick=()=>d.close();
 d.querySelector('#rpf').onsubmit=async e=>{e.preventDefault();if(!ok())return;const b=d.querySelector('#rpo');b.disabled=true;b.textContent='Resetting…';
  try{const x=await api('/api/team/'+encodeURIComponent(email)+'/reset-password',J({password:p.value}));if(!x.ok)throw new Error((await x.json()).error||'Could not reset the password.');const pw=p.value;
   d.querySelector('#rpb').innerHTML=`<div class="done"><span class="tick">✓</span><b>Password reset</b></div><label>Temporary password</label><div class="pw"><input readonly value="${esc(pw)}" id="rpv"><button type="button" class="btn" id="rpc">Copy</button></div><div class="sm">Share it securely. It will not be shown again.</div>`;
   d.querySelector('.ft').innerHTML='<button type="button" class="btn pri" id="rpd">Done</button>';d.querySelector('#rpd').onclick=()=>d.close();d.querySelector('#rpd').focus();d.querySelector('#rpc').onclick=async()=>{try{await navigator.clipboard.writeText(pw);toast('Password copied')}catch{d.querySelector('#rpv').select()}}}
  catch(er){d.querySelector('#rpe').textContent=er.message||'Could not reset the password.';b.disabled=false;b.textContent='Reset password'}}}
function ask(title,body,label,go){const d=dlg(`<form method="dialog"><h3>${esc(title)}</h3><p class="sm" style="margin:8px 0 0">${esc(body)}</p><div class="ft"><button type="button" class="btn" id="cx">Cancel</button><button class="btn dng2" id="cy">${esc(label)}</button></div></form>`);d.querySelector('#cx').onclick=()=>d.close();d.querySelector('#cy').onclick=async e=>{e.preventDefault();d.close();await go()}}
document.addEventListener('click',e=>{const b=e.target.closest('[data-pw],[data-no2fa],[data-remove]');if(!b)return;e.stopImmediatePropagation();e.preventDefault();
 if(b.dataset.pw)return reset(b.dataset.pw);
 const k=b.dataset.no2fa?'no2fa':'remove',em=b.dataset[k],fix=async(u,o)=>{const x=await api(u,o);if(!x.ok)alert((await x.json()).error);teamPage()};
 if(k==='no2fa')ask('Turn off two-step login?',`${em} will be able to set it up again after signing in.`,'Turn off',()=>fix('/api/team/'+encodeURIComponent(em)+'/reset-2fa',{method:'POST'}));
 else ask('Remove this team member?',`${em} will lose access and all of their sessions will end.`,'Remove member',()=>fix('/api/team/'+encodeURIComponent(em),{method:'DELETE'}))},true);
// team rows: avatar + role/2FA pills
const v=$('#view');new MutationObserver(()=>{if(location.hash!=='#/team')return;v.querySelectorAll('tbody tr').forEach(tr=>{const c=tr.cells[0];if(!c||c.dataset.av)return;c.dataset.av=1;c.innerHTML=`<div class="mem"><span class="av">${esc(ini(tr.cells[1]?.textContent))}</span><b>${c.innerHTML.replace(/<\/?b>/g,'')}</b></div>`;const f=tr.cells[2];if(f)f.innerHTML=`<span class="tag${/Enabled/.test(f.textContent)?'':' o'}">${f.textContent.trim()}</span>`})}).observe(v,{childList:true,subtree:true});
})();
// Themes, space + heartbeat background, alarm state, alert sounds
(()=>{const $=s=>document.querySelector(s),RM=matchMedia('(prefers-reduced-motion:reduce)').matches,root=document.documentElement,TK='nw-theme';
const def={mode:'dark',acc:'#5b9cff',bg:'#0a101b',surf:'#121d2d',anim:true,style:'space'};let T={...def};try{T={...def,...JSON.parse(localStorage.getItem(TK)||'{}')}}catch{}
const lum=h=>{const n=parseInt(h.slice(1),16),r=n>>16,g=n>>8&255,b=n&255;return(.299*r+.587*g+.114*b)/255},rgbOf=h=>{const n=parseInt(h.slice(1),16);return`${n>>16},${n>>8&255},${n&255}`};
const rl=h=>{const n=parseInt(h.slice(1),16);return[n>>16,n>>8&255,n&255].map(v=>{v/=255;return v<=.03928?v/12.92:Math.pow((v+.055)/1.055,2.4)}).reduce((a,v,i)=>a+v*[.2126,.7152,.0722][i],0)},contrast=(a,b)=>{const x=rl(a),y=rl(b);return(Math.max(x,y)+.05)/(Math.min(x,y)+.05)};
function apply(){root.dataset.theme=T.mode;const st=root.style;['--bg','--side','--card','--acc','--ink','--mute','--line','--onacc'].forEach(p=>st.removeProperty(p));
 if(T.mode==='custom'){const l=lum(T.bg)>.55;st.setProperty('--bg',T.bg);st.setProperty('--side',`color-mix(in srgb,${T.bg} 88%,${l?'#000':'#fff'})`);st.setProperty('--card',T.surf);st.setProperty('--acc',T.acc);st.setProperty('--onacc',contrast(T.acc,'#ffffff')>=contrast(T.acc,'#0b1220')?'#ffffff':'#0b1220');st.setProperty('--ink',l?'#14203a':'#e9eef6');st.setProperty('--mute',l?'#5b6b84':'#91a2b9');st.setProperty('--line',`color-mix(in srgb,${T.surf} 80%,${l?'#000':'#fff'})`)}
 root.style.colorScheme=T.mode==='light'||(T.mode==='custom'&&lum(T.bg)>.55)?'light':'dark';
 try{localStorage.setItem(TK,JSON.stringify(T))}catch{}}
apply();
const tb=$('#tb');if(tb){const w=document.createElement('div');w.className='bw';w.innerHTML=`<button class="btn" id="tpb" type="button" aria-expanded="false">Theme</button><div id="tp" class="pop" hidden role="dialog" aria-label="Theme"><b>Theme</b><div class="tiles"><button type="button" data-m="dark">Dark</button><button type="button" data-m="light">Light</button><button type="button" data-m="custom">Custom</button></div><div id="tc"><label>Accent<input type="color" id="tca"></label><label>Page colour<input type="color" id="tcb"></label><label>Cards<input type="color" id="tcs"></label><label>Animation<select id="tst"><option value="space">Space + pulse</option><option value="aurora">Aurora</option><option value="grid">Neon grid</option><option value="daylight">Daylight waves</option></select></label></div><label class="ck"><input type="checkbox" id="tan"> Live background</label></div>`;tb.querySelector('.tba').prepend(w);
 const p=$('#tp'),sync=()=>{p.querySelectorAll('.tiles button').forEach(b=>b.classList.toggle('on',b.dataset.m===T.mode));$('#tc').hidden=T.mode!=='custom';$('#tca').value=T.acc;$('#tcb').value=T.bg;$('#tcs').value=T.surf;$('#tan').checked=T.anim;$('#tst').value=T.style};sync();
 $('#tpb').onclick=e=>{e.stopPropagation();p.hidden=!p.hidden;$('#tpb').setAttribute('aria-expanded',!p.hidden)};
 p.onclick=e=>{const b=e.target.closest('[data-m]');if(b){T.mode=b.dataset.m;apply();sync()}};
 p.oninput=e=>{const m={tca:'acc',tcb:'bg',tcs:'surf',tst:'style'}[e.target.id];if(m){T[m]=e.target.value;apply()}if(e.target.id==='tan'){T.anim=e.target.checked;apply()}};
 addEventListener('click',e=>{if(!e.target.closest('.bw'))p.hidden=true});addEventListener('keydown',e=>{if(e.key==='Escape')p.hidden=true})}
// alarm: banner, red vignette, flatline, tab title and icon, so a glance from across the room is enough
const col=$('.col'),bar=document.createElement('div');bar.id='alb';bar.hidden=true;bar.setAttribute('role','alert');(tb||col)&&tb.after(bar);
const ic=document.querySelector('link[rel="icon"]'),ic0=ic&&ic.href,red='data:image/svg+xml,'+encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><circle cx="16" cy="16" r="13" fill="#ff667a"/></svg>'),t0=document.title;let down=[];
function setBadge(sel,n,cls){const a=document.querySelector(sel);if(!a)return;let b=a.querySelector('.nb');if(!n){if(b)b.remove();return}if(!b){b=document.createElement('span');a.append(b)}b.className='nb '+(cls||'');b.textContent=n>99?'99+':String(n)}
function badges(ms){const live=ms.filter(m=>!m.paused);setBadge('#n2',live.filter(m=>m.status==='down').length);setBadge('#n8',live.filter(m=>m.attack).length);setBadge('#n9',live.filter(m=>m.rg&&m.rg.down&&m.status!=='down').length,'w')}
// down = outages nobody has acknowledged yet. Only these change the display and sound the buzzer.
const local=new Set(JSON.parse(sessionStorage.getItem('nw-hush')||'[]')); // view-only accounts can silence their own screen
const incOf=m=>m.incident?m.incident.id:m.id+':'+m.since;
let unlocked=false;const unlock=()=>{if(!unlocked){unlocked=true;draw();buzz()}};
['pointerdown','keydown','touchstart'].forEach(e=>addEventListener(e,unlock,{capture:true,passive:true}));
try{if(navigator.getAutoplayPolicy?.('audiocontext')==='allowed')unlocked=true}catch{}
function buzz(){if(down.length&&unlocked)window.siren?.()}
setInterval(buzz,4000);
let all=[],shown='';
function draw(){const n=down.length,total=all.length;document.body.classList.toggle('alarm',n>0);bar.hidden=!total;bar.classList.toggle('quiet',!n);
 document.title=total?`(${total} DOWN) ${t0}`:t0;if(ic)ic.href=n?red:ic0;
 const list=n?down:all,by=!n&&total?[...new Set(all.map(m=>m.incident?.ackBy).filter(Boolean))].join(', '):'';
 const key=JSON.stringify([n,total,list.map(incOf),by,unlocked]);if(key===shown)return;shown=key;bar.textContent='';if(!total)return; // rebuilt only on change, so the button keeps keyboard focus
 const d=document.createElement('i'),b=document.createElement('b'),s=document.createElement('span'),a=document.createElement('a'),c=list.length;
 b.textContent=(c===1?'1 monitor is down':c+' monitors are down')+(n?'':', acknowledged'+(by?' by '+by:''));
 s.textContent=list.slice(0,4).map(m=>m.name).join(', ')+(c>4?` and ${c-4} more`:'')+(n&&!unlocked?'. Click anywhere to turn on the buzzer.':'');
 a.href=c===1?'#/m/'+list[0].id:'#/incidents';a.textContent='Open';bar.append(d,b,s,a);
 if(n){const k=document.createElement('button');k.type='button';k.className='ack';k.textContent=canEdit()?'Acknowledge':'Silence this screen';k.onclick=()=>ack(k);bar.append(k)}}
async function ack(k){const ids=down.map(incOf);k.disabled=true;
 if(canEdit()){try{const r=await fetch('/api/incidents/ack',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ids})});if(!r.ok)throw 0}catch{k.disabled=false;k.textContent='Not saved, try again';return}}
 else{ids.forEach(i=>local.add(i));sessionStorage.setItem('nw-hush',JSON.stringify([...local]))}
 window.speechSynthesis?.cancel();down=[];draw();poll()}
async function poll(){try{const r=await fetch('/api/monitors');if(!r.ok)return;const ms=await r.json();all=ms.filter(m=>m.status==='down'&&!m.paused);badges(ms)}catch{return}
 const had=down.map(incOf);down=all.filter(m=>!m.incident?.ackAt&&!local.has(incOf(m)));
 const prev=window.__nwPrev;window.__nwPrev=new Set(all.map(m=>m.id));const fresh=down.filter(m=>!prev||!prev.has(m.id));
 if(fresh.length&&window.Notification&&Notification.permission==='granted'){try{new Notification((fresh.length===1?fresh[0].name:fresh.length+' monitors')+' down',{body:fresh.slice(0,4).map(m=>m.name).join(', '),tag:'nw-down',requireInteraction:true})}catch{}}
 draw();if(down.some(m=>!had.includes(incOf(m))))buzz()}
const bc=document.createElement('div');bc.id='bcn';document.body.append(bc);let fl=0;setInterval(()=>{if(down.length)document.title=(fl^=1)?'⚠ CHECK NOW – '+t0:`(${down.length} DOWN) ${t0}`},1100);
// alerts that could not be delivered: shown to everyone, because a lost alert is the one failure nobody would otherwise see
const dl=document.createElement('div');dl.id='dlb';dl.hidden=true;dl.setAttribute('role','alert');bar.after(dl);
async function pollDelivery(){try{const r=await fetch('/api/alerts/outbox');if(!r.ok)return;const d=await r.json();if(!d.retrying&&!d.failed){dl.hidden=true;return}
 dl.hidden=false;dl.textContent='';const b=document.createElement('b');
 b.textContent=d.failed?`${d.failed} alert${d.failed>1?'s':''} could not be delivered`+(d.retrying?` and ${d.retrying} still retrying`:''):`${d.retrying} alert${d.retrying>1?'s are':' is'} not delivered yet and NexusWatch is retrying`;
 const ul=document.createElement('ul');for(const i of d.items.slice(0,5)){const li=document.createElement('li');li.textContent=`${i.channel}: ${i.subject} (${i.state}, ${i.attempts} tries${i.error?': '+i.error:''})`;ul.append(li)}
 const row=document.createElement('div');row.className='dl-b';
 if(typeof canEdit==='function'&&canEdit()){const a=document.createElement('button');a.className='btn sm';a.textContent='Retry now';a.onclick=async()=>{a.disabled=true;await fetch('/api/alerts/outbox/retry',{method:'POST'});setTimeout(pollDelivery,1500)};row.append(a);
  if(d.failed){const c=document.createElement('button');c.className='btn sm';c.textContent='Dismiss';c.onclick=async()=>{await fetch('/api/alerts/outbox/dismiss',{method:'POST'});pollDelivery()};row.append(c)}}
 dl.append(b,ul,row)}catch{}}
poll();setInterval(poll,8000);pollDelivery();setInterval(pollDelivery,15000);
// background canvas: space + heartbeat (dark), daylight waves (light), aurora and neon grid (custom)
const c=document.createElement('canvas');c.id='bg';document.body.prepend(c);if(RM)c.hidden=true;const x=c.getContext('2d'),dpr=Math.min(devicePixelRatio||1,2);let w,h,S=[],B=[],hx=0,amp=1,shoot=null,t=0,off=0;
const size=()=>{w=innerWidth;h=innerHeight;c.width=w*dpr;c.height=h*dpr;x.setTransform(dpr,0,0,dpr,0,0);S=Array.from({length:Math.round(Math.min(170,w*h/9000))},()=>({x:Math.random()*w,y:Math.random()*h,z:.25+Math.random()*.75,p:Math.random()*6.3}));B=Array.from({length:22},()=>({x:Math.random(),y:Math.random(),r:5+Math.random()*14,s:.0004+Math.random()*.0007,p:Math.random()*6.3}))};size();addEventListener('resize',size);
const ecg=p=>p<.3?0:p<.38?-.12*Math.sin((p-.3)/.08*Math.PI):p<.46?0:p<.49?.18*((p-.46)/.03):p<.53?.18-1.18*((p-.49)/.04):p<.58?-1+1.35*((p-.53)/.05):p<.62?.35-.35*((p-.58)/.04):p<.72?0:p<.86?-.22*Math.sin((p-.72)/.14*Math.PI):0;
const styleOf=()=>T.mode==='light'?'daylight':T.mode==='custom'?T.style:'space';
function stars(k,a){for(const s of S){s.x-=.07*s.z;if(s.x<0){s.x=w;s.y=Math.random()*h}x.fillStyle=`rgba(${k.sc},${a*(k.light?.22:.65)*s.z*(.55+.45*Math.sin(t*1.6+s.p))})`;x.beginPath();x.arc(s.x,s.y,.4+s.z*1.1,0,6.3);x.fill()}}
function space(k){stars(k,1);
 if(!shoot&&Math.random()<.003)shoot={x:Math.random()*w,y:Math.random()*h*.4,l:0};if(shoot){shoot.x+=9;shoot.y+=4;shoot.l+=1;const g=x.createLinearGradient(shoot.x-90,shoot.y-40,shoot.x,shoot.y);g.addColorStop(0,`rgba(${k.sc},0)`);g.addColorStop(1,`rgba(${k.sc},${k.light?.3:.8})`);x.strokeStyle=g;x.lineWidth=1.4;x.beginPath();x.moveTo(shoot.x-90,shoot.y-40);x.lineTo(shoot.x,shoot.y);x.stroke();if(shoot.l>60)shoot=null}
 amp+=((k.alarm?0:1)-amp)*.04;const y0=h*.82,A=Math.min(90,h*.11)*amp,P=460,L=Math.min(720,w*.6);hx=(hx+3)%(w+L);
 x.lineWidth=2;x.lineJoin='round';x.shadowColor=`rgb(${k.lc})`;x.shadowBlur=14;
 for(let a=Math.max(0,hx-L);a<hx;a+=3){const u=(a-(hx-L))/L,yy=y0+A*ecg(((a%P)+P)%P/P),yp=y0+A*ecg((((a-3)%P)+P)%P/P);x.strokeStyle=`rgba(${k.lc},${u*(k.light?.55:.9)})`;x.beginPath();x.moveTo(a-3,yp);x.lineTo(a,yy);x.stroke()}
 const hy=y0+A*ecg(((hx%P)+P)%P/P),r=3.5+(k.alarm?2.5*Math.abs(Math.sin(t*5)):0);x.fillStyle=`rgb(${k.lc})`;x.beginPath();x.arc(hx,hy,r,0,6.3);x.fill();x.shadowBlur=0;
 if(k.alarm)for(let i=0;i<2;i++){const q=((t*.7+i*.5)%1);x.strokeStyle=`rgba(255,102,122,${.5*(1-q)})`;x.lineWidth=2;x.beginPath();x.arc(hx,hy,8+q*90,0,6.3);x.stroke()}}
function aurora(k){stars(k,.5);const cols=k.alarm?['255,90,110','255,140,90','255,60,100']:['60,230,170','90,160,255','170,110,255'];
 cols.forEach((col,i)=>{const base=h*(.28+i*.1),g=x.createLinearGradient(0,base-60,0,base+190);g.addColorStop(0,`rgba(${col},0)`);g.addColorStop(.4,`rgba(${col},${k.light?.16:.26})`);g.addColorStop(1,`rgba(${col},0)`);x.fillStyle=g;x.beginPath();x.moveTo(0,h);
  for(let xx=0;xx<=w+16;xx+=16){x.lineTo(xx,base+Math.sin(xx/170+t*.45+i*1.7)*55+Math.sin(xx/65-t*.7+i)*18)}x.lineTo(w,h);x.closePath();x.globalCompositeOperation=k.light?'source-over':'lighter';x.fill();x.globalCompositeOperation='source-over'})}
function grid(k){const hz=h*.52;off=(off+.012)%1;x.lineWidth=1;const col=k.lc;
 const sg=x.createLinearGradient(0,hz-120,0,hz);sg.addColorStop(0,`rgba(${col},0)`);sg.addColorStop(1,`rgba(${col},.16)`);x.fillStyle=sg;x.fillRect(0,hz-120,w,120);
 for(let i=0;i<16;i++){const p=((i+off)%16)/16,y=hz+(h-hz)*p*p;x.strokeStyle=`rgba(${col},${.08+.4*p})`;x.beginPath();x.moveTo(0,y);x.lineTo(w,y);x.stroke()}
 for(let j=-14;j<=14;j++){x.strokeStyle=`rgba(${col},.22)`;x.beginPath();x.moveTo(w/2+j*w*.012,hz);x.lineTo(w/2+j*w*.16,h);x.stroke()}
 stars(k,.35);x.strokeStyle=`rgba(${col},.7)`;x.shadowColor=`rgb(${col})`;x.shadowBlur=10;x.beginPath();x.moveTo(0,hz);x.lineTo(w,hz);x.stroke();x.shadowBlur=0}
function daylight(k){const cols=k.alarm?['255,102,122','255,150,100','255,80,110','255,120,90']:['91,156,255','60,200,180','150,120,255','255,170,120'],R=Math.min(w,h)*.4;
 cols.forEach((col,i)=>{const cx=w*(.2+.6*((i*.37+.1)%1))+Math.sin(t*.25+i*2)*w*.08,cy=h*(.25+.5*((i*.53)%1))+Math.cos(t*.2+i)*h*.08,g=x.createRadialGradient(cx,cy,0,cx,cy,R);g.addColorStop(0,`rgba(${col},.2)`);g.addColorStop(1,`rgba(${col},0)`);x.fillStyle=g;x.fillRect(cx-R,cy-R,2*R,2*R)});
 for(const b of B){b.y-=b.s;if(b.y<-.05)b.y=1.05;x.fillStyle=`rgba(${k.lc},${.1+.08*Math.sin(t+b.p)})`;x.beginPath();x.arc(b.x*w+Math.sin(t*.5+b.p)*14,b.y*h,b.r,0,6.3);x.fill()}
 for(let i=0;i<3;i++){const base=h*(.8+i*.055);x.fillStyle=`rgba(${k.lc},${.07+.04*i})`;x.beginPath();x.moveTo(0,h);for(let xx=0;xx<=w+10;xx+=10)x.lineTo(xx,base+Math.sin(xx/(150+i*70)+t*(.6+i*.2)+i)*(14+i*6)+Math.sin(xx/70-t*.5)*5);x.lineTo(w,h);x.closePath();x.fill()}}
function frame(){requestAnimationFrame(frame);if(document.hidden||RM||!T.anim){if(!c.hidden&&(!T.anim||RM))x.clearRect(0,0,w,h);return}
 t+=.016;const light=root.dataset.theme==='light'||(root.dataset.theme==='custom'&&lum(T.bg)>.55),alarm=down.length>0,acc=getComputedStyle(root).getPropertyValue('--acc').trim(),ar=/^#[0-9a-f]{6}$/i.test(acc)?rgbOf(acc):'91,156,255',
 k={light,alarm,sc:light?ar:'255,255,255',lc:alarm?'255,102,122':(light?ar:'90,210,255')};x.clearRect(0,0,w,h);
 ({space,aurora,grid,daylight}[styleOf()]||space)(k)}
frame();
// Beep library: numbered, so you can pick by number. Synthesised in the browser.
const SK='nw-sound',orig=window.siren,BP={
 1:['Digital beep',[[1000,0,.2,'square',.1]]],
 2:['Double beep',[[1100,0,.12,'square',.1],[1100,.2,.12,'square',.1]]],
 3:['Triple rapid',[[1500,0,.07,'square',.09],[1500,.11,.07,'square',.09],[1500,.22,.07,'square',.09]]],
 4:['Rising two-tone',[[700,0,.18,'sine',.25],[1050,.2,.3,'sine',.25]]],
 5:['Falling two-tone',[[1050,0,.18,'sine',.25],[700,.2,.3,'sine',.25]]],
 6:['Attention signal',[[853,0,.9,'sine',.17],[960,0,.9,'sine',.17]]],
 7:['Alarm clock',[0,.09,.18,.27,.6,.69,.78,.87].map(a=>[2000,a,.05,'square',.07])],
 8:['Pager',[[1800,0,.07,'square',.08],[1400,.1,.07,'square',.08],[1000,.2,.07,'square',.08],[1800,.55,.07,'square',.08],[1400,.65,.07,'square',.08],[1000,.75,.07,'square',.08]]],
 9:['Phone ring',[[440,0,.4,'sine',.15],[480,0,.4,'sine',.15],[440,.55,.4,'sine',.15],[480,.55,.4,'sine',.15]]],
 10:['Monitor beep',[[1200,0,.11,'sine',.3],[1200,.55,.11,'sine',.3],[1200,1.1,.11,'sine',.3]]],
 11:['Red alert sweep',[[400,0,.32,'triangle',.22,900],[400,.38,.32,'triangle',.22,900],[400,.76,.32,'triangle',.22,900]]],
 12:['Sci-fi chirp',[[600,0,.14,'sawtooth',.1,2400],[600,.2,.14,'sawtooth',.1,2400],[2400,.45,.2,'sine',.12,600]]]};
let snd=localStorage.getItem(SK)||'siren';if(snd!=='siren'&&!BP[snd])snd='siren';
function play(k){const AC=window.AudioContext||window.webkitAudioContext;if(!AC)return;if(k==='siren'&&orig)return orig();const p=BP[k];if(!p)return;const c=new AC(),m=c.createGain();m.gain.value=(typeof vc!=='undefined'?vc.vol:1);m.connect(c.destination);
 p[1].forEach(([f,at,d,ty,g,to])=>{const o=c.createOscillator(),e=c.createGain(),n=c.currentTime+at;o.type=ty;o.frequency.setValueAtTime(f,n);if(to)o.frequency.exponentialRampToValueAtTime(to,n+d);e.gain.setValueAtTime(0,n);e.gain.linearRampToValueAtTime(g,n+.006);e.gain.setValueAtTime(g,n+Math.max(.008,d-.03));e.gain.linearRampToValueAtTime(0,n+d);o.connect(e);e.connect(m);o.start(n);o.stop(n+d+.02)});setTimeout(()=>c.close(),2600)}
window.siren=()=>play(snd);
const vd=$('#vd'),vs=$('#v-voice');if(vd&&vs){const L=document.createElement('label');L.textContent='Alert sound';const sel=document.createElement('select');sel.id='snd-pick';
 [['siren','0 · Classic siren'],...Object.entries(BP).map(([n,v])=>[n,n+' · '+v[0]])].forEach(([v,t])=>{const o=document.createElement('option');o.value=v;o.textContent=t;sel.append(o)});sel.value=snd;
 sel.onchange=()=>{snd=sel.value;try{localStorage.setItem(SK,snd)}catch{}play(snd)};const pv=document.createElement('button');pv.type='button';pv.className='btn';pv.textContent='Play sound';pv.style.marginTop='8px';pv.onclick=()=>play(snd);vs.after(L,sel,pv)}
})();
// Sound unlock: any key press, tap or click enables voice (not just a click), and open alerts are announced at once
(()=>{const ok=()=>{try{return navigator.getAutoplayPolicy?navigator.getAutoplayPolicy('audiocontext')==='allowed':null}catch{return null}};
function go(){if(typeof vc==='undefined'||!vc.on||vReady)return;vReady=true;try{const AC=window.AudioContext||window.webkitAudioContext,c=new AC();c.resume();setTimeout(()=>c.close(),400)}catch{}vSince=0;vpoll();vBar()}
['pointerdown','keydown','touchstart'].forEach(e=>addEventListener(e,go,{capture:true,passive:true}));
setTimeout(()=>{if(typeof vc!=='undefined'&&vc.on&&!vReady&&ok()===true)go()},800);window.nwSoundAllowed=ok})();
// Alert settings page: channel list on the left, one channel at a time on the right
(()=>{const $=s=>document.querySelector(s),main=$('#view'),sf=$('#sf');if(!main||!sf)return;
const host=document.createElement('section');host.id='alp';host.hidden=true;
host.innerHTML='<div class="top"><div><h2>Alert settings</h2><div class="sub">Choose how NexusWatch reaches the people who are accountable. Set up a channel, send a test, then save.</div></div><div class="ahd"><span id="dirty" hidden>Unsaved changes</span><button class="btn" id="alk" type="button">Back to monitoring</button><button class="btn pri" id="als" type="button">Save changes</button></div></div><div class="aw"><nav id="an" aria-label="Alert channels"></nav><div id="alh"></div></div>';
main.after(host);$('#alh').append(sf);
const bp=document.createElement('div');bp.id='bpanel';bp.hidden=true;bp.innerHTML='<h3>This browser</h3><p class="sm">Sound and pop-ups work in the browser you keep open on the monitoring screen.</p><div class="bp"><div><b>Voice and sound alerts</b><div class="sm" id="bs1"></div></div><button class="btn" id="bvo" type="button">Open voice settings</button></div><div class="bp"><div><b>Desktop pop-up alerts</b><div class="sm" id="bs2"></div></div><button class="btn" id="bno" type="button">Enable pop-ups</button></div><div class="bp"><div><b>Sound after a page refresh</b><div class="sm" id="bs3"></div></div></div>';$('#alh').append(bp);
let fs=[],nb=[],cur=+(sessionStorage.getItem('nw-ach')||0);
function bstat(){$('#bs1').textContent=(typeof vc!=='undefined'&&vc.on)?'On. Alerts are spoken and played in this browser.':'Off. Turn it on to hear alerts out loud.';
 const np=window.Notification?Notification.permission:'none';$('#bs2').textContent=np==='granted'?'On. A pop-up appears when something goes down, even if sound is blocked.':np==='denied'?'Blocked. Allow notifications for this site in the browser settings.':np==='none'?'This browser does not support pop-ups.':'Off. Pop-ups reach you even when the sound is blocked.';$('#bno').hidden=np!=='default';
 const a=window.nwSoundAllowed&&window.nwSoundAllowed();$('#bs3').textContent=a===true?'Works automatically. This site is allowed to play sound.':'Browsers block sound until you press a key or click once after a refresh. To make it automatic, open the lock icon in the address bar, choose Site settings, and set Sound to Allow.'}
$('#bvo').onclick=()=>document.querySelector('#voiceBtn')?.click();$('#bno').onclick=()=>Notification.requestPermission().then(bstat);
function stat(){fs.forEach((f,i)=>{const on=[...f.querySelectorAll('input')].some(x=>x.value.trim());nb[i].classList.toggle('ok',on);nb[i].querySelector('small').textContent=on?'Set up':'Not set up'})}
function pick(i){cur=i;sessionStorage.setItem('nw-ach',i);fs.forEach((f,j)=>f.classList.toggle('cur',j===i));bp.hidden=i!==fs.length;nb.forEach((b,j)=>b.classList.toggle('on',j===i));if(i===fs.length)bstat()}
function build(){fs=[...document.querySelectorAll('#sfields fieldset')];const nav=$('#an');nav.textContent='';nb=[];
 [...fs.map(f=>f.querySelector('legend').textContent),'This browser'].forEach((t,i)=>{const b=document.createElement('button');b.type='button';b.innerHTML='<i></i><span></span><small></small>';b.querySelector('span').textContent=t;b.onclick=()=>pick(i);nav.append(b);nb.push(b)});
 nb[fs.length].querySelector('small').textContent='Sound and pop-ups';stat();pick(cur>fs.length?0:cur)}
async function load(){try{if(!$('#sfields').innerHTML)buildSettings();const s=await (await api('/api/settings')).json();for(const k in s){const i=$('#sf [name='+k+']');if(i)i.value=s[k]}if(!s.mailMode)$('#sf [name=mailMode]').value='graph';tog();$('#tmsg').textContent='';$('#dirty').hidden=true;build()}catch{$('#tmsg').textContent='Could not load settings. Reload the page and try again.'}}
function show(){const on=location.hash==='#/alerts';main.style.display=on?'none':'';host.hidden=!on;if(on)load()}
document.addEventListener('click',e=>{if(e.target.closest('#setBtn')){e.stopImmediatePropagation();e.preventDefault();location.hash='#/alerts'}},true);
sf.addEventListener('input',()=>{$('#dirty').hidden=false;stat()});
$('#alk').onclick=()=>location.hash='#/';
$('#als').onclick=()=>{const b=$('#sf button[value=save]');$('#tmsg').textContent='';sf.requestSubmit(b);setTimeout(()=>{if(!$('#tmsg').textContent){$('#dirty').hidden=true;alert('Settings saved')}},900)};
addEventListener('hashchange',show);show();})();
