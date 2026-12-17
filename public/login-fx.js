(()=>{const $=s=>document.querySelector(s),root=document.documentElement;let T={};try{T=JSON.parse(localStorage.getItem('nw-theme')||'{}')}catch{}
const bgLight=/^#[0-9a-f]{6}$/i.test(T.bg||'')&&(parseInt(T.bg.slice(1,3),16)*.299+parseInt(T.bg.slice(3,5),16)*.587+parseInt(T.bg.slice(5,7),16)*.114)/255>.55;
root.dataset.theme=T.mode==='light'||(T.mode==='custom'&&bgLight)?'light':'dark';const light=()=>root.dataset.theme==='light';
const tg=document.createElement('button');tg.id='lt';tg.type='button';const lab=()=>tg.textContent=light()?'Switch to dark':'Switch to light';lab();
tg.onclick=()=>{T.mode=light()?'dark':'light';root.dataset.theme=T.mode;lab();try{localStorage.setItem('nw-theme',JSON.stringify(T))}catch{}};document.body.append(tg);
document.querySelectorAll('.strip i').forEach((e,i)=>e.style.animationDelay=(i*70)+'ms');
const ch=document.createElement('div');ch.className='chips';ch.innerHTML=['Websites','SSL certificates','DNS changes','Domain expiry','Instant alerts'].map((t,i)=>`<span style="animation-delay:${.3+i*.12}s">${t}</span>`).join('');const st=$('.strip');st&&st.after(ch);
// password helpers
const pw=$('#pw'),wrap=document.createElement('div');wrap.className='pwrap';pw.before(wrap);wrap.append(pw);const eye=document.createElement('button');eye.type='button';eye.textContent='Show';eye.onclick=()=>{const s=pw.type==='password';pw.type=s?'text':'password';eye.textContent=s?'Hide':'Show'};wrap.append(eye);
const cap=document.createElement('div');cap.className='cap2';const mt=document.createElement('div');mt.id='meter';mt.innerHTML='<i></i>';const ml=document.createElement('small');wrap.after(cap,mt,ml);
const mode=()=>document.querySelector('#tabs button.on')?.dataset.m||'login';
function meter(){const on=mode()==='signup'&&pw.value;mt.hidden=!on;ml.hidden=!on;if(!on)return;const v=pw.value,sc=(v.length>=10)+(/[A-Za-z]/.test(v)&&/\d/.test(v))+(v.length>=14)+(/[^A-Za-z0-9]/.test(v)),n=['Too weak','Weak','Okay','Good','Strong'][sc],col=['#ff667a','#ff667a','#f5b94a','#36d996','#36d996'][sc];mt.firstChild.style.width=(sc*25||8)+'%';mt.firstChild.style.background=col;ml.textContent=n+' · at least 10 characters with a letter and a number'}
pw.addEventListener('input',meter);document.querySelectorAll('#tabs button').forEach(b=>b.addEventListener('click',()=>setTimeout(meter,0)));meter();
pw.addEventListener('keyup',e=>{cap.textContent=e.getModifierState&&e.getModifierState('CapsLock')?'Caps Lock is on':''});
// live background: space + heartbeat (dark), soft orbs and waves (light)
if(matchMedia('(prefers-reduced-motion:reduce)').matches)return;
const c=document.createElement('canvas');c.id='lbg';document.body.prepend(c);const x=c.getContext('2d'),dpr=Math.min(devicePixelRatio||1,2);let w,h,S=[],hx=0,sh=null,t=0;
const size=()=>{w=innerWidth;h=innerHeight;c.width=w*dpr;c.height=h*dpr;x.setTransform(dpr,0,0,dpr,0,0);S=Array.from({length:Math.round(Math.min(160,w*h/9500))},()=>({x:Math.random()*w,y:Math.random()*h,z:.25+Math.random()*.75,p:Math.random()*6.3}))};size();addEventListener('resize',size);
const ecg=p=>p<.3?0:p<.38?-.12*Math.sin((p-.3)/.08*Math.PI):p<.46?0:p<.49?.18*((p-.46)/.03):p<.53?.18-1.18*((p-.49)/.04):p<.58?-1+1.35*((p-.53)/.05):p<.62?.35-.35*((p-.58)/.04):p<.72?0:p<.86?-.22*Math.sin((p-.72)/.14*Math.PI):0;
(function f(){requestAnimationFrame(f);if(document.hidden)return;t+=.016;x.clearRect(0,0,w,h);
 if(light()){['91,156,255','60,200,180','150,120,255'].forEach((col,i)=>{const R=Math.min(w,h)*.45,cx=w*(.2+.3*i)+Math.sin(t*.3+i*2)*w*.08,cy=h*(.3+.25*i%1)+Math.cos(t*.25+i)*h*.08,g=x.createRadialGradient(cx,cy,0,cx,cy,R);g.addColorStop(0,`rgba(${col},.22)`);g.addColorStop(1,`rgba(${col},0)`);x.fillStyle=g;x.fillRect(cx-R,cy-R,2*R,2*R)});
  for(let i=0;i<3;i++){x.fillStyle=`rgba(47,111,224,${.06+.04*i})`;x.beginPath();x.moveTo(0,h);for(let xx=0;xx<=w+10;xx+=10)x.lineTo(xx,h*(.84+i*.05)+Math.sin(xx/(150+i*70)+t*(.6+i*.2)+i)*(14+i*6));x.lineTo(w,h);x.fill()}return}
 for(const s of S){s.x-=.07*s.z;if(s.x<0){s.x=w;s.y=Math.random()*h}x.fillStyle=`rgba(255,255,255,${.65*s.z*(.55+.45*Math.sin(t*1.6+s.p))})`;x.beginPath();x.arc(s.x,s.y,.4+s.z*1.1,0,6.3);x.fill()}
 if(!sh&&Math.random()<.004)sh={x:Math.random()*w,y:Math.random()*h*.4,l:0};if(sh){sh.x+=9;sh.y+=4;sh.l++;const g=x.createLinearGradient(sh.x-90,sh.y-40,sh.x,sh.y);g.addColorStop(0,'rgba(255,255,255,0)');g.addColorStop(1,'rgba(255,255,255,.8)');x.strokeStyle=g;x.lineWidth=1.4;x.beginPath();x.moveTo(sh.x-90,sh.y-40);x.lineTo(sh.x,sh.y);x.stroke();if(sh.l>60)sh=null}
 const y0=h*.84,A=Math.min(90,h*.11),P=460,L=Math.min(720,w*.6);hx=(hx+3)%(w+L);x.lineWidth=2;x.lineJoin='round';x.shadowColor='#5ad2ff';x.shadowBlur=14;
 for(let a=Math.max(0,hx-L);a<hx;a+=3){const u=(a-(hx-L))/L;x.strokeStyle=`rgba(90,210,255,${u*.9})`;x.beginPath();x.moveTo(a-3,y0+A*ecg((((a-3)%P)+P)%P/P));x.lineTo(a,y0+A*ecg(((a%P)+P)%P/P));x.stroke()}
 x.fillStyle='#5ad2ff';x.beginPath();x.arc(hx,y0+A*ecg(((hx%P)+P)%P/P),3.5,0,6.3);x.fill();x.shadowBlur=0})();
})();
