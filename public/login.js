(()=>{const f=window.fetch;window.fetch=(u,o={})=>{const m=(o.method||'GET').toUpperCase();if(m!=='GET'&&m!=='HEAD')o={...o,headers:{...(o.headers||{}),'X-Requested-With':'NexusWatch'}};return f(u,o)}})(); // the server wants this header on every change request
const $=s=>document.querySelector(s);let mode='login',st={},challenge='',wait=0,timer=0;
$('#strip').innerHTML=Array.from({length:40},(_,i)=>`<i class="${[9,23].includes(i)?'f':''}"></i>`).join('');
function set(m){mode=m;$('#err').textContent='';const em=m==='email';
 $('#nm').hidden=m!=='signup';$('#cred').hidden=em;$('#eb').hidden=!em;$('#pw').autocomplete=m==='signup'?'new-password':'current-password';
 $('#email').required=$('#pw').required=!em;
 document.querySelectorAll('#tabs button').forEach(b=>b.classList.toggle('on',b.dataset.m===m));
 $('#h').textContent=em?'Check your email':m==='login'?'Welcome back':'Create your account';
 $('#s').textContent=em?'Enter the 6-digit code we just sent. It works once and expires in 10 minutes.':m==='login'?'Sign in to the admin console.':'Use 10 or more characters, with a letter and a number.';
 $('#go').textContent=em?'Verify and sign in':m==='login'?'Sign in':'Create account';if(em)$('#ecode').focus()}
document.querySelectorAll('#tabs button').forEach(b=>b.onclick=()=>set(b.dataset.m));
fetch('/api/auth/state').then(r=>r.json()).then(s=>{st=s;if(s.authed)return location='/';
 if(s.setupNeeded){$('#tabs').hidden=true;$('#f').hidden=true;$('#setup').hidden=false;$('#h').textContent='Set up NexusWatch';$('#s').textContent='';return}
 $('#tabs').hidden=!s.canSignup;set('login')});
function cooldown(n){wait=n;clearInterval(timer);const b=$('#resend');const tick=()=>{b.disabled=wait>0;b.textContent=wait>0?`Send a new code (${wait}s)`:'Send a new code';if(wait>0)wait--;else clearInterval(timer)};tick();timer=setInterval(tick,1000)}
$('#resend').onclick=async()=>{$('#err').textContent='';try{const r=await fetch('/api/auth/email-code/resend',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({challenge})});const x=await r.json().catch(()=>({}));
 if(r.ok){$('#err').textContent='A new code is on its way.';cooldown(60)}else{if(x.expired){set('login');$('#cb').hidden=true}$('#err').textContent=x.error||'Could not send a new code.';if(x.retryAfter)cooldown(x.retryAfter)}}catch{$('#err').textContent='Could not reach NexusWatch.'}};
$('#f').onsubmit=async e=>{e.preventDefault();const b=$('#go');b.disabled=true;$('#err').textContent='';
 try{let r;
  if(mode==='email')r=await fetch('/api/auth/email-code',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({challenge,code:$('#ecode').value.trim(),trust:$('#trust').checked})});
  else r=await fetch('/api/auth/'+mode,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:$('#name').value.trim(),email:$('#email').value.trim(),password:$('#pw').value,code:$('#code').value.trim()})});
  const x=await r.json().catch(()=>({}));if(r.ok)return location='/';
  if(x.need2fa){$('#cb').hidden=false;$('#code').required=true;$('#code').focus()}
  if(x.needEmailCode){challenge=x.challenge;set('email');cooldown(60);$('#err').textContent=x.error||''}
  else if(x.expired&&mode==='email'){set('login');$('#err').textContent=x.error||'';$('#pw').value=''}
  else $('#err').textContent=x.error||'Unable to sign in. Please try again.'}
 catch(err){$('#err').textContent='Could not reach NexusWatch. Check your connection and try again.'}
 finally{b.disabled=false}};
