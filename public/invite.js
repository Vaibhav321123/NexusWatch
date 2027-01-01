'use strict';
const token = location.hash.slice(1), $ = s => document.querySelector(s);
$('#f').onsubmit = async e => {
  e.preventDefault();
  if ($('#p1').value !== $('#p2').value) { $('#msg').textContent = 'The two passwords do not match.'; return; }
  $('#go').disabled = true;
  const r = await fetch('/api/invite/accept', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'NexusWatch' }, body: JSON.stringify({ token, password: $('#p1').value }) });
  const x = await r.json().catch(() => ({}));
  if (!r.ok) { $('#msg').textContent = x.error || 'That did not work.'; $('#go').disabled = false; return; }
  history.replaceState(null, '', '/invite');
  $('#f').innerHTML = '<h2>Password set</h2><p>You can now <a href="/login">sign in</a>.</p>';
};
