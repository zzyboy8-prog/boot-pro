<!DOCTYPE html><html lang="km"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Boost Pro - ចូលគណនី</title>
<link href="https://fonts.googleapis.com/css2?family=Kantumruy+Pro:wght@400;600;700&display=swap" rel="stylesheet">
<link rel="stylesheet" href="/style.css">
<style>body{display:flex;align-items:center;justify-content:center;padding:20px}
.box{width:100%;max-width:420px;background:#fff;color:#222;border-radius:20px;padding:28px;box-shadow:0 10px 40px #0005}
.tabs{display:flex;background:#eef0fb;border-radius:12px;padding:4px;margin:16px 0}
.tabs button{flex:1;padding:10px;border:0;background:none;border-radius:10px;font:inherit;font-weight:600;cursor:pointer}
.tabs button.on{background:#2563eb;color:#fff}form{display:none}form.show{display:block}</style></head>
<body class="bg"><div class="box">
<div style="text-align:center;font-size:26px;font-weight:700;color:#3b1fa8">&#128081; Boost Pro</div>
<div class="tabs"><button id="tL" class="on">ចូលគណនី</button><button id="tR">ចុះឈ្មោះ</button></div>
<form id="login" class="show"><label>អ៊ីមែល ឬឈ្មោះអ្នកប្រើ</label><input id="l_id" required autocomplete="username">
<label>ពាក្យសម្ងាត់</label><input id="l_pw" type="password" required autocomplete="current-password">
<button class="btn red" style="width:100%;margin-top:18px;padding:13px">ចូលគណនី</button></form>
<form id="reg"><label>ឈ្មោះអ្នកប្រើ</label><input id="r_u" required pattern="[A-Za-z0-9_]{3,20}" placeholder="a-z, 0-9, _" autocomplete="username">
<label>អ៊ីមែល</label><input id="r_e" type="email" required autocomplete="email">
<label>ពាក្យសម្ងាត់ (៨ តួ+ អក្សរ និងលេខ)</label><input id="r_p" type="password" required minlength="8" autocomplete="new-password">
<label>បញ្ជាក់ពាក្យសម្ងាត់</label><input id="r_p2" type="password" required autocomplete="new-password">
<button class="btn red" style="width:100%;margin-top:18px;padding:13px">បង្កើតគណនី</button></form>
<div id="msg" class="msg"></div></div>
<script src="/common.js"></script>
<script>
function tab(l){$('login').classList.toggle('show',l);$('reg').classList.toggle('show',!l);$('tL').classList.toggle('on',l);$('tR').classList.toggle('on',!l)}
$('tL').onclick=()=>tab(true);$('tR').onclick=()=>tab(false);
$('login').onsubmit=async e=>{e.preventDefault();try{const d=await api('/api/login','POST',{id:$('l_id').value,password:$('l_pw').value});location.href=d.role==='admin'?'/admin.html':'/app.html'}catch(x){say(x.message)}};
$('reg').onsubmit=async e=>{e.preventDefault();if($('r_p').value!==$('r_p2').value)return say('ពាក្យសម្ងាត់មិនដូចគ្នា');
try{await api('/api/register','POST',{username:$('r_u').value,email:$('r_e').value,password:$('r_p').value});location.href='/app.html'}catch(x){say(x.message)}};
</script></body></html>
