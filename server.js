const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const path = require('path');
const fs = require('fs');

try { fs.readFileSync('.env','utf8').split('\n').forEach(l=>{const m=l.match(/^\s*([A-Z_]+)\s*=\s*(.*)\s*$/); if(m&&!(m[1] in process.env)) process.env[m[1]]=m[2];}); } catch(e){}

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 16) { console.error('Set JWT_SECRET (16+ chars) in .env'); process.exit(1); }
const PROD = process.env.NODE_ENV === 'production';

const db = new Database(process.env.DB_PATH || './data.db');
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL,
  pw TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', balance REAL NOT NULL DEFAULT 0,
  banned INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS services(
  id INTEGER PRIMARY KEY, platform TEXT NOT NULL, name TEXT NOT NULL,
  price REAL NOT NULL, min INTEGER NOT NULL, max INTEGER NOT NULL,
  active INTEGER NOT NULL DEFAULT 1, note TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS orders(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, service_id INTEGER NOT NULL,
  service_name TEXT NOT NULL, link TEXT NOT NULL, qty INTEGER NOT NULL, price REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS topups(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, amount REAL NOT NULL, ref TEXT NOT NULL,
  slip TEXT, status TEXT NOT NULL DEFAULT 'pending', created INTEGER NOT NULL, decided INTEGER);
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
`);

if (!db.prepare('SELECT 1 FROM services').get()) {
  const ins = db.prepare('INSERT INTO services(platform,name,price,min,max,note) VALUES(?,?,?,?,?,?)');
  ins.run('facebook','Page Likes',1.50,100,50000,'');
  ins.run('facebook','Page Followers',1.20,100,50000,'');
  ins.run('tiktok','Followers',2.00,100,50000,'');
  ins.run('tiktok','Likes',0.80,100,100000,'');
  console.log('Sample services added. Edit prices in Admin > Services.');
}
if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD &&
    !db.prepare("SELECT 1 FROM users WHERE role='admin'").get()) {
  db.prepare('INSERT INTO users(username,email,pw,role,created) VALUES(?,?,?,?,?)')
    .run('admin', process.env.ADMIN_EMAIL.toLowerCase(), bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12), 'admin', Date.now());
  console.log('Admin created:', process.env.ADMIN_EMAIL);
}

const getSetting = k => (db.prepare('SELECT v FROM settings WHERE k=?').get(k) || {}).v || '';
const setSetting = (k,v) => db.prepare('INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').run(k,v);
const round2 = n => Math.round(n*100)/100;

const app = express();
app.set('trust proxy', 1);
app.use((req,res,next)=>{
  res.set({'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'same-origin'});
  next();
});
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());

const hits = new Map();
function limit(max, ms) {
  return (req,res,next)=>{
    const key = req.ip + req.path, now = Date.now();
    const a = (hits.get(key)||[]).filter(t=>now-t<ms);
    if (a.length >= max) return res.status(429).json({error:'សូមព្យាយាមម្តងទៀតពេលក្រោយ'});
    a.push(now); hits.set(key,a); next();
  };
}
setInterval(()=>hits.clear(), 3600e3).unref();

function requireJson(req,res,next){
  if (req.method!=='GET' && !req.is('application/json')) return res.status(415).json({error:'Bad content type'});
  next();
}
app.use('/api', requireJson);

function auth(req,res,next){
  try {
    const p = jwt.verify(req.cookies.token, JWT_SECRET);
    const u = db.prepare('SELECT id,username,email,role,balance,banned FROM users WHERE id=?').get(p.id);
    if (!u || u.banned) return res.status(401).json({error:'Unauthorized'});
    req.user = u; next();
  } catch(e){ res.status(401).json({error:'Unauthorized'}); }
}
const admin = (req,res,next)=> req.user.role==='admin' ? next() : res.status(403).json({error:'Forbidden'});

function setCookie(res,id){
  const t = jwt.sign({id}, JWT_SECRET, {expiresIn:'7d'});
  res.cookie('token', t, {httpOnly:true, sameSite:'lax', secure:PROD, maxAge:7*864e5});
}

app.post('/api/register', limit(10, 3600e3), (req,res)=>{
  const username=String(req.body.username||'').trim(), email=String(req.body.email||'').trim().toLowerCase(), pw=String(req.body.password||'');
  if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) return res.status(400).json({error:'ឈ្មោះអ្នកប្រើមិនត្រឹមត្រូវ'});
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return res.status(400).json({error:'អ៊ីមែលមិនត្រឹមត្រូវ'});
  if (pw.length<8 || !/[A-Za-z]/.test(pw) || !/\d/.test(pw)) return res.status(400).json({error:'ពាក្យសម្ងាត់ត្រូវមាន ៨ តួ អក្សរ និងលេខ'});
  if (db.prepare('SELECT 1 FROM users WHERE lower(username)=lower(?) OR email=?').get(username,email))
    return res.status(409).json({error:'ឈ្មោះ ឬអ៊ីមែលនេះមានរួចហើយ'});
  const r = db.prepare('INSERT INTO users(username,email,pw,created) VALUES(?,?,?,?)').run(username,email,bcrypt.hashSync(pw,12),Date.now());
  setCookie(res, r.lastInsertRowid);
  res.json({ok:true});
});

app.post('/api/login', limit(10, 15*60e3), (req,res)=>{
  const id=String(req.body.id||'').trim().toLowerCase(), pw=String(req.body.password||'');
  const u = db.prepare('SELECT * FROM users WHERE email=? OR lower(username)=?').get(id,id);
  if (!u || u.banned || !bcrypt.compareSync(pw,u.pw)) return res.status(401).json({error:'ព័ត៌មានចូលមិនត្រឹមត្រូវ'});
  setCookie(res,u.id);
  res.json({ok:true, role:u.role});
});
app.post('/api/logout', (req,res)=>{ res.clearCookie('token'); res.json({ok:true}); });
app.get('/api/me', auth, (req,res)=> res.json(req.user));

app.get('/api/services', auth, (req,res)=>
  res.json(db.prepare('SELECT id,platform,name,price,min,max,note FROM services WHERE active=1 ORDER BY platform,id').all()));

app.post('/api/orders', auth, limit(30, 60e3), (req,res)=>{
  const sid=+req.body.service_id, qty=Math.floor(+req.body.qty), link=String(req.body.link||'').trim();
  const s = db.prepare('SELECT * FROM services WHERE id=? AND active=1').get(sid);
  if (!s) return res.status(400).json({error:'រកមិនឃើញសេវា'});
  if (!/^https?:\/\/[^\s]{4,300}$/.test(link)) return res.status(400).json({error:'Link មិនត្រឹមត្រូវ'});
  if (!(qty>=s.min && qty<=s.max)) return res.status(400).json({error:`ចំនួនត្រូវនៅចន្លោះ ${s.min} - ${s.max}`});
  const price = round2(s.price*qty/1000);
  const tx = db.transaction(()=>{
    const r = db.prepare('UPDATE users SET balance=balance-? WHERE id=? AND balance>=?').run(price,req.user.id,price);
    if (!r.changes) return null;
    return db.prepare('INSERT INTO orders(user_id,service_id,service_name,link,qty,price,created) VALUES(?,?,?,?,?,?,?)')
      .run(req.user.id,s.id,s.platform+' - '+s.name,link,qty,price,Date.now()).lastInsertRowid;
  });
  const id = tx();
  if (!id) return res.status(402).json({error:'សមតុល្យមិនគ្រប់គ្រាន់'});
  res.json({ok:true,id,price});
});
app.get('/api/orders', auth, (req,res)=>
  res.json(db.prepare('SELECT id,service_name,link,qty,price,status,created FROM orders WHERE user_id=? ORDER BY id DESC LIMIT 200').all(req.user.id)));

app.get('/api/payment-info', auth, (req,res)=>
  res.json({qr:getSetting('aba_qr'), name:getSetting('aba_name'), min:+getSetting('min_topup')||1}));

app.post('/api/topups', auth, limit(10, 3600e3), (req,res)=>{
  const amount = round2(+req.body.amount), ref = String(req.body.ref||'').trim().slice(0,60);
  let slip = req.body.slip ? String(req.body.slip) : null;
  const min = +getSetting('min_topup')||1;
  if (!(amount>=min && amount<=1000)) return res.status(400).json({error:`ចំនួនទឹកប្រាក់ត្រូវនៅចន្លោះ $${min} - $1000`});
  if (ref.length<4) return res.status(400).json({error:'សូមបញ្ចូលលេខយោងប្រតិបត្តិការ (Transaction ID)'});
  if (slip && !/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(slip)) return res.status(400).json({error:'រូបភាពមិនត្រឹមត្រូវ'});
  if (slip && slip.length>1.5e6) return res.status(400).json({error:'រូបភាពធំពេក'});
  if (db.prepare("SELECT 1 FROM topups WHERE ref=? AND status!='rejected'").get(ref)) return res.status(409).json({error:'លេខយោងនេះត្រូវបានប្រើរួចហើយ'});
  if (db.prepare("SELECT COUNT(*) c FROM topups WHERE user_id=? AND status='pending'").get(req.user.id).c>=5) return res.status(429).json({error:'មានសំណើរង់ចាំច្រើនពេក'});
  db.prepare('INSERT INTO topups(user_id,amount,ref,slip,created) VALUES(?,?,?,?,?)').run(req.user.id,amount,ref,slip,Date.now());
  res.json({ok:true});
});
app.get('/api/topups', auth, (req,res)=>
  res.json(db.prepare('SELECT id,amount,ref,status,created FROM topups WHERE user_id=? ORDER BY id DESC LIMIT 100').all(req.user.id)));

const A = express.Router();
app.use('/api/admin', auth, admin, A);

A.get('/stats', (req,res)=>res.json({
  users: db.prepare("SELECT COUNT(*) c FROM users WHERE role='user'").get().c,
  orders: db.prepare('SELECT COUNT(*) c FROM orders').get().c,
  pendingOrders: db.prepare("SELECT COUNT(*) c FROM orders WHERE status IN ('pending','processing')").get().c,
  pendingTopups: db.prepare("SELECT COUNT(*) c FROM topups WHERE status='pending'").get().c,
  revenue: db.prepare("SELECT COALESCE(SUM(price),0) s FROM orders WHERE status!='cancelled'").get().s,
  deposits: db.prepare("SELECT COALESCE(SUM(amount),0) s FROM topups WHERE status='approved'").get().s
}));

A.get('/topups', (req,res)=>res.json(db.prepare(
  `SELECT t.id,t.amount,t.ref,t.status,t.created,t.slip IS NOT NULL has_slip,u.username FROM topups t JOIN users u ON u.id=t.user_id
   ORDER BY (t.status='pending') DESC, t.id DESC LIMIT 300`).all()));
A.get('/topups/:id/slip', (req,res)=>{
  const t = db.prepare('SELECT slip FROM topups WHERE id=?').get(+req.params.id);
  res.json({slip: t && t.slip});
});
A.post('/topups/:id/approve', (req,res)=>{
  const tx = db.transaction(id=>{
    const t = db.prepare("SELECT * FROM topups WHERE id=? AND status='pending'").get(id);
    if (!t) return false;
    db.prepare("UPDATE topups SET status='approved',decided=? WHERE id=?").run(Date.now(),id);
    db.prepare('UPDATE users SET balance=balance+? WHERE id=?').run(t.amount,t.user_id);
    return true;
  });
  tx(+req.params.id) ? res.json({ok:true}) : res.status(409).json({error:'សំណើនេះត្រូវបានដោះស្រាយរួចហើយ'});
});
A.post('/topups/:id/reject', (req,res)=>{
  const r = db.prepare("UPDATE topups SET status='rejected',decided=? WHERE id=? AND status='pending'").run(Date.now(),+req.params.id);
  r.changes ? res.json({ok:true}) : res.status(409).json({error:'សំណើនេះត្រូវបានដោះស្រាយរួចហើយ'});
});

A.get('/orders', (req,res)=>res.json(db.prepare(
  `SELECT o.id,o.service_name,o.link,o.qty,o.price,o.status,o.created,u.username FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.id DESC LIMIT 300`).all()));
A.post('/orders/:id/status', (req,res)=>{
  const st = String(req.body.status);
  if (!['pending','processing','completed','cancelled'].includes(st)) return res.status(400).json({error:'Bad status'});
  const tx = db.transaction(id=>{
    const o = db.prepare('SELECT * FROM orders WHERE id=?').get(id);
    if (!o) return false;
    if (o.status==='cancelled' || (o.status==='completed' && st!=='completed')) return false;
    db.prepare('UPDATE orders SET status=? WHERE id=?').run(st,id);
    if (st==='cancelled') db.prepare('UPDATE users SET balance=balance+? WHERE id=?').run(o.price,o.user_id);
    return true;
  });
  tx(+req.params.id) ? res.json({ok:true}) : res.status(409).json({error:'មិនអាចប្តូរស្ថានភាពនេះបានទេ'});
});

A.get('/services', (req,res)=>res.json(db.prepare('SELECT * FROM services ORDER BY platform,id').all()));
A.post('/services', (req,res)=>{
  const b=req.body, platform=['facebook','tiktok'].includes(b.platform)?b.platform:null;
  const name=String(b.name||'').trim().slice(0,60), price=+b.price, min=Math.floor(+b.min), max=Math.floor(+b.max);
  if (!platform||!name||!(price>0)||!(min>0)||!(max>=min)) return res.status(400).json({error:'ទិន្នន័យមិនត្រឹមត្រូវ'});
  const note=String(b.note||'').slice(0,200), active=b.active===0||b.active===false?0:1;
  if (b.id) db.prepare('UPDATE services SET platform=?,name=?,price=?,min=?,max=?,note=?,active=? WHERE id=?').run(platform,name,price,min,max,note,active,+b.id);
  else db.prepare('INSERT INTO services(platform,name,price,min,max,note,active) VALUES(?,?,?,?,?,?,?)').run(platform,name,price,min,max,note,active);
  res.json({ok:true});
});
A.get('/users', (req,res)=>res.json(db.prepare('SELECT id,username,email,role,balance,banned,created FROM users ORDER BY id DESC LIMIT 300').all()));
A.post('/users/:id/ban', (req,res)=>{
  db.prepare("UPDATE users SET banned=? WHERE id=? AND role!='admin'").run(req.body.banned?1:0,+req.params.id);
  res.json({ok:true});
});
A.get('/settings', (req,res)=>res.json({aba_qr:getSetting('aba_qr'),aba_name:getSetting('aba_name'),min_topup:getSetting('min_topup')||'1'}));
A.post('/settings', (req,res)=>{
  const {aba_qr,aba_name,min_topup}=req.body;
  if (aba_qr && (!/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(aba_qr) || aba_qr.length>1.5e6)) return res.status(400).json({error:'QR មិនត្រឹមត្រូវ'});
  if (aba_qr!==undefined) setSetting('aba_qr', aba_qr||'');
  setSetting('aba_name', String(aba_name||'').slice(0,80));
  setSetting('min_topup', String(Math.max(0.5,+min_topup||1)));
  res.json({ok:true});
});

app.use(express.static(path.join(__dirname,'public'), {extensions:['html']}));
app.use((req,res)=> res.status(404).sendFile(path.join(__dirname,'public','index.html')));

app.listen(PORT, ()=>console.log('Running on http://localhost:'+PORT));
