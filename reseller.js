const HOUR = 36e5;
const DAY = 24 * HOUR;
const enc = new TextEncoder();
const json = (data, status = 200) => Response.json(data, { status, headers: { "Cache-Control": "no-store" } });
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function hmac(text, secret) {
  const k = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64(await crypto.subtle.sign("HMAC", k, enc.encode(text)));
}
async function sign(payload, secret) {
  const body = b64(enc.encode(JSON.stringify(payload)));
  return body + "." + (await hmac(body, secret));
}
async function verify(request, secret) {
  const [body, sig] = (request.headers.get("Authorization") || "").replace("Bearer ", "").split(".");
  if (!body || !sig || sig !== (await hmac(body, secret))) return null;
  const p = JSON.parse(atob(body.replace(/-/g, "+").replace(/_/g, "/")));
  return p.exp && p.exp < Date.now() ? null : p;
}
// كلمات سر الموزعين تخزن مشفرة (PBKDF2) ولا يمكن قراءتها من قاعدة البيانات
async function hashPassword(password, salt = b64(crypto.getRandomValues(new Uint8Array(16)))) {
  const k = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations: 25000 }, k, 256);
  return salt + ":" + b64(bits);
}
function newKey() {
  const A = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const s = [...crypto.getRandomValues(new Uint8Array(16))].map((n) => A[n % 32]).join("");
  return "NX-" + s.match(/.{4}/g).join("-");
}
const int = (v, min, max) => {
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw new Error("bad_input");
  return n;
};
// المفاتيح القديمة بدون hours تبقى محسوبة بالأيام
const hoursOf = (k) => k.hours || k.days * 24;

// ينشئ الجداول والأعمدة الجديدة تلقائيا، بدون مسح أي بيانات قديمة
let ready = null;
function ensureSchema(db) {
  return (ready ||= (async () => {
    for (const sql of [
      "CREATE TABLE IF NOT EXISTS keys (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT UNIQUE NOT NULL, days INTEGER NOT NULL, max_devices INTEGER NOT NULL DEFAULT 1, disabled INTEGER NOT NULL DEFAULT 0, activated_at INTEGER)",
      "CREATE TABLE IF NOT EXISTS devices (key_id INTEGER NOT NULL, device_id TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (key_id, device_id))",
      "CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT)",
      "CREATE TABLE IF NOT EXISTS fails (ip TEXT PRIMARY KEY, count INTEGER, until INTEGER)",
      "CREATE TABLE IF NOT EXISTS resellers (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, pass TEXT NOT NULL, balance INTEGER NOT NULL DEFAULT 0)",
      "CREATE TABLE IF NOT EXISTS plans (id INTEGER PRIMARY KEY AUTOINCREMENT, hours INTEGER NOT NULL, price INTEGER NOT NULL, max_devices INTEGER NOT NULL DEFAULT 1)",
    ]) await db.prepare(sql).run();
    for (const col of ["keys ADD COLUMN hours INTEGER", "keys ADD COLUMN reseller_id INTEGER", "keys ADD COLUMN price INTEGER", "plans ADD COLUMN label TEXT"]) {
      try { await db.prepare("ALTER TABLE " + col).run(); }
      catch (e) { if (!/duplicate column/i.test(e.message)) throw e; }
    }
  })().catch((e) => { ready = null; throw e; }));
}
// يحسب المحاولة قبل فحص كلمة السر حتى لا يتجاوز الحد بطلبات متزامنة
async function tooMany(db, id) {
  const now = Date.now();
  const row = await db.prepare(
    `INSERT INTO fails (ip, count, until) VALUES (?1, 1, ?2)
     ON CONFLICT(ip) DO UPDATE SET count = CASE WHEN until > ?3 THEN count + 1 ELSE 1 END,
       until = CASE WHEN until > ?3 AND count >= 5 THEN until ELSE ?2 END
     RETURNING count`
  ).bind(id, now + 9e5, now).first();
  return row.count > 5;
}
const clearFails = (db, id) => db.prepare("DELETE FROM fails WHERE ip=?").bind(id).run();

async function login(request, env) {
  const db = env.DB;
  const ip = "r:" + (request.headers.get("CF-Connecting-IP") || "local");
  const b = await request.json();
  if (await tooMany(db, ip)) return json({ error: "too_many" }, 429);
  const name = String(b.username || "").trim().toLowerCase();
  const password = String(b.password || "").slice(0, 100);
  const r = await db.prepare("SELECT id, pass FROM resellers WHERE username = ?").bind(name).first();
  if (!r || (await hashPassword(password, r.pass.split(":")[0])) !== r.pass) return json({ error: "wrong_password" }, 401);
  await clearFails(db, ip);
  const exp = Date.now() + (b.remember ? 90 * DAY : DAY / 2);
  // v يتغير مع كلمة السر، فتغييرها يخرج الموزع من كل الأجهزة
  return json({ token: await sign({ r: "reseller", id: r.id, v: r.pass.slice(-12), exp }, env.SECRET) });
}

async function reseller(request, env, path) {
  const db = env.DB;
  const s = await verify(request, env.SECRET);
  const me = s?.r === "reseller" ? await db.prepare("SELECT * FROM resellers WHERE id = ?").bind(s.id).first() : null;
  if (!me || me.pass.slice(-12) !== s.v) return json({ error: "unauthorized" }, 401);

  if (path === "/state" && request.method === "GET") {
    const plans = await db.prepare("SELECT id, hours, price, label, max_devices AS maxDevices FROM plans ORDER BY hours, max_devices").all();
    const keys = await db.prepare("SELECT * FROM keys WHERE reseller_id = ? ORDER BY id DESC LIMIT 1000").bind(me.id).all();
    return json({
      username: me.username,
      balance: me.balance,
      plans: plans.results,
      keys: keys.results.map((k) => ({ key: k.key, hours: hoursOf(k), disabled: !!k.disabled, activatedAt: k.activated_at })),
    });
  }

  if (path === "/buy" && request.method === "POST") {
    const b = await request.json();
    const count = int(b.count, 1, 50), planId = int(b.planId, 1, Number.MAX_SAFE_INTEGER);
    const plan = await db.prepare("SELECT * FROM plans WHERE id = ?").bind(planId).first();
    // إذا غير الأدمن السعر بعد فتح الصفحة لا يتم الخصم
    if (!plan || plan.price !== b.price) return json({ error: "price_changed" }, 409);
    const total = plan.price * count;
    const keys = Array.from({ length: count }, newKey);
    // batch معاملة واحدة: الإنشاء والخصم يتمان معا أو لا يتم شيء
    const [made] = await db.batch([
      db.prepare(
        `INSERT INTO keys (key, days, hours, max_devices, reseller_id, price)
         SELECT value, ?1, ?2, ?3, ?4, ?5 FROM json_each(?6)
         WHERE (SELECT balance FROM resellers WHERE id = ?4) >= ?7`
      ).bind(Math.ceil(plan.hours / 24), plan.hours, plan.max_devices, me.id, plan.price, JSON.stringify(keys), total),
      db.prepare("UPDATE resellers SET balance = balance - ?1 WHERE id = ?2 AND balance >= ?1").bind(total, me.id),
    ]);
    if (!made.meta.changes) return json({ error: "no_balance" }, 402);
    return json({ keys });
  }
  return json({ error: "not_found" }, 404);
}

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    try {
      if (request.method === "GET" && path === "/") return new Response(PAGE, { headers: { "Content-Type": "text/html; charset=utf-8" } });
      if (!env.SECRET) return json({ error: "server_not_configured" }, 500);
      await ensureSchema(env.DB);
      if (request.method === "POST" && path === "/login") return await login(request, env);
      return await reseller(request, env, path);
    } catch (e) {
      console.log(e.stack);
      const bad = e.message === "bad_input" || e instanceof SyntaxError;
      return json({ error: bad ? "bad_input" : "server_error" }, bad ? 400 : 500);
    }
  },
};

const PAGE = String.raw`<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>NX SFY Resellers</title>
<style>
:root{--bg:#0a0818;--card:#1a1435;--field:#0e0a20;--line:#32275c;--p1:#8b5cf6;--p2:#6a3fe0;--silver:#e4e2f0;--muted:#a19cb8;--ok:#22c55e;--bad:#ef4444;--warn:#f59e0b}
*{box-sizing:border-box;margin:0;padding:0}
[hidden]{display:none!important}
body{min-height:100vh;background:radial-gradient(900px 420px at 50% -80px,#35205f 0,transparent 70%),var(--bg);color:var(--silver);font-family:system-ui,"Segoe UI",Roboto,Tahoma,sans-serif;padding:16px}
.wrap{width:100%;max-width:1200px;margin:0 auto;display:grid;gap:16px}
header{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
.logo{width:96px;height:60px;border-radius:14px;background:var(--field);border:1px solid var(--line);box-shadow:0 0 24px #8b5cf655;display:grid;place-items:center;overflow:hidden;cursor:pointer;color:var(--muted);font-size:12px}
.logo img{width:100%;height:100%;object-fit:cover}
.brand{flex:1}
h1{font-size:30px;letter-spacing:5px;background:linear-gradient(#fff,#a9a5bd);-webkit-background-clip:text;background-clip:text;color:transparent;filter:drop-shadow(0 0 8px #cfc8ff66)}
h2{font-size:18px;margin-bottom:14px}
small,.muted{color:var(--muted)}
.card{background:linear-gradient(160deg,#1d1640,#151030);border:1px solid var(--line);border-radius:22px;padding:20px;box-shadow:0 10px 30px #0006,inset 0 1px 0 #ffffff14}
label{display:block;color:var(--muted);font-size:13px;margin:10px 0 6px}
input:not([type=checkbox]),select{width:100%;background:var(--field);border:1px solid var(--line);color:var(--silver);border-radius:14px;padding:13px;font-size:15px;outline:0}
input:focus,textarea:focus{border-color:var(--p1);box-shadow:0 0 0 3px #8b5cf633}
button{cursor:pointer;border:1px solid var(--line);background:#ffffff0a;color:var(--silver);border-radius:12px;padding:10px 14px;font:inherit;font-weight:600}
button:disabled{opacity:.5}
.primary{border:0;background:linear-gradient(135deg,var(--p1),var(--p2));color:#fff;box-shadow:0 8px 24px #7c4dff55}
.full{width:100%;margin-top:14px;padding:14px}
.ok{background:#22c55e22;border-color:#22c55e66;color:#86efac}
.bad{background:#ef444422;border-color:#ef444466;color:#fca5a5}
.warn{background:#f59e0b22;border-color:#f59e0b66;color:#fcd34d}
.check{display:flex;gap:10px;align-items:center;margin-top:14px;font-size:14px}
.check input{width:22px;height:22px;accent-color:var(--p1)}
#login{max-width:460px;margin:8vh auto 0}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.stat{padding:16px;border-radius:18px}
.stat b{display:block;font-size:28px}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,420px),1fr));gap:16px;align-items:start}
.three{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}
textarea{width:100%;height:150px;margin-top:14px;background:var(--field);color:var(--silver);border:1px solid var(--line);border-radius:14px;padding:12px;font:14px monospace;direction:ltr;outline:0}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.row.between{justify-content:space-between}
.badge{font-size:12px;padding:4px 10px;border-radius:99px;border:1px solid}
.keys{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,340px),1fr));gap:12px;margin-top:14px}
.key{background:var(--field);border:1px solid var(--line);border-radius:16px;padding:14px;display:grid;gap:10px}
.key code{font-size:15px;direction:ltr;word-break:break-all;color:#fff}
.key button{padding:7px 10px;font-size:13px}
.active{color:#86efac}.pending{color:#c4b5fd}.disabled{color:#fcd34d}.expired{color:#fca5a5}
#toast{position:fixed;bottom:20px;left:50%;transform:translateX(-50%);background:var(--p2);color:#fff;padding:12px 18px;border-radius:12px}
dialog{margin:auto;background:var(--card);color:var(--silver);border:1px solid var(--line);border-radius:18px;padding:22px;max-width:340px}
dialog::backdrop{background:#000a}

.wide{grid-column:1/-1}
.layout{display:grid;grid-template-columns:220px minmax(0,1fr);gap:16px;align-items:start}
#side{display:grid;gap:8px;position:sticky;top:16px}
#side button{text-align:start;padding:13px 16px}
#side button.on{background:linear-gradient(135deg,var(--p1),var(--p2));border-color:transparent;color:#fff}
#menu,#shade{display:none}
.page{display:grid;gap:16px;min-width:0}
.money{direction:ltr;unicode-bidi:isolate;font-weight:700;color:#86efac}
.inline{display:grid;grid-template-columns:1fr 1fr;gap:10px}
@media(max-width:820px){
 .layout{grid-template-columns:1fr}
 #menu{display:block}
 #side{position:fixed;z-index:5;top:0;bottom:0;inset-inline-start:0;width:240px;align-content:start;padding:20px 14px;background:var(--card);border-inline-end:1px solid var(--line);visibility:hidden}
 #side.open{visibility:visible}
 #shade.open{display:block;position:fixed;inset:0;background:#000a;z-index:4}
}
@media(max-width:420px){.three{grid-template-columns:1fr}header{gap:8px}header button{padding:8px 10px;font-size:13px}h1{font-size:19px;letter-spacing:2px;white-space:nowrap}.brand{min-width:0}.logo{width:48px;height:38px}}
</style>
</head>
<body>
<div class="wrap">
<header>
  <button id="menu" type="button" hidden aria-label="menu">☰</button>
  <div class="logo" id="logo"><span data-t="logo"></span></div>
  <div class="brand"><h1>NX SFY</h1><small data-t="subtitle"></small></div>
  <button id="lang" type="button"></button>
  <button id="logout" type="button" data-t="logout" hidden></button>
</header>
<form class="card" id="login">
  <h2 data-t="signin"></h2>
  <label data-t="username"></label>
  <input id="user" name="username" dir="ltr" autocomplete="username" autocapitalize="none" required>
  <label data-t="password"></label>
  <input type="password" id="pass" name="password" dir="ltr" autocomplete="current-password" required>
  <div class="check"><input type="checkbox" id="remember" checked><span data-t="remember"></span></div>
  <button class="primary full" data-t="enter"></button>
</form>

<main id="app" class="wrap" hidden>
  <section class="stats">
    <div class="card stat"><span class="muted" data-t="account"></span><b id="who" dir="auto"></b></div>
    <div class="card stat"><span class="muted" data-t="balance"></span><b class="money" id="bal"></b></div>
    <div class="card stat"><span class="muted" data-t="myKeys"></span><b id="num"></b></div>
  </section>
  <form class="card" id="buy">
    <h2 data-t="create"></h2>
    <label data-t="plan"></label>
    <select id="plan" required></select>
    <label data-t="count"></label>
    <input type="number" id="count" min="1" max="50" value="1" required>
    <p style="margin-top:12px"><span data-t="cost"></span>: <span class="money" id="cost"></span></p>
    <small id="why"></small>
    <button class="primary full" id="go" data-t="create"></button>
    <textarea id="newKeys" readonly></textarea>
    <button type="button" class="full" id="copyNew" data-t="copyAll"></button>
  </form>
  <section class="card">
    <h2 data-t="myKeys"></h2>
    <input id="search">
    <div class="keys" id="keys"></div>
    <button type="button" class="full" id="more" data-t="more"></button>
  </section>
</main>
</div>
<div id="toast" hidden></div>
<dialog id="dlg"><p id="dlgText"></p><form method="dialog" class="row" style="margin-top:18px"><button value="yes" class="bad" data-t="yes"></button><button value="no" data-t="no"></button></form></dialog>
<script>
const TOKEN="rtoken";
const T={"en": {"logo": "Logo", "logout": "Log out", "signin": "Sign in", "password": "Password", "username": "Username", "enter": "Enter", "copy": "Copy", "copied": "Copied", "done": "Done", "fail": "Request failed", "yes": "Confirm", "no": "Cancel", "total": "Total", "active": "Active", "pending": "Pending", "disabled": "Stopped", "expired": "Expired", "dayU": "days", "hourU": "hours", "minU": "min", "left": "left", "devices": "Devices", "count": "Count", "copyAll": "Copy all new keys", "search": "Search a key...", "more": "Show more", "empty": "Nothing here yet", "too_many": "Too many attempts, wait 15 minutes", "wrong_password": "Wrong login details", "price": "Price ($)", "balance": "Balance", "subtitle": "Resellers panel", "remember": "Save my login", "account": "Account", "myKeys": "My keys", "create": "Create keys", "plan": "Duration and price", "cost": "Total cost", "qBuy": "Create the keys and deduct", "no_balance": "Not enough balance", "price_changed": "Prices changed, please check again", "noPlans": "No prices set yet"}, "ar": {"logo": "الشعار", "logout": "خروج", "signin": "تسجيل الدخول", "password": "كلمة المرور", "username": "اسم المستخدم", "enter": "دخول", "copy": "نسخ", "copied": "تم النسخ", "done": "تم", "fail": "فشل الطلب", "yes": "تأكيد", "no": "إلغاء", "total": "الإجمالي", "active": "نشطة", "pending": "بانتظار التفعيل", "disabled": "موقوفة", "expired": "منتهية", "dayU": "يوم", "hourU": "ساعة", "minU": "دقيقة", "left": "متبقي", "devices": "الأجهزة", "count": "العدد", "copyAll": "نسخ كل المفاتيح الجديدة", "search": "ابحث عن مفتاح...", "more": "عرض المزيد", "empty": "لا يوجد شيء بعد", "too_many": "محاولات كثيرة، انتظر 15 دقيقة", "wrong_password": "بيانات الدخول غلط", "price": "السعر ($)", "balance": "الرصيد", "subtitle": "لوحة الموزعين", "remember": "حفظ تسجيل الدخول", "account": "الحساب", "myKeys": "مفاتيحي", "create": "إنشاء مفاتيح", "plan": "المدة والسعر", "cost": "التكلفة", "qBuy": "إنشاء المفاتيح وخصم", "no_balance": "الرصيد غير كافي", "price_changed": "تغيرت الأسعار، راجعها من جديد", "noPlans": "لم يتم تحديد أسعار بعد"}};
const LOGO_URL = "https://raw.githubusercontent.com/bazriadem57-png/redtmsystem/main/server/public/logo.png";
const $ = id => document.getElementById(id);
const store = {
  get(k){try{return localStorage.getItem(k)||sessionStorage.getItem(k)}catch(e){return null}},
  set(k,v,keep=true){try{(keep?localStorage:sessionStorage).setItem(k,v)}catch(e){}},
  del(k){try{localStorage.removeItem(k);sessionStorage.removeItem(k)}catch(e){}}
};
const t = k => T[lang][k] || k;
let lang = store.get("lang")||"ar", token = store.get(TOKEN);
async function api(method,path,body){
  const r = await fetch(path,{method,headers:{"Content-Type":"application/json",...(token&&{Authorization:"Bearer "+token})},body:body&&JSON.stringify(body)});
  const d = await r.json().catch(()=>({}));
  if(r.status===401 && !path.endsWith("login")) signOut();
  if(!r.ok) throw new Error(d.error||r.status);
  return d;
}
function toast(m){const e=$("toast");e.textContent=m;e.hidden=false;clearTimeout(e.t);e.t=setTimeout(()=>e.hidden=true,2500)}
const fail = e => toast(T[lang][e.message]||t("fail"));
function ask(msg){
  return new Promise(res=>{const d=$("dlg");$("dlgText").textContent=msg;d.returnValue="no";d.onclose=()=>res(d.returnValue==="yes");d.showModal()});
}
async function copy(text){
  if(!text) return;
  try{await navigator.clipboard.writeText(text)}
  catch(e){const a=document.createElement("textarea");a.value=text;document.body.append(a);a.select();document.execCommand("copy");a.remove()}
  toast(t("copied"));
}
function el(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e}
function btn(text,cls,fn){const b=el("button",cls,text);b.type="button";b.onclick=fn;return b}
const dollar = s => "\u2066$" + s + "\u2069";
const money = c => dollar((c/100).toLocaleString("en-US",{minimumFractionDigits:c%100?2:0,maximumFractionDigits:2}));
// سعر المدة يظهر كما كتبه الأدمن
const priceOf = p => p.label ? dollar(p.label) : money(p.price);
const duration = h => h%24===0 ? (h/24)+" "+t("dayU") : h+" "+t("hourU");
const statusOf = k => k.disabled?"disabled":!k.activatedAt?"pending":Date.now()>k.activatedAt+k.hours*36e5?"expired":"active";
function remaining(k){
  if(!k.activatedAt) return duration(k.hours);
  const ms=Math.max(0,k.activatedAt+k.hours*36e5-Date.now());
  const h=Math.floor(ms/36e5), m=Math.floor(ms%36e5/6e4);
  return (h>=48 ? Math.ceil(h/24)+" "+t("dayU") : h+" "+t("hourU")+" "+m+" "+t("minU"))+" "+t("left");
}
function translate(){
  document.documentElement.lang=lang;
  document.documentElement.dir=lang==="ar"?"rtl":"ltr";
  document.querySelectorAll("[data-t]").forEach(e=>e.textContent=t(e.dataset.t));
  $("lang").textContent=lang==="ar"?"English":"العربية";
}
function setLogo(src){
  if(!src)return;const i=el("img");i.alt="logo";
  i.onload=()=>$("logo").replaceChildren(i);i.src=src;
}
let limit=30, data={username:"",balance:0,plans:[],keys:[]};
async function load(){data=await api("GET","/state");render()}
const chosen=()=>data.plans.find(p=>String(p.id)===$("plan").value);

function render(){
  translate();
  $("search").placeholder=t("search");
  $("login").hidden=!!token; $("app").hidden=!token; $("logout").hidden=!token;
  if(!token) return;
  $("who").textContent=data.username; $("bal").textContent=money(data.balance); $("num").textContent=data.keys.length;
  const old=$("plan").value;
  $("plan").replaceChildren(...data.plans.map(p=>{
    const o=el("option","",duration(p.hours)+" — "+priceOf(p)+(p.maxDevices>1?" — "+t("devices")+": "+p.maxDevices:""));
    o.value=p.id; return o;
  }));
  if(data.plans.some(p=>String(p.id)===old)) $("plan").value=old;
  total();
  const q=$("search").value.trim().toUpperCase();
  const found=data.keys.filter(k=>k.key.includes(q));
  $("more").hidden=found.length<=limit;
  $("keys").replaceChildren(...found.slice(0,limit).map(k=>{
    const c=el("div","key"), s=statusOf(k);
    const top=el("div","row between"); top.append(el("code","",k.key),el("span","badge "+s,t(s)));
    const bottom=el("div","row between"); bottom.append(el("small","",remaining(k)),btn(t("copy"),"",()=>copy(k.key)));
    c.append(top,bottom); return c;
  }));
  if(!found.length) $("keys").append(el("p","muted",t("empty")));
}
function total(){
  const p=chosen(), cost=p?p.price*Number($("count").value||0):0;
  $("cost").textContent=money(cost);
  $("why").textContent=!data.plans.length?t("noPlans"):cost>data.balance?t("no_balance"):"";
  $("go").disabled=!p||cost>data.balance;
}
function signOut(){token=null;store.del(TOKEN);$("newKeys").value="";render()}

$("login").onsubmit=async e=>{
  e.preventDefault();
  try{
    const keep=$("remember").checked;
    const r=await api("POST","/login",{username:$("user").value,password:$("pass").value,remember:keep});
    token=r.token; store.del(TOKEN); store.set(TOKEN,token,keep);
    if(keep) store.set("ruser",$("user").value); else store.del("ruser");
    $("pass").value=""; await load();
  }catch(err){fail(err)}
};
$("buy").onsubmit=async e=>{
  e.preventDefault();
  const p=chosen(), count=Number($("count").value);
  if(!p) return;
  if(!await ask(t("qBuy")+" "+money(p.price*count)+"؟")) return;
  $("go").disabled=true;
  try{
    const r=await api("POST","/buy",{planId:p.id,count,price:p.price});
    $("newKeys").value=r.keys.join("\n"); toast(t("done"));
  }catch(err){fail(err)}
  await load().catch(fail);
};
$("plan").onchange=total; $("count").oninput=total;
$("copyNew").onclick=()=>copy($("newKeys").value);
$("search").oninput=()=>{limit=30;render()};
$("more").onclick=()=>{limit+=30;render()};
$("lang").onclick=()=>{lang=lang==="en"?"ar":"en";store.set("lang",lang);render()};
$("logout").onclick=signOut;
window.onfocus=()=>{if(token)load().catch(()=>{})};

$("user").value=store.get("ruser")||"";
setLogo(LOGO_URL);
render();
if(token) load().catch(fail);
</script>
</body>
</html>
`;
