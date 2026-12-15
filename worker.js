
const DAY = 864e5;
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

async function maintenance(db) {
  const row = await db.prepare("SELECT value FROM settings WHERE name='maintenance'").first();
  return row ? JSON.parse(row.value) : { global: false, versions: [] };
}
const inMaintenance = (m, version) => m.global || m.versions.includes(version);
const expired = (k) => k.activated_at && Date.now() > k.activated_at + k.days * DAY;

/* ---------- admin ---------- */
async function adminLogin(request, env) {
  const db = env.DB;
  const ip = request.headers.get("CF-Connecting-IP") || "local";
  const f = await db.prepare("SELECT count, until FROM fails WHERE ip=?").bind(ip).first();
  if (f && f.count >= 5 && f.until > Date.now()) return json({ error: "too_many" }, 429);

  const { password, remember } = await request.json();
  if ((await hmac(String(password), env.SECRET)) !== (await hmac(env.ADMIN_PASSWORD, env.SECRET))) {
    const count = f && f.until > Date.now() ? f.count + 1 : 1;
    await db.prepare("INSERT OR REPLACE INTO fails (ip, count, until) VALUES (?,?,?)").bind(ip, count, Date.now() + 9e5).run();
    return json({ error: "wrong_password" }, 401);
  }
  await db.prepare("DELETE FROM fails WHERE ip=?").bind(ip).run();
  const exp = Date.now() + (remember ? 90 * DAY : DAY / 2);
  // تغيير كلمة السر يلغي كل الجلسات القديمة
  return json({ token: await sign({ r: "admin", exp }, env.SECRET + env.ADMIN_PASSWORD) });
}

async function admin(request, env, path, push) {
  const db = env.DB;
  const session = await verify(request, env.SECRET + env.ADMIN_PASSWORD);
  if (session?.r !== "admin") return json({ error: "unauthorized" }, 401);
  const method = request.method;

  if (path === "/admin/state" && method === "GET") {
    const { results } = await db.prepare(
      `SELECT k.*, COUNT(d.device_id) AS devices FROM keys k
       LEFT JOIN devices d ON d.key_id = k.id GROUP BY k.id ORDER BY k.id DESC`
    ).all();
    return json({
      keys: results.map((k) => ({ id: k.id, key: k.key, days: k.days, maxDevices: k.max_devices, devices: k.devices, disabled: !!k.disabled, activatedAt: k.activated_at })),
      maintenance: await maintenance(db),
    });
  }

  if (path === "/admin/keys" && method === "POST") {
    const b = await request.json();
    const count = int(b.count, 1, 200), days = int(b.days, 1, 3650), max = int(b.maxDevices, 1, 100);
    const keys = Array.from({ length: count }, newKey);
    // استعلام واحد مهما كان العدد
    await db.prepare("INSERT INTO keys (key, days, max_devices) SELECT value, ?, ? FROM json_each(?)")
      .bind(days, max, JSON.stringify(keys)).run();
    return json({ keys: keys.map((key) => ({ key })) });
  }

  if (path === "/admin/keys" && method === "DELETE") {
    await db.batch([db.prepare("DELETE FROM devices"), db.prepare("DELETE FROM keys")]);
    push("all");
    return json({ ok: true });
  }

  const m = path.match(/^\/admin\/keys\/(\d+)$/);
  if (m && method === "POST") {
    const id = Number(m[1]);
    const { action, value } = await request.json();
    if (action === "toggle") {
      await db.prepare("UPDATE keys SET disabled = 1 - disabled WHERE id=?").bind(id).run();
    } else if (action === "reset") {
      await db.prepare("DELETE FROM devices WHERE key_id=?").bind(id).run();
    } else if (action === "delete") {
      await db.batch([db.prepare("DELETE FROM devices WHERE key_id=?").bind(id), db.prepare("DELETE FROM keys WHERE id=?").bind(id)]);
    } else if (action === "devices") {
      const step = int(value, -1, 1);
      await db.batch([
        db.prepare("UPDATE keys SET max_devices = MAX(1, MIN(100, max_devices + ?)) WHERE id=?").bind(step, id),
        // عند إنقاص العدد نفصل أحدث الأجهزة
        db.prepare(
          `DELETE FROM devices WHERE key_id=?1 AND rowid NOT IN (
             SELECT rowid FROM devices WHERE key_id=?1 ORDER BY created_at, rowid
             LIMIT COALESCE((SELECT max_devices FROM keys WHERE id=?1), 0))`
        ).bind(id),
      ]);
    } else return json({ error: "bad_action" }, 400);
    push("key_" + id);
    return json({ ok: true });
  }

  if (path === "/admin/maintenance" && method === "POST") {
    const b = await request.json();
    const value = { global: !!b.global, versions: (b.versions || []).map(String).slice(0, 50) };
    await db.prepare("INSERT OR REPLACE INTO settings (name, value) VALUES ('maintenance', ?)").bind(JSON.stringify(value)).run();
    push("all");
    return json({ ok: true });
  }
  return json({ error: "not_found" }, 404);
}

/* ---------- app (نفس شكل الرد القديم حتى لا تتغير منطق التطبيق) ---------- */
async function appApi(request, env) {
  const db = env.DB;
  const f = await request.formData();
  const key = String(f.get("license_key") || "").trim().toUpperCase();
  const deviceId = String(f.get("device_id") || "").slice(0, 100);
  const login = f.get("mode") === "login";
  const m = await maintenance(db);
  const base = {
    global_maintenance: m.global,
    blocked_versions: m.versions.map(Number).filter(Number.isFinite),
    changed: true,
    revision: 1,
    next_check: 1800,
  };
  const out = (o) => json({ ...base, ...o });

  if (!key || !deviceId) return out({ status: "error", message: "Invalid key" });

  const k = await db.prepare(
    `SELECT k.*,
       (SELECT COUNT(*) FROM devices WHERE key_id = k.id) AS used,
       EXISTS(SELECT 1 FROM devices WHERE key_id = k.id AND device_id = ?) AS known
     FROM keys k WHERE k.key = ?`
  ).bind(deviceId, key).first();

  if (!k) return out({ status: "error", message: "Invalid key" });
  if (k.disabled) return out({ status: "stopped", message: "Key stopped" });
  if (expired(k)) return out({ status: "error", message: "Expired" });

  let used = k.used;
  if (!k.known) {
    if (!login) return out({ status: "kicked", message: "Device reset" });
    // الشرط داخل الإدخال يمنع تجاوز العدد إذا دخل جهازان في نفس اللحظة
    const r = await db.prepare(
      `INSERT OR IGNORE INTO devices (key_id, device_id, created_at)
       SELECT ?1, ?2, ?3 WHERE (SELECT COUNT(*) FROM devices WHERE key_id = ?1) < (SELECT max_devices FROM keys WHERE id = ?1)`
    ).bind(k.id, deviceId, Date.now()).run();
    if (!r.meta.changes) return out({ status: "error", message: "Device limit reached" });
    used += 1;
  }

  const now = Date.now();
  let start = k.activated_at;
  if (!start) {
    start = now;
    await db.prepare("UPDATE keys SET activated_at=? WHERE id=? AND activated_at IS NULL").bind(start, k.id).run();
    const row = await db.prepare("SELECT activated_at FROM keys WHERE id=?").bind(k.id).first();
    start = row.activated_at;
  }
  const expiry = start + k.days * DAY;
  return out({
    status: "success",
    message: "OK",
    topic: "key_" + k.id,
    server_timestamp: Math.floor(now / 1000),
    expiry_timestamp: Math.floor(expiry / 1000),
    remaining_seconds: Math.max(0, Math.floor((expiry - now) / 1000)),
    duration_days: k.days,
    max_devices: k.max_devices,
    is_unlimited: false,
    devices_used: used,
    devices_remaining: Math.max(0, k.max_devices - used),
  });
}

export default {
  async fetch(request, env, ctx) {
    const path = new URL(request.url).pathname;
    const push = (topic) => ctx.waitUntil(pushTopic(env, topic).catch((e) => console.log("FCM", e.message)));
    try {
      if (request.method === "GET" && path === "/") return new Response(PAGE, { headers: { "Content-Type": "text/html; charset=utf-8" } });
      if (!env.SECRET || !env.ADMIN_PASSWORD) return json({ error: "server_not_configured" }, 500);
      if (request.method === "POST" && path === "/admin/login") return await adminLogin(request, env);
      if (path.startsWith("/admin/")) return await admin(request, env, path, push);
      if (request.method === "POST" && path === "/api") return await appApi(request, env);
      return json({ error: "not_found" }, 404);
    } catch (e) {
      console.log(e.stack);
      const bad = e.message === "bad_input" || e instanceof SyntaxError;
      return json({ error: bad ? "bad_input" : "server_error" }, bad ? 400 : 500);
    }
  },
};

// إرسال إشعار صامت عبر FCM HTTP v1. المفتاح السري يبقى في السيرفر فقط.
let cache = { token: null, exp: 0 };

async function accessToken(sa) {
  if (cache.token && Date.now() < cache.exp) return cache.token;
  const now = Math.floor(Date.now() / 1000);
  const part = (o) => b64(enc.encode(JSON.stringify(o)));
  const unsigned = part({ alg: "RS256", typ: "JWT" }) + "." + part({
    iss: sa.client_email,
    scope: "https://www.googleapis.com/auth/firebase.messaging",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600,
  });
  const der = Uint8Array.from(atob(sa.private_key.replace(/-----[^-]+-----|\s/g, "")), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const jwt = unsigned + "." + b64(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(unsigned)));
  const r = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: jwt }),
  });
  if (!r.ok) throw new Error("oauth " + r.status);
  const d = await r.json();
  cache = { token: d.access_token, exp: Date.now() + (d.expires_in - 120) * 1000 };
  return cache.token;
}

async function pushTopic(env, topic) {
  if (!env.FCM_SERVICE_ACCOUNT) return;
  const sa = JSON.parse(env.FCM_SERVICE_ACCOUNT);
  const r = await fetch(`https://fcm.googleapis.com/v1/projects/${sa.project_id}/messages:send`, {
    method: "POST",
    headers: { Authorization: "Bearer " + (await accessToken(sa)), "Content-Type": "application/json" },
    body: JSON.stringify({ message: { topic, data: { type: "refresh" }, android: { priority: "high" } } }),
  });
  if (!r.ok) throw new Error("send " + r.status + " " + (await r.text()));
}

const PAGE = "<!doctype html>\n<html lang=\"en\" dir=\"ltr\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<meta name=\"robots\" content=\"noindex\">\n<title>NX SFY Panel</title>\n<style>\n:root{--bg:#0a0818;--card:#1a1435;--field:#0e0a20;--line:#32275c;--p1:#8b5cf6;--p2:#6a3fe0;--silver:#e4e2f0;--muted:#a19cb8;--ok:#22c55e;--bad:#ef4444;--warn:#f59e0b}\n*{box-sizing:border-box;margin:0;padding:0}\n[hidden]{display:none!important}\nbody{min-height:100vh;background:radial-gradient(900px 420px at 50% -80px,#35205f 0,transparent 70%),var(--bg);color:var(--silver);font-family:system-ui,\"Segoe UI\",Roboto,Tahoma,sans-serif;padding:16px}\n.wrap{width:100%;max-width:1200px;margin:0 auto;display:grid;gap:16px}\nheader{display:flex;align-items:center;gap:14px;flex-wrap:wrap}\n.logo{width:96px;height:60px;border-radius:14px;background:var(--field);border:1px solid var(--line);box-shadow:0 0 24px #8b5cf655;display:grid;place-items:center;overflow:hidden;cursor:pointer;color:var(--muted);font-size:12px}\n.logo img{width:100%;height:100%;object-fit:cover}\n.brand{flex:1}\nh1{font-size:30px;letter-spacing:5px;background:linear-gradient(#fff,#a9a5bd);-webkit-background-clip:text;background-clip:text;color:transparent;filter:drop-shadow(0 0 8px #cfc8ff66)}\nh2{font-size:18px;margin-bottom:14px}\nsmall,.muted{color:var(--muted)}\n.card{background:linear-gradient(160deg,#1d1640,#151030);border:1px solid var(--line);border-radius:22px;padding:20px;box-shadow:0 10px 30px #0006,inset 0 1px 0 #ffffff14}\nlabel{display:block;color:var(--muted);font-size:13px;margin:10px 0 6px}\ninput:not([type=checkbox]),select{width:100%;background:var(--field);border:1px solid var(--line);color:var(--silver);border-radius:14px;padding:13px;font-size:15px;outline:0}\ninput:focus,textarea:focus{border-color:var(--p1);box-shadow:0 0 0 3px #8b5cf633}\nbutton{cursor:pointer;border:1px solid var(--line);background:#ffffff0a;color:var(--silver);border-radius:12px;padding:10px 14px;font:inherit;font-weight:600}\nbutton:disabled{opacity:.5}\n.primary{border:0;background:linear-gradient(135deg,var(--p1),var(--p2));color:#fff;box-shadow:0 8px 24px #7c4dff55}\n.full{width:100%;margin-top:14px;padding:14px}\n.ok{background:#22c55e22;border-color:#22c55e66;color:#86efac}\n.bad{background:#ef444422;border-color:#ef444466;color:#fca5a5}\n.warn{background:#f59e0b22;border-color:#f59e0b66;color:#fcd34d}\n.check{display:flex;gap:10px;align-items:center;margin-top:14px;font-size:14px}\n.check input{width:22px;height:22px;accent-color:var(--p1)}\n#login{max-width:460px;margin:8vh auto 0}\n.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}\n.stat{padding:16px;border-radius:18px}\n.stat b{display:block;font-size:28px}\n.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,420px),1fr));gap:16px;align-items:start}\n.three{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}\ntextarea{width:100%;height:150px;margin-top:14px;background:var(--field);color:var(--silver);border:1px solid var(--line);border-radius:14px;padding:12px;font:14px monospace;direction:ltr;outline:0}\n.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}\n.row.between{justify-content:space-between}\n.badge{font-size:12px;padding:4px 10px;border-radius:99px;border:1px solid}\n.keys{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,340px),1fr));gap:12px;margin-top:14px}\n.key{background:var(--field);border:1px solid var(--line);border-radius:16px;padding:14px;display:grid;gap:10px}\n.key code{font-size:15px;direction:ltr;word-break:break-all;color:#fff}\n.key button{padding:7px 10px;font-size:13px}\n.active{color:#86efac}.pending{color:#c4b5fd}.disabled{color:#fcd34d}.expired{color:#fca5a5}\n#toast{position:fixed;bottom:20px;left:50%;transform:translateX(-50%);background:var(--p2);color:#fff;padding:12px 18px;border-radius:12px}\ndialog{margin:auto;background:var(--card);color:var(--silver);border:1px solid var(--line);border-radius:18px;padding:22px;max-width:340px}\ndialog::backdrop{background:#000a}\n</style>\n</head>\n<body>\n<div class=\"wrap\">\n  <header>\n    <div class=\"logo\" id=\"logo\" title=\"Logo\"><span data-t=\"logo\">Logo</span></div>\n    <input type=\"file\" id=\"logoFile\" accept=\"image/*\" hidden>\n    <div class=\"brand\"><h1>NX SFY</h1><small data-t=\"subtitle\"></small></div>\n    <button id=\"lang\">العربية</button>\n    <button id=\"logout\" data-t=\"logout\" hidden></button>\n  </header>\n\n  <form class=\"card\" id=\"login\">\n    <h2 data-t=\"signin\"></h2>\n    <label data-t=\"password\"></label>\n    <input type=\"password\" id=\"pass\" autocomplete=\"current-password\" required>\n    <div class=\"check\"><input type=\"checkbox\" id=\"remember\" checked><span data-t=\"remember\"></span></div>\n    <button class=\"primary full\" data-t=\"enter\"></button>\n    <p class=\"muted\" id=\"demoNote\" data-t=\"demo\" style=\"margin-top:12px;font-size:13px\"></p>\n  </form>\n\n  <main id=\"app\" class=\"wrap\" hidden>\n    <section class=\"stats\" id=\"stats\"></section>\n    <div class=\"two\">\n      <form class=\"card\" id=\"gen\">\n        <h2 data-t=\"generate\"></h2>\n        <div class=\"three\">\n          <div><label data-t=\"count\"></label><input type=\"number\" id=\"count\" min=\"1\" max=\"200\" value=\"1\" required></div>\n          <div><label data-t=\"days\"></label><input type=\"number\" id=\"days\" min=\"1\" max=\"3650\" value=\"30\" required></div>\n          <div><label data-t=\"devices\"></label><input type=\"number\" id=\"devices\" min=\"1\" max=\"100\" value=\"1\" required></div>\n        </div>\n        <button class=\"primary full\" data-t=\"create\"></button>\n        <textarea id=\"newKeys\" readonly></textarea>\n        <button type=\"button\" class=\"full\" id=\"copyNew\" data-t=\"copyAll\"></button>\n      </form>\n      <div class=\"wrap\">\n        <section class=\"card\">\n          <div class=\"row between\"><h2 data-t=\"globalM\"></h2><span class=\"badge\" id=\"gBadge\"></span></div>\n          <div class=\"row\"><button class=\"ok\" id=\"gOn\" data-t=\"on\"></button><button class=\"bad\" id=\"gOff\" data-t=\"off\"></button></div>\n        </section>\n        <form class=\"card\" id=\"verForm\">\n          <h2 data-t=\"versionM\"></h2>\n          <label data-t=\"versionLabel\"></label>\n          <input id=\"ver\" placeholder=\"1\" inputmode=\"numeric\" pattern=\"[0-9]*\" required maxlength=\"9\">\n          <button class=\"primary full\" data-t=\"addVer\"></button>\n          <div class=\"row\" id=\"vers\" style=\"margin-top:12px\"></div>\n        </form>\n      </div>\n    </div>\n    <section class=\"card\">\n      <div class=\"row between\"><h2 data-t=\"allKeys\"></h2><button id=\"toggleList\"></button></div>\n      <input id=\"search\">\n      <div id=\"listBox\">\n        <div class=\"keys\" id=\"keys\"></div>\n        <button class=\"full\" id=\"more\" data-t=\"more\"></button>\n      </div>\n    </section>\n    <section class=\"card\" style=\"border-color:#ef444455\">\n      <h2 data-t=\"danger\"></h2>\n      <button class=\"bad\" id=\"wipe\" data-t=\"wipe\"></button>\n    </section>\n  </main>\n</div>\n<div id=\"toast\" hidden></div>\n<dialog id=\"dlg\"><p id=\"dlgText\"></p><form method=\"dialog\" class=\"row\" style=\"margin-top:18px\"><button value=\"yes\" class=\"bad\" data-t=\"yes\"></button><button value=\"no\" data-t=\"no\"></button></form></dialog>\n\n<script>\n// من ملف محلي = وضع تجريبي، ومن السيرفر = وضع حقيقي\nconst API_BASE = location.protocol === \"file:\" ? \"\" : location.origin;\nconst LOGO_URL = \"https://raw.githubusercontent.com/bazriadem57-png/redtmsystem/main/server/public/logo.png\"; // رابط صورة الشعار (اختياري)\n\nconst T = {\nen:{logo:\"Logo\",subtitle:\"License control panel\",logout:\"Log out\",signin:\"Sign in\",password:\"Password\",remember:\"Remember me (stay signed in)\",enter:\"Enter\",demo:\"Demo mode: any password works and data stays in this browser.\",generate:\"Generate keys\",count:\"Count\",days:\"Days\",devices:\"Devices\",create:\"Create keys\",copyAll:\"Copy all new keys\",globalM:\"Global maintenance\",on:\"Enable\",off:\"Disable\",isOn:\"ON\",isOff:\"OFF\",versionM:\"Version block\",versionLabel:\"App version code\",addVer:\"Put version in maintenance\",allKeys:\"All keys\",show:\"Show list\",hide:\"Hide list\",search:\"Search a key...\",more:\"Show more\",danger:\"Danger zone\",wipe:\"Delete all keys\",yes:\"Confirm\",no:\"Cancel\",total:\"Total\",active:\"Active\",pending:\"Pending\",disabled:\"Stopped\",expired:\"Expired\",copy:\"Copy\",stop:\"Stop\",start:\"Activate\",reset:\"Reset\",del:\"Delete\",qDel:\"Delete this key permanently?\",qWipe:\"Delete ALL keys permanently?\",qReset:\"Unlink all devices from this key?\",qGlobal:\"Put ALL versions in maintenance?\",copied:\"Copied\",done:\"Done\",fail:\"Request failed\",empty:\"No keys\",left:\"days left\"},\nar:{logo:\"الشعار\",subtitle:\"لوحة التحكم بالتراخيص\",logout:\"خروج\",signin:\"تسجيل الدخول\",password:\"كلمة المرور\",remember:\"تذكرني (أبقى متصلا)\",enter:\"دخول\",demo:\"وضع تجريبي: أي كلمة مرور تدخل، والبيانات تبقى في هذا المتصفح.\",generate:\"توليد المفاتيح\",count:\"العدد\",days:\"الأيام\",devices:\"الأجهزة\",create:\"إنشاء مفاتيح\",copyAll:\"نسخ كل المفاتيح الجديدة\",globalM:\"الصيانة العامة\",on:\"تفعيل\",off:\"إيقاف\",isOn:\"مفعلة\",isOff:\"متوقفة\",versionM:\"حظر النسخ\",versionLabel:\"رقم النسخة (version code)\",addVer:\"وضع النسخة في الصيانة\",allKeys:\"كل المفاتيح\",show:\"إظهار القائمة\",hide:\"إخفاء القائمة\",search:\"ابحث عن مفتاح...\",more:\"عرض المزيد\",danger:\"منطقة الخطر\",wipe:\"حذف جميع المفاتيح\",yes:\"تأكيد\",no:\"إلغاء\",total:\"الإجمالي\",active:\"نشطة\",pending:\"بانتظار التفعيل\",disabled:\"موقوفة\",expired:\"منتهية\",copy:\"نسخ\",stop:\"إيقاف\",start:\"تفعيل\",reset:\"تصفير\",del:\"حذف\",qDel:\"حذف هذا المفتاح نهائيا؟\",qWipe:\"حذف كل المفاتيح نهائيا؟\",qReset:\"فك ربط كل الأجهزة من هذا المفتاح؟\",qGlobal:\"وضع كل النسخ في الصيانة؟\",copied:\"تم النسخ\",done:\"تم\",fail:\"فشل الطلب\",empty:\"لا توجد مفاتيح\",left:\"يوم متبقي\"}\n};\n\nconst $ = id => document.getElementById(id);\nconst store = {\n  get(k){try{return localStorage.getItem(k)||sessionStorage.getItem(k)}catch(e){return null}},\n  set(k,v,keep=true){try{(keep?localStorage:sessionStorage).setItem(k,v)}catch(e){}},\n  del(k){try{localStorage.removeItem(k);sessionStorage.removeItem(k)}catch(e){}}\n};\nlet lang = store.get(\"lang\")||\"en\", token = store.get(\"token\"), listOpen = true, limit = 30;\nlet data = {keys:[],maintenance:{global:false,versions:[]}};\nconst t = k => T[lang][k];\n\n/* ---------- API ---------- */\nasync function api(method,path,body){\n  if(!API_BASE) return demo(method,path,body);\n  const r = await fetch(API_BASE+path,{method,headers:{\"Content-Type\":\"application/json\",...(token&&{Authorization:\"Bearer \"+token})},body:body&&JSON.stringify(body)});\n  if(r.status===401 && path!==\"/admin/login\") signOut();\n  if(!r.ok) throw new Error(r.status);\n  return r.json();\n}\nfunction newKey(){\n  const A=\"ABCDEFGHJKLMNPQRSTUVWXYZ23456789\";\n  const s=[...crypto.getRandomValues(new Uint8Array(16))].map(n=>A[n%32]).join(\"\");\n  return \"NX-\"+s.match(/.{4}/g).join(\"-\");\n}\nfunction demo(method,path,body){\n  if(path===\"/admin/login\") return {token:\"demo\"};\n  let db; try{db=JSON.parse(store.get(\"demo\"))}catch(e){}\n  db = db || structuredClone(data);\n  let out = {};\n  if(path===\"/admin/state\") return db;\n  if(path===\"/admin/keys\" && method===\"POST\"){\n    const made = Array.from({length:body.count},()=>({id:newKey(),key:\"\",days:body.days,maxDevices:body.maxDevices,devices:0,disabled:false,activatedAt:null}));\n    made.forEach(k=>k.key=k.id); db.keys.unshift(...made); out={keys:made};\n  } else if(path===\"/admin/keys\") db.keys=[];\n  else if(path===\"/admin/maintenance\") db.maintenance=body;\n  else {\n    const id=path.split(\"/\").pop(), k=db.keys.find(x=>x.id===id);\n    if(body.action===\"toggle\") k.disabled=!k.disabled;\n    if(body.action===\"reset\") k.devices=0;\n    if(body.action===\"devices\") k.maxDevices=Math.max(1,k.maxDevices+body.value);\n    if(body.action===\"delete\") db.keys=db.keys.filter(x=>x!==k);\n  }\n  store.set(\"demo\",JSON.stringify(db));\n  return out;\n}\n\n/* ---------- UI ---------- */\nfunction toast(m){const e=$(\"toast\");e.textContent=m;e.hidden=false;clearTimeout(e.t);e.t=setTimeout(()=>e.hidden=true,2000)}\nfunction ask(msg){\n  return new Promise(res=>{const d=$(\"dlg\");$(\"dlgText\").textContent=msg;d.returnValue=\"no\";d.onclose=()=>res(d.returnValue===\"yes\");d.showModal()});\n}\nasync function copy(text){\n  if(!text) return;\n  try{await navigator.clipboard.writeText(text);toast(t(\"copied\"))}\n  catch(e){const a=document.createElement(\"textarea\");a.value=text;document.body.append(a);a.select();document.execCommand(\"copy\");a.remove();toast(t(\"copied\"))}\n}\nfunction el(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e}\nfunction btn(text,cls,fn){const b=el(\"button\",cls,text);b.type=\"button\";b.onclick=fn;return b}\nconst statusOf = k => k.disabled?\"disabled\":!k.activatedAt?\"pending\":Date.now()>k.activatedAt+k.days*864e5?\"expired\":\"active\";\n\nasync function load(){data=await api(\"GET\",\"/admin/state\");render()}\nasync function act(method,path,body){\n  try{const r=await api(method,path,body);await load();toast(t(\"done\"));return r}\n  catch(e){toast(t(\"fail\"))}\n}\n\nfunction render(){\n  document.documentElement.lang=lang;\n  document.documentElement.dir=lang===\"ar\"?\"rtl\":\"ltr\";\n  document.querySelectorAll(\"[data-t]\").forEach(e=>{if(e.dataset.t!==\"logo\"||e.isConnected)e.textContent=t(e.dataset.t)});\n  $(\"lang\").textContent=lang===\"ar\"?\"English\":\"العربية\";\n  $(\"search\").placeholder=t(\"search\");\n  $(\"toggleList\").textContent=t(listOpen?\"hide\":\"show\");\n  $(\"demoNote\").hidden=!!API_BASE;\n  $(\"login\").hidden=!!token; $(\"app\").hidden=!token; $(\"logout\").hidden=!token;\n  if(!token) return;\n\n  $(\"stats\").replaceChildren(...[\"total\",\"active\",\"pending\",\"disabled\",\"expired\"].map(s=>{\n    const c=el(\"div\",\"card stat\");\n    c.append(el(\"span\",\"muted\",t(s)),el(\"b\",s,s===\"total\"?data.keys.length:data.keys.filter(k=>statusOf(k)===s).length));\n    return c;\n  }));\n\n  const g=data.maintenance.global, b=$(\"gBadge\");\n  b.textContent=t(g?\"isOn\":\"isOff\"); b.className=\"badge \"+(g?\"expired\":\"active\");\n  $(\"vers\").replaceChildren(...data.maintenance.versions.map(v=>btn(v+\"  ✕\",\"warn\",()=>setM(g,data.maintenance.versions.filter(x=>x!==v)))));\n\n  $(\"listBox\").hidden=!listOpen;\n  const q=$(\"search\").value.trim().toUpperCase();\n  const found=data.keys.filter(k=>k.key.toUpperCase().includes(q));\n  $(\"more\").hidden=found.length<=limit;\n  $(\"keys\").replaceChildren(...found.slice(0,limit).map(keyCard));\n  if(!found.length) $(\"keys\").append(el(\"p\",\"muted\",t(\"empty\")));\n}\n\nfunction keyCard(k){\n  const c=el(\"div\",\"key\"), s=statusOf(k), path=\"/admin/keys/\"+encodeURIComponent(k.id);\n  const top=el(\"div\",\"row between\"); top.append(el(\"code\",\"\",k.key),el(\"span\",\"badge \"+s,t(s)));\n  const left=k.activatedAt?Math.max(0,Math.ceil((k.activatedAt+k.days*864e5-Date.now())/864e5)):k.days;\n  const info=el(\"small\",\"\",`${t(\"devices\")}: ${k.devices}/${k.maxDevices}  •  ${left} ${t(\"left\")}`);\n  const acts=el(\"div\",\"row\");\n  acts.append(\n    btn(t(\"copy\"),\"\",()=>copy(k.key)),\n    btn(t(k.disabled?\"start\":\"stop\"),k.disabled?\"ok\":\"warn\",()=>act(\"POST\",path,{action:\"toggle\"})),\n    btn(t(\"reset\"),\"\",async()=>await ask(t(\"qReset\"))&&act(\"POST\",path,{action:\"reset\"})),\n    btn(\"+ 📱\",\"\",()=>act(\"POST\",path,{action:\"devices\",value:1})),\n    btn(\"− 📱\",\"\",()=>act(\"POST\",path,{action:\"devices\",value:-1})),\n    btn(t(\"del\"),\"bad\",async()=>await ask(t(\"qDel\"))&&act(\"POST\",path,{action:\"delete\"}))\n  );\n  c.append(top,info,acts);\n  return c;\n}\n\nconst setM=(global,versions)=>act(\"POST\",\"/admin/maintenance\",{global,versions});\nfunction signOut(){token=null;store.del(\"token\");render()}\nfunction setLogo(src){if(!src)return;const i=el(\"img\");i.src=src;i.alt=\"logo\";$(\"logo\").replaceChildren(i)}\n\n$(\"login\").onsubmit=async e=>{\n  e.preventDefault();\n  try{\n    const keep=$(\"remember\").checked;\n    const r=await api(\"POST\",\"/admin/login\",{password:$(\"pass\").value,remember:keep});\n    token=r.token; store.set(\"token\",token,keep); $(\"pass\").value=\"\"; await load();\n  }catch(err){toast(t(\"fail\"))}\n};\n$(\"gen\").onsubmit=async e=>{\n  e.preventDefault();\n  const b=e.submitter; b.disabled=true;\n  const r=await act(\"POST\",\"/admin/keys\",{count:+$(\"count\").value,days:+$(\"days\").value,maxDevices:+$(\"devices\").value});\n  if(r) $(\"newKeys\").value=r.keys.map(k=>k.key).join(\"\\n\");\n  b.disabled=false;\n};\n$(\"verForm\").onsubmit=e=>{\n  e.preventDefault();\n  const v=$(\"ver\").value.trim(); $(\"ver\").value=\"\";\n  if(v) setM(data.maintenance.global,[...new Set([...data.maintenance.versions,v])]);\n};\n$(\"copyNew\").onclick=()=>copy($(\"newKeys\").value);\n$(\"gOn\").onclick=async()=>await ask(t(\"qGlobal\"))&&setM(true,data.maintenance.versions);\n$(\"gOff\").onclick=()=>setM(false,data.maintenance.versions);\n$(\"toggleList\").onclick=()=>{listOpen=!listOpen;render()};\n$(\"search\").oninput=()=>{limit=30;listOpen=true;render()};\n$(\"more\").onclick=()=>{limit+=30;render()};\n$(\"wipe\").onclick=async()=>await ask(t(\"qWipe\"))&&act(\"DELETE\",\"/admin/keys\");\n$(\"lang\").onclick=()=>{lang=lang===\"en\"?\"ar\":\"en\";store.set(\"lang\",lang);render()};\n$(\"logout\").onclick=signOut;\n$(\"logo\").onclick=()=>$(\"logoFile\").click();\n$(\"logoFile\").onchange=e=>{\n  const f=e.target.files[0]; if(!f) return;\n  const r=new FileReader(); r.onload=()=>{setLogo(r.result);store.set(\"logo\",r.result)}; r.readAsDataURL(f);\n};\n\nsetLogo(store.get(\"logo\")||LOGO_URL);\nrender();\nif(token) load().catch(()=>toast(t(\"fail\")));\n</script>\n</body>\n</html>\n";
