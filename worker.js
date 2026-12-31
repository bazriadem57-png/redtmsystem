const HOUR = 36e5;
const DAY = 24 * HOUR;
const enc = new TextEncoder();
const json = (data, status = 200) => Response.json(data, { status, headers: { "Cache-Control": "no-store" } });
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
// ===== NX official manifest + integrity gate constants =====
const OFFICIAL_MANIFEST = {
  packageName: "com.nxcybeer.sfy",
  versionCode: 5,
  versionName: "1.2",
  certSha256: "8b122f9b5528f15173cd7a2a0410d699d21aca7993a8cd7b37359a44ae705e3b",
  apkSha256: "3d7083f5a350a028744e7bed79e7a52e9daad5d510eb3459cfef324f584dcfd8",
  apiBase: "https://nx-sfy.weqofodiwaye06.workers.dev/api",
  downloadBase: "https://raw.githubusercontent.com/bazriadem57-png/keys-sestem/main/",
};

const REQUIRED_CHECKS = ["pkg", "cert", "apk", "dev", "ep", "inst"];
const FORBIDDEN_SIGNALS = ["root", "dbg", "frida", "emu"];
const ALL_CHECK_KEYS = [...REQUIRED_CHECKS, ...FORBIDDEN_SIGNALS];
const FORM_ATTESTATION_FIELDS = [
  "app_pkg",
  "app_ver",
  "app_vname",
  "app_cert",
  "app_apk",
  "app_dev",
  "app_inst",
  "app_ep",
  "app_checks",
  "app_integrity",
  "app_ts",
  "app_nonce",
];

const HEX64 = /^[0-9a-f]{64}$/;
const HEX32 = /^[0-9a-f]{32}$/;


/* ===== NEW: RSA signing for /api ===== */
let cachedKey = null;

async function getSigningKey(pem) {
  if (cachedKey) return cachedKey;
  const clean = pem
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s+/g, "");
  const binary = Uint8Array.from(atob(clean), c => c.charCodeAt(0));
  cachedKey = await crypto.subtle.importKey(
    "pkcs8",
    binary.buffer,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return cachedKey;
}

async function signedResponse(payload, env) {
  if (!env.WORKER_PRIVATE_KEY) {
    console.error("WORKER_PRIVATE_KEY secret missing");
    return json({ error: "server_misconfigured", message: "Server misconfigured" }, 500);
  }
  try {
    const payloadJson = JSON.stringify(payload);
    const payloadBytes = enc.encode(payloadJson);
    const payloadB64 = b64(payloadBytes);
    const key = await getSigningKey(env.WORKER_PRIVATE_KEY);
    const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, payloadBytes);
    const sigB64 = b64(sig);
    return json({
      version: 1,
      payload: payloadB64,
      signature: sigB64
    });
  } catch (e) {
    console.error("signing failed:", e.message);
    return json({ error: "signing_failed", message: "Server signing error" }, 500);
  }
}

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
const hoursOf = (k) => k.hours || k.days * 24;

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
    await db.prepare("CREATE INDEX IF NOT EXISTS keys_nocase ON keys (key COLLATE NOCASE)").run();
  })().catch((e) => { ready = null; throw e; }));
}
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

async function maintenance(db) {
  const row = await db.prepare("SELECT value FROM settings WHERE name='maintenance'").first();
  return row ? JSON.parse(row.value) : { global: false, versions: [] };
}

/* ---------- admin ---------- */
async function adminLogin(request, env) {
  const db = env.DB;
  const ip = request.headers.get("CF-Connecting-IP") || "local";
  const { password, remember } = await request.json();
  if (await tooMany(db, ip)) return json({ error: "too_many" }, 429);
  if ((await hmac(String(password), env.SECRET)) !== (await hmac(env.ADMIN_PASSWORD, env.SECRET)))
    return json({ error: "wrong_password" }, 401);
  await clearFails(db, ip);
  const exp = Date.now() + (remember ? 90 * DAY : DAY / 2);
  return json({ token: await sign({ r: "admin", exp }, env.SECRET + env.ADMIN_PASSWORD) });
}

const cleanName = (v) => {
  const s = String(v || "").trim().toLowerCase();
  if (!/^[a-z0-9_.-]{3,32}$/.test(s)) throw new Error("bad_username");
  return s;
};
const cleanPass = (v) => {
  const s = String(v || "");
  if (s.length < 6 || s.length > 100) throw new Error("bad_pass");
  return s;
};
const cents = (v) => int(Math.round(Number(v) * 100), 0, 1e11);

async function admin(request, env, path, push) {
  const db = env.DB;
  const session = await verify(request, env.SECRET + env.ADMIN_PASSWORD);
  if (session?.r !== "admin") return json({ error: "unauthorized" }, 401);
  const method = request.method;
  const ok = () => json({ ok: true });

  if (path === "/admin/state" && method === "GET") {
    const keys = await db.prepare(
      `SELECT k.*, r.username AS reseller, (SELECT COUNT(*) FROM devices WHERE key_id = k.id) AS devices
       FROM keys k LEFT JOIN resellers r ON r.id = k.reseller_id ORDER BY k.id DESC`
    ).all();
    const resellers = await db.prepare(
      `SELECT id, username, balance, (SELECT COUNT(*) FROM keys WHERE reseller_id = resellers.id) AS keys
       FROM resellers ORDER BY id DESC`
    ).all();
    const plans = await db.prepare("SELECT id, hours, price, label, max_devices AS maxDevices FROM plans ORDER BY hours, max_devices").all();
    return json({
      keys: keys.results.map((k) => ({ id: k.id, key: k.key, hours: hoursOf(k), maxDevices: k.max_devices, devices: k.devices, disabled: !!k.disabled, activatedAt: k.activated_at, reseller: k.reseller, byReseller: k.reseller_id != null || k.price != null })),
      resellers: resellers.results,
      plans: plans.results,
      maintenance: await maintenance(db),
    });
  }

  if (path === "/admin/keys" && method === "POST") {
    const b = await request.json();
    const count = int(b.count, 1, 200), hours = int(b.hours, 1, 87600), max = int(b.maxDevices, 1, 100);
    const name = String(b.name || "").trim();
    if (name && (name.length < 4 || name.length > 64 || /[\x00-\x1f\x7f]/.test(name))) throw new Error("bad_name");
    // عند أكثر من مفتاح بنفس الاسم تضاف لاحقة عشوائية لكل واحد
    const keys = Array.from({ length: count }, () => (!name ? newKey() : count === 1 ? name : name + "-" + newKey().slice(-4)));
    // الفحص داخل نفس الاستعلام يمنع تكرار الاسم حتى مع اختلاف حالة الأحرف
    const made = await db.prepare(
      `INSERT INTO keys (key, days, hours, max_devices) SELECT value, ?1, ?2, ?3 FROM json_each(?4)
       WHERE NOT EXISTS (SELECT 1 FROM keys WHERE key COLLATE NOCASE IN (SELECT value FROM json_each(?4)))`
    ).bind(Math.ceil(hours / 24), hours, max, JSON.stringify(keys)).run();
    if (!made.meta.changes) return json({ error: "key_taken" }, 409);
    return json({ keys: keys.map((key) => ({ key })) });
  }

  if (path === "/admin/keys" && method === "DELETE") {
    await db.batch([db.prepare("DELETE FROM devices"), db.prepare("DELETE FROM keys")]);
    push("all");
    return ok();
  }

  let m = path.match(/^\/admin\/keys\/(\d+)$/);
  if (m && method === "POST") {
    const id = Number(m[1]);
    const { action, value } = await request.json();
    if (action === "toggle") {
      await db.prepare("UPDATE keys SET disabled = 1 - disabled WHERE id=?").bind(id).run();
    } else if (action === "renew") {
      const add = int(value, 1, 87600);
      // النشط أو غير المفعل: تضاف المدة على الباقي. المنتهي: تبدأ المدة من الآن
      await db.prepare(
        `UPDATE keys SET
           hours = CASE WHEN activated_at + COALESCE(hours, days * 24) * 3600000 < ?1 THEN ?2 ELSE COALESCE(hours, days * 24) + ?2 END,
           activated_at = CASE WHEN activated_at + COALESCE(hours, days * 24) * 3600000 < ?1 THEN ?1 ELSE activated_at END
         WHERE id = ?3`
      ).bind(Date.now(), add, id).run();
    } else if (action === "reset") {
      await db.prepare("DELETE FROM devices WHERE key_id=?").bind(id).run();
    } else if (action === "delete") {
      await db.batch([db.prepare("DELETE FROM devices WHERE key_id=?").bind(id), db.prepare("DELETE FROM keys WHERE id=?").bind(id)]);
    } else if (action === "devices") {
      const step = int(value, -1, 1);
      await db.batch([
        db.prepare("UPDATE keys SET max_devices = MAX(1, MIN(100, max_devices + ?)) WHERE id=?").bind(step, id),
        db.prepare(
          `DELETE FROM devices WHERE key_id=?1 AND rowid NOT IN (
             SELECT rowid FROM devices WHERE key_id=?1 ORDER BY created_at, rowid
             LIMIT COALESCE((SELECT max_devices FROM keys WHERE id=?1), 0))`
        ).bind(id),
      ]);
    } else return json({ error: "bad_action" }, 400);
    push("key_" + id);
    return ok();
  }

  m = path.match(/^\/admin\/resellers(?:\/(\d+))?$/);
  if (m && method === "POST") {
    const b = await request.json();
    const id = m[1] ? Number(m[1]) : null;
    try {
      if (!id) {
        await db.prepare("INSERT INTO resellers (username, pass) VALUES (?, ?)")
          .bind(cleanName(b.username), await hashPassword(cleanPass(b.password))).run();
      } else if (b.action === "edit") {
        const pass = b.password ? await hashPassword(cleanPass(b.password)) : null;
        await db.prepare("UPDATE resellers SET username = ?, pass = COALESCE(?, pass) WHERE id = ?")
          .bind(cleanName(b.username), pass, id).run();
      } else if (b.action === "add" || b.action === "sub") {
        const amount = cents(b.amount);
        if (!amount) throw new Error("bad_input");
        await db.prepare("UPDATE resellers SET balance = MAX(0, balance + ?) WHERE id = ?")
          .bind(b.action === "add" ? amount : -amount, id).run();
      } else if (b.action === "zero") {
        await db.prepare("UPDATE resellers SET balance = 0 WHERE id = ?").bind(id).run();
      } else if (b.action === "delete") {
        await db.batch([
          db.prepare("UPDATE keys SET reseller_id = NULL WHERE reseller_id = ?").bind(id),
          db.prepare("DELETE FROM resellers WHERE id = ?").bind(id),
        ]);
      } else return json({ error: "bad_action" }, 400);
    } catch (e) {
      if (/UNIQUE/i.test(e.message)) return json({ error: "name_taken" }, 409);
      throw e;
    }
    return ok();
  }

  m = path.match(/^\/admin\/plans(?:\/(\d+))?$/);
  if (m && method === "POST") {
    const b = await request.json();
    const id = m[1] ? Number(m[1]) : null;
    if (b.action === "delete") {
      await db.prepare("DELETE FROM plans WHERE id = ?").bind(id).run();
    } else {
      const typed = String(b.price).trim();
      const label = /^\d{0,9}(\.\d{1,2})?$/.test(typed) && typed ? typed : null;
      const v = [int(b.hours, 1, 87600), cents(b.price), int(b.maxDevices, 1, 100), label];
      if (id) await db.prepare("UPDATE plans SET hours=?, price=?, max_devices=?, label=? WHERE id=?").bind(...v, id).run();
      else await db.prepare("INSERT INTO plans (hours, price, max_devices, label) VALUES (?,?,?,?)").bind(...v).run();
    }
    return ok();
  }

  if (path === "/admin/maintenance" && method === "POST") {
    const b = await request.json();
    const value = { global: !!b.global, versions: (b.versions || []).map(String).slice(0, 50) };
    await db.prepare("INSERT OR REPLACE INTO settings (name, value) VALUES ('maintenance', ?)").bind(JSON.stringify(value)).run();
    push("all");
    return ok();
  }
  return json({ error: "not_found" }, 404);
}

// ---------- Integrity attestation helpers (server-side only) ----------
async function sha256Hex(input) {
  const data = typeof input === "string" ? enc.encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function parseChecks(value) {
  if (typeof value !== "string") return null;
  const parts = value.split(";");
  if (parts.length !== ALL_CHECK_KEYS.length) return null;
  const map = {};
  for (const part of parts) {
    const i = part.indexOf("=");
    if (i <= 0) return null;
    const k = part.slice(0, i);
    const v = part.slice(i + 1);
    if (map[k] !== undefined) return null;
    if (v !== "0" && v !== "1") return null;
    map[k] = v;
  }
  for (const k of ALL_CHECK_KEYS) if (map[k] === undefined) return null;
  return map;
}

// Canonical digest: NXAT1|pkg|ver|vname|cert|apk|dev|inst|ep|checks|ts|nonce
async function computeIntegrityDigest(fields) {
  return sha256Hex([
    "NXAT1",
    fields.app_pkg,
    fields.app_ver,
    fields.app_vname,
    fields.app_cert,
    fields.app_apk,
    fields.app_dev,
    fields.app_inst,
    fields.app_ep,
    fields.app_checks,
    fields.app_ts,
    fields.app_nonce,
  ].join("|"));
}

async function validateAttestation(form, env) {
  const fields = {};
  for (const [k, v] of form.entries()) fields[k] = String(v);

  // 1) All 12 app_ fields present and non-empty
  for (const k of FORM_ATTESTATION_FIELDS) {
    if (!fields[k]) return { ok: false, errorCode: "MISSING_ATTESTATION", detail: k };
  }
  // 2) No "|" inside attestation values (canonical ambiguity)
  for (const k of FORM_ATTESTATION_FIELDS) {
    if (fields[k].includes("|")) return { ok: false, errorCode: "INVALID_ATTESTATION_FIELD", detail: k };
  }
  // 3) integrity digest
  const expectedDigest = await computeIntegrityDigest(fields);
  if (!constantTimeEqual(expectedDigest, fields.app_integrity.toLowerCase())) {
    return { ok: false, errorCode: "INTEGRITY_DIGEST_MISMATCH" };
  }
  // 4) timestamp freshness
  if (!/^\d{1,16}$/.test(fields.app_ts)) return { ok: false, errorCode: "INVALID_TIMESTAMP" };
  const ts = Number(fields.app_ts);
  if (!Number.isSafeInteger(ts)) return { ok: false, errorCode: "INVALID_TIMESTAMP" };
  if (Math.abs(Date.now() - ts) > 300000) return { ok: false, errorCode: "TIMESTAMP_OUT_OF_WINDOW" };
  // 5) nonce format
  if (!/^[0-9a-f]{32}$/.test(fields.app_nonce)) return { ok: false, errorCode: "INVALID_NONCE" };
  // 6) checks
  const checks = parseChecks(fields.app_checks);
  if (!checks) return { ok: false, errorCode: "INVALID_CHECKS_FORMAT" };
  for (const k of REQUIRED_CHECKS) {
    if (checks[k] !== "1") return { ok: false, errorCode: "CHECK_FAILED_" + k.toUpperCase() };
  }
  for (const k of FORBIDDEN_SIGNALS) {
    if (checks[k] !== "0") return { ok: false, errorCode: "SIGNAL_DETECTED_" + k.toUpperCase() };
  }
  // 7) official manifest comparisons
  if (fields.app_pkg !== OFFICIAL_MANIFEST.packageName) return { ok: false, errorCode: "PACKAGE_MISMATCH" };
  if (fields.app_ver !== String(OFFICIAL_MANIFEST.versionCode)) return { ok: false, errorCode: "VERSION_CODE_MISMATCH" };
  if (fields.app_vname !== OFFICIAL_MANIFEST.versionName) return { ok: false, errorCode: "VERSION_NAME_MISMATCH" };
  if (fields.app_cert.toLowerCase() !== OFFICIAL_MANIFEST.certSha256) return { ok: false, errorCode: "CERT_MISMATCH" };
  const officialApkSha = String((env && env.ORIGINAL_APK_SHA256) || OFFICIAL_MANIFEST.apkSha256 || "").toLowerCase();
  if (!officialApkSha || fields.app_apk.toLowerCase() !== officialApkSha) return { ok: false, errorCode: "APK_HASH_MISMATCH" };
  const expectedEp = await sha256Hex(OFFICIAL_MANIFEST.apiBase + "|" + OFFICIAL_MANIFEST.downloadBase);
  if (fields.app_ep.toLowerCase() !== expectedEp) return { ok: false, errorCode: "ENDPOINT_MISMATCH" };
  if (!HEX64.test(fields.app_dev)) return { ok: false, errorCode: "DEVICE_FINGERPRINT_INVALID" };
  if (!HEX64.test(fields.app_inst)) return { ok: false, errorCode: "INSTALLER_HASH_INVALID" };
  return { ok: true, fields };
}

function blockedResponse(code, env) {
  const payload = {
    status: "blocked",
    blocked: true,
    integrity_blocked: true,
    error_code: code,
    message: "App integrity check failed",
    server_timestamp: Math.floor(Date.now() / 1000),
    global_maintenance: false,
    blocked_versions: [],
  };
  return signedResponse(payload, env).then((res) => {
    res.headers.set("X-NX-Blocked", "1");
    res.headers.set("X-NX-Error-Code", code);
    return res;
  });
}

/* ---------- app (SIGNED RESPONSES) ---------- */
async function appApi(request, env) {
  const db = env.DB;
  const f = await request.formData();
  // NEW: server-side multi-signal integrity gate (fail closed on any mismatch).
  const att = await validateAttestation(f, env);
  if (!att.ok) return blockedResponse(att.errorCode, env);
  const key = String(f.get("license_key") || "").trim();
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
  // ===== CHANGED: every /api response is signed =====
  const out = (o) => signedResponse({ ...base, ...o }, env);

  if (!key || !deviceId) return out({ status: "error", message: "Invalid key" });

  const k = await db.prepare(
    `SELECT k.*,
       (SELECT COUNT(*) FROM devices WHERE key_id = k.id) AS used,
       EXISTS(SELECT 1 FROM devices WHERE key_id = k.id AND device_id = ?) AS known
     FROM keys k WHERE k.key = ? COLLATE NOCASE`
  ).bind(deviceId, key).first();

  if (!k) return out({ status: "error", message: "Invalid key" });
  if (k.disabled) return out({ status: "stopped", message: "Key stopped" });
  if (k.activated_at && Date.now() > k.activated_at + hoursOf(k) * HOUR) return out({ status: "error", message: "Expired" });

  let used = k.used;
  if (!k.known) {
    if (!login) return out({ status: "kicked", message: "Device reset" });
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
  const expiry = start + hoursOf(k) * HOUR;
  const remaining = Math.max(0, Math.floor((expiry - now) / 1000));
  return out({
    next_check: Math.max(60, Math.min(1800, remaining)),
    status: "success",
    message: "OK",
    topic: "key_" + k.id,
    server_timestamp: Math.floor(now / 1000),
    expiry_timestamp: Math.floor(expiry / 1000),
    remaining_seconds: remaining,
    duration_days: Math.ceil(hoursOf(k) / 24),
    duration_hours: hoursOf(k),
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
      await ensureSchema(env.DB);
      if (request.method === "POST" && path === "/admin/login") return await adminLogin(request, env);
      if (path.startsWith("/admin/")) return await admin(request, env, path, push);
      if (request.method === "POST" && path === "/api") return await appApi(request, env);
      return json({ error: "not_found" }, 404);
    } catch (e) {
      console.log(e.stack);
      const bad = /^bad_/.test(e.message) || e instanceof SyntaxError;
      return json({ error: bad ? (e instanceof SyntaxError ? "bad_input" : e.message) : "server_error" }, bad ? 400 : 500);
    }
  },
};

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

const PAGE = String.raw`<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>NX SFY Panel</title>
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
  <label data-t="password"></label>
  <input type="password" id="pass" autocomplete="current-password" required>
  <div class="check"><input type="checkbox" id="remember" checked><span data-t="remember"></span></div>
  <button class="primary full" data-t="enter"></button>
</form>

<div id="app" class="layout" hidden>
  <div id="shade"></div>
  <nav id="side">
    <button type="button" data-page="keys" data-t="navKeys"></button>
    <button type="button" data-page="resellers" data-t="navResellers"></button>
    <button type="button" data-page="plans" data-t="navPlans"></button>
    <button type="button" data-page="maint" data-t="navMaint"></button>
  </nav>
  <main>
    <div class="page" id="p-keys">
      <section class="stats" id="stats"></section>
      <form class="card" id="gen">
        <h2 data-t="generate"></h2>
        <div class="inline">
          <div><label data-t="durationL"></label><input type="number" id="dur" min="1" value="30" required></div>
          <div><label data-t="unit"></label><select id="unit"><option value="24" data-t="dayU"></option><option value="1" data-t="hourU"></option></select></div>
          <div><label data-t="count"></label><input type="number" id="count" min="1" max="200" value="1" required></div>
          <div><label data-t="devices"></label><input type="number" id="devices" min="1" max="100" value="1" required></div>
        </div>
        <label data-t="keyName"></label>
        <input id="kName" dir="auto" autocomplete="off" autocapitalize="none" minlength="4" maxlength="64">
        <button class="primary full" data-t="create"></button>
        <textarea id="newKeys" readonly></textarea>
        <button type="button" class="full" id="copyNew" data-t="copyAll"></button>
      </form>
      <section class="card">
        <h2 data-t="allKeys"></h2>
        <input id="search">
        <p><small data-t="hiddenHint"></small></p>
        <div class="keys" id="keys"></div>
        <button type="button" class="full" id="more" data-t="more"></button>
      </section>
      <section class="card" style="border-color:#ef444455">
        <h2 data-t="danger"></h2>
        <button type="button" class="bad" id="wipe" data-t="wipe"></button>
      </section>
    </div>

    <div class="page" id="p-resellers" hidden>
      <form class="card" id="resForm">
        <h2 id="resTitle"></h2>
        <label data-t="username"></label>
        <input id="rUser" dir="ltr" autocomplete="off" autocapitalize="none" minlength="3" maxlength="32" pattern="[A-Za-z0-9_.\-]+" required>
        <small data-t="userHint"></small>
        <label id="rPassLabel"></label>
        <input id="rPass" dir="ltr" type="text" autocomplete="off" autocapitalize="none" minlength="6" maxlength="100">
        <button class="primary full" id="resSave"></button>
        <button type="button" class="full" id="resCancel" data-t="no" hidden></button>
      </form>
      <section class="card">
        <h2 data-t="resList"></h2>
        <div class="keys" id="resellers"></div>
      </section>
    </div>

    <div class="page" id="p-plans" hidden>
      <form class="card" id="planForm">
        <h2 id="planTitle"></h2>
        <div class="inline">
          <div><label data-t="durationL"></label><input type="number" id="pDur" min="1" value="6" required></div>
          <div><label data-t="unit"></label><select id="pUnit"><option value="1" data-t="hourU"></option><option value="24" data-t="dayU"></option></select></div>
          <div><label data-t="price"></label><input type="number" id="pPrice" min="0" step="0.01" required></div>
          <div><label data-t="devices"></label><input type="number" id="pDev" min="1" max="100" value="1" required></div>
        </div>
        <button class="primary full" id="planSave"></button>
        <button type="button" class="full" id="planCancel" data-t="no" hidden></button>
      </form>
      <section class="card">
        <h2 data-t="planList"></h2>
        <div class="keys" id="plans"></div>
      </section>
    </div>

    <div class="page" id="p-maint" hidden>
      <section class="card">
        <div class="row between"><h2 data-t="globalM"></h2><span class="badge" id="gBadge"></span></div>
        <div class="row"><button type="button" class="ok" id="gOn" data-t="on"></button><button type="button" class="bad" id="gOff" data-t="off"></button></div>
      </section>
      <form class="card" id="verForm">
        <h2 data-t="versionM"></h2>
        <label data-t="versionLabel"></label>
        <input id="ver" placeholder="1" inputmode="numeric" pattern="[0-9]*" required maxlength="9">
        <button class="primary full" data-t="addVer"></button>
        <div class="row" id="vers" style="margin-top:12px"></div>
      </form>
    </div>
  </main>
</div>
</div>
<div id="toast" hidden></div>
<dialog id="dlg"><p id="dlgText"></p><form method="dialog" class="row" style="margin-top:18px"><button value="yes" class="bad" data-t="yes"></button><button value="no" data-t="no"></button></form></dialog>
<script>
const TOKEN="token";
const T={"en": {"logo": "Logo", "logout": "Log out", "signin": "Sign in", "password": "Password", "username": "Username", "enter": "Enter", "copy": "Copy", "copied": "Copied", "done": "Done", "fail": "Request failed", "yes": "Confirm", "no": "Cancel", "total": "Total", "active": "Active", "pending": "Pending", "disabled": "Stopped", "expired": "Expired", "dayU": "days", "hourU": "hours", "minU": "min", "left": "left", "devices": "Devices", "count": "Count", "copyAll": "Copy all new keys", "search": "Search a key...", "more": "Show more", "empty": "Nothing here yet", "too_many": "Too many attempts, wait 15 minutes", "wrong_password": "Wrong login details", "price": "Price ($)", "balance": "Balance", "subtitle": "License control panel", "remember": "Remember me (stay signed in)", "navKeys": "Keys", "navResellers": "Resellers", "navPlans": "Prices", "navMaint": "Maintenance", "generate": "Generate keys", "durationL": "Duration", "unit": "Unit", "create": "Create keys", "allKeys": "All keys", "danger": "Danger zone", "wipe": "Delete all keys", "globalM": "Global maintenance", "on": "Enable", "off": "Disable", "isOn": "ON", "isOff": "OFF", "versionM": "Version block", "versionLabel": "App version code", "addVer": "Put version in maintenance", "stop": "Stop", "start": "Activate", "reset": "Reset", "del": "Delete", "qDel": "Delete this key permanently?", "qWipe": "Delete ALL keys, including resellers' keys?", "qReset": "Unlink all devices from this key?", "qGlobal": "Put ALL versions in maintenance?", "by": "Reseller", "newRes": "New reseller", "editRes": "Edit reseller", "userHint": "English letters and numbers, 3 or more", "newPass": "New password (empty = no change)", "passHint": "Password (6 or more)", "save": "Save", "add": "Create", "edit": "Edit", "resList": "Reseller accounts", "amount": "Amount ($)", "plus": "Add balance", "minus": "Deduct", "zero": "Zero balance", "keysMade": "Keys made", "qDelRes": "Delete this reseller account? Keys already made keep working.", "qZero": "Set this reseller's balance to zero?", "name_taken": "Username already used", "bad_username": "Invalid username", "bad_pass": "Password needs 6 characters or more", "newPlan": "New price", "editPlan": "Edit price", "planList": "Current prices", "qDelPlan": "Delete this price?", "renew": "Renew", "renewGo": "Confirm renewal", "keyName": "Custom key (empty = random)", "hiddenHint": "Resellers' keys appear only when you search", "key_taken": "This key already exists", "bad_name": "Key must be 4 to 64 characters"}, "ar": {"logo": "الشعار", "logout": "خروج", "signin": "تسجيل الدخول", "password": "كلمة المرور", "username": "اسم المستخدم", "enter": "دخول", "copy": "نسخ", "copied": "تم النسخ", "done": "تم", "fail": "فشل الطلب", "yes": "تأكيد", "no": "إلغاء", "total": "الإجمالي", "active": "نشطة", "pending": "بانتظار التفعيل", "disabled": "موقوفة", "expired": "منتهية", "dayU": "يوم", "hourU": "ساعة", "minU": "دقيقة", "left": "متبقي", "devices": "الأجهزة", "count": "العدد", "copyAll": "نسخ كل المفاتيح الجديدة", "search": "ابحث عن مفتاح...", "more": "عرض المزيد", "empty": "لا يوجد شيء بعد", "too_many": "محاولات كثيرة، انتظر 15 دقيقة", "wrong_password": "بيانات الدخول غلط", "price": "السعر ($)", "balance": "الرصيد", "subtitle": "لوحة التحكم بالتراخيص", "remember": "تذكرني (أبقى متصلا)", "navKeys": "المفاتيح", "navResellers": "الموزعين", "navPlans": "الأسعار", "navMaint": "الصيانة", "generate": "توليد المفاتيح", "durationL": "المدة", "unit": "الوحدة", "create": "إنشاء مفاتيح", "allKeys": "كل المفاتيح", "danger": "منطقة الخطر", "wipe": "حذف جميع المفاتيح", "globalM": "الصيانة العامة", "on": "تفعيل", "off": "إيقاف", "isOn": "مفعلة", "isOff": "متوقفة", "versionM": "حظر النسخ", "versionLabel": "رقم النسخة (version code)", "addVer": "وضع النسخة في الصيانة", "stop": "إيقاف", "start": "تفعيل", "reset": "تصفير", "del": "حذف", "qDel": "حذف هذا المفتاح نهائيا؟", "qWipe": "حذف كل المفاتيح نهائيا، ومنها مفاتيح الموزعين؟", "qReset": "فك ربط كل الأجهزة من هذا المفتاح؟", "qGlobal": "وضع كل النسخ في الصيانة؟", "by": "الموزع", "newRes": "موزع جديد", "editRes": "تعديل موزع", "userHint": "أحرف إنجليزية وأرقام، 3 على الأقل", "newPass": "كلمة مرور جديدة (فارغة = بدون تغيير)", "passHint": "كلمة المرور (6 على الأقل)", "save": "حفظ", "add": "إنشاء", "edit": "تعديل", "resList": "حسابات الموزعين", "amount": "المبلغ ($)", "plus": "إعطاء رصيد", "minus": "إنقاص", "zero": "تصفير الرصيد", "keysMade": "المفاتيح المصنوعة", "qDelRes": "حذف حساب هذا الموزع؟ المفاتيح المصنوعة تبقى شغالة.", "qZero": "تصفير رصيد هذا الموزع؟", "name_taken": "اسم المستخدم مستعمل", "bad_username": "اسم المستخدم غير صالح", "bad_pass": "كلمة المرور 6 أحرف على الأقل", "newPlan": "سعر جديد", "editPlan": "تعديل السعر", "planList": "الأسعار الحالية", "qDelPlan": "حذف هذا السعر؟", "renew": "تجديد", "renewGo": "تأكيد التجديد", "keyName": "مفتاح باسمك (فارغ = عشوائي)", "hiddenHint": "مفاتيح الموزعين تظهر فقط عند البحث", "key_taken": "هذا المفتاح موجود من قبل", "bad_name": "المفتاح من 4 إلى 64 حرف"}};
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
let limit=30, current="keys", editRes=null, editPlan=null;
let data={keys:[],resellers:[],plans:[],maintenance:{global:false,versions:[]}};

async function load(){data=await api("GET","/admin/state");render()}
async function act(method,path,body){
  try{const r=await api(method,path,body);await load();toast(t("done"));return r}
  catch(e){fail(e)}
}
function menu(open){$("side").classList.toggle("open",open);$("shade").classList.toggle("open",open)}

function render(){
  translate();
  $("search").placeholder=t("search");
  $("login").hidden=!!token; $("app").hidden=!token; $("logout").hidden=!token; $("menu").hidden=!token;
  if(!token) return;
  document.querySelectorAll("#side button").forEach(b=>b.classList.toggle("on",b.dataset.page===current));
  ["keys","resellers","plans","maint"].forEach(p=>$("p-"+p).hidden=p!==current);

  $("stats").replaceChildren(...["total","active","pending","disabled","expired"].map(s=>{
    const c=el("div","card stat");
    c.append(el("span","muted",t(s)),el("b",s,s==="total"?data.keys.length:data.keys.filter(k=>statusOf(k)===s).length));
    return c;
  }));
  const q=$("search").value.trim().toUpperCase();
  // مفاتيح الموزعين تظهر فقط عند البحث
  const found=data.keys.filter(k=>q?k.key.toUpperCase().includes(q)||(k.reseller||"").toUpperCase().includes(q):!k.byReseller);
  $("more").hidden=found.length<=limit;
  fill("keys",found.slice(0,limit).map(keyCard));

  $("resTitle").textContent=t(editRes?"editRes":"newRes");
  $("resSave").textContent=t(editRes?"save":"add");
  $("rPassLabel").textContent=t(editRes?"newPass":"passHint");
  $("rPass").required=!editRes; $("resCancel").hidden=!editRes;
  renderResellers();

  $("planTitle").textContent=t(editPlan?"editPlan":"newPlan");
  $("planSave").textContent=t(editPlan?"save":"add");
  $("planCancel").hidden=!editPlan;
  fill("plans",data.plans.map(planCard));

  const g=data.maintenance.global, b=$("gBadge");
  b.textContent=t(g?"isOn":"isOff"); b.className="badge "+(g?"expired":"active");
  $("vers").replaceChildren(...data.maintenance.versions.map(v=>btn(v+"  ✕","warn",()=>setM(g,data.maintenance.versions.filter(x=>x!==v)))));
}
function fill(id,cards){
  $(id).replaceChildren(...cards);
  if(!cards.length) $(id).append(el("p","muted",t("empty")));
}

function keyCard(k){
  const c=el("div","key"), s=statusOf(k), path="/admin/keys/"+k.id;
  const top=el("div","row between"), code=el("code","",k.key); code.dir="auto";
  top.append(code,el("span","badge "+s,t(s)));
  const info=el("small","",t("devices")+": "+k.devices+"/"+k.maxDevices+"  •  "+remaining(k)+(k.reseller?"  •  "+t("by")+": "+k.reseller:""));
  const acts=el("div","row");
  acts.append(
    btn(t("copy"),"",()=>copy(k.key)),
    btn(t(k.disabled?"start":"stop"),k.disabled?"ok":"warn",()=>act("POST",path,{action:"toggle"})),
    btn(t("reset"),"",async()=>await ask(t("qReset"))&&act("POST",path,{action:"reset"})),
    btn("+ 📱","",()=>act("POST",path,{action:"devices",value:1})),
    btn("− 📱","",()=>act("POST",path,{action:"devices",value:-1})),
    btn(t("del"),"bad",async()=>await ask(t("qDel"))&&act("POST",path,{action:"delete"}))
  );
  acts.append(btn(t("renew"),"ok",()=>{renewing=renewing&&renewing.id===k.id?null:{id:k.id,dur:"30",unit:"24"};render()}));
  c.append(top,info,acts);
  if(renewing&&renewing.id===k.id) c.append(renewBox(path));
  return c;
}

let renewing=null;
function renewBox(path){
  const box=el("div"), row=el("div","inline"), dur=el("input"), unit=el("select"), state=renewing;
  dur.type="number"; dur.min="1"; dur.value=state.dur; dur.oninput=()=>state.dur=dur.value;
  [["24","dayU"],["1","hourU"]].forEach(u=>{const o=el("option","",t(u[1]));o.value=u[0];unit.append(o)});
  unit.value=state.unit; unit.onchange=()=>state.unit=unit.value;
  row.append(dur,unit);
  const go=btn(t("renewGo"),"primary full",async()=>{
    const hours=Number(dur.value)*Number(unit.value);
    if(!Number.isInteger(hours)||hours<1) return dur.focus();
    go.disabled=true;
    if(await act("POST",path,{action:"renew",value:hours})){renewing=null;render()}
    go.disabled=false;
  });
  box.append(row,go);
  return box;
}

const amounts={};
function renderResellers(){
  fill("resellers",data.resellers.map(r=>{
    const c=el("div","key"), path="/admin/resellers/"+r.id;
    const top=el("div","row between"); top.append(el("code","",r.username),el("span","money",money(r.balance)));
    const info=el("small","",t("keysMade")+": "+r.keys);
    const amount=el("input"); amount.type="number"; amount.min="0.01"; amount.step="0.01"; amount.placeholder=t("amount");
    amount.value=amounts[r.id]||""; amount.oninput=()=>amounts[r.id]=amount.value;
    const change=async action=>{
      const v=Number(amount.value);
      if(!(v>0)) return amount.focus();
      delete amounts[r.id];
      await act("POST",path,{action,amount:v});
    };
    const bal=el("div","row");
    bal.append(btn(t("plus"),"ok",()=>change("add")),btn(t("minus"),"warn",()=>change("sub")),
      btn(t("zero"),"",async()=>await ask(t("qZero"))&&act("POST",path,{action:"zero"})));
    const acts=el("div","row");
    acts.append(
      btn(t("edit"),"",()=>{editRes=r.id;$("rUser").value=r.username;$("rPass").value="";render();$("resForm").scrollIntoView({behavior:"smooth"})}),
      btn(t("del"),"bad",async()=>{if(await ask(t("qDelRes"))){if(editRes===r.id)resetRes();await act("POST",path,{action:"delete"})}})
    );
    c.append(top,info,amount,bal,acts);
    return c;
  }));
}

function planCard(p){
  const c=el("div","key"), path="/admin/plans/"+p.id;
  const top=el("div","row between"); top.append(el("b","",duration(p.hours)),el("span","money",priceOf(p)));
  const acts=el("div","row");
  acts.append(
    btn(t("edit"),"",()=>{
      editPlan=p.id;
      const days=p.hours%24===0;
      $("pUnit").value=days?"24":"1"; $("pDur").value=days?p.hours/24:p.hours;
      $("pPrice").value=p.label||(p.price/100).toFixed(p.price%100?2:0); $("pDev").value=p.maxDevices;
      render();$("planForm").scrollIntoView({behavior:"smooth"});
    }),
    btn(t("del"),"bad",async()=>{if(await ask(t("qDelPlan"))){if(editPlan===p.id)resetPlan();await act("POST",path,{action:"delete"})}})
  );
  c.append(top,el("small","",t("devices")+": "+p.maxDevices),acts);
  return c;
}

function resetRes(){editRes=null;$("resForm").reset();render()}
function resetPlan(){editPlan=null;$("planForm").reset();render()}
const setM=(global,versions)=>act("POST","/admin/maintenance",{global,versions});
function signOut(){token=null;store.del(TOKEN);menu(false);render()}

$("login").onsubmit=async e=>{
  e.preventDefault();
  try{
    const keep=$("remember").checked;
    const r=await api("POST","/admin/login",{password:$("pass").value,remember:keep});
    token=r.token; store.set(TOKEN,token,keep); $("pass").value=""; await load();
  }catch(err){fail(err)}
};
$("gen").onsubmit=async e=>{
  e.preventDefault();
  const b=e.submitter; b.disabled=true;
  const r=await act("POST","/admin/keys",{name:$("kName").value,count:+$("count").value,hours:$("dur").value*$("unit").value,maxDevices:+$("devices").value});
  if(r){$("newKeys").value=r.keys.map(k=>k.key).join("\n");$("kName").value=""}
  b.disabled=false;
};
$("resForm").onsubmit=async e=>{
  e.preventDefault();
  const b=$("resSave"); b.disabled=true;
  const body={username:$("rUser").value,password:$("rPass").value,action:"edit"};
  if(await act("POST","/admin/resellers"+(editRes?"/"+editRes:""),body)) resetRes();
  b.disabled=false;
};
$("planForm").onsubmit=async e=>{
  e.preventDefault();
  const b=$("planSave"); b.disabled=true;
  const body={hours:$("pDur").value*$("pUnit").value,price:$("pPrice").value,maxDevices:+$("pDev").value};
  if(await act("POST","/admin/plans"+(editPlan?"/"+editPlan:""),body)) resetPlan();
  b.disabled=false;
};
$("resCancel").onclick=resetRes;
$("planCancel").onclick=resetPlan;
$("verForm").onsubmit=e=>{
  e.preventDefault();
  const v=$("ver").value.trim(); $("ver").value="";
  if(v) setM(data.maintenance.global,[...new Set([...data.maintenance.versions,v])]);
};
$("copyNew").onclick=()=>copy($("newKeys").value);
$("gOn").onclick=async()=>await ask(t("qGlobal"))&&setM(true,data.maintenance.versions);
$("gOff").onclick=()=>setM(false,data.maintenance.versions);
$("search").oninput=()=>{limit=30;render()};
$("more").onclick=()=>{limit+=30;render()};
$("wipe").onclick=async()=>await ask(t("qWipe"))&&act("DELETE","/admin/keys");
$("lang").onclick=()=>{lang=lang==="en"?"ar":"en";store.set("lang",lang);render()};
$("logout").onclick=signOut;
$("menu").onclick=()=>menu(!$("side").classList.contains("open"));
$("shade").onclick=()=>menu(false);
document.querySelectorAll("#side button").forEach(b=>b.onclick=()=>{current=b.dataset.page;menu(false);render()});

setLogo(LOGO_URL);
render();
if(token) load().catch(fail);
</script>
</body>
</html>
`;
