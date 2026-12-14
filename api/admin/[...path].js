import { db } from "../../lib/db.js";
import { generateKey, hashKey, safeEqual, KEY_PATTERN } from "../../lib/crypto.js";
import { encryptKey, decryptKey } from "../../lib/vault.js";
import { checkRateLimit } from "../../lib/rateLimit.js";
import { createSession, deleteSession, verifySession } from "../../lib/session.js";
import { sendToDevice, sendToTopic } from "../../lib/fcm.js";
import {
  methodOnly, readJson, rejectBrowserOrigin, setJson, validInteger, validString, serverError
} from "../../lib/http.js";

const nowSec = () => Math.floor(Date.now() / 1000);

async function requireAdmin(req, res) {
  const header = req.headers.authorization || "";
  const supplied = header.startsWith("Bearer ") ? header.slice(7) : "";
  let ok = false;
  if (supplied) {
    const adminToken = process.env.ADMIN_TOKEN;
    if (adminToken && safeEqual(supplied, adminToken)) ok = true;
    else ok = await verifySession(supplied);
  }
  if (!ok) {
    setJson(res, 401, { ok: false, reason: "unauthorized" });
    return false;
  }
  return true;
}

async function adminRequest(req, res) {
  if (rejectBrowserOrigin(req, res)) return null;
  if (!methodOnly(req, res, "POST")) return null;
  if (!(await requireAdmin(req, res))) return null;
  return await readJson(req, res);
}

function badInput(res) {
  setJson(res, 400, { ok: false, reason: "invalid_input" });
}

// ---------- keys ----------
async function createKeys(req, res) {
  const body = await adminRequest(req, res);
  if (!body) return;
  try {
    const { plan, duration_sec, count } = body;
    if (!validString(plan, 1, 40) || !validInteger(duration_sec, 1, 315360000) ||
        !validInteger(count, 1, 100)) return badInput(res);
    const now = nowSec();
    const keys = [];
    const statements = [];
    for (let i = 0; i < count; i++) {
      const key = generateKey();
      keys.push(key);
      statements.push({
        sql: `INSERT INTO licenses (key_hash, plan, duration_sec, status, key_enc, created_at)
              VALUES (?, ?, ?, 'active', ?, ?)`,
        args: [hashKey(key), plan, duration_sec, encryptKey(key), now]
      });
    }
    await db().batch(statements, "write");
    setJson(res, 200, { ok: true, count: keys.length, keys });
  } catch (error) {
    serverError(res, error);
  }
}

async function listKeys(req, res) {
  const body = await adminRequest(req, res);
  if (!body) return;
  try {
    const q = typeof body.q === "string" ? body.q.trim().toUpperCase() : "";
    if (q.length > 40) return badInput(res);
    const now = nowSec();
    const result = await db().execute(
      `SELECT key_enc, plan, duration_sec, status, device_id, activated_at, expires_at, created_at
       FROM licenses ORDER BY created_at DESC LIMIT 1000`
    );
    const list = [];
    for (const row of result.rows) {
      let key = null;
      if (row.key_enc) {
        try { key = decryptKey(row.key_enc); } catch { key = null; }
      }
      const device = row.device_id || null;
      if (q) {
        const hit = (key && key.includes(q)) || (device && device.toUpperCase().startsWith(q));
        if (!hit) continue;
      }
      let state;
      if (row.status === "suspended") state = "suspended";
      else if (row.activated_at === null || row.activated_at === undefined) state = "unused";
      else if (now >= Number(row.expires_at)) state = "expired";
      else state = "active";
      list.push({
        key,
        plan: row.plan,
        state,
        used: device !== null,
        device_short: device ? device.slice(0, 8) : null,
        activated_at: row.activated_at == null ? null : Number(row.activated_at),
        expires_at: row.expires_at == null ? null : Number(row.expires_at),
        created_at: row.created_at == null ? null : Number(row.created_at)
      });
    }
    setJson(res, 200, { ok: true, keys: list });
  } catch (error) {
    serverError(res, error);
  }
}

async function keyAction(req, res, mode) {
  const body = await adminRequest(req, res);
  if (!body) return;
  try {
    if (!validString(body.key, 22, 22) || !KEY_PATTERN.test(body.key)) return badInput(res);
    const client = db();
    const hash = hashKey(body.key);
    const found = await client.execute({
      sql: "SELECT device_id FROM licenses WHERE key_hash = ? LIMIT 1",
      args: [hash]
    });
    if (!found.rows.length) {
      setJson(res, 404, { ok: false, reason: "key_not_found" });
      return;
    }
    const deviceId = found.rows[0].device_id;
    if (mode === "delete") {
      await client.execute({ sql: "DELETE FROM licenses WHERE key_hash = ?", args: [hash] });
    } else if (mode === "suspend") {
      await client.execute({ sql: "UPDATE licenses SET status = 'suspended' WHERE key_hash = ?", args: [hash] });
    } else {
      await client.execute({ sql: "UPDATE licenses SET status = 'active' WHERE key_hash = ?", args: [hash] });
    }
    let pushSent = false;
    if (deviceId) {
      const device = await client.execute({
        sql: "SELECT device_id, fcm_token FROM devices WHERE device_id = ?",
        args: [deviceId]
      });
      if (device.rows.length) pushSent = await sendToDevice(device.rows[0], { type: "check_now" });
    }
    setJson(res, 200, { ok: true, push_sent: pushSent });
  } catch (error) {
    serverError(res, error);
  }
}

// ---------- maintenance ----------
async function maintenanceGlobal(req, res) {
  const body = await adminRequest(req, res);
  if (!body) return;
  try {
    if (typeof body.enabled !== "boolean" ||
        (body.message !== undefined && !validString(body.message, 1, 500)) ||
        (body.seconds !== undefined && !validInteger(body.seconds, 1, 60))) return badInput(res);
    const message = body.message || "The app is temporarily under maintenance.";
    const seconds = body.seconds === undefined ? 9 : body.seconds;
    await db().execute({
      sql: "UPDATE app_settings SET global_maintenance = ?, maintenance_message = ? WHERE id = 1",
      args: [body.enabled ? 1 : 0, body.enabled ? message : null]
    });
    if (body.enabled) {
      await sendToTopic("all", { type: "maintenance", seconds, message, mode: "global" });
    } else {
      await sendToTopic("all", { type: "maintenance_end" });
    }
    setJson(res, 200, { ok: true, topic: "all" });
  } catch (error) {
    serverError(res, error);
  }
}

async function maintenanceVersion(req, res) {
  const body = await adminRequest(req, res);
  if (!body) return;
  try {
    if (!validInteger(body.version_code, 1, 2147483647) || typeof body.enabled !== "boolean" ||
        (body.message !== undefined && !validString(body.message, 1, 500)) ||
        (body.seconds !== undefined && !validInteger(body.seconds, 1, 60))) return badInput(res);
    const message = body.message || "This app version is temporarily under maintenance.";
    const seconds = body.seconds === undefined ? 9 : body.seconds;
    await db().execute({
      sql: `INSERT INTO version_maintenance (version_code, under_maintenance, message)
            VALUES (?, ?, ?)
            ON CONFLICT(version_code) DO UPDATE SET
              under_maintenance = excluded.under_maintenance,
              message = excluded.message`,
      args: [body.version_code, body.enabled ? 1 : 0, body.enabled ? message : null]
    });
    const topic = `v${body.version_code}`;
    if (body.enabled) {
      await sendToTopic(topic, { type: "maintenance", seconds, message, mode: "version" });
    } else {
      await sendToTopic(topic, { type: "maintenance_end" });
    }
    setJson(res, 200, { ok: true, topic });
  } catch (error) {
    serverError(res, error);
  }
}

async function maintenanceEnd(req, res) {
  const body = await adminRequest(req, res);
  if (!body) return;
  try {
    const client = db();
    let topic;
    if (body.scope === "global") {
      await client.execute("UPDATE app_settings SET global_maintenance = 0, maintenance_message = NULL WHERE id = 1");
      topic = "all";
    } else if (validInteger(body.scope, 1, 2147483647)) {
      await client.execute({
        sql: "UPDATE version_maintenance SET under_maintenance = 0, message = NULL WHERE version_code = ?",
        args: [body.scope]
      });
      topic = `v${body.scope}`;
    } else {
      setJson(res, 400, { ok: false, reason: "invalid_scope" });
      return;
    }
    await sendToTopic(topic, { type: "maintenance_end" });
    setJson(res, 200, { ok: true, topic });
  } catch (error) {
    serverError(res, error);
  }
}

// ---------- session ----------
async function login(req, res) {
  if (rejectBrowserOrigin(req, res)) return;
  if (!methodOnly(req, res, "POST")) return;
  try {
    const body = await readJson(req, res);
    if (!body) return;
    const { password, remember } = body;
    if (!validString(password, 1, 200) || typeof remember !== "boolean") return badInput(res);
    const limit = await checkRateLimit("admin-login", nowSec(), 20);
    if (!limit.allowed) {
      setJson(res, 429, { ok: false, reason: "rate_limited" });
      return;
    }
    const expected = process.env.ADMIN_PASSWORD;
    if (!expected || !safeEqual(password, expected)) {
      setJson(res, 401, { ok: false, reason: "bad_password" });
      return;
    }
    const session = await createSession(remember);
    setJson(res, 200, { ok: true, token: session.token, expires_at: session.expires_at });
  } catch (error) {
    serverError(res, error);
  }
}

async function logout(req, res) {
  const body = await adminRequest(req, res);
  if (!body) return;
  try {
    const token = (req.headers.authorization || "").slice(7);
    await deleteSession(token);
    setJson(res, 200, { ok: true });
  } catch (error) {
    serverError(res, error);
  }
}

async function session(req, res) {
  const body = await adminRequest(req, res);
  if (!body) return;
  setJson(res, 200, { ok: true });
}

async function status(req, res) {
  const body = await adminRequest(req, res);
  if (!body) return;
  try {
    const client = db();
    const now = nowSec();
    const settings = await client.execute(
      "SELECT global_maintenance, maintenance_message FROM app_settings WHERE id = 1"
    );
    const versions = await client.execute(
      "SELECT version_code, under_maintenance, message FROM version_maintenance ORDER BY version_code"
    );
    const licenses = await client.execute("SELECT status, activated_at, expires_at FROM licenses");
    const counts = { total: 0, unused: 0, active: 0, expired: 0, suspended: 0, used: 0 };
    for (const row of licenses.rows) {
      counts.total++;
      if (row.activated_at !== null && row.activated_at !== undefined) counts.used++;
      if (row.status === "suspended") counts.suspended++;
      else if (row.activated_at === null || row.activated_at === undefined) counts.unused++;
      else if (now >= Number(row.expires_at)) counts.expired++;
      else counts.active++;
    }
    const s = settings.rows[0] || { global_maintenance: 0, maintenance_message: null };
    setJson(res, 200, {
      ok: true,
      global: { enabled: Number(s.global_maintenance) === 1, message: s.maintenance_message || "" },
      versions: versions.rows.map((v) => ({
        version_code: Number(v.version_code),
        enabled: Number(v.under_maintenance) === 1,
        message: v.message || ""
      })),
      counts
    });
  } catch (error) {
    serverError(res, error);
  }
}

// ---------- router: every /api/admin/* request lands here ----------
const ROUTES = {
  "keys/create": createKeys,
  "keys/list": listKeys,
  "keys/suspend": (q, s) => keyAction(q, s, "suspend"),
  "keys/activate": (q, s) => keyAction(q, s, "activate"),
  "keys/delete": (q, s) => keyAction(q, s, "delete"),
  "maintenance/global": maintenanceGlobal,
  "maintenance/version": maintenanceVersion,
  "maintenance/end": maintenanceEnd,
  "login": login,
  "logout": logout,
  "session": session,
  "status": status
};

export default async function handler(req, res) {
  const parts = req.query && req.query.path;
  const route = Array.isArray(parts) ? parts.join("/") : String(parts || "");
  const fn = ROUTES[route];
  if (!fn) {
    setJson(res, 404, { ok: false, reason: "not_found" });
    return;
  }
  return fn(req, res);
}