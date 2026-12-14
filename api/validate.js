import { db } from "../lib/db.js";
import { KEY_PATTERN } from "../lib/crypto.js";
import { hashKey } from "../lib/crypto.js";
import { checkRateLimit } from "../lib/rateLimit.js";
import { methodOnly, readJson, setJson, validInteger, validString, rejectBrowserOrigin, serverError } from "../lib/http.js";

export default async function handler(req, res) {
  if (rejectBrowserOrigin(req, res)) return;
  if (!methodOnly(req, res, "POST")) return;

  try {
    const body = await readJson(req, res);
    if (!body) return;
    const { key, device_id, app_version } = body;
    if (!validString(key, 22, 22) || !KEY_PATTERN.test(key) ||
        !validString(device_id, 8, 128) || !validInteger(app_version, 1, 2147483647)) {
      setJson(res, 400, { ok: false, reason: "invalid_input" });
      return;
    }

    const now = Math.floor(Date.now() / 1000);
    const limit = await checkRateLimit(device_id, now);
    if (!limit.allowed) {
      setJson(res, 429, { ok: false, reason: "rate_limited" });
      return;
    }

    const client = db();
    await client.execute({
      sql: "UPDATE devices SET last_seen = ?, app_version = ? WHERE device_id = ?",
      args: [now, app_version, device_id]
    });
    const found = await client.execute({
      sql: "SELECT key_hash, plan, duration_sec, status, device_id, activated_at, expires_at FROM licenses WHERE key_hash = ? LIMIT 1",
      args: [hashKey(key)]
    });
    if (!found.rows.length) {
      setJson(res, 200, { ok: false, reason: "invalid" });
      return;
    }

    let license = found.rows[0];
    if (license.status === "suspended") {
      setJson(res, 200, { ok: false, reason: "suspended" });
      return;
    }

    if (license.activated_at === null || license.activated_at === undefined) {
      await client.execute({
        sql: `UPDATE licenses SET device_id = ?, activated_at = ?, expires_at = ?
              WHERE key_hash = ? AND activated_at IS NULL`,
        args: [device_id, now, now + Number(license.duration_sec), hashKey(key)]
      });
      const refreshed = await client.execute({
        sql: "SELECT status, device_id, activated_at, expires_at FROM licenses WHERE key_hash = ?",
        args: [hashKey(key)]
      });
      if (!refreshed.rows.length) {
        setJson(res, 200, { ok: false, reason: "invalid" });
        return;
      }
      license = { ...license, ...refreshed.rows[0] };
    }

    if (license.device_id && license.device_id !== device_id) {
      setJson(res, 200, { ok: false, reason: "device_mismatch" });
      return;
    }
    if (license.expires_at === null || now >= Number(license.expires_at)) {
      setJson(res, 200, { ok: false, reason: "expired" });
      return;
    }

    const settingsResult = await client.execute(
      "SELECT global_maintenance, maintenance_message, min_version FROM app_settings WHERE id = 1"
    );
    const settings = settingsResult.rows[0] || {
      global_maintenance: 0, maintenance_message: null, min_version: 1
    };

    if (Number(settings.global_maintenance) === 1) {
      setJson(res, 200, { ok: false, reason: "maintenance", message: settings.maintenance_message || "App maintenance" });
      return;
    }

    const versionResult = await client.execute({
      sql: "SELECT under_maintenance, message FROM version_maintenance WHERE version_code = ?",
      args: [app_version]
    });
    if (versionResult.rows.length && Number(versionResult.rows[0].under_maintenance) === 1) {
      setJson(res, 200, { ok: false, reason: "maintenance", message: versionResult.rows[0].message || "Version maintenance" });
      return;
    }

    if (app_version < Number(settings.min_version)) {
      setJson(res, 200, { ok: false, reason: "update_required" });
      return;
    }

    const expiresAt = Number(license.expires_at);
    setJson(res, 200, {
      ok: true,
      expires_at: expiresAt,
      server_time: now,
      seconds_left: expiresAt - now
    });
  } catch (error) {
    serverError(res, error);
  }
}
