import { db } from "../lib/db.js";
import { methodOnly, readJson, setJson, validInteger, validString, rejectBrowserOrigin, serverError } from "../lib/http.js";

export default async function handler(req, res) {
  if (rejectBrowserOrigin(req, res)) return;
  if (!methodOnly(req, res, "POST")) return;
  try {
    const body = await readJson(req, res);
    if (!body) return;
    const { device_id, fcm_token, app_version } = body;
    if (!validString(device_id, 8, 128) || !validString(fcm_token, 20, 4096) ||
        !validInteger(app_version, 1, 2147483647)) {
      setJson(res, 400, { ok: false, reason: "invalid_input" });
      return;
    }
    const now = Math.floor(Date.now() / 1000);
    await db().execute({
      sql: `INSERT INTO devices (device_id, fcm_token, app_version, last_seen)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(device_id) DO UPDATE SET
              fcm_token = excluded.fcm_token,
              app_version = excluded.app_version,
              last_seen = excluded.last_seen`,
      args: [device_id, fcm_token, app_version, now]
    });
    setJson(res, 200, { ok: true });
  } catch (error) {
    serverError(res, error);
  }
}
