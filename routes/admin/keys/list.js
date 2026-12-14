import { db } from "../../../lib/db.js";
import { decryptKey } from "../../../lib/vault.js";
import { adminRequest } from "../../../lib/admin.js";
import { setJson, serverError } from "../../../lib/http.js";

export default async function handler(req, res) {
  const body = await adminRequest(req, res);
  if (!body) return;
  try {
    const q = typeof body.q === "string" ? body.q.trim().toUpperCase() : "";
    if (q.length > 40) {
      setJson(res, 400, { ok: false, reason: "invalid_input" });
      return;
    }
    const now = Math.floor(Date.now() / 1000);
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
