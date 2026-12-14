import { db } from "../../lib/db.js";
import { adminRequest } from "../../lib/admin.js";
import { setJson, serverError } from "../../lib/http.js";

export default async function handler(req, res) {
  const body = await adminRequest(req, res);
  if (!body) return;
  try {
    const client = db();
    const now = Math.floor(Date.now() / 1000);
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
