import { db } from "../../../lib/db.js";
import { sendToTopic } from "../../../lib/fcm.js";
import { adminRequest } from "../../../lib/admin.js";
import { setJson, validInteger, validString, serverError } from "../../../lib/http.js";

export default async function handler(req, res) {
  const body = await adminRequest(req, res);
  if (!body) return;
  try {
    if (!validInteger(body.version_code, 1, 2147483647) || typeof body.enabled !== "boolean" ||
        (body.message !== undefined && !validString(body.message, 1, 500)) ||
        (body.seconds !== undefined && !validInteger(body.seconds, 1, 60))) {
      setJson(res, 400, { ok: false, reason: "invalid_input" });
      return;
    }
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
