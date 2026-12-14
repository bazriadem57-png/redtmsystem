import { db } from "../../../lib/db.js";
import { sendToTopic } from "../../../lib/fcm.js";
import { adminRequest } from "../../../lib/admin.js";
import { setJson, validInteger, validString, serverError } from "../../../lib/http.js";

export default async function handler(req, res) {
  const body = await adminRequest(req, res);
  if (!body) return;
  try {
    if (typeof body.enabled !== "boolean" ||
        (body.message !== undefined && !validString(body.message, 1, 500)) ||
        (body.seconds !== undefined && !validInteger(body.seconds, 1, 60))) {
      setJson(res, 400, { ok: false, reason: "invalid_input" });
      return;
    }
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
