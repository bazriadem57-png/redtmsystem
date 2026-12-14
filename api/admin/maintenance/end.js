import { db } from "../../../lib/db.js";
import { sendToTopic } from "../../../lib/fcm.js";
import { adminRequest } from "../../../lib/admin.js";
import { setJson, validInteger, serverError } from "../../../lib/http.js";

export default async function handler(req, res) {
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
