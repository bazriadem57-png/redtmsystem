import { db } from "../../../lib/db.js";
import { KEY_PATTERN } from "../../../lib/crypto.js";
import { hashKey } from "../../../lib/crypto.js";
import { sendToDevice } from "../../../lib/fcm.js";
import { adminRequest } from "../../../lib/admin.js";
import { setJson, validString, serverError } from "../../../lib/http.js";

export default async function handler(req, res) {
  const body = await adminRequest(req, res);
  if (!body) return;
  try {
    if (!validString(body.key, 22, 22) || !KEY_PATTERN.test(body.key)) {
      setJson(res, 400, { ok: false, reason: "invalid_input" });
      return;
    }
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
    await client.execute({
      sql: `UPDATE licenses SET status = 'suspended' WHERE key_hash = ?`,
      args: [hash]
    });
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
