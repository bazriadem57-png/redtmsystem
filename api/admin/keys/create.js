import { db } from "../../../lib/db.js";
import { generateKey, hashKey } from "../../../lib/crypto.js";
import { encryptKey } from "../../../lib/vault.js";
import { adminRequest } from "../../../lib/admin.js";
import { setJson, validInteger, validString, serverError } from "../../../lib/http.js";

export default async function handler(req, res) {
  const body = await adminRequest(req, res);
  if (!body) return;
  try {
    const { plan, duration_sec, count } = body;
    if (!validString(plan, 1, 40) || !validInteger(duration_sec, 1, 315360000) ||
        !validInteger(count, 1, 100)) {
      setJson(res, 400, { ok: false, reason: "invalid_input" });
      return;
    }
    const now = Math.floor(Date.now() / 1000);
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
