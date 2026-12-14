import { deleteSession } from "../../lib/session.js";
import { adminRequest } from "../../lib/admin.js";
import { setJson, serverError } from "../../lib/http.js";

export default async function handler(req, res) {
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
