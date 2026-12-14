import { adminRequest } from "../../lib/admin.js";
import { setJson } from "../../lib/http.js";

export default async function handler(req, res) {
  const body = await adminRequest(req, res);
  if (!body) return;
  setJson(res, 200, { ok: true });
}
