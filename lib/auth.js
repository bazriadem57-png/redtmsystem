import { safeEqual } from "./crypto.js";
import { setJson } from "./http.js";

export function requireAdmin(req, res) {
  const expected = process.env.ADMIN_TOKEN;
  const header = req.headers.authorization || "";
  const supplied = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!expected || !supplied || !safeEqual(supplied, expected)) {
    setJson(res, 401, { ok: false, reason: "unauthorized" });
    return false;
  }
  return true;
}
