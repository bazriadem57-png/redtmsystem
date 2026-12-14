import { safeEqual } from "./crypto.js";
import { setJson } from "./http.js";
import { verifySession } from "./session.js";

// Accepts either the ADMIN_TOKEN (for the CLI) or a valid panel session token.
export async function requireAdmin(req, res) {
  const header = req.headers.authorization || "";
  const supplied = header.startsWith("Bearer ") ? header.slice(7) : "";
  let ok = false;
  if (supplied) {
    const adminToken = process.env.ADMIN_TOKEN;
    if (adminToken && safeEqual(supplied, adminToken)) ok = true;
    else ok = await verifySession(supplied);
  }
  if (!ok) {
    setJson(res, 401, { ok: false, reason: "unauthorized" });
    return false;
  }
  return true;
}
