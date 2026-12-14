import { checkRateLimit } from "../../lib/rateLimit.js";
import { createSession } from "../../lib/session.js";
import { safeEqual } from "../../lib/crypto.js";
import { methodOnly, readJson, rejectBrowserOrigin, setJson, validString, serverError } from "../../lib/http.js";

export default async function handler(req, res) {
  if (rejectBrowserOrigin(req, res)) return;
  if (!methodOnly(req, res, "POST")) return;
  try {
    const body = await readJson(req, res);
    if (!body) return;
    const { password, remember } = body;
    if (!validString(password, 1, 200) || typeof remember !== "boolean") {
      setJson(res, 400, { ok: false, reason: "invalid_input" });
      return;
    }
    const now = Math.floor(Date.now() / 1000);
    const limit = await checkRateLimit("admin-login", now, 20);
    if (!limit.allowed) {
      setJson(res, 429, { ok: false, reason: "rate_limited" });
      return;
    }
    const expected = process.env.ADMIN_PASSWORD;
    if (!expected || !safeEqual(password, expected)) {
      setJson(res, 401, { ok: false, reason: "bad_password" });
      return;
    }
    const session = await createSession(remember);
    setJson(res, 200, { ok: true, token: session.token, expires_at: session.expires_at });
  } catch (error) {
    serverError(res, error);
  }
}
