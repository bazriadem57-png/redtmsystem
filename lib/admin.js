import { requireAdmin } from "./auth.js";
import { methodOnly, readJson, rejectBrowserOrigin } from "./http.js";

export async function adminRequest(req, res) {
  if (rejectBrowserOrigin(req, res)) return null;
  if (!methodOnly(req, res, "POST")) return null;
  if (!(await requireAdmin(req, res))) return null;
  return await readJson(req, res);
}
