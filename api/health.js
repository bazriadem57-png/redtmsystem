import { methodOnly, setJson, rejectBrowserOrigin, serverError } from "../lib/http.js";

export default async function handler(req, res) {
  if (rejectBrowserOrigin(req, res)) return;
  if (!methodOnly(req, res, "GET")) return;
  try {
    setJson(res, 200, { ok: true, time: Math.floor(Date.now() / 1000) });
  } catch (error) {
    serverError(res, error);
  }
}
