import createKey from "../../routes/admin/keys/create.js";
import listKeys from "../../routes/admin/keys/list.js";
import suspendKey from "../../routes/admin/keys/suspend.js";
import activateKey from "../../routes/admin/keys/activate.js";
import deleteKey from "../../routes/admin/keys/delete.js";
import maintGlobal from "../../routes/admin/maintenance/global.js";
import maintVersion from "../../routes/admin/maintenance/version.js";
import maintEnd from "../../routes/admin/maintenance/end.js";
import login from "../../routes/admin/login.js";
import logout from "../../routes/admin/logout.js";
import session from "../../routes/admin/session.js";
import status from "../../routes/admin/status.js";

const ROUTES = {
  "keys/create": createKey,
  "keys/list": listKeys,
  "keys/suspend": suspendKey,
  "keys/activate": activateKey,
  "keys/delete": deleteKey,
  "maintenance/global": maintGlobal,
  "maintenance/version": maintVersion,
  "maintenance/end": maintEnd,
  "login": login,
  "logout": logout,
  "session": session,
  "status": status
};

export default async function handler(req, res) {
  const parts = req.query && req.query.path;
  const route = Array.isArray(parts) ? parts.join("/") : String(parts || "");
  const fn = ROUTES[route];
  if (!fn) {
    res.statusCode = 404;
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.end(JSON.stringify({ ok: false, reason: "not_found" }));
    return;
  }
  return fn(req, res);
}
