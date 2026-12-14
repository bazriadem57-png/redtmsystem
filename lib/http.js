export function setJson(res, status, payload) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(payload));
}

export function methodOnly(req, res, method) {
  if (req.method !== method) {
    setJson(res, 405, { ok: false, reason: "method_not_allowed" });
    return false;
  }
  return true;
}

export async function readJson(req, res, maxBytes = 2048) {
  const declared = Number(req.headers["content-length"] || 0);
  if (declared > maxBytes) {
    setJson(res, 413, { ok: false, reason: "body_too_large" });
    return null;
  }

  if (req.body && typeof req.body === "object" && !Array.isArray(req.body)) {
    if (Buffer.byteLength(JSON.stringify(req.body), "utf8") > maxBytes) {
      setJson(res, 413, { ok: false, reason: "body_too_large" });
      return null;
    }
    return req.body;
  }

  let raw = "";
  for await (const chunk of req) {
    raw += chunk.toString("utf8");
    if (Buffer.byteLength(raw, "utf8") > maxBytes) {
      setJson(res, 413, { ok: false, reason: "body_too_large" });
      return null;
    }
  }

  try {
    const value = JSON.parse(raw || "{}");
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid JSON object");
    return value;
  } catch {
    setJson(res, 400, { ok: false, reason: "invalid_json" });
    return null;
  }
}

export function validString(value, min, max) {
  return typeof value === "string" && value.length >= min && value.length <= max;
}

export function validInteger(value, min, max) {
  return Number.isSafeInteger(value) && value >= min && value <= max;
}

// Blocks cross-site browser requests. Requests from the same host (our own
// admin page) are allowed. The Android app sends no Origin header at all.
export function rejectBrowserOrigin(req, res) {
  if (req.method === "OPTIONS") {
    setJson(res, 403, { ok: false, reason: "origin_not_allowed" });
    return true;
  }
  const origin = req.headers.origin;
  if (origin) {
    let sameHost = false;
    try {
      sameHost = new URL(origin).host === String(req.headers.host || "");
    } catch {
      sameHost = false;
    }
    if (!sameHost) {
      setJson(res, 403, { ok: false, reason: "origin_not_allowed" });
      return true;
    }
  }
  return false;
}

export function serverError(res, error) {
  console.error(error);
  setJson(res, 500, { ok: false, reason: "server_error" });
}
