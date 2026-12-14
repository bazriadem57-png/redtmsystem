// إرسال إشعار صامت عبر FCM HTTP v1. المفتاح السري يبقى في السيرفر فقط.
const enc = new TextEncoder();
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
let cache = { token: null, exp: 0 };

async function accessToken(sa) {
  if (cache.token && Date.now() < cache.exp) return cache.token;
  const now = Math.floor(Date.now() / 1000);
  const part = (o) => b64(enc.encode(JSON.stringify(o)));
  const unsigned = part({ alg: "RS256", typ: "JWT" }) + "." + part({
    iss: sa.client_email,
    scope: "https://www.googleapis.com/auth/firebase.messaging",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600,
  });
  const der = Uint8Array.from(atob(sa.private_key.replace(/-----[^-]+-----|\s/g, "")), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const jwt = unsigned + "." + b64(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(unsigned)));
  const r = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: jwt }),
  });
  if (!r.ok) throw new Error("oauth " + r.status);
  const d = await r.json();
  cache = { token: d.access_token, exp: Date.now() + (d.expires_in - 120) * 1000 };
  return cache.token;
}

export async function pushTopic(env, topic) {
  if (!env.FCM_SERVICE_ACCOUNT) return;
  const sa = JSON.parse(env.FCM_SERVICE_ACCOUNT);
  const r = await fetch(`https://fcm.googleapis.com/v1/projects/${sa.project_id}/messages:send`, {
    method: "POST",
    headers: { Authorization: "Bearer " + (await accessToken(sa)), "Content-Type": "application/json" },
    body: JSON.stringify({ message: { topic, data: { type: "refresh" }, android: { priority: "high" } } }),
  });
  if (!r.ok) throw new Error("send " + r.status + " " + (await r.text()));
}
