import { GoogleAuth } from "google-auth-library";
import { db } from "./db.js";

let authClient;
let cachedToken = null;
let tokenExpiry = 0;

function serviceAccount() {
  const raw = process.env.FIREBASE_SERVICE_ACCOUNT;
  if (!raw) throw new Error("FIREBASE_SERVICE_ACCOUNT is missing");
  const parsed = JSON.parse(raw);
  if (!parsed.project_id || !parsed.client_email || !parsed.private_key) {
    throw new Error("Firebase service account JSON is incomplete");
  }
  return parsed;
}

async function accessToken() {
  const now = Date.now();
  if (cachedToken && tokenExpiry > now + 60000) return cachedToken;

  const account = serviceAccount();
  if (!authClient) {
    authClient = new GoogleAuth({
      credentials: account,
      scopes: ["https://www.googleapis.com/auth/firebase.messaging"]
    });
  }
  const client = await authClient.getClient();
  const result = await client.getAccessToken();
  const token = typeof result === "string" ? result : result.token;
  if (!token) throw new Error("Unable to obtain Firebase access token");
  cachedToken = token;
  tokenExpiry = now + 50 * 60 * 1000;
  return token;
}

function cleanData(data) {
  const out = {};
  for (const [key, value] of Object.entries(data)) out[key] = String(value);
  return out;
}

// One HTTP call to FCM HTTP v1. Throws on failure, with error.unregistered set
// when the target token no longer exists on the device.
async function postMessage(message) {
  const account = serviceAccount();
  const bearer = await accessToken();
  const response = await fetch(
    `https://fcm.googleapis.com/v1/projects/${encodeURIComponent(account.project_id)}/messages:send`,
    {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${bearer}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ message })
    }
  );

  if (!response.ok) {
    const bodyText = await response.text();
    const error = new Error(`FCM request failed (${response.status})`);
    error.status = response.status;
    error.unregistered = bodyText.includes("UNREGISTERED") ||
      bodyText.includes("registration-token-not-registered");
    throw error;
  }
  return true;
}

// Targeted message to one device (used by check_now after suspend/activate/delete).
export async function sendToDevice(device, data) {
  if (!device || !device.fcm_token) return false;
  try {
    await postMessage({
      token: device.fcm_token,
      data: cleanData(data),
      android: { priority: "HIGH" }
    });
    return true;
  } catch (error) {
    if (error.unregistered) {
      await db().execute({
        sql: "DELETE FROM devices WHERE device_id = ?",
        args: [device.device_id]
      });
    } else {
      console.error(error);
    }
    return false;
  }
}

// Topic message: ONE call reaches every device subscribed to the topic.
// Used for maintenance so the server never loops over devices.
export async function sendToTopic(topic, data) {
  await postMessage({
    topic,
    data: cleanData(data),
    android: { priority: "HIGH" }
  });
  return true;
}
