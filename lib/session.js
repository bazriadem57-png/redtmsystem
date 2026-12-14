import crypto from "node:crypto";
import { db } from "./db.js";
import { hashKey } from "./crypto.js";

// Sessions are random tokens. Only their SHA-256 is stored.
export async function createSession(remember) {
  const token = crypto.randomBytes(32).toString("hex");
  const now = Math.floor(Date.now() / 1000);
  const ttl = remember ? 30 * 86400 : 12 * 3600;
  const expiresAt = now + ttl;
  await db().execute({
    sql: "INSERT INTO admin_sessions (token_hash, expires_at) VALUES (?, ?)",
    args: [hashKey(token), expiresAt]
  });
  return { token, expires_at: expiresAt };
}

export async function verifySession(token) {
  const now = Math.floor(Date.now() / 1000);
  const result = await db().execute({
    sql: "SELECT expires_at FROM admin_sessions WHERE token_hash = ? LIMIT 1",
    args: [hashKey(token)]
  });
  if (!result.rows.length) return false;
  return Number(result.rows[0].expires_at) > now;
}

export async function deleteSession(token) {
  await db().execute({
    sql: "DELETE FROM admin_sessions WHERE token_hash = ?",
    args: [hashKey(token)]
  });
}

export async function cleanupSessions() {
  const now = Math.floor(Date.now() / 1000);
  await db().execute({ sql: "DELETE FROM admin_sessions WHERE expires_at < ?", args: [now] });
}
