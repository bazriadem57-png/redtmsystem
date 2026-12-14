import crypto from "node:crypto";

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
export const KEY_PATTERN = /^NX-[A-Z0-9]{4}(-[A-Z0-9]{4}){3}$/;

export function hashKey(key) {
  return crypto.createHash("sha256").update(key, "utf8").digest("hex");
}

// Format: NX-XXXX-XXXX-XXXX-XXXX (22 characters)
export function generateKey() {
  const bytes = crypto.randomBytes(16);
  let s = "";
  for (let i = 0; i < 16; i++) s += ALPHABET[bytes[i] % ALPHABET.length];
  return `NX-${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}`;
}

export function safeEqual(a, b) {
  const left = crypto.createHash("sha256").update(String(a), "utf8").digest();
  const right = crypto.createHash("sha256").update(String(b), "utf8").digest();
  return crypto.timingSafeEqual(left, right);
}
