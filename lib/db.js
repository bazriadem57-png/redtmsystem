import { createClient } from "@libsql/client";

let client;

export function db() {
  if (!client) {
    const url = process.env.TURSO_DATABASE_URL;
    const authToken = process.env.TURSO_AUTH_TOKEN;
    if (!url || !authToken) throw new Error("Database environment is not configured");
    client = createClient({ url, authToken });
  }
  return client;
}
