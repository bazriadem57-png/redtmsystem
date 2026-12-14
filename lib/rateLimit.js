import { db } from "./db.js";

// Fixed one-hour window per id. Default 60 per hour, used by /api/validate.
export async function checkRateLimit(id, now, max = 60) {
  const client = db();
  if (Math.random() < 0.02) {
    await client.execute({
      sql: "DELETE FROM rate_limits WHERE window_start < ?",
      args: [now - 86400]
    });
  }
  const result = await client.execute({
    sql: `INSERT INTO rate_limits (device_id, window_start, count)
          VALUES (?, ?, 1)
          ON CONFLICT(device_id) DO UPDATE SET
            window_start = CASE
              WHEN rate_limits.window_start <= ? THEN excluded.window_start
              ELSE rate_limits.window_start END,
            count = CASE
              WHEN rate_limits.window_start <= ? THEN 1
              ELSE rate_limits.count + 1 END
          RETURNING count`,
    args: [id, now, now - 3600, now - 3600]
  });
  const count = Number(result.rows[0]?.count || 0);
  return { allowed: count <= max, remaining: Math.max(0, max - count) };
}
