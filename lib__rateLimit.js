import { db } from "./db.js";

// Per-device limit on /api/validate. Set high enough that normal app opens
// and occasional check_now pushes never hit it.
const MAX_PER_HOUR = 60;

export async function checkRateLimit(deviceId, now) {
  const client = db();
  // Cheap cleanup: about 2% of requests remove rows older than a day.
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
    args: [deviceId, now, now - 3600, now - 3600]
  });
  const count = Number(result.rows[0]?.count || 0);
  return { allowed: count <= MAX_PER_HOUR, remaining: Math.max(0, MAX_PER_HOUR - count) };
}
