import { db } from "../lib/db.js";

const statements = [
  `CREATE TABLE IF NOT EXISTS licenses (
    key_hash TEXT PRIMARY KEY,
    plan TEXT NOT NULL,
    duration_sec INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    device_id TEXT,
    activated_at INTEGER,
    expires_at INTEGER
  )`,
  `CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    fcm_token TEXT NOT NULL,
    app_version INTEGER NOT NULL,
    last_seen INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS app_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    global_maintenance INTEGER NOT NULL DEFAULT 0,
    maintenance_message TEXT,
    min_version INTEGER NOT NULL DEFAULT 1
  )`,
  `INSERT OR IGNORE INTO app_settings (id) VALUES (1)`,
  `CREATE TABLE IF NOT EXISTS version_maintenance (
    version_code INTEGER PRIMARY KEY,
    under_maintenance INTEGER NOT NULL DEFAULT 0,
    message TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS rate_limits (
    device_id TEXT PRIMARY KEY,
    window_start INTEGER NOT NULL,
    count INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_licenses_device_id ON licenses(device_id)`,
  `CREATE INDEX IF NOT EXISTS idx_devices_app_version ON devices(app_version)`,
  `CREATE INDEX IF NOT EXISTS idx_devices_fcm_token ON devices(fcm_token)`
];

try {
  await db().batch(statements.map((sql) => ({ sql, args: [] })), "write");
  console.log("Database initialized successfully.");
} catch (error) {
  console.error(error);
  process.exitCode = 1;
}
