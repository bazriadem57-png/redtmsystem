-- Run these statements one by one in Turso > database > SQL Console.
-- If a statement says "duplicate column" or "already exists", skip it and continue.

CREATE TABLE IF NOT EXISTS licenses (
  key_hash TEXT PRIMARY KEY,
  plan TEXT NOT NULL,
  duration_sec INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  device_id TEXT,
  activated_at INTEGER,
  expires_at INTEGER
);

CREATE TABLE IF NOT EXISTS devices (
  device_id TEXT PRIMARY KEY,
  fcm_token TEXT NOT NULL,
  app_version INTEGER NOT NULL,
  last_seen INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS app_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  global_maintenance INTEGER NOT NULL DEFAULT 0,
  maintenance_message TEXT,
  min_version INTEGER NOT NULL DEFAULT 1
);

INSERT OR IGNORE INTO app_settings (id) VALUES (1);

CREATE TABLE IF NOT EXISTS version_maintenance (
  version_code INTEGER PRIMARY KEY,
  under_maintenance INTEGER NOT NULL DEFAULT 0,
  message TEXT
);

CREATE TABLE IF NOT EXISTS rate_limits (
  device_id TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL
);

-- New in v2:
ALTER TABLE licenses ADD COLUMN key_enc TEXT;
ALTER TABLE licenses ADD COLUMN created_at INTEGER;

CREATE TABLE IF NOT EXISTS admin_sessions (
  token_hash TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_exp ON admin_sessions(expires_at);
