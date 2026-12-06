-- Initial schema for LAN Device Radar

CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mac_address TEXT NOT NULL UNIQUE,
    ip_address TEXT NOT NULL,
    hostname TEXT,
    vendor TEXT NOT NULL DEFAULT 'Unknown Vendor',
    open_ports_json TEXT NOT NULL DEFAULT '[]',
    is_trusted INTEGER NOT NULL DEFAULT 0 CHECK (is_trusted IN (0, 1)),
    custom_label TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    last_status TEXT NOT NULL DEFAULT 'online' CHECK (last_status IN ('online', 'offline'))
);

CREATE TABLE IF NOT EXISTS scan_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cidr TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    hosts_scanned INTEGER NOT NULL DEFAULT 0,
    devices_online INTEGER NOT NULL DEFAULT 0,
    new_devices_found INTEGER NOT NULL DEFAULT 0,
    alerts_triggered INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'failed'))
);

CREATE TABLE IF NOT EXISTS device_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    alert_type TEXT NOT NULL CHECK (alert_type IN ('unknown_device', 'ip_changed')),
    detail TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0, 1)),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(last_status);
CREATE INDEX IF NOT EXISTS idx_devices_trusted ON devices(is_trusted);
CREATE INDEX IF NOT EXISTS idx_alerts_device_id ON device_alerts(device_id);
CREATE INDEX IF NOT EXISTS idx_alerts_ack_created ON device_alerts(acknowledged, created_at DESC);
