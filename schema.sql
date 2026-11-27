CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, time TEXT NOT NULL, action TEXT NOT NULL,
    details TEXT NOT NULL, service TEXT
);
CREATE TABLE IF NOT EXISTS services (
    id TEXT PRIMARY KEY, version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS baselines (
    service TEXT NOT NULL REFERENCES services(id), version INTEGER NOT NULL,
    time TEXT NOT NULL, config TEXT NOT NULL, PRIMARY KEY(service, version)
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY, service TEXT NOT NULL REFERENCES services(id),
    time TEXT NOT NULL, source TEXT NOT NULL, status TEXT NOT NULL,
    count INTEGER, details TEXT NOT NULL, live_hash TEXT, version INTEGER NOT NULL,
    rules_hash TEXT
);
CREATE INDEX IF NOT EXISTS scans_by_service ON scans(service, id DESC);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY, service TEXT NOT NULL REFERENCES services(id),
    path TEXT NOT NULL, kind TEXT NOT NULL, expected TEXT NOT NULL, actual TEXT NOT NULL,
    severity TEXT NOT NULL, policy TEXT NOT NULL, reason TEXT NOT NULL,
    detected TEXT NOT NULL, last_seen TEXT NOT NULL, resolved TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_incident ON incidents(service, path)
    WHERE resolved IS NULL;
CREATE TABLE IF NOT EXISTS plans (
    id INTEGER PRIMARY KEY, service TEXT NOT NULL REFERENCES services(id),
    version INTEGER NOT NULL, live_hash TEXT NOT NULL, rules_hash TEXT NOT NULL,
    mode TEXT NOT NULL, changes TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS operations (
    id INTEGER PRIMARY KEY, service TEXT NOT NULL REFERENCES services(id),
    time TEXT NOT NULL, action TEXT NOT NULL, status TEXT NOT NULL,
    details TEXT NOT NULL, before_bytes BLOB, proposed BLOB,
    rollback_of INTEGER REFERENCES operations(id), plan INTEGER REFERENCES plans(id),
    health_required INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS scheduled_holds (
    service TEXT PRIMARY KEY REFERENCES services(id), operation INTEGER NOT NULL REFERENCES operations(id),
    live_hash TEXT NOT NULL, version INTEGER NOT NULL, rules_hash TEXT NOT NULL, health_required INTEGER NOT NULL
);
