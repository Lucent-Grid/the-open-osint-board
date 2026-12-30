"""Central SQLite store (backend/data/toob_central.db)."""

import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  mac_address TEXT UNIQUE,              -- NULL when only the IP is known (routed subnets)
  current_ip TEXT,
  hostname TEXT DEFAULT '',
  vendor TEXT DEFAULT '',
  os_guess TEXT DEFAULT '',
  os_accuracy INTEGER DEFAULT 0,
  category TEXT DEFAULT '',
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  ip_last_seen TEXT,
  last_scanned TEXT,
  discovery_source TEXT DEFAULT '',     -- Passive / Active / Both
  online INTEGER DEFAULT 1,
  acknowledged INTEGER DEFAULT 0,       -- 0 = new/unreviewed ("rogue") device
  risk_score INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_devices_ip ON devices(current_ip);

CREATE TABLE IF NOT EXISTS services (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  port INTEGER NOT NULL,
  protocol TEXT NOT NULL,
  state TEXT NOT NULL,
  service_name TEXT DEFAULT '',
  product TEXT DEFAULT '',
  version TEXT DEFAULT '',
  cpe TEXT DEFAULT '',                  -- space separated when nmap reports several
  banner TEXT DEFAULT '',
  last_verified TEXT,
  UNIQUE(device_id, port, protocol)
);

CREATE TABLE IF NOT EXISTS device_vulnerabilities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
  cve_id TEXT NOT NULL,
  cvss_score REAL,
  severity TEXT DEFAULT '',
  description TEXT DEFAULT '',
  is_kev INTEGER DEFAULT 0,
  has_exploit INTEGER DEFAULT 0,
  note TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Open',  -- Open / Mitigated / False Positive
  auto_closed INTEGER DEFAULT 0,        -- closed by a rescan, not by an analyst
  updated_by TEXT DEFAULT '',
  detected_at TEXT NOT NULL,
  UNIQUE(service_id, cve_id)
);
CREATE INDEX IF NOT EXISTS ix_vulns_device ON device_vulnerabilities(device_id);

CREATE TABLE IF NOT EXISTS scan_jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  triggered_by TEXT NOT NULL,
  target_cidr TEXT NOT NULL,
  scan_type TEXT NOT NULL,              -- discovery / full / host
  status TEXT NOT NULL,                 -- Queued / Running / Completed / Failed / Cancelled
  detail TEXT DEFAULT '',
  hosts_found INTEGER DEFAULT 0,
  created_at TEXT NOT NULL,
  started_at TEXT,
  completed_at TEXT
);

CREATE TABLE IF NOT EXISTS device_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  description TEXT NOT NULL,
  timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_events_device ON device_events(device_id, id);

-- Problems other than version-matched CVEs: end-of-life software, weak
-- configuration, directly confirmed vulnerabilities
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  service_id INTEGER REFERENCES services(id) ON DELETE CASCADE,   -- NULL = whole device
  key TEXT NOT NULL,
  kind TEXT NOT NULL,                   -- End of life / Weakness / Confirmed / Unverified
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  detail TEXT DEFAULT '',
  fix TEXT DEFAULT '',
  cve TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Open',
  auto_closed INTEGER DEFAULT 0,
  updated_by TEXT DEFAULT '',
  detected_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_findings ON findings(device_id, COALESCE(service_id,0), key);

CREATE TABLE IF NOT EXISTS passive_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp TEXT NOT NULL,
  kind TEXT NOT NULL,
  ip TEXT, mac TEXT,
  device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
  detail TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cpe_cache (
  cpe TEXT PRIMARY KEY, fetched_at TEXT NOT NULL, cves TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);

-- Shared analyst workspace: cases, reports, watchlist, actors, campaigns, custom IOCs
CREATE TABLE IF NOT EXISTS workspace_items (
  collection TEXT NOT NULL,
  item_id TEXT NOT NULL,
  data TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  rev INTEGER NOT NULL,
  seq INTEGER NOT NULL,
  seed INTEGER NOT NULL DEFAULT 0,      -- untouched sample record shipped with TOOB
  deleted INTEGER NOT NULL DEFAULT 0,
  updated_by TEXT DEFAULT '',
  updated_at TEXT NOT NULL,
  PRIMARY KEY (collection, item_id)
);
CREATE INDEX IF NOT EXISTS ix_ws_rev ON workspace_items(rev);
"""


# Columns added after 3.0: (table, column, definition)
ADDED = [("devices", "os_release", "TEXT DEFAULT ''"),      # exact release, e.g. "ubuntu 20.04"
         ("devices", "os_cpe", "TEXT DEFAULT ''"),
         ("devices", "os_manual", "TEXT DEFAULT ''"),       # set by an operator, wins over detection
         ("devices", "coverage", "TEXT DEFAULT ''")]        # JSON: what the last scan covered


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class CentralDB:
    """One connection per thread; writers are serialised by a lock so scans,
    the passive listener and API calls never hit 'database is locked'."""

    def __init__(self, path, schema=SCHEMA, added=ADDED):
        self.path = str(path)
        self._local = threading.local()
        self._wlock = threading.RLock()
        with self._wlock:
            self._conn().executescript(schema)
            for table, col, spec in added:
                if col not in [r["name"] for r in self.all(f"PRAGMA table_info({table})")]:
                    self._conn().execute(f"ALTER TABLE {table} ADD COLUMN {col} {spec}")

    def _conn(self):
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=30, isolation_level=None)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
            c.execute("PRAGMA foreign_keys=ON")
            self._local.conn = c
        return c

    def all(self, sql, args=()):
        return [dict(r) for r in self._conn().execute(sql, args).fetchall()]

    def one(self, sql, args=()):
        r = self._conn().execute(sql, args).fetchone()
        return dict(r) if r else None

    @contextmanager
    def tx(self):
        """Atomic write transaction. Re-entrant within a thread."""
        with self._wlock:
            c = self._conn()
            if c.in_transaction:
                yield c
                return
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
            except BaseException:
                c.execute("ROLLBACK")
                raise
            c.execute("COMMIT")

    def get_setting(self, key, default=None):
        r = self.one("SELECT value FROM settings WHERE key=?", (key,))
        return r["value"] if r else default

    def set_setting(self, key, value):
        with self.tx() as c:
            c.execute("INSERT INTO settings(key,value) VALUES(?,?) "
                      "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
