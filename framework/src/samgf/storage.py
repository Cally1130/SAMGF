"""SQLite reference persistence. Production deployments need hardened database governance."""
import sqlite3
from contextlib import contextmanager

SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS people (
 person_key TEXT PRIMARY KEY,
 active INTEGER NOT NULL CHECK(active IN (0,1))
);
CREATE TABLE IF NOT EXISTS memberships (
 person_key TEXT NOT NULL REFERENCES people(person_key),
 organization TEXT NOT NULL, department TEXT NOT NULL,
 role TEXT NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 PRIMARY KEY(person_key, organization, department, role)
);
CREATE TABLE IF NOT EXISTS legacy_links (
 legacy_id TEXT PRIMARY KEY, person_key TEXT NOT NULL REFERENCES people(person_key)
);
CREATE TABLE IF NOT EXISTS records (
 record_id TEXT PRIMARY KEY, organization TEXT NOT NULL,
 department TEXT NOT NULL, payload TEXT NOT NULL,
 data_level INTEGER NOT NULL DEFAULT 1 CHECK(data_level BETWEEN 1 AND 4),
 record_type TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit_events (
 sequence INTEGER PRIMARY KEY AUTOINCREMENT,
 event_id TEXT NOT NULL UNIQUE, schema_version TEXT NOT NULL,
 occurred_at TEXT NOT NULL, actor TEXT NOT NULL, actor_type TEXT NOT NULL,
 on_behalf_of TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL,
 organization TEXT NOT NULL, department TEXT NOT NULL,
 resource_id TEXT NOT NULL, data_level INTEGER NOT NULL,
 source_module TEXT NOT NULL, allowed INTEGER NOT NULL,
 reason TEXT NOT NULL, policy_version TEXT NOT NULL,
 correlation_id TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS migration_batches (
 batch_id TEXT PRIMARY KEY, organization TEXT NOT NULL, department TEXT NOT NULL,
 approved_by TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('executed','rolled_back'))
);
CREATE TABLE IF NOT EXISTS migration_steps (
 batch_id TEXT NOT NULL REFERENCES migration_batches(batch_id), seq INTEGER NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('link','membership')), legacy_id TEXT, person_key TEXT NOT NULL,
 organization TEXT, department TEXT, role TEXT, prev_enabled INTEGER,
 PRIMARY KEY(batch_id, seq)
);
CREATE TABLE IF NOT EXISTS lifecycle_events (
 event_id TEXT PRIMARY KEY, person_key TEXT NOT NULL,
 effective_date TEXT NOT NULL, status TEXT NOT NULL, source TEXT NOT NULL
);
"""

class Database:
    def __init__(self, path=":memory:"):
        self.connection = sqlite3.connect(path)
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript(SCHEMA)
        cols = {r["name"] for r in self.connection.execute("PRAGMA table_info(records)")}
        if "record_type" not in cols:   # database file created before record types existed
            self.connection.execute("ALTER TABLE records ADD COLUMN record_type TEXT NOT NULL DEFAULT ''")

    @contextmanager
    def transaction(self):
        with self.connection:
            yield self.connection

    def close(self):
        self.connection.close()
