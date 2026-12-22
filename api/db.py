import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

DB_PATH = os.environ.get("SCAMWATCH_DB_PATH", "scamwatch.db")

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS sites (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    url                TEXT NOT NULL UNIQUE,
    domain             TEXT NOT NULL,
    registrable_domain TEXT NOT NULL,
    source             TEXT,
    first_seen         TEXT NOT NULL,
    last_seen          TEXT,
    current_status     TEXT NOT NULL DEFAULT 'unknown',
    trust_score        INTEGER,
    next_scan_at       TEXT NOT NULL,
    scan_count         INTEGER NOT NULL DEFAULT 0,
    down_at            TEXT,
    lifespan_hours     REAL
);

CREATE INDEX IF NOT EXISTS idx_sites_next_scan
    ON sites (next_scan_at);
CREATE INDEX IF NOT EXISTS idx_sites_registrable
    ON sites (registrable_domain);
CREATE INDEX IF NOT EXISTS idx_sites_status
    ON sites (current_status);

CREATE TABLE IF NOT EXISTS scans (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id        INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    scanned_at     TEXT NOT NULL,
    http_status    INTEGER,
    final_url      TEXT,
    redirect_chain TEXT,
    dns_ips        TEXT,
    domain_age_days INTEGER,
    registrar      TEXT,
    title          TEXT,
    signals        TEXT NOT NULL DEFAULT '[]',
    trust_score    INTEGER,
    status         TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_site_time
    ON scans (site_id, scanned_at DESC);

CREATE TABLE IF NOT EXISTS rdap_cache (
    registrable_domain TEXT PRIMARY KEY,
    registration_date  TEXT,
    registrar          TEXT,
    updated_at         TEXT NOT NULL
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def get_conn(path: str | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(path or DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    # DELETE journal avoids -wal/-shm files that would otherwise need committing.
    conn.execute("PRAGMA journal_mode = DELETE")
    conn.executescript(SCHEMA)
    conn.commit()


@contextmanager
def db_session(path: str | None = None):
    conn = get_conn(path)
    try:
        init_db(conn)
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
