import os
import sqlite3
import tempfile
import threading
import time
from contextlib import contextmanager

import httpx

DB_URL = os.environ.get(
    "SCAMWATCH_DB_URL",
    "https://raw.githubusercontent.com/Neon727/ScamWatch/database/scamwatch.db",
)
CACHE_TTL = int(os.environ.get("SCAMWATCH_DB_TTL", "300"))

_local_path: str | None = None
_last_fetch: float = 0.0
_lock = threading.Lock()


def _fetch() -> str:
    with httpx.Client(timeout=20.0, follow_redirects=True) as client:
        r = client.get(DB_URL)
        r.raise_for_status()
        fd, path = tempfile.mkstemp(prefix="scamwatch-", suffix=".db")
        with os.fdopen(fd, "wb") as f:
            f.write(r.content)
        return path


def get_db_path() -> str:
    global _local_path, _last_fetch
    with _lock:
        now = time.time()
        if _local_path and os.path.exists(_local_path) and now - _last_fetch < CACHE_TTL:
            return _local_path

        try:
            new_path = _fetch()
        except Exception:
            if _local_path and os.path.exists(_local_path):
                return _local_path
            raise

        old = _local_path
        _local_path = new_path
        _last_fetch = now
        if old and os.path.exists(old):
            try:
                os.remove(old)
            except OSError:
                pass
        return _local_path


@contextmanager
def remote_db():
    path = get_db_path()
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()
