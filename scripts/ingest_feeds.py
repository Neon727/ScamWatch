import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import tldextract

from api.db import db_session, now_iso
from api.feeds import fetch_all


def registrable_of(url: str) -> str:
    ext = tldextract.extract(url)
    return f"{ext.domain}.{ext.suffix}".lower() if ext.domain and ext.suffix else ""


def main() -> None:
    entries = fetch_all()
    print(f"Fetched {len(entries)} feed URLs")

    inserted = 0
    now = now_iso()

    with db_session() as conn:
        for url, source in entries:
            reg = registrable_of(url)
            if not reg:
                continue
            cur = conn.execute(
                """
                INSERT INTO sites
                    (url, domain, registrable_domain, source, first_seen, next_scan_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(url) DO NOTHING
                """,
                (url, reg, reg, source, now, now),
            )
            if cur.rowcount:
                inserted += 1

    print(f"Inserted {inserted} new sites")


if __name__ == "__main__":
    main()
