import asyncio
import json
import pathlib
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from api.db import db_session, now_iso, parse_iso
from api.scanner import scan_url
from api.scoring import score

MAX_PER_RUN = 40
CONCURRENCY = 4
KEEP_SCANS_PER_SITE = 20


def next_scan_delay(status: str, scan_count: int) -> timedelta:
    if status == "down":
        return timedelta(days=30)
    if status == "parked":
        return timedelta(days=7)
    if scan_count <= 1:
        return timedelta(hours=1)
    if scan_count == 2:
        return timedelta(hours=6)
    if scan_count == 3:
        return timedelta(days=1)
    if scan_count == 4:
        return timedelta(days=3)
    return timedelta(days=7)


async def process_site(site: dict, sem: asyncio.Semaphore) -> dict:
    async with sem:
        scan = await scan_url(site["url"])
        feed_hit = site.get("source") in ("openphish", "urlhaus", "phishtank")
        scored = score(scan, feed_hit=feed_hit)
        return {"site": site, "scan": scan, "score": scored}


async def main() -> None:
    now = now_iso()
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT id, url, source, current_status, scan_count, first_seen, down_at
            FROM sites
            WHERE next_scan_at <= ?
            ORDER BY next_scan_at
            LIMIT ?
            """,
            (now, MAX_PER_RUN),
        ).fetchall()

    due = [dict(r) for r in rows]
    if not due:
        print("No sites due")
        return

    print(f"Scanning {len(due)} sites")
    sem = asyncio.Semaphore(CONCURRENCY)
    results = await asyncio.gather(*(process_site(s, sem) for s in due))

    now_dt = datetime.now(timezone.utc)
    now_s = now_dt.isoformat()

    with db_session() as conn:
        for r in results:
            site = r["site"]
            scan = r["scan"]
            scored = r["score"]

            conn.execute(
                """
                INSERT INTO scans
                    (site_id, scanned_at, http_status, final_url, redirect_chain,
                     dns_ips, domain_age_days, registrar, title, signals,
                     trust_score, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    site["id"],
                    scan["scanned_at"].isoformat()
                    if isinstance(scan["scanned_at"], datetime)
                    else now_s,
                    scan["http_status"],
                    scan["final_url"],
                    json.dumps(scan["redirect_chain"]),
                    json.dumps(scan["dns_ips"]),
                    scan["domain_age_days"],
                    scan["registrar"],
                    scan["title"],
                    json.dumps(scored["factors"]),
                    scored["trust_score"],
                    scan["status"],
                ),
            )

            new_count = site["scan_count"] + 1
            delay = next_scan_delay(scan["status"], new_count)
            next_iso = (now_dt + delay).isoformat()

            down_at = site.get("down_at")
            if scan["status"] == "down" and site["current_status"] != "down":
                down_at = now_s

            lifespan = None
            first_seen = parse_iso(site.get("first_seen"))
            down_dt = parse_iso(down_at)
            if first_seen and down_dt:
                lifespan = (down_dt - first_seen).total_seconds() / 3600

            conn.execute(
                """
                UPDATE sites SET
                    current_status = ?,
                    trust_score = ?,
                    last_seen = ?,
                    scan_count = ?,
                    next_scan_at = ?,
                    down_at = ?,
                    lifespan_hours = ?
                WHERE id = ?
                """,
                (
                    scan["status"],
                    scored["trust_score"],
                    now_s,
                    new_count,
                    next_iso,
                    down_at,
                    lifespan,
                    site["id"],
                ),
            )

        # Keep only latest N scans per site to stop the .db growing forever.
        conn.execute(
            """
            DELETE FROM scans WHERE id IN (
                SELECT id FROM (
                    SELECT id,
                           ROW_NUMBER() OVER (PARTITION BY site_id ORDER BY scanned_at DESC) AS rn
                    FROM scans
                ) WHERE rn > ?
            )
            """,
            (KEEP_SCANS_PER_SITE,),
        )

    print(f"Done. {len(results)} sites scanned.")


if __name__ == "__main__":
    asyncio.run(main())
