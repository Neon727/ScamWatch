from datetime import datetime, timezone

import httpx

from .db import db_session, now_iso, parse_iso

RDAP_BASE = "https://rdap.org/domain/"
TIMEOUT = httpx.Timeout(connect=5.0, read=8.0, write=5.0, pool=5.0)
UA = "ScamWatch/1.0 (+https://scamwatch.neondoesstuff.com)"


def _extract_registration(payload: dict):
    reg_date = None
    for event in payload.get("events", []) or []:
        if event.get("eventAction") == "registration":
            raw = event.get("eventDate", "")
            try:
                reg_date = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError:
                reg_date = None
            break

    registrar = None
    for entity in payload.get("entities", []) or []:
        roles = entity.get("roles") or []
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray") or []
        if len(vcard) >= 2:
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                    registrar = str(item[3])
                    break
        if registrar:
            break

    return reg_date, registrar


def lookup_registrable(registrable_domain: str, refresh_days: int = 30) -> dict:
    now = datetime.now(timezone.utc)

    with db_session() as conn:
        row = conn.execute(
            "SELECT registration_date, registrar, updated_at FROM rdap_cache WHERE registrable_domain = ?",
            (registrable_domain,),
        ).fetchone()

    if row and row["updated_at"]:
        updated = parse_iso(row["updated_at"])
        if updated and (now - updated).days < refresh_days:
            reg = parse_iso(row["registration_date"])
            age = max(0, (now - reg).days) if reg else None
            return {
                "registration_date": reg,
                "domain_age_days": age,
                "registrar": row["registrar"],
            }

    reg_date, registrar = None, None
    try:
        with httpx.Client(headers={"User-Agent": UA}, follow_redirects=True, timeout=TIMEOUT) as client:
            r = client.get(RDAP_BASE + registrable_domain)
            if r.status_code == 200:
                reg_date, registrar = _extract_registration(r.json())
    except httpx.RequestError:
        pass

    with db_session() as conn:
        conn.execute(
            """
            INSERT INTO rdap_cache (registrable_domain, registration_date, registrar, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(registrable_domain) DO UPDATE SET
                registration_date = excluded.registration_date,
                registrar = excluded.registrar,
                updated_at = excluded.updated_at
            """,
            (
                registrable_domain,
                reg_date.isoformat() if reg_date else None,
                registrar,
                now_iso(),
            ),
        )

    age = max(0, (now - reg_date).days) if reg_date else None
    return {
        "registration_date": reg_date,
        "domain_age_days": age,
        "registrar": registrar,
    }
