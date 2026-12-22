# ScamWatch

**Temporal scam-site tracker + trust scoring API.**

ScamWatch ingests public phishing/malware feeds, scans URLs over time, and detects when a scam domain goes down — producing a **lifespan** and an **explainable trust score** for every URL. Built for researchers, modders, and anyone who wants to know whether a domain has a history of getting killed by registrars or hosts.

> Unofficial community project. Not a definitive fraud determination — always treat scores as risk signals, not verdicts.

---

## How it works

```
┌──────────────┐    every 6h     ┌────────────────────┐
│ OpenPhish    │ ──────────────► │   ingest_feeds.py  │
│ URLhaus      │                 └─────────┬──────────┘
└──────────────┘                           │
                                           ▼
                                   ┌───────────────┐
                                   │  scamwatch.db │ ◄── orphan `database` branch
                                   └───────┬───────┘
                                           │ every 30m
                                           ▼
                              ┌────────────────────────┐
                              │      run_scans.py      │
                              │  DNS · HTTP · redirect │
                              │  RDAP domain age · ... │
                              └───────────┬────────────┘
                                          │ updates sites + scans
                                          ▼
                              ┌────────────────────────┐
                              │  FastAPI on Vercel     │
                              │  reads remote DB (ro)  │
                              └────────────────────────┘
```

1. **Ingest** pulls live URLs from free public feeds (OpenPhish, URLhaus).
2. **Scan** hits each due site with DNS + HTTP + redirect chain + RDAP lookup, scores it, and stores the observation.
3. **Re-scan** follows an exponential schedule (1h → 6h → 1d → 3d → 7d) and detects when a site goes **down**, **parked**, or **redirected** to another domain.
4. **Lifespan** = time between first seen and first time it went down.
5. **API** serves cached data from `scamwatch.db` fetched read-only from the `database` orphan branch.

---

## Trust score

Trust goes **0–100**, higher = more trustworthy.

| Signal | Weight | Notes |
|---|---|---|
| URL came from a threat feed | −45 | OpenPhish / URLhaus / PhishTank |
| Domain age < 7 days | −35 | RDAP registration date |
| Domain age < 30 days | −22 | |
| Domain age > 2 years | +15 | |
| Raw IP host | −25 | e.g. `http://192.0.2.4/` |
| Brand impersonation | −20 | leet-normalized hostname matches a known brand |
| Bait keywords in URL (`login`, `verify`, `free`, ...) | −8 | |
| Suspicious TLD (`.zip`, `.tk`, `.xyz`, ...) | −8 | |
| Parked page | −15 | parking markers / known parking hosts |
| Unreachable now | −10 | site might have been taken down |
| 2xx HTTP response | +5 | weak positive signal |

Each scan stores a list of **factors** with the signal name, value, weight, and a human reason — no black-box verdicts.

---

## API

### `GET /api/check?url=...`
Look up a URL in the database. Returns:

```json
{
  "url": "https://example-scam.xyz/login",
  "status": "down",
  "trust_score": 12,
  "first_seen": "2026-12-20T10:00:00+00:00",
  "last_seen": "2026-12-20T14:00:00+00:00",
  "down_at": "2026-12-20T14:00:00+00:00",
  "lifespan_hours": 4.0,
  "factors": [],
  "recent_scans": []
}
```

If the URL isn’t in the DB:
```json
{
  "url": "...",
  "status": "not_tracked",
  "message": "This URL is not in the database yet...",
  "request_url": "https://github.com/Neon727/ScamWatch/issues/new?template=scan_request.yml&url=..."
}
```

### `GET /api/sites?status=down&limit=50`
List tracked sites, optionally filtered by status.

### `GET /api/sites/{site_id}`
Full history for one site: latest 20 scans with signals.

### `GET /api/stats`
Aggregates:
```json
{
  "by_status": {"active": 820, "down": 411, "parked": 12, "redirected": 30},
  "avg_lifespan_hours": 38.4,
  "top_domains": [ {"registrable_domain": "example.com", "n": 7} ]
}
```

### `GET /`
HTML checker UI — paste a URL, get the score and factor breakdown.

---

## Data sources

| Source | What it provides | Auth |
|---|---|---|
| [OpenPhish](https://openphish.com/) | Free live phishing feed (`feed.txt`) | none |
| [URLhaus](https://urlhaus.abuse.ch/) | Malware/scam URL feed | optional Auth-Key |
| [RDAP](https://rdap.org/) | Registration date, registrar | none |

Additional feeds can be added to `api/feeds.py` (`PhishTank`, Google Safe Browsing, etc.) — they go through the same `fetch_all()` shape.

---

## Local development

```bash
pip install httpx tldextract fastapi uvicorn

# 1. Seed the DB from live feeds
SCAMWATCH_DB_PATH=./scamwatch.db python scripts/ingest_feeds.py

# 2. Scan up to 40 due URLs (DNS + HTTP + RDAP)
SCAMWATCH_DB_PATH=./scamwatch.db SCAMWATCH_MAX_PER_RUN=40 python scripts/run_scans.py

# 3. Inspect
python - <<'EOF'
import sqlite3
conn = sqlite3.connect("scamwatch.db")
for row in conn.execute(
    "SELECT url, current_status, trust_score, scan_count, lifespan_hours "
    "FROM sites ORDER BY trust_score ASC LIMIT 10"
):
    print(row)
EOF

# 4. Run the API locally
SCAMWATCH_LOCAL_DB=./scamwatch.db uvicorn api.main:app --reload
```

> `remote_db.py` supports `SCAMWATCH_LOCAL_DB` env override so the API reads a local file during dev instead of fetching from the `database` branch.

---

## Deploy

1. Create a new GitHub repo (`ScamWatch` or similar) and push the code.
2. The ingest workflow auto-creates the orphan `database` branch on its first run if it doesn’t exist.
3. Import the repo into Vercel.
   - `vercel.json` limits deployments to `main` only, so pushes to `database` won’t create previews.
   - `.vercelignore` excludes `scamwatch.db`, `scripts/`, `.github/`.
4. Trigger **Actions → Ingest scam feeds → Run workflow** once to seed the DB.
5. Trigger **Actions → Scan due scam sites → Run workflow** once to produce initial results.
6. Hit `https://<your-vercel-domain>/` — the checker UI should load.
7. Optional: set `SCAMWATCH_DB_URL` env in Vercel if your repo isn’t `Neon727/ScamWatch`.

### GitHub repo settings needed

- Actions → General → Workflow permissions → **Read and write** (or leave default, since workflows request `contents: write`).
- No secrets needed for the SQLite setup.
- Optional: add an issue template `.github/ISSUE_TEMPLATE/scan_request.yml` for user scan requests.

---

## Schedule

| Workflow | Cron | What it does |
|---|---|---|
| Ingest | `23 */6 * * *` | Fetches new feed URLs and adds them to `sites` |
| Scan | `*/30 * * * *` | Scans up to `SCAMWATCH_MAX_PER_RUN` due sites |

Both workflows share `concurrency: group: scamwatch-db-write` so they never race on the orphan branch. They run on GitHub Actions (free for public repos) and commit only `scamwatch.db` with `[vercel skip]` in the message so Vercel ignores the branch.

If you want to reduce Actions usage on a private repo:

- Change scan cron to `0 * * * *` (hourly)
- Or raise `SCAMWATCH_MAX_PER_RUN` to scan more per run, less often

---

## Safety & caveats

- Scans run **only from GitHub Actions runners**, never from the API process. The API is read-only and cannot trigger arbitrary fetches.
- `httpx` requests are limited to 5 redirect hops, 5s connect / 8s read timeouts, and a distinct User-Agent (`ScamWatch/1.0`).
- Malicious sites can serve exploits or track your runner IP. Runners are ephemeral, but never fetch suspicious URLs from your own machine in bulk.
- Trust scores are **heuristic**, not verdicts. Legit new domains with young registration dates can score low; that’s expected.
- Feeds are third-party; their accuracy and lag are out of our control.

---

## License

MIT — do whatever you want, credit appreciated.
