import json
from urllib.parse import quote

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse

from .remote_db import remote_db

app = FastAPI(title="ScamWatch API")

GITHUB_REPO = "Neon727/ScamWatch"  # change if repo name differs


@app.get("/api/check")
def check(url: str = Query(..., max_length=2048)):
    if not url.startswith(("http://", "https://")):
        raise HTTPException(400, "url must start with http:// or https://")

    try:
        with remote_db() as conn:
            site = conn.execute("SELECT * FROM sites WHERE url = ?", (url,)).fetchone()
            if site:
                scans = conn.execute(
                    """
                    SELECT scanned_at, status, trust_score, http_status, signals
                    FROM scans WHERE site_id = ? ORDER BY scanned_at DESC LIMIT 5
                    """,
                    (site["id"],),
                ).fetchall()

                latest = scans[0] if scans else None
                factors = []
                if latest and latest["signals"]:
                    try:
                        factors = json.loads(latest["signals"])
                    except (TypeError, ValueError):
                        factors = []

                return {
                    "url": site["url"],
                    "status": site["current_status"],
                    "trust_score": site["trust_score"],
                    "first_seen": site["first_seen"],
                    "last_seen": site["last_seen"],
                    "down_at": site["down_at"],
                    "lifespan_hours": site["lifespan_hours"],
                    "factors": factors,
                    "recent_scans": [
                        {
                            "scanned_at": s["scanned_at"],
                            "status": s["status"],
                            "trust_score": s["trust_score"],
                            "http_status": s["http_status"],
                        }
                        for s in scans
                    ],
                }
    except Exception as e:
        raise HTTPException(503, f"database unavailable: {e}") from e

    request_url = (
        f"https://github.com/{GITHUB_REPO}/issues/new"
        f"?template=scan_request.yml&title={quote('Scan request: ' + url)}"
        f"&url={quote(url)}"
    )

    return {
        "url": url,
        "status": "not_tracked",
        "message": "This URL is not in the database yet. Open a scan request to queue it for the next Action run.",
        "request_url": request_url,
    }


@app.get("/api/sites")
def sites(status: str | None = None, limit: int = Query(50, le=200)):
    try:
        with remote_db() as conn:
            if status:
                rows = conn.execute(
                    """
                    SELECT id, url, current_status, trust_score, first_seen,
                           down_at, lifespan_hours, source
                    FROM sites WHERE current_status = ?
                    ORDER BY first_seen DESC LIMIT ?
                    """,
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, url, current_status, trust_score, first_seen,
                           down_at, lifespan_hours, source
                    FROM sites ORDER BY first_seen DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
    except Exception as e:
        raise HTTPException(503, f"database unavailable: {e}") from e

    return {"sites": [dict(r) for r in rows]}


@app.get("/api/sites/{site_id}")
def site_detail(site_id: int):
    try:
        with remote_db() as conn:
            site = conn.execute("SELECT * FROM sites WHERE id = ?", (site_id,)).fetchone()
            if not site:
                raise HTTPException(404, "not found")
            scans = conn.execute(
                "SELECT * FROM scans WHERE site_id = ? ORDER BY scanned_at DESC LIMIT 20",
                (site_id,),
            ).fetchall()
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(503, f"database unavailable: {e}") from e

    return {"site": dict(site), "scans": [dict(s) for s in scans]}


@app.get("/api/stats")
def stats():
    try:
        with remote_db() as conn:
            status_rows = conn.execute(
                "SELECT current_status, COUNT(*) AS n FROM sites GROUP BY current_status"
            ).fetchall()
            by_status = {r["current_status"]: r["n"] for r in status_rows}

            top_domains = conn.execute(
                """
                SELECT registrable_domain, COUNT(*) AS n
                FROM sites GROUP BY registrable_domain
                ORDER BY n DESC LIMIT 10
                """
            ).fetchall()

            avg_row = conn.execute(
                "SELECT AVG(lifespan_hours) AS avg_hours FROM sites WHERE lifespan_hours IS NOT NULL"
            ).fetchone()
    except Exception as e:
        raise HTTPException(503, f"database unavailable: {e}") from e

    return {
        "by_status": by_status,
        "avg_lifespan_hours": avg_row["avg_hours"] if avg_row else None,
        "top_domains": [dict(r) for r in top_domains],
    }


INDEX_HTML = """<!DOCTYPE html>
<html>
<head>
<title>ScamWatch</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body { background:#0f1115; color:#eee; font-family:system-ui,sans-serif;
       max-width:900px; margin:40px auto; padding:0 20px; }
h1 { color:#F0C040; }
input { width:100%; padding:12px; background:#1a202a; color:#fff;
        border:1px solid #333; border-radius:8px; font-size:1rem; }
button { background:#F0C040; border:none; padding:10px 18px;
         border-radius:8px; font-weight:bold; cursor:pointer; margin-top:8px; }
pre { background:#181d26; padding:16px; border-radius:8px; overflow:auto; }
.badge { display:inline-block; padding:4px 10px; border-radius:20px;
         font-weight:bold; font-size:12px; margin-bottom:8px; }
.likely_scam { background:#4c1d1d; color:#fca5a5; }
.suspicious  { background:#4a3a12; color:#fcd34d; }
.likely_legit { background:#163d2b; color:#86efac; }
</style>
</head>
<body>
<h1>ScamWatch</h1>
<p>Trust score from phishing feeds, domain age, redirects and URL signals. Higher = more trusted.</p>
<input id="url" placeholder="https://example.com/login" />
<br><button onclick="check()">Check</button>
<div id="out"></div>
<script>
async function check() {
  const u = document.getElementById('url').value;
  const res = await fetch('/api/check?url=' + encodeURIComponent(u));
  const data = await res.json();
  let verdict = '';
  if (typeof data.trust_score === 'number') {
    verdict = data.trust_score >= 70 ? 'likely_legit'
            : data.trust_score >= 40 ? 'suspicious' : 'likely_scam';
  }
  document.getElementById('out').innerHTML =
    (verdict ? `<div class="badge ${verdict}">${verdict.replace('_',' ')}</div>` : '') +
    `<pre>${JSON.stringify(data, null, 2)}</pre>`;
}
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return INDEX_HTML
