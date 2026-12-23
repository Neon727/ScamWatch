import httpx

OPENPHISH_FEED = "https://openphish.com/feed.txt"
URLHAUS_FEED = "https://urlhaus.abuse.ch/downloads/text/"
UA = "ScamWatch/1.0 (+https://scamwatch.neondoesstuff.com)"
TIMEOUT = httpx.Timeout(connect=8.0, read=15.0, write=8.0, pool=8.0)


def fetch_openphish() -> list[str]:
    with httpx.Client(headers={"User-Agent": UA}, timeout=TIMEOUT, follow_redirects=True) as client:
        r = client.get(OPENPHISH_FEED)
        r.raise_for_status()
        return [line.strip() for line in r.text.splitlines() if line.strip().startswith("http")]


def fetch_urlhaus() -> list[str]:
    with httpx.Client(headers={"User-Agent": UA}, timeout=TIMEOUT) as client:
        r = client.get(URLHAUS_FEED)
        r.raise_for_status()
        return [line.strip() for line in r.text.splitlines()
                if line.strip().startswith("http") and not line.startswith("#")]


def fetch_all() -> list[tuple[str, str]]:
    """Returns [(url, source_name), ...]"""
    out: list[tuple[str, str]] = []
    for url in fetch_openphish():
        out.append((url, "openphish"))
    try:
        for url in fetch_urlhaus():
            out.append((url, "urlhaus"))
    except httpx.HTTPError:
        pass
    return out
