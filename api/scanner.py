import asyncio
import socket
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import httpx
import tldextract

from .rdap import lookup_registrable

UA = "ScamWatch/1.0 (+https://scamwatch.neondoesstuff.com)"
TIMEOUT = httpx.Timeout(connect=5.0, read=8.0, write=5.0, pool=5.0)

PARKING_KEYWORDS = (
    "domain is for sale",
    "this domain is parked",
    "buy this domain",
    "domain for sale",
    "afternic",
    "sedo",
    "dan.com",
    "hugedomains",
)
PARKING_HOSTS = ("afternic.com", "sedo.com", "dan.com", "hugedomains.com")


def registrable_of(url: str) -> str:
    ext = tldextract.extract(url)
    if not ext.domain or not ext.suffix:
        return ""
    return f"{ext.domain}.{ext.suffix}".lower()


def host_of(url: str) -> str:
    parsed = urlparse(url)
    return (parsed.hostname or "").lower()


def _resolve(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return []
    return sorted({info[4][0] for info in infos})


async def scan_url(url: str) -> dict:
    """
    Does DNS + HTTP + redirect + RDAP. Returns a scan-result dict.
    Never raises for the caller; network issues become status='down'/'unknown'.
    """
    host = host_of(url)
    reg = registrable_of(url)

    dns_ips = await asyncio.to_thread(_resolve, host) if host else []

    http_status = None
    final_url = None
    chain: list[dict] = []
    title = None
    body_sample = ""

    if dns_ips:
        try:
            async with httpx.AsyncClient(
                headers={"User-Agent": UA, "Accept": "text/html,*/*;q=0.8"},
                follow_redirects=False,
                timeout=TIMEOUT,
            ) as client:
                current = url
                for hop in range(5):
                    r = await client.get(current)
                    http_status = r.status_code
                    final_url = str(r.url)
                    chain.append({"url": current, "status": r.status_code})

                    if 300 <= r.status_code < 400 and r.headers.get("location"):
                        nxt = str(r.url.join(r.headers["location"]))
                        current = nxt
                        continue

                    ctype = (r.headers.get("content-type") or "").lower()
                    if "text/html" in ctype and r.text:
                        body_sample = r.text[:4000]
                        lower = body_sample.lower()
                        t_idx = lower.find("<title")
                        if t_idx != -1:
                            end = lower.find("</title>", t_idx)
                            if end != -1:
                                title = body_sample[t_idx:end].split(">", 1)[-1].strip()[:200]
                    break
        except httpx.RequestError:
            http_status = None
        except httpx.HTTPError:
            http_status = None

    # Determine status
    status = "unknown"
    lower_body = body_sample.lower()

    if not dns_ips:
        status = "down"
    elif http_status is None:
        status = "down"
    elif http_status in (404, 410):
        status = "down"
    elif http_status >= 500:
        status = "down" if "connection" in lower_body else "unknown"
    elif any(k in lower_body for k in PARKING_KEYWORDS):
        status = "parked"
    elif final_url and host_of(final_url):
        final_host = host_of(final_url)
        final_reg = registrable_of(final_url)
        if any(final_host.endswith(h) for h in PARKING_HOSTS):
            status = "parked"
        elif final_reg and reg and final_reg != reg and len(chain) > 1:
            status = "redirected"
        else:
            status = "active"
    elif http_status and 200 <= http_status < 400:
        status = "active"

    rdap = await asyncio.to_thread(lookup_registrable, reg) if reg else {
        "registration_date": None,
        "domain_age_days": None,
        "registrar": None,
    }

    return {
        "url": url,
        "host": host,
        "registrable_domain": reg,
        "dns_ips": dns_ips,
        "http_status": http_status,
        "final_url": final_url,
        "redirect_chain": chain,
        "title": title,
        "body_sample": body_sample[:1000],
        "domain_age_days": rdap["domain_age_days"],
        "registrar": rdap["registrar"],
        "status": status,
        "scanned_at": datetime.now(timezone.utc),
    }
