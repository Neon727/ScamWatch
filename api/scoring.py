from urllib.parse import urlparse

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq",
    "work", "click", "link", "loan", "buzz", "rest", "cam", "icu",
}
BAIT_WORDS = (
    "login", "verify", "account", "update", "free", "gift",
    "claim", "prize", "bitcoin", "wallet", "recover", "unlock",
)
BRANDS = (
    "paypal", "microsoft", "apple", "google", "amazon",
    "netflix", "instagram", "facebook", "discord", "steam",
    "coinbase", "binance", "chase", "wellsfargo",
)
# Cheap lookalike normalizations for brand impersonation
LEET = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
    "7": "t", "8": "b", "@": "a",
})


def _looks_like_brand(host: str) -> str | None:
    norm = host.translate(LEET).replace("-", "")
    for brand in BRANDS:
        if brand in norm and norm != brand:
            return brand
    return None


def score(scan: dict, feed_hit: bool) -> dict:
    """
    scan: dict from scanner.scan_url
    feed_hit: bool - URL was ingested from a threat feed (OpenPhish etc.)
    Returns {'trust_score': int, 'verdict': str, 'factors': [...]}
    """
    trust = 60  # neutral starting point for a URL nobody knows yet
    factors: list[dict] = []

    def add(weight: int, signal: str, reason: str, value=None):
        nonlocal trust
        trust += weight
        factors.append({
            "signal": signal,
            "value": value,
            "weight": weight,
            "reason": reason,
        })

    if feed_hit:
        add(-45, "threat_feed", "URL came from a public phishing/malware feed")
    else:
        add(+10, "unlisted", "URL not present in any known threat feed")

    age = scan.get("domain_age_days")
    if age is not None:
        if age < 7:
            add(-35, "domain_age", f"domain registered {age} day(s) ago", age)
        elif age < 30:
            add(-22, "domain_age", f"domain registered {age} days ago", age)
        elif age < 90:
            add(-10, "domain_age", f"domain registered {age} days ago", age)
        elif age > 730:
            add(+15, "domain_age", f"domain {age} days old (>2 years)", age)
        elif age > 365:
            add(+8, "domain_age", f"domain {age} days old (>1 year)", age)

    host = (scan.get("host") or "").lower()
    parsed = urlparse(scan.get("url", ""))
    try:
        parsed.port  # noqa
        host_is_ip = host.replace(".", "").isdigit()
    except ValueError:
        host_is_ip = False

    if host_is_ip:
        add(-25, "ip_host", "URL uses a raw IP address instead of a domain")

    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        add(-8, "tld", f"frequently abused TLD (.{tld})", tld)

    if len(scan.get("url", "")) > 100:
        add(-5, "url_length", "URL is unusually long")

    impostor = _looks_like_brand(host)
    if impostor:
        add(-20, "brand_impersonation", f"hostname resembles brand '{impostor}'", impostor)

    url_lower = scan.get("url", "").lower()
    hit_words = [w for w in BAIT_WORDS if w in url_lower]
    if hit_words:
        add(-8, "bait_keywords", f"URL contains bait keywords: {', '.join(hit_words[:4])}", hit_words[:4])

    chain = scan.get("redirect_chain") or []
    if len(chain) > 3:
        add(-8, "redirects", f"{len(chain)} redirect hops")

    if scan.get("status") == "parked":
        add(-15, "parked", "page shows parking/for-sale markers")
    if scan.get("status") == "down":
        add(-10, "unreachable", "domain is currently unreachable (may be taken down)")

    if scan.get("http_status") and 200 <= scan["http_status"] < 300:
        add(+5, "http_ok", "site responded with 2xx")

    trust = max(0, min(100, trust))

    if trust >= 70:
        verdict = "likely_legit"
    elif trust >= 40:
        verdict = "suspicious"
    else:
        verdict = "likely_scam"

    return {"trust_score": trust, "verdict": verdict, "factors": factors}
