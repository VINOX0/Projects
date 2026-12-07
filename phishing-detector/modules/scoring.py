SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".buzz", ".click", ".link", ".work", ".loan",
    ".win", ".date", ".racing", ".review", ".faith",
}

URGENT_KEYWORDS = [
    "verify now", "account suspended", "unusual activity",
    "immediate action", "password expired", "security alert",
    "unauthorized login", "update payment", "act now",
]


def is_shortened(url):
    try:
        from urllib.parse import urlparse
        host = urlparse(url).netloc.lower()
        return any(host.endswith(s) for s in SHORTENERS)
    except Exception:
        return False


def has_suspicious_tld(url):
    try:
        from urllib.parse import urlparse
        host = urlparse(url).netloc.lower()
        return any(host.endswith(t) for t in SUSPICIOUS_TLDS)
    except Exception:
        return False


def score_email(data):
    score = 0
    reasons = []

    urls = data.get("urls", [])
    attachments = data.get("attachments", [])
    headers = data.get("headers", {})
    vt = data.get("virustotal", {})
    body_text = (data.get("body_text", "") + " " + data.get("body_html", "")).lower()

    # URL shorteners
    for url in urls:
        if is_shortened(url):
            score += 20
            reasons.append(f"URL shortener: {url}")

    # Suspicious TLDs
    for url in urls:
        if has_suspicious_tld(url):
            score += 15
            reasons.append(f"Suspicious TLD: {url}")

    # Display URL mismatch
    display_pairs = extract_display_urls(data.get("body_html", ""))
    for display, href in display_pairs:
        if display and href and display.lower() not in href.lower():
            score += 25
            reasons.append(f"Display URL mismatch: {display} -> {href}")
            break  # count once per email

    # Urgent language
    for keyword in URGENT_KEYWORDS:
        if keyword in body_text:
            score += 10
            reasons.append(f"Urgent keyword: {keyword}")
            break

    # Dangerous attachments
    for att in attachments:
        if att.get("dangerous"):
            score += 20
            reasons.append(f"Dangerous attachment: {att['filename']}")

    # VirusTotal hits
    for url, result in vt.items():
        if result and result.get("positives", 0) > 0:
            score += 30
            reasons.append(f"VirusTotal detection: {url} ({result['positives']} engines)")

    # Missing auth headers
    received = headers.get("Received", "")
    if "spf=fail" in received.lower() or "dkim=fail" in received.lower() or "dmarc=fail" in received.lower():
        score += 10
        reasons.append("Email authentication failure (SPF/DKIM/DMARC)")

    data["score_reasons"] = reasons
    return score


def extract_display_urls(html_body):
    import re
    pairs = []
    for m in re.finditer(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html_body, re.IGNORECASE | re.DOTALL):
        href = m.group(1).strip()
        text = re.sub(r"<[^>]+>", "", m.group(2)).strip()
        pairs.append((text, href))
    return pairs