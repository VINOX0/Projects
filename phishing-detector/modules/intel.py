import requests


def check_urls_virustotal(urls, api_key):
    """Check URLs against VirusTotal. Returns dict of url -> result."""
    results = {}
    headers = {"x-apikey": api_key}
    for url in urls:
        try:
            resp = requests.post(
                "https://www.virustotal.com/api/v3/urls",
                headers=headers,
                data={"url": url},
                timeout=10,
            )
            if resp.status_code == 200:
                analysis_id = resp.json()["data"]["id"]
                # Poll for result
                res = requests.get(
                    f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
                    headers=headers,
                    timeout=10,
                )
                if res.status_code == 200:
                    stats = res.json()["data"]["attributes"]["stats"]
                    results[url] = {
                        "positives": stats.get("malicious", 0) + stats.get("suspicious", 0),
                        "total": sum(stats.values()),
                    }
        except Exception:
            results[url] = {"error": "lookup failed"}
    return results


def check_urls_urlscan(urls, api_key):
    """Placeholder for URLScan.io integration."""
    results = {}
    for url in urls:
        results[url] = {"note": "URLScan.io integration available with API key"}
    return results