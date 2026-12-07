import json
import html


def build_json_report(data):
    return json.dumps(data, indent=2, ensure_ascii=False)


def build_text_report(data):
    lines = []
    lines.append("=" * 60)
    lines.append("PHISHING EMAIL ANALYSIS REPORT")
    lines.append("=" * 60)
    lines.append(f"File: {data.get('filename', 'N/A')}")
    lines.append(f"Analysis Date: {data.get('analysis_date', 'N/A')}")
    lines.append(f"Risk Score: {data.get('score', 0)}")
    lines.append(f"Risk Level: {data.get('risk_level', 'N/A')}")
    lines.append("")

    headers = data.get("headers", {})
    lines.append("--- Headers ---")
    for k in ["From", "To", "Subject", "Date", "Return-Path", "Reply-To"]:
        if k in headers:
            lines.append(f"{k}: {headers[k]}")
    lines.append("")

    urls = data.get("urls", [])
    lines.append(f"--- URLs ({len(urls)}) ---")
    for u in urls:
        lines.append(f"  - {u}")
    lines.append("")

    attachments = data.get("attachments", [])
    lines.append(f"--- Attachments ({len(attachments)}) ---")
    for a in attachments:
        tag = " [DANGEROUS]" if a.get("dangerous") else ""
        lines.append(f"  - {a['filename']} ({a['size']} bytes) {tag}")
    lines.append("")

    reasons = data.get("score_reasons", [])
    lines.append(f"--- Scoring Reasons ({len(reasons)}) ---")
    if reasons:
        for r in reasons:
            lines.append(f"  +{r}")
    else:
        lines.append("  No risk indicators found.")
    lines.append("")

    vt = data.get("virustotal", {})
    if vt:
        lines.append("--- VirusTotal ---")
        for url, result in vt.items():
            lines.append(f"  {url}: {result}")
        lines.append("")

    lines.append("=" * 60)
    return "\n".join(lines)