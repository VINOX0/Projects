#!/usr/bin/env python3
"""
Phishing Email Detection Tool
Parses .eml files, extracts IOCs, scores phishing risk, and exports reports.
For educational use only on emails you own or have permission to analyze.
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone

from modules.parser import parse_email
from modules.extractor import extract_urls, extract_attachments
from modules.scoring import score_email
from modules.intel import check_urls_virustotal, check_urls_urlscan
from modules.report import build_json_report, build_text_report


def parse_args():
    parser = argparse.ArgumentParser(description="Phishing Email Detector")
    parser.add_argument("-f", "--file", required=True, help="Path to .eml file")
    parser.add_argument("-o", "--output", default="phishing_report", help="Output filename prefix")
    parser.add_argument("--format", choices=["json", "text", "both"], default="both", help="Report format")
    parser.add_argument("--vt", action="store_true", help="Enable VirusTotal lookups")
    parser.add_argument("--us", action="store_true", help="Enable URLScan.io lookups")
    return parser.parse_args()


def main():
    args = parse_args()

    if not os.path.isfile(args.file):
        print(f"[!] File not found: {args.file}")
        sys.exit(1)

    print(f"[*] Analyzing: {args.file}")

    # 1. Parse email
    email_data = parse_email(args.file)

    # 2. Extract IOCs
    urls = extract_urls(email_data["body_html"], email_data["body_text"])
    attachments = extract_attachments(email_data["mime_message"])

    email_data["urls"] = urls
    email_data["attachments"] = attachments

    # 3. Optional threat intel
    vt_results = {}
    us_results = {}
    if args.vt:
        api_key = os.getenv("VIRUSTOTAL_API_KEY")
        if api_key:
            print("[+] Checking VirusTotal...")
            vt_results = check_urls_virustotal(urls, api_key)
        else:
            print("[!] --vt set but VIRUSTOTAL_API_KEY not found in environment")

    if args.us:
        api_key = os.getenv("URLSCAN_API_KEY")
        if api_key:
            print("[+] Checking URLScan.io...")
            us_results = check_urls_urlscan(urls, api_key)
        else:
            print("[!] --us set but URLSCAN_API_KEY not found in environment")

    email_data["virustotal"] = vt_results
    email_data["urlscan"] = us_results

    # 4. Score
    email_data["score"] = score_email(email_data)
    email_data["risk_level"] = classify_risk(email_data["score"])

    # 5. Report
    email_data["analysis_date"] = datetime.now(timezone.utc).isoformat()

    # mime_message is not JSON serializable; remove before export
    email_data.pop("mime_message", None)

    json_report = build_json_report(email_data)
    text_report = build_text_report(email_data)

    print(f"\n{'='*50}")
    print(f"PHISHING RISK SCORE: {email_data['score']}  |  RISK: {email_data['risk_level']}")
    print(f"{'='*50}\n")
    print(text_report)

    if args.format in ("json", "both"):
        with open(f"{args.output}.json", "w", encoding="utf-8") as f:
            f.write(json_report)
        print(f"\n[+] JSON report saved: {args.output}.json")

    if args.format in ("text", "both"):
        with open(f"{args.output}.txt", "w", encoding="utf-8") as f:
            f.write(text_report)
        print(f"[+] Text report saved: {args.output}.txt")


def classify_risk(score):
    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


if __name__ == "__main__":
    main()