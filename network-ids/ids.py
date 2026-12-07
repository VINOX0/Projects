#!/usr/bin/env python3
"""
Network IDS CLI - Parses PCAPs, applies detection rules, outputs alerts.
"""

import argparse
import json
import sys
from datetime import datetime, timezone

from modules.pcap_parser import parse_pcap, generate_sample_pcap
from modules.rules import detect_port_scan, detect_brute_force, detect_beaconing, detect_suspicious_dns
from modules.report import build_json_report, build_text_report


def parse_args():
    parser = argparse.ArgumentParser(description="Network IDS")
    parser.add_argument("-f", "--file", help="PCAP file to analyze")
    parser.add_argument("-o", "--output", default="ids_alerts.json", help="Output JSON filename")
    parser.add_argument("--verbose", action="store_true", help="Print alerts to console")
    parser.add_argument("--generate", metavar="PATH", help="Generate a sample PCAP at PATH")
    return parser.parse_args()


def main():
    args = parse_args()

    if args.generate:
        generate_sample_pcap(args.generate)
        print(f"[+] Sample PCAP generated: {args.generate}")
        return

    if not args.file:
        print("[!] -f/--file is required unless --generate is used")
        sys.exit(1)

    print(f"[*] Analyzing PCAP: {args.file}")

    packets = parse_pcap(args.file)
    print(f"[+] Parsed {len(packets)} packets")

    alerts = []
    alerts.extend(detect_port_scan(packets))
    alerts.extend(detect_brute_force(packets))
    alerts.extend(detect_beaconing(packets))
    alerts.extend(detect_suspicious_dns(packets))

    print(f"[+] Detected {len(alerts)} alert(s)")

    if args.verbose:
        for a in alerts:
            print(f"  [{a['severity']}] {a['rule']}: {a['description']}")

    report = build_json_report(packets, alerts)
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"[+] Report saved: {args.output}")


if __name__ == "__main__":
    main()