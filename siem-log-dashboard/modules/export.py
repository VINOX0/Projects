#!/usr/bin/env python3
"""Export alerts to JSON for downstream analysis."""

import json
import sys


def export_alerts(alerts, output_path="alerts_export.json"):
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(alerts, f, indent=2)
    print(f"[+] Exported {len(alerts)} alerts to {output_path}")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("input", help="Input alerts JSON file")
    parser.add_argument("-o", "--output", default="alerts_export.json")
    args = parser.parse_args()
    with open(args.input, "r", encoding="utf-8") as f:
        alerts = json.load(f)
    export_alerts(alerts, args.output)