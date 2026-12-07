#!/usr/bin/env python3
"""
File Integrity Monitor - CLI entry point
Creates baselines, monitors directories, and reports changes.
"""

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone

from modules.hasher import hash_file, get_metadata
from modules.monitor import create_baseline, scan_changes
from modules.notifier import notify_console, notify_file
from modules.report import build_change_report


def parse_args():
    parser = argparse.ArgumentParser(description="File Integrity Monitor")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--baseline", metavar="DIR", help="Create baseline for DIR")
    group.add_argument("--monitor", metavar="DIR", help="Monitor DIR continuously")
    group.add_argument("--scan", metavar="DIR", help="Single scan against baseline")
    group.add_argument("--simulate", metavar="DIR", help="Create test changes in DIR")
    parser.add_argument("-b", "--baseline-file", default="baseline.json", help="Baseline JSON path")
    parser.add_argument("-o", "--output", default="changes.json", help="Change report output path")
    parser.add_argument("--interval", type=int, default=5, help="Poll interval seconds")
    return parser.parse_args()


def main():
    args = parse_args()

    if args.baseline:
        print(f"[+] Creating baseline for: {args.baseline}")
        baseline = create_baseline(args.baseline)
        with open(args.baseline_file, "w", encoding="utf-8") as f:
            json.dump(baseline, f, indent=2)
        print(f"[+] Baseline saved: {args.baseline_file} ({len(baseline)} files)")
        return

    if args.simulate:
        print(f"[+] Simulating changes in: {args.simulate}")
        simulate_changes(args.simulate)
        print("[+] Simulation complete. Run --scan to detect changes.")
        return

    # Load baseline
    if not os.path.exists(args.baseline_file):
        print(f"[!] Baseline file not found: {args.baseline_file}")
        print("    Create one first with --baseline")
        sys.exit(1)

    with open(args.baseline_file, "r", encoding="utf-8") as f:
        baseline = json.load(f)

    if args.scan:
        changes = scan_changes(args.scan, baseline)
        report = build_change_report(changes)
        print(report["text"])
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(report["json"])
        print(f"\n[+] Change report saved: {args.output}")
        return

    if args.monitor:
        print(f"[+] Monitoring: {args.monitor} (interval: {args.interval}s, Ctrl+C to stop)")
        try:
            while True:
                changes = scan_changes(args.monitor, baseline)
                if changes:
                    report = build_change_report(changes)
                    notify_console(report["text"])
                    notify_file(report["json"], args.output)
                    # Update baseline to current state to avoid repeat alerts
                    new_baseline = create_baseline(args.monitor)
                    with open(args.baseline_file, "w", encoding="utf-8") as f:
                        json.dump(new_baseline, f, indent=2)
                    baseline = new_baseline
                time.sleep(args.interval)
        except KeyboardInterrupt:
            print("\n[+] Monitoring stopped.")
        return


def simulate_changes(directory):
    """Create test files and modifications for demonstrating detection."""
    os.makedirs(directory, exist_ok=True)

    # New file
    with open(os.path.join(directory, "new_file.txt"), "w") as f:
        f.write("This is a new file.\n")

    # Modified file (if existing)
    target = os.path.join(directory, "config.conf")
    if os.path.exists(target):
        with open(target, "a") as f:
            f.write("# Modified by FIM simulation\n")
    else:
        with open(target, "w") as f:
            f.write("# Config file\n# Modified by FIM simulation\n")

    # Deleted file (if a temp file exists from previous run)
    temp_file = os.path.join(directory, "to_be_deleted.tmp")
    if not os.path.exists(temp_file):
        with open(temp_file, "w") as f:
            f.write("temporary\n")


if __name__ == "__main__":
    main()