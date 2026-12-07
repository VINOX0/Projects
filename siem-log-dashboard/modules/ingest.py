#!/usr/bin/env python3
"""
Log ingestion and normalization.
Reads JSON/CSV log files and outputs normalized JSON.
"""

import argparse
import json
import csv
import sys
from datetime import datetime


def normalize_record(record):
    """Map varying log schemas to a common SIEM schema."""
    normalized = {
        "timestamp": record.get("timestamp") or record.get("TimeCreated") or "",
        "source": record.get("source") or record.get("Source") or "unknown",
        "event_id": record.get("event_id") or record.get("EventID") or "",
        "user": record.get("user") or record.get("User") or "",
        "computer": record.get("computer") or record.get("Computer") or "",
        "process": record.get("process") or record.get("Process") or "",
        "parent_process": record.get("parent_process") or record.get("ParentProcess") or "",
        "command_line": record.get("command_line") or record.get("CommandLine") or "",
        "source_ip": record.get("source_ip") or record.get("SourceIp") or "",
        "dest_ip": record.get("dest_ip") or record.get("DestinationIp") or "",
        "dest_port": record.get("dest_port") or record.get("DestinationPort") or "",
        "raw": record,
    }
    return normalized


def ingest_file(filepath):
    """Ingest a JSON or CSV log file and return normalized records."""
    records = []
    with open(filepath, "r", encoding="utf-8") as f:
        if filepath.lower().endswith(".json"):
            data = json.load(f)
            if isinstance(data, list):
                for rec in data:
                    records.append(normalize_record(rec))
            else:
                records.append(normalize_record(data))
        elif filepath.lower().endswith(".csv"):
            reader = csv.DictReader(f)
            for rec in reader:
                records.append(normalize_record(rec))
        else:
            print(f"[!] Unsupported file type: {filepath}")
            sys.exit(1)
    return records


def main():
    parser = argparse.ArgumentParser(description="SIEM Log Ingestor")
    parser.add_argument("input", help="Input log file (JSON or CSV)")
    parser.add_argument("-o", "--output", default="normalized.json", help="Output JSON file")
    args = parser.parse_args()

    records = ingest_file(args.input)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2)
    print(f"[+] Ingested {len(records)} records -> {args.output}")


if __name__ == "__main__":
    main()