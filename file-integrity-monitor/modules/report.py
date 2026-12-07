#!/usr/bin/env python3
"""Build change reports in JSON and text formats."""

import json
from datetime import datetime, timezone


def build_change_report(changes):
    report = {
        "scan_date": datetime.now(timezone.utc).isoformat(),
        "total_changes": len(changes),
        "changes": changes,
        "severity_counts": {
            "critical": sum(1 for c in changes if c.get("severity") == "critical"),
            "medium": sum(1 for c in changes if c.get("severity") == "medium"),
            "low": sum(1 for c in changes if c.get("severity") == "low"),
        },
    }

    lines = []
    lines.append("=" * 60)
    lines.append("FILE INTEGRITY MONITOR - CHANGE REPORT")
    lines.append("=" * 60)
    lines.append(f"Scan Date: {report['scan_date']}")
    lines.append(f"Total Changes: {report['total_changes']}")
    lines.append(f"  Critical: {report['severity_counts']['critical']}")
    lines.append(f"  Medium:   {report['severity_counts']['medium']}")
    lines.append(f"  Low:      {report['severity_counts']['low']}")
    lines.append("")
    lines.append("--- Changes ---")
    if changes:
        for c in changes:
            lines.append(f"  [{c['severity'].upper()}] {c['type'].upper()}: {c['path']}")
            if c.get("old_hash") and c.get("new_hash"):
                lines.append(f"         hash: {c['old_hash'][:12]}... -> {c['new_hash'][:12]}...")
    else:
        lines.append("  No changes detected.")
    lines.append("")
    lines.append("=" * 60)

    return {"text": "\n".join(lines), "json": json.dumps(report, indent=2)}