#!/usr/bin/env python3
"""Build JSON and text reports from IDS results."""

import json


def build_json_report(packets, alerts):
    report = {
        "analysis_date": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "total_packets": len(packets),
        "total_alerts": len(alerts),
        "alerts": alerts,
    }
    return json.dumps(report, indent=2)


def build_text_report(packets, alerts):
    lines = []
    lines.append("=" * 60)
    lines.append("NETWORK IDS ANALYSIS REPORT")
    lines.append("=" * 60)
    lines.append(f"Total Packets: {len(packets)}")
    lines.append(f"Total Alerts: {len(alerts)}")
    lines.append("")
    lines.append("--- Alerts ---")
    if alerts:
        for a in alerts:
            lines.append(f"  [{a['severity']}] {a['rule']}: {a['description']}")
    else:
        lines.append("  No alerts detected.")
    lines.append("")
    lines.append("=" * 60)
    return "\n".join(lines)