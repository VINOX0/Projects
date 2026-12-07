#!/usr/bin/env python3
"""
Detection rules engine.
Applies detection logic to normalized logs and produces alerts.
"""

from collections import defaultdict
from datetime import datetime, timedelta

RARE_PORTS = {4444, 6667, 31337, 1337, 12345, 27374, 6666}
SUSPICIOUS_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "acrord32.exe"}
SUSPICIOUS_CHILDREN = {"cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe"}


def detect_brute_force(logs, threshold=10, window_minutes=5):
    """Detect >threshold failed logins from same source in window."""
    alerts = []
    failed = defaultdict(list)
    for log in logs:
        if log.get("event_id") in ("4625", 4625):
            src = log.get("source_ip", "unknown")
            try:
                ts = datetime.fromisoformat(log.get("timestamp", ""))
            except Exception:
                continue
            failed[src].append(ts)

    for src, times in failed.items():
        times.sort()
        for i in range(len(times)):
            window = [t for t in times if 0 <= (t - times[i]).total_seconds() <= window_minutes * 60]
            if len(window) >= threshold:
                alerts.append({
                    "rule": "Brute Force",
                    "severity": "High",
                    "source_ip": src,
                    "count": len(window),
                    "description": f"{len(window)} failed logins from {src} within {window_minutes} minutes",
                    "first_seen": times[i].isoformat(),
                })
                break
    return alerts


def detect_suspicious_process(logs):
    """Detect Office/Adobe spawning cmd/PowerShell."""
    alerts = []
    for log in logs:
        parent = str(log.get("parent_process", "")).lower()
        child = str(log.get("process", "")).lower()
        if parent in SUSPICIOUS_PARENTS and child in SUSPICIOUS_CHILDREN:
            alerts.append({
                "rule": "Suspicious Process",
                "severity": "High",
                "process": log.get("process", ""),
                "parent_process": log.get("parent_process", ""),
                "computer": log.get("computer", ""),
                "command_line": log.get("command_line", ""),
                "description": f"{parent} spawned {child} on {log.get('computer', 'unknown')}",
            })
    return alerts


def detect_rare_outbound(logs):
    """Detect connections to rare destination ports."""
    alerts = []
    for log in logs:
        try:
            port = int(log.get("dest_port", 0))
        except (ValueError, TypeError):
            continue
        if port in RARE_PORTS:
            alerts.append({
                "rule": "Rare Outbound Port",
                "severity": "Medium",
                "source_ip": log.get("source_ip", ""),
                "dest_ip": log.get("dest_ip", ""),
                "dest_port": port,
                "description": f"Connection to rare port {port} from {log.get('source_ip', '')}",
            })
    return alerts


def run_all_detections(logs):
    """Run all detection rules and return combined alerts."""
    alerts = []
    alerts.extend(detect_brute_force(logs))
    alerts.extend(detect_suspicious_process(logs))
    alerts.extend(detect_rare_outbound(logs))
    return alerts