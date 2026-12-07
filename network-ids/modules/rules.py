#!/usr/bin/env python3
"""
Detection rules for network traffic analysis.
"""

from collections import defaultdict
from datetime import datetime, timedelta

SUSPICIOUS_TLDS = {".xyz", ".top", ".buzz", ".click", ".link", ".work", ".loan", ".win"}
SUSPICIOUS_PORTS = {22, 21, 23, 25, 110, 143, 3389}


def _parse_ts(ts_str):
    try:
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
    except Exception:
        return None


def detect_port_scan(packets, threshold=15, window_seconds=60):
    """Detect source IPs connecting to many destination ports in a window."""
    alerts = []
    flows = defaultdict(list)

    for p in packets:
        if p.get("dst_port"):
            ts = _parse_ts(p.get("timestamp", ""))
            if ts:
                flows[p["src_ip"]].append((ts, p["dst_port"]))

    for src, events in flows.items():
        events.sort(key=lambda x: x[0])
        for i in range(len(events)):
            window_ports = [port for t, port in events if 0 <= (t - events[i][0]).total_seconds() <= window_seconds]
            unique_ports = set(window_ports)
            if len(unique_ports) >= threshold:
                alerts.append({
                    "rule": "Port Scan",
                    "severity": "High",
                    "src_ip": src,
                    "dst_ip": "",
                    "description": f"{len(unique_ports)} unique ports scanned from {src} in {window_seconds}s",
                    "first_seen": events[i][0].isoformat(),
                })
                break
    return alerts


def detect_brute_force(packets, threshold=10, window_seconds=300):
    """Detect repeated connection attempts to auth ports (SSH/FTP/etc)."""
    alerts = []
    flows = defaultdict(list)

    for p in packets:
        if p.get("dst_port") in SUSPICIOUS_PORTS and p.get("flags") == "S":
            ts = _parse_ts(p.get("timestamp", ""))
            if ts:
                flows[p["src_ip"]].append(ts)

    for src, times in flows.items():
        times.sort()
        for i in range(len(times)):
            window = [t for t in times if 0 <= (t - times[i]).total_seconds() <= window_seconds]
            if len(window) >= threshold:
                alerts.append({
                    "rule": "Brute Force",
                    "severity": "High",
                    "src_ip": src,
                    "dst_port": list(SUSPICIOUS_PORTS)[0],
                    "description": f"{len(window)} connection attempts to auth ports from {src} in {window_seconds//60} min",
                    "first_seen": times[i].isoformat(),
                })
                break
    return alerts


def detect_beaconing(packets, interval_tolerance=0.2, min_beacons=5):
    """Detect regular interval connections to the same destination."""
    alerts = []
    flows = defaultdict(list)

    for p in packets:
        if p.get("dst_port"):
            ts = _parse_ts(p.get("timestamp", ""))
            if ts:
                flows[(p["src_ip"], p["dst_ip"], p.get("dst_port"))].append(ts)

    for key, times in flows.items():
        if len(times) < min_beacons:
            continue
        times.sort()
        intervals = [(times[i+1] - times[i]).total_seconds() for i in range(len(times)-1)]
        if not intervals:
            continue
        avg = sum(intervals) / len(intervals)
        if avg == 0:
            continue
        consistent = all(abs(iv - avg) / avg <= interval_tolerance for iv in intervals)
        if consistent:
            alerts.append({
                "rule": "Beaconing",
                "severity": "Medium",
                "src_ip": key[0],
                "dst_ip": key[1],
                "dst_port": key[2],
                "description": f"Regular {avg:.0f}s beaconing from {key[0]} to {key[1]}:{key[2]}",
                "first_seen": times[0].isoformat(),
            })
    return alerts


def detect_suspicious_dns(packets):
    """Detect DNS queries to suspicious TLDs or very long subdomains."""
    alerts = []
    seen = set()

    for p in packets:
        query = p.get("dns_query", "")
        if not query or query in seen:
            continue
        seen.add(query)

        score = 0
        reasons = []

        for tld in SUSPICIOUS_TLDS:
            if query.endswith(tld):
                score += 30
                reasons.append(f"suspicious TLD {tld}")

        if len(query) > 50:
            score += 25
            reasons.append("unusually long domain name")

        if score >= 30:
            alerts.append({
                "rule": "Suspicious DNS",
                "severity": "Medium",
                "src_ip": p.get("src_ip", ""),
                "description": f"Suspicious DNS query: {query} ({'; '.join(reasons)})",
                "first_seen": p.get("timestamp", ""),
            })
    return alerts