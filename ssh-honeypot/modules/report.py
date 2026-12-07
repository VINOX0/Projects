#!/usr/bin/env python3
"""Threat report builder from collected session logs."""

import json
import os
from collections import Counter


def build_report(log_dir):
    """Build a text threat report from session logs."""
    sessions = []
    log_file = os.path.join(log_dir, "sessions.jsonl")
    if os.path.exists(log_file):
        with open(log_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    sessions.append(json.loads(line))

    lines = []
    lines.append("=" * 60)
    lines.append("SSH HONEYPOT THREAT REPORT")
    lines.append("=" * 60)
    lines.append(f"Total Sessions: {len(sessions)}")
    lines.append("")

    if sessions:
        src_ips = Counter(s.get("src_ip", "unknown") for s in sessions)
        usernames = Counter(s.get("username", "unknown") for s in sessions)
        passwords = Counter(s.get("password", "unknown") for s in sessions)

        lines.append("--- Top Source IPs ---")
        for ip, count in src_ips.most_common(10):
            lines.append(f"  {ip}: {count} session(s)")
        lines.append("")

        lines.append("--- Attempted Usernames ---")
        for user, count in usernames.most_common(10):
            lines.append(f"  {user}: {count}")
        lines.append("")

        lines.append("--- Attempted Passwords ---")
        for pw, count in passwords.most_common(10):
            lines.append(f"  {pw}: {count}")
        lines.append("")

        lines.append("--- All Sessions ---")
        for s in sessions:
            lines.append(f"  {s.get('start_time', '')} | {s.get('src_ip', '')}:{s.get('src_port', '')} | user={s.get('username', '')} | pw={s.get('password', '')}")
    else:
        lines.append("No sessions recorded yet.")

    lines.append("")
    lines.append("=" * 60)
    return "\n".join(lines)