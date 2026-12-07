#!/usr/bin/env python3
"""Build JSON and text reports from cracking/audit results."""

import json
from datetime import datetime, timezone


def build_json_report(results):
    summary = {
        "total": len(results),
        "cracked": sum(1 for r in results if r["cracked"]),
        "uncracked": sum(1 for r in results if not r["cracked"]),
        "strength": {
            "strong": sum(1 for r in results if r["strength"] == "strong"),
            "medium": sum(1 for r in results if r["strength"] == "medium"),
            "weak": sum(1 for r in results if r["strength"] == "weak"),
            "unknown": sum(1 for r in results if r["strength"] == "unknown"),
        },
    }
    report = {
        "analysis_date": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "results": results,
    }
    return json.dumps(report, indent=2)


def build_text_report(results):
    lines = []
    lines.append("=" * 60)
    lines.append("PASSWORD HASH AUDIT REPORT")
    lines.append("=" * 60)
    cracked = [r for r in results if r["cracked"]]
    weak = [r for r in results if r["strength"] == "weak"]
    lines.append(f"Total Accounts: {len(results)}")
    lines.append(f"Cracked: {len(cracked)}")
    lines.append(f"Weak Passwords: {len(weak)}")
    lines.append("")
    lines.append("--- Cracked Accounts ---")
    if cracked:
        for r in cracked:
            lines.append(f"  {r['user']}: {r['plaintext']} ({r['hash_type']})")
    else:
        lines.append("  None cracked.")
    lines.append("")
    lines.append("--- Weak / At-Risk Accounts ---")
    if weak:
        for r in weak:
            lines.append(f"  {r['user']}: strength={r['strength']} (hash: {r['hash'][:16]}...)")
    else:
        lines.append("  None identified.")
    lines.append("")
    lines.append("--- Recommendations ---")
    lines.append("  1. Force password reset for all cracked accounts.")
    lines.append("  2. Enforce minimum 12-character passwords with complexity.")
    lines.append("  3. Implement account lockout after failed attempts.")
    lines.append("  4. Migrate from MD5/SHA1 to bcrypt/argon2id.")
    lines.append("")
    lines.append("=" * 60)
    return "\n".join(lines)