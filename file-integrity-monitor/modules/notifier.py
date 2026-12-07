#!/usr/bin/env python3
"""Alert notification: console and file output."""

import json
from datetime import datetime, timezone


def notify_console(text_report):
    """Print change report to console."""
    print(text_report)


def notify_file(json_report, output_path):
    """Write JSON change report to file."""
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(json_report)