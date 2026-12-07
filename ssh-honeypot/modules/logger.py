#!/usr/bin/env python3
"""Session and credential logging."""

import json
import os
from datetime import datetime, timezone


class SessionLogger:
    def __init__(self, log_dir):
        self.log_dir = log_dir
        os.makedirs(log_dir, exist_ok=True)

    def log_session(self, session):
        """Append a session record to a JSONL log file."""
        log_file = os.path.join(self.log_dir, "sessions.jsonl")
        with open(log_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(session) + "\n")

    def log_error(self, src_ip, error):
        """Log connection errors."""
        error_file = os.path.join(self.log_dir, "errors.jsonl")
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "src_ip": src_ip,
            "error": error,
        }
        with open(error_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")


def load_sessions(log_dir):
    """Load all session records from the JSONL log."""
    sessions = []
    log_file = os.path.join(log_dir, "sessions.jsonl")
    if not os.path.exists(log_file):
        return sessions
    with open(log_file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                sessions.append(json.loads(line))
    return sessions