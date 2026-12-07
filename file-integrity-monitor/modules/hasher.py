#!/usr/bin/env python3
"""File hashing and metadata extraction."""

import hashlib
import os
import stat
from datetime import datetime, timezone


def hash_file(filepath):
    """Return SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def get_metadata(filepath):
    """Return size, mtime, and mode for a file."""
    try:
        st = os.stat(filepath)
        return {
            "size": st.st_size,
            "mtime": st.st_mtime,
            "mode": oct(stat.S_IMODE(st.st_mode)),
        }
    except Exception:
        return {"size": 0, "mtime": 0, "mode": "0"}


def classify_severity(filepath):
    """Classify change severity based on file extension and path."""
    critical_exts = {".sh", ".py", ".exe", ".dll", ".so"}
    medium_exts = {".conf", ".yaml", ".yml", ".json", ".ini", ".cfg", ".toml"}
    critical_paths = {"/etc/", "/boot/", "/bin/", "/sbin/", "/usr/bin/"}

    lower = filepath.lower()
    if any(lower.endswith(ext) for ext in critical_exts):
        return "critical"
    if any(lower.endswith(ext) for ext in medium_exts):
        return "medium"
    if any(p in filepath for p in critical_paths):
        return "critical"
    return "low"