#!/usr/bin/env python3
"""Baseline creation and change detection."""

import os
import json

from modules.hasher import hash_file, get_metadata, classify_severity


def create_baseline(directory):
    """Walk a directory and create a baseline dictionary of file -> {hash, metadata, severity}."""
    baseline = {}
    for root, _, files in os.walk(directory):
        for name in files:
            full_path = os.path.join(root, name)
            try:
                rel_path = os.path.relpath(full_path, directory)
                baseline[rel_path] = {
                    "hash": hash_file(full_path),
                    "metadata": get_metadata(full_path),
                    "severity": classify_severity(full_path),
                }
            except Exception:
                continue
    return baseline


def scan_changes(directory, baseline):
    """Compare current directory state against baseline. Returns list of changes."""
    changes = []
    current_files = set()

    for root, _, files in os.walk(directory):
        for name in files:
            full_path = os.path.join(root, name)
            rel_path = os.path.relpath(full_path, directory)
            current_files.add(rel_path)

            file_hash = hash_file(full_path)
            metadata = get_metadata(full_path)
            severity = classify_severity(full_path)

            if rel_path not in baseline:
                changes.append({
                    "type": "new",
                    "path": rel_path,
                    "severity": severity,
                    "hash": file_hash,
                    "metadata": metadata,
                })
            elif baseline[rel_path]["hash"] != file_hash:
                changes.append({
                    "type": "modified",
                    "path": rel_path,
                    "severity": severity,
                    "old_hash": baseline[rel_path]["hash"],
                    "new_hash": file_hash,
                    "metadata": metadata,
                })

    # Deletions
    for rel_path in baseline:
        if rel_path not in current_files:
            changes.append({
                "type": "deleted",
                "path": rel_path,
                "severity": baseline[rel_path]["severity"],
                "old_hash": baseline[rel_path]["hash"],
            })

    return changes