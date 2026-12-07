#!/usr/bin/env python3
"""
Password Hash Cracker & Strength Auditor
Dictionary attack with mutation rules + strength assessment.
For educational use only on hashes you own or have permission to test.
"""

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone

from modules.hashes import crack_hash, identify_hash_type
from modules.rules import generate_mutations
from modules.auditor import assess_strength
from modules.report import build_json_report, build_text_report


def parse_args():
    parser = argparse.ArgumentParser(description="Password Hash Cracker & Auditor")
    parser.add_argument("-f", "--file", required=True, help="Hash dump file (user:hash)")
    parser.add_argument("-w", "--wordlist", help="Wordlist file for dictionary attack")
    parser.add_argument("-o", "--output", default="results.json", help="Output JSON filename")
    parser.add_argument("--audit-only", action="store_true", help="Skip cracking, assess strength only")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show progress")
    return parser.parse_args()


def load_hashes(filepath):
    """Load user:hash pairs from file."""
    entries = []
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if ":" in line:
                user, h = line.split(":", 1)
                entries.append({"user": user.strip(), "hash": h.strip()})
    return entries


def load_wordlist(filepath):
    """Load words from a wordlist file."""
    words = []
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            word = line.strip()
            if word:
                words.append(word)
    return words


def main():
    args = parse_args()
    entries = load_hashes(args.file)

    wordlist = []
    if args.wordlist:
        wordlist = load_wordlist(args.wordlist)

    results = []

    for i, entry in enumerate(entries):
        if args.verbose:
            print(f"[{i+1}/{len(entries)}] Processing {entry['user']}...")

        hash_type = identify_hash_type(entry["hash"])
        cracked = None
        cracked_word = None

        if not args.audit_only and wordlist:
            # Direct dictionary attack
            for word in wordlist:
                if crack_hash(hash_type, word) == entry["hash"]:
                    cracked = True
                    cracked_word = word
                    break

            # Mutation rules if not cracked
            if not cracked:
                for mutated in generate_mutations(wordlist):
                    if crack_hash(hash_type, mutated) == entry["hash"]:
                        cracked = True
                        cracked_word = mutated
                        break

        strength = assess_strength(entry["hash"], cracked_word)

        results.append({
            "user": entry["user"],
            "hash": entry["hash"],
            "hash_type": hash_type,
            "cracked": cracked,
            "plaintext": cracked_word,
            "strength": strength,
        })

    report = build_json_report(results)
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(report)

    text_report = build_text_report(results)
    print(text_report)

    print(f"\n[+] Results saved: {args.output}")


if __name__ == "__main__":
    main()