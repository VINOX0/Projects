#!/usr/bin/env python3
"""Hash algorithm implementations and identification."""

import hashlib


def hash_value(algorithm, word):
    """Return the hex digest of a word using the given algorithm."""
    h = hashlib.new(algorithm)
    h.update(word.encode("utf-8"))
    return h.hexdigest()


def crack_hash(algorithm, word):
    """Hash a word and return the digest (for comparison)."""
    return hash_value(algorithm, word)


def identify_hash_type(hash_str):
    """Identify likely hash algorithm by length and format."""
    h = hash_str.lower().strip()
    length = len(h)

    if length == 32:
        return "md5"
    if length == 40:
        return "sha1"
    if length == 64:
        return "sha256"
    if length == 128:
        return "sha512"
    if length == 32 and all(c in "0123456789abcdef" for c in h):
        return "ntlm"  # NTLM is MD4, same length as MD5
    return "unknown"