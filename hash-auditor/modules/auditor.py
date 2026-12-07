#!/usr/bin/env python3
"""Password strength assessment."""


def assess_strength(hash_str, plaintext):
    """Assess password strength based on whether it was cracked and plaintext characteristics."""
    if plaintext is None:
        # Unknown plaintext - assess by hash length/format only
        return "unknown"

    length = len(plaintext)
    has_digit = any(c.isdigit() for c in plaintext)
    has_upper = any(c.isupper() for c in plaintext)
    has_lower = any(c.islower() for c in plaintext)
    has_symbol = any(not c.isalnum() for c in plaintext)

    complexity = sum([has_digit, has_upper, has_lower, has_symbol])

    if length >= 12 and complexity >= 3:
        return "strong"
    if length >= 8 and complexity >= 2:
        return "medium"
    return "weak"