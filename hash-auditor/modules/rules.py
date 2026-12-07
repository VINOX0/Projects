#!/usr/bin/env python3
"""Password mutation rules for dictionary attacks."""

LEET_MAP = {
    "a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7",
}


def generate_mutations(words):
    """Yield mutated variants of each word: capitalization, leet, year suffixes."""
    for word in words:
        yield word
        yield word.capitalize()
        yield word.upper()

        # Leetspeak
        leet = "".join(LEET_MAP.get(c, c) for c in word.lower())
        if leet != word.lower():
            yield leet

        # Year suffixes (common password pattern)
        for year in ["2023", "2024", "2025", "2026", "23", "24", "25", "26"]:
            yield word + year
            yield word.capitalize() + year