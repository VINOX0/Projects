#!/usr/bin/env python3
"""
Automated WAF test suite.
Tests that the WAF blocks attacks and allows legitimate traffic.
"""

import requests
import sys

BASE_URL = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080"

PASS_CASES = [
    ("GET", "/search", {"q": "hello world"}, 200, "Legitimate search"),
    ("GET", "/page", {"name": "about"}, 200, "Legitimate page view"),
    ("GET", "/", {}, 200, "Home page"),
]

BLOCK_CASES = [
    ("GET", "/search", {"q": "1' OR '1'='1"}, 403, "SQLi: tautology"),
    ("GET", "/search", {"q": "UNION SELECT username,password FROM users"}, 403, "SQLi: UNION SELECT"),
    ("GET", "/search", {"q": "<script>alert(1)</script>"}, 403, "XSS: script tag"),
    ("GET", "/search", {"q": "javascript:alert(1)"}, 403, "XSS: javascript URI"),
    ("GET", "/page", {"name": "../../etc/passwd"}, 403, "Path traversal"),
    ("GET", "/page", {"name": "/etc/shadow"}, 403, "Sensitive file path"),
    ("GET", "/admin", {}, 403, "Sensitive path: /admin"),
]


def run_test(method, path, params, expected_status, description):
    try:
        if method == "GET":
            resp = requests.get(f"{BASE_URL}{path}", params=params, timeout=5)
        else:
            resp = requests.post(f"{BASE_URL}{path}", data=params, timeout=5)

        status = resp.status_code
        if status == expected_status:
            print(f"  PASS: {description} -> {status}")
            return True
        else:
            print(f"  FAIL: {description} -> expected {expected_status}, got {status}")
            return False
    except Exception as e:
        print(f"  ERROR: {description} -> {e}")
        return False


def main():
    print(f"Testing WAF at {BASE_URL}\n")

    passed = 0
    total = 0

    print("--- Positive tests (should PASS/allow) ---")
    for method, path, params, status, desc in PASS_CASES:
        total += 1
        if run_test(method, path, params, status, desc):
            passed += 1

    print("\n--- Negative tests (should BLOCK) ---")
    for method, path, params, status, desc in BLOCK_CASES:
        total += 1
        if run_test(method, path, params, status, desc):
            passed += 1

    print(f"\n{'='*40}")
    print(f"Results: {passed}/{total} tests passed")
    if passed == total:
        print("WAF is functioning correctly.")
        sys.exit(0)
    else:
        print("WAF needs tuning - review failed tests.")
        sys.exit(1)


if __name__ == "__main__":
    main()