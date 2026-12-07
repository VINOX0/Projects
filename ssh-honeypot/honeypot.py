#!/usr/bin/env python3
"""
SSH Honeypot - Low-interaction SSH server emulator
Logs attacker credentials and commands. Never executes real commands.
"""

import argparse
import asyncio
import os
import sys
from datetime import datetime, timezone

from modules.server import start_server
from modules.logger import SessionLogger
from modules.report import build_report


def parse_args():
    parser = argparse.ArgumentParser(description="Low-Interaction SSH Honeypot")
    parser.add_argument("-p", "--port", type=int, default=2222, help="Listen port")
    parser.add_argument("-b", "--banner", default="SSH-2.0-OpenSSH_7.4", help="SSH banner")
    parser.add_argument("--report", metavar="DIR", help="Generate threat report from log directory")
    parser.add_argument("--log-dir", default="logs", help="Directory for session logs")
    return parser.parse_args()


def main():
    args = parse_args()

    if args.report:
        report = build_report(args.report)
        print(report)
        return

    os.makedirs(args.log_dir, exist_ok=True)
    logger = SessionLogger(args.log_dir)

    print(f"[+] Starting SSH honeypot on port {args.port}")
    print(f"[+] Banner: {args.banner}")
    print(f"[+] Log directory: {args.log_dir}")
    print("[+] Press Ctrl+C to stop\n")

    try:
        asyncio.run(start_server(args.port, args.banner, logger))
    except KeyboardInterrupt:
        print("\n[+] Honeypot stopped.")


if __name__ == "__main__":
    main()