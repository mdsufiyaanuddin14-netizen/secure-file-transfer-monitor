#!/usr/bin/env python3
"""
main.py - CLI entry point for the Secure File Transfer Monitoring System.

Usage:
    python main.py monitor --path /data/sensitive --sensitive-dirs /data/sensitive
    python main.py baseline --path /data/sensitive
    python main.py compare --path /data/sensitive --baseline baseline.json
    python main.py report --format text
"""

import argparse
import json
import os
import sys

from src.monitor import start_monitor
from src.integrity import build_baseline, compare_baseline
from src.alert import integrity_alert
from src.report import generate_text_report, generate_json_report


def cmd_monitor(args):
    print(f"[*] Starting file monitor on: {args.path}")
    print(f"[*] Sensitive directories   : {args.sensitive_dirs}")
    print("[*] Press Ctrl+C to stop.\n")
    start_monitor(
        watch_path=args.path,
        sensitive_dirs=args.sensitive_dirs,
    )


def cmd_baseline(args):
    print(f"[*] Building hash baseline for: {args.path}")
    baseline = build_baseline(args.path, algorithm=args.algorithm)
    output = args.output or "baseline.json"
    with open(output, "w") as f:
        json.dump(baseline, f, indent=2)
    print(f"[+] Baseline saved to {output} ({len(baseline)} files)")


def cmd_compare(args):
    if not os.path.exists(args.baseline):
        print(f"[!] Baseline file not found: {args.baseline}")
        sys.exit(1)

    with open(args.baseline) as f:
        baseline = json.load(f)

    print(f"[*] Comparing current state against baseline: {args.baseline}")
    mismatches = compare_baseline(args.path, baseline, algorithm=args.algorithm)

    if not mismatches:
        print("[+] No integrity violations detected. All files match baseline.")
        return

    print(f"[!] {len(mismatches)} integrity issue(s) found:\n")
    for m in mismatches:
        status = m["status"]
        path   = m["path"]
        print(f"  [{status}] {path}")
        if status == "MODIFIED":
            integrity_alert(path, m["expected"], m["current"])
            print(f"    expected : {m['expected']}")
            print(f"    current  : {m['current']}")


def cmd_report(args):
    os.makedirs("reports", exist_ok=True)
    if args.format == "json":
        report = generate_json_report(output_path="reports/audit_report.json")
        print(json.dumps(report["summary"], indent=2))
    else:
        report = generate_text_report(output_path="reports/audit_report.txt")
        print(report)


def main():
    parser = argparse.ArgumentParser(
        description="Secure File Transfer Monitoring System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # ── monitor ────────────────────────────────────────────────────────────
    p_monitor = subparsers.add_parser("monitor", help="Start real-time file monitoring")
    p_monitor.add_argument("--path", required=True, help="Directory to monitor")
    p_monitor.add_argument(
        "--sensitive-dirs", nargs="*", default=[], dest="sensitive_dirs",
        help="Directories treated as sensitive"
    )
    p_monitor.set_defaults(func=cmd_monitor)

    # ── baseline ───────────────────────────────────────────────────────────
    p_baseline = subparsers.add_parser("baseline", help="Build a hash baseline for a directory")
    p_baseline.add_argument("--path", required=True, help="Directory to baseline")
    p_baseline.add_argument("--output", default="baseline.json", help="Output JSON file")
    p_baseline.add_argument("--algorithm", default="sha256", choices=["sha256", "md5"])
    p_baseline.set_defaults(func=cmd_baseline)

    # ── compare ────────────────────────────────────────────────────────────
    p_compare = subparsers.add_parser("compare", help="Compare directory against a stored baseline")
    p_compare.add_argument("--path", required=True, help="Directory to check")
    p_compare.add_argument("--baseline", default="baseline.json", help="Baseline JSON file")
    p_compare.add_argument("--algorithm", default="sha256", choices=["sha256", "md5"])
    p_compare.set_defaults(func=cmd_compare)

    # ── report ─────────────────────────────────────────────────────────────
    p_report = subparsers.add_parser("report", help="Generate an audit report")
    p_report.add_argument("--format", default="text", choices=["text", "json"])
    p_report.set_defaults(func=cmd_report)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
