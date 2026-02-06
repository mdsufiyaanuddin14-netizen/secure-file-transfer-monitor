"""
report.py - Generate final audit reports from logged events and alerts.
"""

import json
import os
from datetime import datetime
from collections import defaultdict

from .logger import load_events


def _load_alerts(alert_log: str = os.path.join("logs", "alerts.log")) -> list:
    alerts = []
    if not os.path.exists(alert_log):
        return alerts
    with open(alert_log, "r") as f:
        for line in f:
            line = line.strip()
            if line:
                alerts.append(line)
    return alerts


def generate_text_report(output_path: str = None) -> str:
    """
    Produce a human-readable audit report.

    Args:
        output_path: Optional file path to save the report.

    Returns:
        Report as a string.
    """
    events = load_events()
    alerts = _load_alerts()

    total = len(events)
    sensitive_count = sum(1 for e in events if e.get("sensitive"))
    by_type = defaultdict(int)
    for e in events:
        by_type[e.get("event_type", "UNKNOWN")] += 1

    lines = [
        "=" * 70,
        "   SECURE FILE TRANSFER MONITORING SYSTEM — AUDIT REPORT",
        f"   Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "=" * 70,
        "",
        "── SUMMARY ─────────────────────────────────────────────────────────",
        f"  Total events logged   : {total}",
        f"  Sensitive file events : {sensitive_count}",
        f"  Total alerts raised   : {len(alerts)}",
        "",
        "── EVENT BREAKDOWN ──────────────────────────────────────────────────",
    ]

    for event_type, count in sorted(by_type.items()):
        lines.append(f"  {event_type:<12}: {count}")

    lines += [
        "",
        "── ALERTS ───────────────────────────────────────────────────────────",
    ]

    if alerts:
        for a in alerts[-50:]:  # last 50 alerts
            lines.append(f"  {a}")
    else:
        lines.append("  No alerts recorded.")

    lines += [
        "",
        "── RECENT SENSITIVE EVENTS ──────────────────────────────────────────",
    ]

    sensitive_events = [e for e in events if e.get("sensitive")][-20:]
    if sensitive_events:
        for e in sensitive_events:
            dest = f" → {e['dest_path']}" if e.get("dest_path") else ""
            lines.append(
                f"  [{e['timestamp']}] {e['event_type']:<8} {e['src_path']}{dest}"
            )
            if e.get("hash"):
                lines.append(f"    hash: {e['hash']}")
    else:
        lines.append("  No sensitive file events recorded.")

    lines += ["", "=" * 70, "  END OF REPORT", "=" * 70]

    report = "\n".join(lines)

    if output_path:
        os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else ".", exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"[report] Saved to {output_path}")

    return report


def generate_json_report(output_path: str = None) -> dict:
    """
    Produce a machine-readable JSON audit report.

    Returns:
        Dict with summary, events, and alerts.
    """
    events = load_events()
    alerts = _load_alerts()

    report = {
        "generated_at": datetime.now().isoformat(),
        "summary": {
            "total_events": len(events),
            "sensitive_events": sum(1 for e in events if e.get("sensitive")),
            "total_alerts": len(alerts),
        },
        "events": events,
        "alerts": alerts,
    }

    if output_path:
        os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else ".", exist_ok=True)
        with open(output_path, "w") as f:
            json.dump(report, f, indent=2)
        print(f"[report] JSON saved to {output_path}")

    return report
