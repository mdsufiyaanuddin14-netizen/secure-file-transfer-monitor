"""
alert.py - Alert generation for policy violations and suspicious activity.
"""

import logging
import os
from datetime import datetime

from .classifier import classify_destination

# Configure alert logger (separate from general event log)
alert_logger = logging.getLogger("alerts")
alert_logger.setLevel(logging.WARNING)

os.makedirs("logs", exist_ok=True)
_handler = logging.FileHandler(os.path.join("logs", "alerts.log"))
_handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
alert_logger.addHandler(_handler)

# Also echo to console
_console = logging.StreamHandler()
_console.setFormatter(logging.Formatter("[ALERT] %(asctime)s | %(message)s"))
alert_logger.addHandler(_console)


SEVERITY_LEVELS = {
    "DELETE": "HIGH",
    "MOVE": "HIGH",
    "MODIFY": "MEDIUM",
    "CREATE": "LOW",
}


def generate_alert(event_data: dict) -> dict:
    """
    Evaluate an event and emit an alert if it violates policy.

    Args:
        event_data: Dict produced by monitor._handle_event.

    Returns:
        Alert dict (may be empty if no violation).
    """
    event_type = event_data.get("event_type", "UNKNOWN")
    src_path = event_data.get("src_path", "")
    dest_path = event_data.get("dest_path")
    file_hash = event_data.get("hash")
    timestamp = event_data.get("timestamp", datetime.now().isoformat())

    severity = SEVERITY_LEVELS.get(event_type, "LOW")
    destination_class = classify_destination(dest_path)

    violations = []

    # --- Rule 1: Sensitive file moved/copied to removable/cloud/network ---
    if destination_class in ("USB", "NETWORK_SHARE", "CLOUD") and event_type in ("MOVE", "CREATE"):
        violations.append(
            f"Sensitive file transferred to {destination_class}: {src_path} -> {dest_path}"
        )
        severity = "CRITICAL"

    # --- Rule 2: Sensitive file deleted ---
    if event_type == "DELETE":
        violations.append(f"Sensitive file deleted: {src_path}")

    # --- Rule 3: Sensitive file modified (potential tampering) ---
    if event_type == "MODIFY":
        violations.append(f"Sensitive file modified (possible tampering): {src_path}")

    # --- Rule 4: Any move of sensitive file ---
    if event_type == "MOVE" and destination_class == "LOCAL":
        violations.append(f"Sensitive file moved locally: {src_path} -> {dest_path}")

    if not violations:
        return {}

    alert = {
        "timestamp": timestamp,
        "severity": severity,
        "event_type": event_type,
        "src_path": src_path,
        "dest_path": dest_path,
        "destination_class": destination_class,
        "hash": file_hash,
        "violations": violations,
    }

    for v in violations:
        alert_logger.warning(f"[{severity}] {v} | hash={file_hash}")

    return alert


def integrity_alert(filepath: str, expected: str, current: str):
    """Emit an alert for a hash mismatch detected during baseline comparison."""
    msg = (
        f"INTEGRITY FAILURE | file={filepath} "
        f"| expected={expected} | current={current}"
    )
    alert_logger.error(f"[CRITICAL] {msg}")