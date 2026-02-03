"""
logger.py - Structured event logging for all file system activity.
"""

import json
import logging
import os
from datetime import datetime

# Ensure log directory exists
os.makedirs("logs", exist_ok=True)

# ── Event log (JSON-lines format) ──────────────────────────────────────────
_event_log_path = os.path.join("logs", "events.jsonl")

_event_logger = logging.getLogger("events")
_event_logger.setLevel(logging.DEBUG)

_file_handler = logging.FileHandler(_event_log_path)
_file_handler.setFormatter(logging.Formatter("%(message)s"))  # raw JSON
_event_logger.addHandler(_file_handler)

_console_handler = logging.StreamHandler()
_console_handler.setFormatter(
    logging.Formatter("\033[94m[EVENT]\033[0m %(asctime)s | %(message)s")
)
_event_logger.addHandler(_console_handler)


def log_event(event_data: dict) -> None:
    """
    Write a structured JSON-line entry to events.jsonl.

    Args:
        event_data: Dict containing event metadata from monitor.py.
    """
    record = {
        "timestamp": event_data.get("timestamp", datetime.now().isoformat()),
        "event_type": event_data.get("event_type"),
        "src_path": event_data.get("src_path"),
        "dest_path": event_data.get("dest_path"),
        "sensitive": event_data.get("sensitive", False),
        "hash": event_data.get("hash"),
    }
    _event_logger.info(json.dumps(record))


def load_events(log_path: str = _event_log_path) -> list:
    """
    Parse the JSON-lines event log and return a list of event dicts.

    Args:
        log_path: Path to the .jsonl log file.

    Returns:
        List of event dictionaries.
    """
    events = []
    if not os.path.exists(log_path):
        return events

    with open(log_path, "r") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    pass  # Skip malformed lines

    return events
