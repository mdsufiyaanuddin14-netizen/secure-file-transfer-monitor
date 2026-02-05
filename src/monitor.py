"""
monitor.py - Core file system event monitor using watchdog.
"""

import os
import time
import logging
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from .integrity import compute_hash
from .classifier import is_sensitive_file
from .alert import generate_alert
from .logger import log_event


class FileTransferHandler(FileSystemEventHandler):
    def __init__(self, sensitive_dirs=None, authorized_users=None):
        super().__init__()
        self.sensitive_dirs = sensitive_dirs or []
        self.authorized_users = authorized_users or []

    def on_moved(self, event):
        if not event.is_directory:
            self._handle_event("MOVE", event.src_path, event.dest_path)

    def on_created(self, event):
        if not event.is_directory:
            self._handle_event("CREATE", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._handle_event("MODIFY", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._handle_event("DELETE", event.src_path)

    def _handle_event(self, event_type, src_path, dest_path=None):
        import sys
        sensitive = is_sensitive_file(src_path, self.sensitive_dirs)
        file_hash = compute_hash(src_path) if os.path.exists(src_path) else None
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        filename = os.path.basename(src_path)

        print(f"\n[{timestamp}] *** EVENT DETECTED ***", flush=True)
        print(f"  Type      : {event_type}", flush=True)
        print(f"  File      : {filename}", flush=True)
        if dest_path:
            print(f"  Moved to  : {dest_path}", flush=True)
        print(f"  Sensitive : {'!!! YES !!!' if sensitive else 'no'}", flush=True)
        print("-" * 50, flush=True)
        sys.stdout.flush()

        event_data = {
            "event_type": event_type,
            "src_path": src_path,
            "dest_path": dest_path,
            "sensitive": sensitive,
            "hash": file_hash,
            "timestamp": timestamp,
        }

        log_event(event_data)

        if sensitive:
            print(f"\n  🚨 ALERT! [{event_type}] on sensitive file: {filename}", flush=True)
            print(f"  🚨 Action required!", flush=True)
            sys.stdout.flush()
            generate_alert(event_data)


def start_monitor(watch_path: str, sensitive_dirs: list = None, authorized_users: list = None):
    """Start monitoring the specified directory."""
    print("=" * 50)
    print("  SECURE FILE TRANSFER MONITOR")
    print("=" * 50)
    print(f"  Watching : {watch_path}")
    print("  Status   : RUNNING")
    print("  Press Ctrl+C to stop")
    print("=" * 50)
    print("  Waiting for file events...\n")

    handler = FileTransferHandler(
        sensitive_dirs=sensitive_dirs or [],
        authorized_users=authorized_users or []
    )

    observer = Observer()
    observer.schedule(handler, path=watch_path, recursive=True)
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        print("\n[*] Monitor stopped.")
    finally:
        observer.join()
