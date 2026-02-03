"""
classifier.py - Classifies files as sensitive or non-sensitive based on
configured rules (directory, extension, keyword patterns).
"""

import os
import re
from typing import List


# Default sensitive file extensions
SENSITIVE_EXTENSIONS = {
    ".key", ".pem", ".p12", ".pfx",          # Cryptographic keys
    ".sql", ".db", ".sqlite", ".mdb",         # Databases
    ".pdf", ".docx", ".xlsx", ".csv",         # Documents
    ".bak", ".tar", ".zip", ".gz",            # Archives / backups
    ".env", ".cfg", ".conf", ".ini",          # Config files
    ".log",                                   # Logs
}

# Keywords in filename that suggest sensitivity
SENSITIVE_KEYWORDS = [
    "confidential", "secret", "private", "sensitive",
    "password", "passwd", "credential", "token",
    "backup", "key", "auth", "ssn", "credit",
]


def is_sensitive_file(filepath: str, sensitive_dirs: List[str] = None) -> bool:
    """
    Determine whether a file should be treated as sensitive.

    Rules (any match → sensitive):
    1. File is inside a sensitive directory.
    2. File extension is in SENSITIVE_EXTENSIONS.
    3. Filename contains a SENSITIVE_KEYWORD.

    Args:
        filepath: Absolute or relative path to the file.
        sensitive_dirs: List of directory paths considered sensitive.

    Returns:
        True if the file is classified as sensitive.
    """
    filepath = os.path.abspath(filepath)
    filename = os.path.basename(filepath).lower()
    _, ext = os.path.splitext(filename)

    # Rule 1: sensitive directory
    if sensitive_dirs:
        for sdir in sensitive_dirs:
            sdir = os.path.abspath(sdir)
            if filepath.startswith(sdir):
                return True

    # Rule 2: sensitive extension
    if ext in SENSITIVE_EXTENSIONS:
        return True

    # Rule 3: sensitive keyword in filename
    for keyword in SENSITIVE_KEYWORDS:
        if keyword in filename:
            return True

    return False


def classify_destination(dest_path: str) -> str:
    """
    Classify the destination of a file transfer.

    Returns one of: 'USB', 'NETWORK_SHARE', 'CLOUD', 'LOCAL', 'UNKNOWN'
    """
    if dest_path is None:
        return "UNKNOWN"

    dest_lower = dest_path.lower()

    # Simple heuristics — extend for your OS / environment
    if re.search(r"^[d-z]:[/\\]", dest_lower):            # Windows removable drives
        return "USB"
    if dest_lower.startswith(r"\\"):                        # UNC network share
        return "NETWORK_SHARE"
    if any(x in dest_lower for x in ["dropbox", "onedrive", "google drive", "icloud"]):
        return "CLOUD"
    if dest_lower.startswith("/media/") or dest_lower.startswith("/mnt/"):
        return "USB"                                        # Linux removable media

    return "LOCAL"
