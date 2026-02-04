"""
integrity.py - File integrity verification using SHA256 and MD5.
"""

import hashlib
import os
from typing import Optional


def compute_hash(filepath: str, algorithm: str = "sha256") -> Optional[str]:
    """
    Compute the hash of a file.

    Args:
        filepath: Path to the file.
        algorithm: Hashing algorithm to use ('sha256' or 'md5').

    Returns:
        Hex digest string or None if file is unreadable.
    """
    if not os.path.isfile(filepath):
        return None

    hasher = hashlib.new(algorithm)

    try:
        with open(filepath, "rb") as f:
            while chunk := f.read(8192):
                hasher.update(chunk)
        return hasher.hexdigest()
    except (IOError, PermissionError) as e:
        return None


def verify_integrity(filepath: str, expected_hash: str, algorithm: str = "sha256") -> bool:
    """
    Compare a file's current hash against an expected value.

    Args:
        filepath: Path to the file.
        expected_hash: Previously recorded hash.
        algorithm: Hashing algorithm used.

    Returns:
        True if hashes match, False otherwise.
    """
    current = compute_hash(filepath, algorithm)
    return current is not None and current == expected_hash


def build_baseline(directory: str, algorithm: str = "sha256") -> dict:
    """
    Walk a directory and build a hash baseline for all files.

    Args:
        directory: Root directory to scan.
        algorithm: Hashing algorithm to use.

    Returns:
        Dict mapping filepath -> hash.
    """
    baseline = {}
    for root, _, files in os.walk(directory):
        for name in files:
            full_path = os.path.join(root, name)
            file_hash = compute_hash(full_path, algorithm)
            if file_hash:
                baseline[full_path] = file_hash
    return baseline


def compare_baseline(directory: str, baseline: dict, algorithm: str = "sha256") -> list:
    """
    Compare current state of directory against a stored baseline.

    Returns:
        List of dicts describing mismatches: {path, expected, current, status}.
    """
    mismatches = []
    current_state = build_baseline(directory, algorithm)

    # Check for modified or deleted files
    for path, expected_hash in baseline.items():
        current_hash = current_state.get(path)
        if current_hash is None:
            mismatches.append({"path": path, "expected": expected_hash, "current": None, "status": "DELETED"})
        elif current_hash != expected_hash:
            mismatches.append({"path": path, "expected": expected_hash, "current": current_hash, "status": "MODIFIED"})

    # Check for new (untracked) files
    for path in current_state:
        if path not in baseline:
            mismatches.append({"path": path, "expected": None, "current": current_state[path], "status": "NEW"})

    return mismatches
