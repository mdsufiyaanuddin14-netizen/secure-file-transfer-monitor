"""
tests/test_integrity.py - Unit tests for the integrity module.
"""

import os
import tempfile
import pytest

from src.integrity import compute_hash, verify_integrity, build_baseline, compare_baseline


@pytest.fixture
def tmp_file():
    """Create a temporary file with known content."""
    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt", mode="w") as f:
        f.write("hello secure world")
        path = f.name
    yield path
    os.unlink(path)


@pytest.fixture
def tmp_dir_with_files():
    """Create a temp directory with a couple of files."""
    with tempfile.TemporaryDirectory() as d:
        for name, content in [("a.txt", "alpha"), ("b.txt", "beta")]:
            with open(os.path.join(d, name), "w") as f:
                f.write(content)
        yield d


# ── compute_hash ──────────────────────────────────────────────────────────

def test_compute_hash_returns_string(tmp_file):
    result = compute_hash(tmp_file)
    assert isinstance(result, str)
    assert len(result) == 64  # SHA-256 hex digest


def test_compute_hash_md5(tmp_file):
    result = compute_hash(tmp_file, algorithm="md5")
    assert isinstance(result, str)
    assert len(result) == 32  # MD5 hex digest


def test_compute_hash_nonexistent():
    assert compute_hash("/nonexistent/path/file.txt") is None


def test_compute_hash_deterministic(tmp_file):
    h1 = compute_hash(tmp_file)
    h2 = compute_hash(tmp_file)
    assert h1 == h2


# ── verify_integrity ──────────────────────────────────────────────────────

def test_verify_integrity_match(tmp_file):
    expected = compute_hash(tmp_file)
    assert verify_integrity(tmp_file, expected) is True


def test_verify_integrity_mismatch(tmp_file):
    assert verify_integrity(tmp_file, "deadbeef" * 8) is False


def test_verify_integrity_missing_file():
    assert verify_integrity("/no/such/file.bin", "abc123") is False


# ── build_baseline ────────────────────────────────────────────────────────

def test_build_baseline_keys(tmp_dir_with_files):
    baseline = build_baseline(tmp_dir_with_files)
    assert len(baseline) == 2
    for path, h in baseline.items():
        assert os.path.isabs(path)
        assert isinstance(h, str) and len(h) == 64


# ── compare_baseline ──────────────────────────────────────────────────────

def test_compare_baseline_clean(tmp_dir_with_files):
    baseline = build_baseline(tmp_dir_with_files)
    mismatches = compare_baseline(tmp_dir_with_files, baseline)
    assert mismatches == []


def test_compare_baseline_detects_modification(tmp_dir_with_files):
    baseline = build_baseline(tmp_dir_with_files)

    # Modify one file
    file_path = next(iter(baseline))
    with open(file_path, "a") as f:
        f.write(" TAMPERED")

    mismatches = compare_baseline(tmp_dir_with_files, baseline)
    assert any(m["status"] == "MODIFIED" and m["path"] == file_path for m in mismatches)


def test_compare_baseline_detects_new_file(tmp_dir_with_files):
    baseline = build_baseline(tmp_dir_with_files)

    # Add a new file
    new_file = os.path.join(tmp_dir_with_files, "new.txt")
    with open(new_file, "w") as f:
        f.write("new content")

    mismatches = compare_baseline(tmp_dir_with_files, baseline)
    assert any(m["status"] == "NEW" and m["path"] == new_file for m in mismatches)


def test_compare_baseline_detects_deleted_file(tmp_dir_with_files):
    baseline = build_baseline(tmp_dir_with_files)

    # Delete one file
    file_path = next(iter(baseline))
    os.unlink(file_path)

    mismatches = compare_baseline(tmp_dir_with_files, baseline)
    assert any(m["status"] == "DELETED" and m["path"] == file_path for m in mismatches)
