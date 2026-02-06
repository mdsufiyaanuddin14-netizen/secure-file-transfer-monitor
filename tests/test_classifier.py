"""
tests/test_classifier.py - Unit tests for the classifier module.
"""

import pytest
from src.classifier import is_sensitive_file, classify_destination


# ── is_sensitive_file ─────────────────────────────────────────────────────

def test_sensitive_by_extension_pem():
    assert is_sensitive_file("/home/user/server.pem") is True


def test_sensitive_by_extension_db():
    assert is_sensitive_file("/var/data/app.sqlite") is True


def test_sensitive_by_keyword_password():
    assert is_sensitive_file("/tmp/password_list.txt") is True


def test_sensitive_by_keyword_credential():
    assert is_sensitive_file("/tmp/credentials.csv") is True


def test_non_sensitive_plain_text():
    assert is_sensitive_file("/home/user/notes.txt") is False


def test_non_sensitive_image():
    assert is_sensitive_file("/home/user/photo.png") is False


def test_sensitive_by_directory(tmp_path):
    sensitive_dir = str(tmp_path / "sensitive")
    file_path = str(tmp_path / "sensitive" / "report.txt")
    assert is_sensitive_file(file_path, sensitive_dirs=[sensitive_dir]) is True


def test_non_sensitive_outside_dir(tmp_path):
    sensitive_dir = str(tmp_path / "sensitive")
    file_path = str(tmp_path / "public" / "notes.txt")
    assert is_sensitive_file(file_path, sensitive_dirs=[sensitive_dir]) is False


# ── classify_destination ──────────────────────────────────────────────────

def test_classify_local():
    assert classify_destination("/home/user/documents/file.txt") == "LOCAL"


def test_classify_usb_linux():
    assert classify_destination("/media/usb0/data/file.txt") == "USB"


def test_classify_usb_mnt():
    assert classify_destination("/mnt/external/file.txt") == "USB"


def test_classify_cloud_dropbox():
    assert classify_destination("/home/user/Dropbox/file.txt") == "CLOUD"


def test_classify_cloud_onedrive():
    assert classify_destination("/home/user/OneDrive/file.txt") == "CLOUD"


def test_classify_none():
    assert classify_destination(None) == "UNKNOWN"
