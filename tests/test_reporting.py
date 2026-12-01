"""Unit tests for assessment reporting."""

import pytest

from src.core.evidence import save_evidence, generate_checksum
from src.reporting import load_verified_report, render_report


def test_verified_report(tmp_path):
    report = {"total_checks": 4}
    path = save_evidence(report, tmp_path)

    generate_checksum(path)

    assert load_verified_report(path) == report


def test_missing_checksum(tmp_path):
    path = save_evidence({}, tmp_path)

    with pytest.raises(ValueError):
        load_verified_report(path)


def test_modified_evidence(tmp_path):
    path = save_evidence({}, tmp_path)
    generate_checksum(path)

    path.write_text('{"modified": true}')

    with pytest.raises(ValueError):
        load_verified_report(path)


def test_render_report():
    report = {
        "region": "us-east-1",
        "findings": [
            {
                "check_id": "IAM-002",
                "title": "Root Credentials",
                "status": "PASS",
                "severity": "INFO",
            }
        ],
    }

    result = render_report(report)

    assert "Total Checks: 1" in result
    assert "| PASS | 1 |" in result
    assert "| FAIL | 0 |" in result
    assert "IAM-002" in result


def test_verified_payload_read_once(tmp_path, monkeypatch):
    from pathlib import Path

    path = save_evidence({"status": "PASS"}, tmp_path)
    generate_checksum(path)

    original = Path.read_bytes
    reads = []

    def tracked_read(self):
        if self == path:
            reads.append(self)
        return original(self)

    monkeypatch.setattr(Path, "read_bytes", tracked_read)

    assert load_verified_report(path) == {"status": "PASS"}
    assert len(reads) == 1
