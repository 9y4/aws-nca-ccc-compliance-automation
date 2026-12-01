"""Unit tests for local evidence storage."""

import json
import stat

import pytest

from src.core.evidence import save_evidence


def test_save_evidence(tmp_path):
    report = {"total_checks": 1, "summary": {"PASS": 1}}

    path = save_evidence(report, tmp_path)

    assert path.exists()
    assert json.loads(path.read_text()) == report


def test_unique_evidence_files(tmp_path):
    first = save_evidence({"run": 1}, tmp_path)
    second = save_evidence({"run": 2}, tmp_path)

    assert first != second
    assert first.exists()
    assert second.exists()


def test_evidence_permissions(tmp_path):
    path = save_evidence({}, tmp_path)

    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_invalid_report(tmp_path):
    with pytest.raises(TypeError):
        save_evidence({"invalid": object()}, tmp_path)

    assert list(tmp_path.iterdir()) == []
