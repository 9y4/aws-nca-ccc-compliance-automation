"""Test assessment report validation."""

import pytest
from src.core.report_validation import validate_report


def sample_report():
    return {
        "region": "eu-north-1",
        "total_checks": 1,
        "summary": {"PASS": 1},
        "findings": [{
            "check_id": "TEST-001",
            "title": "Synthetic check",
            "status": "PASS",
            "severity": "INFO"
        }]
    }


def test_valid_report():
    report = sample_report()
    assert validate_report(report) == report


@pytest.mark.parametrize("field, value", [
    ("region", None),
    ("total_checks", 99),
    ("summary", {"FAIL": 1}),
    ("findings", None),
])
def test_invalid_report(field, value):
    report = sample_report()
    report[field] = value

    with pytest.raises(ValueError):
        validate_report(report)


@pytest.mark.parametrize("field, value", [
    ("status", "INVALID"),
    ("severity", "INVALID"),
])
def test_invalid_finding(field, value):
    report = sample_report()
    report["findings"][0][field] = value

    with pytest.raises(ValueError):
        validate_report(report)
