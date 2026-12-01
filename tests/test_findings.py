"""Unit tests for the compliance findings model."""

import json
from datetime import datetime, timedelta

import pytest

from src.core.findings import Finding, Severity, Status


def create_finding(status=Status.PASS):
    """Create a sample finding for testing."""
    return Finding(
        check_id="TEST-001",
        title="Sample security check",
        service="IAM",
        status=status,
        severity=Severity.HIGH,
        description="Synthetic unit test finding.",
    )


@pytest.mark.parametrize("status", list(Status))
def test_finding_status(status):
    finding = create_finding(status)

    assert finding.to_dict()["status"] == status.value


def test_finding_serialization():
    finding = create_finding()

    result = json.loads(json.dumps(finding.to_dict()))

    assert result["check_id"] == "TEST-001"
    assert result["severity"] == "HIGH"
    assert result["service"] == "IAM"
    assert result["control_ids"] == []


def test_access_denied_is_not_failure():
    finding = create_finding(Status.ACCESS_DENIED)

    assert finding.status != Status.FAIL
    assert finding.status != Status.PASS


def test_evidence_isolation():
    first = create_finding()
    second = create_finding()

    first.evidence["test"] = True

    assert second.evidence == {}


def test_timestamp_uses_utc():
    finding = create_finding()

    timestamp = datetime.fromisoformat(
        finding.timestamp
    )

    assert timestamp.utcoffset() == timedelta(0)
