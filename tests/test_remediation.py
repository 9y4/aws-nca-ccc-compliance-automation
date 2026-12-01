"""Unit tests for dry-run remediation planning."""

import pytest

from src.remediation import build_remediation_plan
from src.core.findings import Status


def sample_report(check_id, status):
    return {
        "findings": [{
            "check_id": check_id,
            "status": status,
            "severity": "HIGH",
            "remediation": "Synthetic remediation test",
        }]
    }


@pytest.mark.parametrize(
    "status",
    [status for status in Status if status != Status.FAIL],
)
def test_non_failed_checks_are_skipped(status):
    plan = build_remediation_plan(
        sample_report("S3-001", status)
    )

    assert plan["total_actions"] == 0
    assert plan["changes_applied"] == 0


def test_s3_remediation_candidate():
    plan = build_remediation_plan(
        sample_report("S3-001", Status.FAIL)
    )

    action = plan["actions"][0]

    assert plan["mode"] == "DRY_RUN"
    assert plan["total_actions"] == 1
    assert plan["changes_applied"] == 0
    assert action["execution"] == "AUTOMATION_CANDIDATE"
    assert action["approval_required"] is True
    assert action["executed"] is False
    assert all(action["proposed_configuration"].values())


@pytest.mark.parametrize("check_id", ["IAM-001", "UNKNOWN"])
def test_manual_remediation(check_id):
    plan = build_remediation_plan(
        sample_report(check_id, Status.FAIL)
    )

    assert plan["actions"][0]["execution"] == "MANUAL"
    assert plan["changes_applied"] == 0
