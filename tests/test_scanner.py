"""Unit tests for the assessment runner."""

from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError

from src.scanner import run_assessment


def test_assessment_summary():
    session = Mock()
    session.region_name = "us-east-1"

    sts = Mock()
    iam = Mock()
    s3control = Mock()
    cloudtrail = Mock()
    cloudtrail.describe_trails.side_effect = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "Test"}},
        "DescribeTrails",
    )

    session.client.side_effect = {
        "sts": sts,
        "iam": iam,
        "s3control": s3control,
        "cloudtrail": cloudtrail,
    }.__getitem__

    sts.get_caller_identity.return_value = {
        "Arn": "arn:aws:sts::123456789012:assumed-role/TestRole/Test",
        "Account": "123456789012",
    }

    iam.get_account_summary.return_value = {
        "SummaryMap": {
            "AccountMFAEnabled": 0,
            "AccountPasswordPresent": 0,
            "AccountAccessKeysPresent": 0,
            "AccountSigningCertificatesPresent": 0,
            "Users": 0,
        }
    }

    s3control.get_public_access_block.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "Test"}},
        "GetPublicAccessBlock",
    )

    report = run_assessment(session)

    assert report["total_checks"] == 5
    assert report["summary"] == {
        "MANUAL_REVIEW": 1,
        "PASS": 1,
        "NOT_APPLICABLE": 1,
        "ACCESS_DENIED": 2,
    }


def test_root_identity_rejected():
    session = Mock()

    session.client.return_value.get_caller_identity.return_value = {
        "Arn": "arn:aws:iam::123456789012:root"
    }

    with pytest.raises(PermissionError):
        run_assessment(session)

    session.client.assert_called_once_with("sts")
