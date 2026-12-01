"""Unit tests for IAM security checks."""

from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

from src.checks.iam_checks import check_root_mfa
from src.core.findings import Severity, Status


def test_root_mfa_enabled():
    client = Mock()

    client.get_account_summary.return_value = {
        "SummaryMap": {"AccountMFAEnabled": 1}
    }

    finding = check_root_mfa(client)

    assert finding.check_id == "IAM-001"
    assert finding.status == Status.PASS
    assert finding.severity == Severity.INFO
    assert finding.evidence["AccountMFAEnabled"] == 1


def test_root_mfa_disabled():
    client = Mock()

    client.get_account_summary.return_value = {
        "SummaryMap": {
            "AccountMFAEnabled": 0,
            "AccountPasswordPresent": 1,
            "AccountAccessKeysPresent": 0,
            "AccountSigningCertificatesPresent": 0,
        }
    }

    finding = check_root_mfa(client)

    assert finding.status == Status.FAIL
    assert finding.severity == Severity.HIGH
    assert finding.remediation
    assert finding.evidence["AccountMFAEnabled"] == 0


@pytest.mark.parametrize("value", [None, 2, "1"])
def test_invalid_mfa_status(value):
    client = Mock()

    client.get_account_summary.return_value = {
        "SummaryMap": {"AccountMFAEnabled": value}
    }

    finding = check_root_mfa(client)

    assert finding.status == Status.ERROR


def test_missing_mfa_status():
    client = Mock()

    client.get_account_summary.return_value = {
        "SummaryMap": {}
    }

    finding = check_root_mfa(client)

    assert finding.status == Status.ERROR


def test_access_denied():
    client = Mock()

    client.get_account_summary.side_effect = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "Permission denied",
            }
        },
        "GetAccountSummary",
    )

    finding = check_root_mfa(client)

    assert finding.status == Status.ACCESS_DENIED
    assert finding.status != Status.FAIL


def test_unexpected_api_error():
    client = Mock()

    client.get_account_summary.side_effect = ClientError(
        {
            "Error": {
                "Code": "ServiceFailure",
                "Message": "Internal service error",
            }
        },
        "GetAccountSummary",
    )

    finding = check_root_mfa(client)

    assert finding.status == Status.ERROR


def test_connection_error():
    client = Mock()

    client.get_account_summary.side_effect = EndpointConnectionError(
        endpoint_url="https://iam.amazonaws.com"
    )

    finding = check_root_mfa(client)

    assert finding.status == Status.ERROR


@pytest.mark.parametrize(
    "keys, certificates, severity",
    [
        (0, 0, Severity.INFO),
        (1, 0, Severity.HIGH),
        (0, 1, Severity.HIGH),
    ],
)
def test_root_without_password(keys, certificates, severity):
    client = Mock()

    client.get_account_summary.return_value = {
        "SummaryMap": {
            "AccountMFAEnabled": 0,
            "AccountPasswordPresent": 0,
            "AccountAccessKeysPresent": keys,
            "AccountSigningCertificatesPresent": certificates,
        }
    }

    finding = check_root_mfa(client)

    assert finding.status == Status.MANUAL_REVIEW
    assert finding.severity == severity
    assert finding.status != Status.FAIL
    assert finding.remediation


@pytest.mark.parametrize(
    "field, value",
    [
        ("AccountPasswordPresent", None),
        ("AccountAccessKeysPresent", 2),
        ("AccountSigningCertificatesPresent", "0"),
    ],
)
def test_invalid_root_credential_context(field, value):
    client = Mock()

    summary = {
        "AccountMFAEnabled": 0,
        "AccountPasswordPresent": 0,
        "AccountAccessKeysPresent": 0,
        "AccountSigningCertificatesPresent": 0,
    }

    summary[field] = value

    client.get_account_summary.return_value = {
        "SummaryMap": summary
    }

    finding = check_root_mfa(client)

    assert finding.status == Status.ERROR
    assert finding.status != Status.PASS
    assert finding.status != Status.FAIL
