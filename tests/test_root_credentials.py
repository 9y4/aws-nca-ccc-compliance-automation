"""Unit tests for root programmatic credential assessment."""

from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

from src.checks.iam_checks import check_root_credentials
from src.core.findings import Severity, Status


@pytest.mark.parametrize(
    "keys, certificates, status, severity",
    [
        (0, 0, Status.PASS, Severity.INFO),
        (1, 0, Status.FAIL, Severity.HIGH),
        (0, 1, Status.FAIL, Severity.HIGH),
        (1, 1, Status.FAIL, Severity.HIGH),
    ],
)
def test_root_credentials(keys, certificates, status, severity):
    client = Mock()

    client.get_account_summary.return_value = {
        "SummaryMap": {
            "AccountAccessKeysPresent": keys,
            "AccountSigningCertificatesPresent": certificates,
        }
    }

    finding = check_root_credentials(client)

    assert finding.check_id == "IAM-002"
    assert finding.status == status
    assert finding.severity == severity
    assert finding.evidence["AccountAccessKeysPresent"] == keys
    assert (
        finding.evidence["AccountSigningCertificatesPresent"]
        == certificates
    )

    if status == Status.FAIL:
        assert finding.remediation

    client.get_account_summary.assert_called_once_with()


@pytest.mark.parametrize(
    "keys, certificates",
    [
        (None, 0),
        (0, None),
        (2, 0),
        (0, "1"),
    ],
)
def test_invalid_credential_data(keys, certificates):
    client = Mock()

    client.get_account_summary.return_value = {
        "SummaryMap": {
            "AccountAccessKeysPresent": keys,
            "AccountSigningCertificatesPresent": certificates,
        }
    }

    finding = check_root_credentials(client)

    assert finding.status == Status.ERROR


@pytest.mark.parametrize(
    "error_code, expected_status",
    [
        ("AccessDenied", Status.ACCESS_DENIED),
        ("ServiceFailure", Status.ERROR),
    ],
)
def test_api_error(error_code, expected_status):
    client = Mock()

    client.get_account_summary.side_effect = ClientError(
        {
            "Error": {
                "Code": error_code,
                "Message": "Synthetic test error",
            }
        },
        "GetAccountSummary",
    )

    finding = check_root_credentials(client)

    assert finding.status == expected_status


def test_connection_error():
    client = Mock()

    client.get_account_summary.side_effect = EndpointConnectionError(
        endpoint_url="https://iam.amazonaws.com"
    )

    finding = check_root_credentials(client)

    assert finding.status == Status.ERROR
