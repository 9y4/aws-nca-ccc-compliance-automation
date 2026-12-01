"""Unit tests for IAM password policy assessment."""

from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError

from src.checks.iam_checks import check_password_policy
from src.core.findings import Status


@pytest.mark.parametrize(
    "users, length, expected",
    [
        (0, None, Status.NOT_APPLICABLE),
        (1, 15, Status.PASS),
        (1, 20, Status.PASS),
        (1, 14, Status.FAIL),
        (1, 8, Status.FAIL),
        (1, None, Status.ERROR),
        (None, 15, Status.ERROR),
    ],
)
def test_password_policy(users, length, expected):
    client = Mock()

    client.get_account_summary.return_value = {
        "SummaryMap": {"Users": users}
    }

    client.get_account_password_policy.return_value = {
        "PasswordPolicy": {"MinimumPasswordLength": length}
    }

    finding = check_password_policy(client)

    assert finding.check_id == "IAM-003"
    assert finding.status == expected

    if users == 0:
        client.get_account_password_policy.assert_not_called()


@pytest.mark.parametrize(
    "code, expected",
    [
        ("NoSuchEntity", Status.MANUAL_REVIEW),
        ("AccessDenied", Status.ACCESS_DENIED),
        ("ServiceFailure", Status.ERROR),
    ],
)
def test_password_policy_errors(code, expected):
    client = Mock()

    client.get_account_summary.return_value = {
        "SummaryMap": {"Users": 1}
    }

    client.get_account_password_policy.side_effect = ClientError(
        {"Error": {"Code": code, "Message": "Test error"}},
        "GetAccountPasswordPolicy",
    )

    assert check_password_policy(client).status == expected
