"""Unit tests for S3 public access assessment."""

from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

from src.checks.s3_checks import (
    PUBLIC_ACCESS_FLAGS,
    check_public_access_block,
)
from src.core.findings import Status


@pytest.mark.parametrize(
    "disabled_flag",
    [None, *PUBLIC_ACCESS_FLAGS],
)
def test_public_access_block(disabled_flag):
    client = Mock()

    client.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            flag: flag != disabled_flag
            for flag in PUBLIC_ACCESS_FLAGS
        }
    }

    finding = check_public_access_block(client, "123456789012")

    expected = Status.PASS if disabled_flag is None else Status.FAIL

    assert finding.status == expected
    assert finding.check_id == "S3-001"

    client.get_public_access_block.assert_called_once_with(
        AccountId="123456789012"
    )


def test_missing_configuration_fields():
    client = Mock()

    client.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {}
    }

    assert check_public_access_block(
        client, "123456789012"
    ).status == Status.ERROR


@pytest.mark.parametrize(
    "code, expected",
    [
        ("NoSuchPublicAccessBlockConfiguration", Status.FAIL),
        ("AccessDenied", Status.ACCESS_DENIED),
        ("InternalError", Status.ERROR),
    ],
)
def test_api_errors(code, expected):
    client = Mock()

    client.get_public_access_block.side_effect = ClientError(
        {"Error": {"Code": code, "Message": "Test error"}},
        "GetPublicAccessBlock",
    )

    assert check_public_access_block(
        client, "123456789012"
    ).status == expected


def test_connection_error():
    client = Mock()

    client.get_public_access_block.side_effect = EndpointConnectionError(
        endpoint_url="https://s3-control.amazonaws.com"
    )

    assert check_public_access_block(
        client, "123456789012"
    ).status == Status.ERROR
