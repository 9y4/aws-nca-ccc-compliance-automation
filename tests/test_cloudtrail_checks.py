"""Unit tests for CloudTrail logging assessment."""

from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError

from src.checks.cloudtrail_checks import check_cloudtrail_logging
from src.core.findings import Status


@pytest.mark.parametrize(
    "logging, expected",
    [
        (True, Status.PASS),
        (False, Status.FAIL),
        (None, Status.ERROR),
    ],
)
def test_cloudtrail_logging(logging, expected):
    client = Mock()

    client.describe_trails.return_value = {
        "trailList": [{
            "IsMultiRegionTrail": True,
            "TrailARN": "synthetic-trail",
        }]
    }

    client.get_trail_status.return_value = {
        "IsLogging": logging
    }

    assert check_cloudtrail_logging(client).status == expected


def test_no_trails():
    client = Mock()
    client.describe_trails.return_value = {"trailList": []}

    assert check_cloudtrail_logging(client).status == Status.FAIL


def test_access_denied():
    client = Mock()

    client.describe_trails.side_effect = ClientError(
        {"Error": {
            "Code": "AccessDeniedException",
            "Message": "Synthetic error",
        }},
        "DescribeTrails",
    )

    assert (
        check_cloudtrail_logging(client).status
        == Status.ACCESS_DENIED
    )
