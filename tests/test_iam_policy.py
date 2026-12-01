"""Validate scanner policy permissions."""

import json
from pathlib import Path


def test_scanner_policy_actions():
    policy = json.loads(
        Path("policies/scanner-readonly.json").read_text()
    )

    actions = {
        action
        for statement in policy["Statement"]
        for action in statement["Action"]
    }

    assert actions == {
        "iam:GetAccountSummary",
        "iam:GetAccountPasswordPolicy",
        "s3:GetAccountPublicAccessBlock",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
    }


def test_policy_version():
    policy = json.loads(
        Path("policies/scanner-readonly.json").read_text()
    )

    assert policy["Version"] == "2012-10-17"
