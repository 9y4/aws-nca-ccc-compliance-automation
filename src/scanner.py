"""Run AWS security assessments from a single CLI."""

import argparse
from src.core.control_mapping import apply_control_mapping
import json
import sys
from collections import Counter

from botocore.exceptions import BotoCoreError, ClientError

from src.core.aws_session import create_session
from src.core.evidence import save_evidence, generate_checksum
from src.checks.iam_checks import (
    check_root_mfa,
    check_root_credentials,
    check_password_policy,
)
from src.checks.s3_checks import check_public_access_block
from src.checks.cloudtrail_checks import check_cloudtrail_logging


def run_assessment(session):
    """Execute registered security checks."""

    identity = session.client("sts").get_caller_identity()

    if identity["Arn"].endswith(":root"):
        raise PermissionError("Root credentials are not allowed.")

    iam = session.client("iam")
    s3control = session.client("s3control")

    cloudtrail = session.client("cloudtrail")

    findings = [
        check_cloudtrail_logging(cloudtrail),
        check_root_mfa(iam),
        check_root_credentials(iam),
        check_password_policy(iam),
        check_public_access_block(
            s3control, identity["Account"]
        ),
    ]

    return {
        "region": session.region_name,
        "total_checks": len(findings),
        "summary": dict(Counter(
            finding.status.value for finding in findings
        )),
        "findings": [
            finding.to_dict() for finding in findings
        ],
    }


def main():
    parser = argparse.ArgumentParser(
        description="AWS NCA CCC Security Assessment"
    )

    parser.add_argument("--profile", required=True)
    parser.add_argument("--region", required=True)

    parser.add_argument("--save-evidence", action="store_true")

    args = parser.parse_args()

    try:
        session = create_session(args.profile, args.region)
        report = apply_control_mapping(run_assessment(session))

        if args.save_evidence:
            path = save_evidence(report)
            generate_checksum(path)
            print(f"[SAVED] {path}", file=sys.stderr)

        print(json.dumps(report, indent=2))
        return 0

    except (OSError, ValueError, KeyError, TypeError) as error:
        print("[ERROR]", type(error).__name__, file=sys.stderr)
        return 1

    except ClientError as error:
        print("[ERROR]", error.response["Error"]["Code"])
        return 1

    except (BotoCoreError, PermissionError) as error:
        print("[ERROR]", type(error).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
