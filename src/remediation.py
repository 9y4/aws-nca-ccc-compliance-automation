"""Generate remediation plans without modifying AWS resources."""

import argparse
from src.core.report_validation import validate_report
import json
import sys

from src.reporting import load_verified_report


def build_remediation_plan(report):
    """Plan corrective actions for failed security checks."""

    actions = []

    for finding in report["findings"]:
        if finding["status"] != "FAIL":
            continue

        check_id = finding["check_id"]

        action = {
            "check_id": check_id,
            "severity": finding["severity"],
            "execution": "MANUAL",
            "recommendation": finding.get("remediation", ""),
            "approval_required": True,
            "executed": False,
        }

        if check_id == "S3-001":
            action["execution"] = "AUTOMATION_CANDIDATE"
            action["required_permission"] = (
                "s3:PutAccountPublicAccessBlock"
            )
            action["proposed_configuration"] = {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }

        actions.append(action)

    return {
        "mode": "DRY_RUN",
        "changes_applied": 0,
        "total_actions": len(actions),
        "actions": actions,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Generate a dry-run remediation plan."
    )
    parser.add_argument("evidence")
    args = parser.parse_args()

    try:
        report = validate_report(load_verified_report(args.evidence))
        plan = build_remediation_plan(report)
        print(json.dumps(plan, indent=2))
        return 0

    except (OSError, ValueError, KeyError, TypeError) as error:
        print("[ERROR]", type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
