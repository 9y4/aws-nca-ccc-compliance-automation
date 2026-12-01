"""Read-only CloudTrail security checks."""

from botocore.exceptions import BotoCoreError, ClientError
from src.core.findings import Finding, Severity, Status


def check_cloudtrail_logging(client):
    finding = Finding(
        check_id="LOG-001",
        title="Multi-Region CloudTrail Logging",
        service="CloudTrail",
        status=Status.ERROR,
        severity=Severity.INFO,
        description="CloudTrail configuration could not be assessed.",
        resource_id="account-cloudtrail",
        region="global",
    )

    try:
        trails = client.describe_trails(
            includeShadowTrails=True
        )["trailList"]

        candidates = [
            trail for trail in trails
            if trail["IsMultiRegionTrail"] is True
        ]

        active = 0

        for trail in candidates:
            status = client.get_trail_status(
                Name=trail["TrailARN"]
            )

            logging = status.get("IsLogging")

            if type(logging) is not bool:
                return finding

            active += int(logging)

        finding.evidence = {
            "total_visible_trails": len(trails),
            "multi_region_trails": len(candidates),
            "active_multi_region_trails": active,
        }

        if active:
            finding.status = Status.PASS
            finding.description = "Active multi-region trail detected."
        else:
            finding.status = Status.FAIL
            finding.severity = Severity.HIGH
            finding.description = "No active multi-region trail detected."
            finding.remediation = (
                "Review logging requirements and configure "
                "multi-region CloudTrail logging."
            )

    except ClientError as error:
        code = error.response["Error"]["Code"]
        finding.evidence = {"error_code": code}

        if code in {
            "AccessDenied",
            "AccessDeniedException",
            "UnauthorizedOperation",
        }:
            finding.status = Status.ACCESS_DENIED
            finding.description = "Insufficient CloudTrail permissions."

    except (BotoCoreError, KeyError, TypeError) as error:
        finding.evidence = {
            "error_type": type(error).__name__
        }

    return finding
