"""Read-only S3 security checks."""

from botocore.exceptions import BotoCoreError, ClientError

from src.core.findings import Finding, Severity, Status


PUBLIC_ACCESS_FLAGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def check_public_access_block(client, account_id) -> Finding:
    """Assess account-level S3 Block Public Access."""

    finding = Finding(
        check_id="S3-001",
        title="S3 Account Public Access Block",
        service="S3",
        status=Status.ERROR,
        severity=Severity.INFO,
        description="Public access settings could not be assessed.",
        resource_id="account-public-access-block",
        region="global",
    )

    finding.evidence = {
        "api": "s3:GetAccountPublicAccessBlock"
    }

    try:
        response = client.get_public_access_block(
            AccountId=account_id
        )

        config = response.get(
            "PublicAccessBlockConfiguration", {}
        )

        flags = {
            name: config.get(name)
            for name in PUBLIC_ACCESS_FLAGS
        }

        finding.evidence.update(flags)

        if any(type(value) is not bool for value in flags.values()):
            finding.description = "Invalid public access configuration."
            return finding

        if all(flags.values()):
            finding.status = Status.PASS
            finding.description = "All four public access protections are enabled."

        else:
            finding.status = Status.FAIL
            finding.severity = Severity.HIGH
            finding.description = "Account-level public access protection is incomplete."
            finding.remediation = "Review and enable all four Block Public Access settings."

    except ClientError as error:
        code = error.response["Error"]["Code"]
        finding.evidence["error_code"] = code

        if code == "NoSuchPublicAccessBlockConfiguration":
            finding.status = Status.FAIL
            finding.severity = Severity.HIGH
            finding.description = "No account-level public access block configuration exists."
            finding.remediation = "Review and configure account-level Block Public Access."

        elif code in {
            "AccessDenied",
            "AccessDeniedException",
            "UnauthorizedOperation",
        }:
            finding.status = Status.ACCESS_DENIED
            finding.description = "Insufficient permissions."

        else:
            finding.description = "AWS API request failed."

    except BotoCoreError as error:
        finding.evidence["error_type"] = type(error).__name__
        finding.description = "AWS SDK request failed."

    return finding
