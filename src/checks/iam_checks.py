"""Read-only IAM security configuration checks."""

from botocore.exceptions import BotoCoreError, ClientError

from src.core.findings import Finding, Severity, Status


def check_root_mfa(iam_client) -> Finding:
    """Assess root MFA and consider root credential availability."""

    finding = Finding(
        check_id="IAM-001",
        title="Root Account MFA",
        service="IAM",
        status=Status.ERROR,
        severity=Severity.INFO,
        description="Root account MFA status could not be assessed.",
        resource_id="root-account",
        region="global",
    )

    try:
        response = iam_client.get_account_summary()
        summary = response.get("SummaryMap", {})
        mfa_enabled = summary.get("AccountMFAEnabled")

        finding.evidence = {
            "api": "iam:GetAccountSummary",
            "AccountMFAEnabled": mfa_enabled,
        }

        if type(mfa_enabled) is not int or mfa_enabled not in (0, 1):
            finding.description = "Missing or invalid MFA status."
            return finding

        if mfa_enabled == 1:
            finding.status = Status.PASS
            finding.description = "MFA is enabled for the root account."
            return finding

        credential_fields = (
            "AccountPasswordPresent",
            "AccountAccessKeysPresent",
            "AccountSigningCertificatesPresent",
        )

        credentials = {
            field: summary.get(field)
            for field in credential_fields
        }

        finding.evidence.update(credentials)

        if any(
            type(value) is not int or value not in (0, 1)
            for value in credentials.values()
        ):
            finding.description = (
                "Root credential information is missing or invalid."
            )
            return finding

        if credentials["AccountPasswordPresent"] == 1:
            finding.status = Status.FAIL
            finding.severity = Severity.HIGH
            finding.description = (
                "Root password exists without MFA protection."
            )
            finding.remediation = (
                "Enable MFA for the root account or review "
                "centralized root credential management."
            )

        elif any(credentials.values()):
            finding.status = Status.MANUAL_REVIEW
            finding.severity = Severity.HIGH
            finding.description = (
                "Root programmatic credentials exist without "
                "a reported root password."
            )
            finding.remediation = (
                "Review root access keys and signing certificates. "
                "Remove unnecessary root credentials through "
                "an approved remediation process."
            )

        else:
            finding.status = Status.MANUAL_REVIEW
            finding.severity = Severity.INFO
            finding.description = (
                "No root password, access keys, or signing "
                "certificates were detected. MFA applicability "
                "requires manual verification."
            )
            finding.remediation = (
                "Verify root access management. Do not create "
                "root credentials solely to enable MFA."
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
            finding.description = (
                "Insufficient permissions to assess root MFA."
            )
        else:
            finding.status = Status.ERROR
            finding.description = "AWS API request failed."

    except BotoCoreError as error:
        finding.status = Status.ERROR
        finding.description = "AWS SDK request failed."
        finding.evidence = {
            "error_type": type(error).__name__,
        }

    return finding


def check_root_credentials(iam_client) -> Finding:
    """Check for root access keys and signing certificates."""

    finding = Finding(
        check_id="IAM-002",
        title="Root Programmatic Credentials",
        service="IAM",
        status=Status.ERROR,
        severity=Severity.INFO,
        description="Root credentials could not be assessed.",
        resource_id="root-account",
        region="global",
    )

    try:
        response = iam_client.get_account_summary()
        summary = response.get("SummaryMap", {})

        access_keys = summary.get("AccountAccessKeysPresent")
        certificates = summary.get(
            "AccountSigningCertificatesPresent"
        )

        finding.evidence = {
            "api": "iam:GetAccountSummary",
            "AccountAccessKeysPresent": access_keys,
            "AccountSigningCertificatesPresent": certificates,
        }

        if any(
            type(value) is not int or value not in (0, 1)
            for value in (access_keys, certificates)
        ):
            finding.description = (
                "Missing or invalid root credential information."
            )
            return finding

        if access_keys == 1 or certificates == 1:
            finding.status = Status.FAIL
            finding.severity = Severity.HIGH
            finding.description = (
                "Root access keys or signing certificates exist."
            )
            finding.remediation = (
                "Review root programmatic credentials and remove "
                "unnecessary credentials through an approved "
                "remediation process. Use IAM roles and temporary "
                "credentials instead."
            )
        else:
            finding.status = Status.PASS
            finding.description = (
                "No root access keys or signing certificates "
                "were detected."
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
            finding.description = (
                "Insufficient permissions to assess root credentials."
            )
        else:
            finding.status = Status.ERROR
            finding.description = "AWS API request failed."

    except BotoCoreError as error:
        finding.status = Status.ERROR
        finding.description = "AWS SDK request failed."
        finding.evidence = {
            "error_type": type(error).__name__,
        }

    return finding


def check_password_policy(iam_client) -> Finding:
    """Assess the IAM password policy against a local baseline."""

    finding = Finding(
        check_id="IAM-003",
        title="IAM Password Policy - Minimum Length",
        service="IAM",
        status=Status.ERROR,
        severity=Severity.INFO,
        description="Password policy could not be assessed.",
        resource_id="account-password-policy",
        region="global",
    )

    api = "iam:GetAccountSummary"

    try:
        summary = iam_client.get_account_summary()["SummaryMap"]
        users = summary.get("Users")

        finding.evidence = {"IAMUsers": users}

        if type(users) is not int or users < 0:
            finding.description = "Invalid IAM user count."
            return finding

        if users == 0:
            finding.status = Status.NOT_APPLICABLE
            finding.description = "No IAM users exist in this account."
            return finding

        api = "iam:GetAccountPasswordPolicy"
        response = iam_client.get_account_password_policy()
        policy = response.get("PasswordPolicy", {})
        length = policy.get("MinimumPasswordLength")

        finding.evidence.update({
            "MinimumPasswordLength": length,
            "RequiredMinimumLength": 15,
        })

        if type(length) is not int or not 6 <= length <= 128:
            finding.description = "Invalid password policy data."
            return finding

        if length >= 15:
            finding.status = Status.PASS
            finding.description = "Minimum password length meets the baseline."
        else:
            finding.status = Status.FAIL
            finding.severity = Severity.MEDIUM
            finding.description = "Minimum password length is below the baseline."
            finding.remediation = (
                "Review and configure a minimum password length "
                "of at least 15 characters."
            )

    except ClientError as error:
        code = error.response["Error"]["Code"]
        finding.evidence.update({"api": api, "error_code": code})

        if code == "NoSuchEntity" and api == "iam:GetAccountPasswordPolicy":
            finding.status = Status.MANUAL_REVIEW
            finding.description = "No custom password policy exists."
            finding.remediation = "Review IAM console access and password requirements."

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
        finding.description = "AWS SDK request failed."
        finding.evidence["error_type"] = type(error).__name__

    return finding
