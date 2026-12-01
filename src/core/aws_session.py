"""Manage AWS sessions for compliance assessments."""

import argparse

import boto3
from botocore.exceptions import BotoCoreError, ClientError


def create_session(profile_name=None, region_name=None):
    """Create an AWS session without hardcoded credentials."""
    return boto3.Session(
        profile_name=profile_name,
        region_name=region_name,
    )


def validate_connection(session):
    """Validate AWS identity and basic IAM read access."""
    try:
        credentials = session.get_credentials()

        if credentials is None:
            print("[ERROR] No AWS credentials found.")
            return False

        sts = session.client("sts")
        identity = sts.get_caller_identity()
        arn = identity["Arn"]

        if arn.endswith(":root"):
            print("[ERROR] Root credentials are not allowed.")
            return False

        print("[SUCCESS] AWS authentication")
        print(f"[INFO] Region: {session.region_name}")
        print(f"[INFO] Credential provider: {credentials.method}")

        if ":assumed-role/" in arn:
            print("[INFO] Identity type: Assumed IAM Role")
        elif ":user/" in arn:
            print("[INFO] Identity type: IAM User")
        else:
            print("[INFO] Identity type: Other")

        iam = session.client("iam")
        iam.get_account_summary()

        print("[SUCCESS] IAM read access")

        return True

    except ClientError as error:
        code = error.response["Error"]["Code"]
        print(f"[ERROR] AWS API error: {code}")
        return False

    except BotoCoreError as error:
        print(f"[ERROR] SDK error: {type(error).__name__}")
        return False


def main():
    parser = argparse.ArgumentParser(
        description="Validate AWS SDK connectivity."
    )

    parser.add_argument("--profile", default=None)
    parser.add_argument("--region", required=True)

    args = parser.parse_args()

    try:
        session = create_session(args.profile, args.region)
        return 0 if validate_connection(session) else 1

    except BotoCoreError as error:
        print(f"[ERROR] Session error: {type(error).__name__}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
