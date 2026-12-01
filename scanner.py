import argparse
import json
from datetime import datetime, timezone
from collections import Counter

import boto3
from botocore.exceptions import ClientError, BotoCoreError


def get_resources(client, operation, key):
    resources = []

    for page in client.get_paginator(operation).paginate():
        resources.extend(page[key])

    return resources


def check_security_groups(ec2):
    groups = get_resources(
        ec2, "describe_security_groups", "SecurityGroups"
    )

    if not groups:
        return "NOT_APPLICABLE", "No security groups found"

    findings = []

    for group in groups:
        for rule in group["IpPermissions"]:

            public = (
                any(r.get("CidrIp") == "0.0.0.0/0"
                    for r in rule.get("IpRanges", []))
                or
                any(r.get("CidrIpv6") == "::/0"
                    for r in rule.get("Ipv6Ranges", []))
            )

            if not public:
                continue

            protocol = rule["IpProtocol"]

            for port in (22, 3389):
                if protocol == "-1" or (
                    protocol in ("tcp", "6")
                    and rule["FromPort"] <= port <= rule["ToPort"]
                ):
                    findings.append({
                        "group_id": group["GroupId"],
                        "port": port
                    })

    if findings:
        return "FAIL", findings

    return "PASS", "No public TCP SSH/RDP rules found"


def check_vpc_flow_logs(ec2):
    vpcs = get_resources(
        ec2, "describe_vpcs", "Vpcs"
    )

    if not vpcs:
        return "NOT_APPLICABLE", "No VPCs found"

    logs = get_resources(
        ec2, "describe_flow_logs", "FlowLogs"
    )

    logged = {
        log["ResourceId"]
        for log in logs
        if log["FlowLogStatus"] == "ACTIVE"
        and log["TrafficType"] == "ALL"
    }

    missing = [
        vpc["VpcId"]
        for vpc in vpcs
        if vpc["VpcId"] not in logged
    ]

    if missing:
        return "FAIL", {
            "vpcs_without_active_all_traffic_logs": missing
        }

    return "PASS", "All VPCs have active ALL traffic flow logs"


def check_s3(s3, account_id):
    try:
        response = s3.get_public_access_block(
            AccountId=account_id
        )
    except ClientError as error:
        if error.response["Error"]["Code"] == (
            "NoSuchPublicAccessBlockConfiguration"
        ):
            return "FAIL", "Account public access block is missing"

        raise

    config = response["PublicAccessBlockConfiguration"]

    flags = [
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets"
    ]

    if any(type(config.get(flag)) is not bool for flag in flags):
        raise ValueError("Invalid S3 configuration")

    status = "PASS" if all(config[flag] for flag in flags) else "FAIL"

    return status, config


def check_cloudtrail(ct):
    trails = ct.describe_trails(
        includeShadowTrails=True
    )["trailList"]

    for trail in trails:
        if trail["IsMultiRegionTrail"]:
            status = ct.get_trail_status(
                Name=trail["TrailARN"]
            )

            if status["IsLogging"] is True:
                return "PASS", "Active multi-region trail found"

    return "FAIL", "No active multi-region trail found"


def run_check(name, control, function, *args):
    try:
        status, details = function(*args)

    except ClientError as error:
        code = error.response["Error"]["Code"]

        if code in (
            "AccessDenied",
            "AccessDeniedException",
            "UnauthorizedOperation"
        ):
            status = "ACCESS_DENIED"
        else:
            status = "ERROR"

        details = code

    except (BotoCoreError, ValueError, KeyError, TypeError) as error:
        status = "ERROR"
        details = type(error).__name__

    return {
        "check": name,
        "control": control,
        "status": status,
        "details": details
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True)
    parser.add_argument("--region", required=True)
    args = parser.parse_args()

    session = boto3.Session(
        profile_name=args.profile,
        region_name=args.region
    )

    identity = session.client("sts").get_caller_identity()

    if identity["Arn"].endswith(":root"):
        raise SystemExit("Root credentials are not allowed")

    ec2 = session.client("ec2")
    s3 = session.client("s3control")
    ct = session.client("cloudtrail")

    findings = [
        run_check(
            "Public Management Ports",
            "ECC 2.5.3.5",
            check_security_groups, ec2
        ),
        run_check(
            "VPC Flow Logs",
            "ECC 2.12.3.1 / CCC 2-11-T-1-1",
            check_vpc_flow_logs, ec2
        ),
        run_check(
            "S3 Public Access Block",
            "ECC 2-7-2",
            check_s3, s3, identity["Account"]
        ),
        run_check(
            "Multi-Region CloudTrail",
            "CCC 2-11-T-1-1",
            check_cloudtrail, ct
        )
    ]

    report = {
        "region": args.region,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "summary": dict(Counter(f["status"] for f in findings)),
        "findings": findings
    }

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
