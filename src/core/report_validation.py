"""Validate assessment report structure before processing."""

from collections import Counter
from src.core.findings import Status, Severity


def validate_report(report):
    if not isinstance(report, dict):
        raise ValueError("Invalid report format.")

    region = report.get("region")
    findings = report.get("findings")

    if not isinstance(region, str) or not region.strip():
        raise ValueError("Invalid region.")

    if not isinstance(findings, list):
        raise ValueError("Invalid findings.")

    ids = set()
    counts = Counter()

    for item in findings:
        if not isinstance(item, dict):
            raise ValueError("Invalid finding.")

        for key in ("check_id", "title", "status", "severity"):
            if not isinstance(item.get(key), str) or not item[key]:
                raise ValueError(f"Invalid field: {key}")

        Status(item["status"])
        Severity(item["severity"])

        if item["check_id"] in ids:
            raise ValueError("Duplicate check ID.")

        ids.add(item["check_id"])
        counts[item["status"]] += 1

        controls = item.get("control_ids", [])

        if not isinstance(controls, list) or not all(
            isinstance(control, str) for control in controls
        ):
            raise ValueError("Invalid control mapping.")

        if not isinstance(item.get("remediation", ""), str):
            raise ValueError("Invalid remediation.")

    if type(report.get("total_checks")) is not int:
        raise ValueError("Invalid total checks.")

    if report["total_checks"] != len(findings):
        raise ValueError("Check count mismatch.")

    if report.get("summary") != dict(counts):
        raise ValueError("Summary mismatch.")

    return report
