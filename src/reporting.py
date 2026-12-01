"""Generate readable reports from verified assessment evidence."""

import argparse
from src.core.report_validation import validate_report
import json
import sys
from pathlib import Path
from collections import Counter

from hashlib import sha3_512
from hmac import compare_digest
from src.core.findings import Status


def load_verified_report(path):
    """Load evidence only if its checksum is valid."""

    path = Path(path)

    checksum_path = path.with_suffix(path.suffix + ".sha3-512")

    if not path.is_file() or not checksum_path.is_file():
        raise ValueError("Evidence or checksum is missing.")

    payload = path.read_bytes()
    expected = checksum_path.read_text(encoding="ascii").strip()
    actual = sha3_512(payload).hexdigest()

    if not compare_digest(expected, actual):
        raise ValueError("Evidence integrity verification failed.")

    return json.loads(payload.decode("utf-8"))


def render_report(report):
    """Generate a Markdown assessment report."""

    findings = report["findings"]
    counts = Counter(item["status"] for item in findings)

    lines = [
        "# AWS Security Assessment Report",
        "",
        f"Region: {report['region']}",
        f"Total Checks: {len(findings)}",
        "",
        "## Assessment Summary",
        "",
        "| Status | Count |",
        "|---|---:|",
    ]

    for status in Status:
        lines.append(
            f"| {status.value} | {counts[status.value]} |"
        )

    lines.extend([
        "",
        "## Security Findings",
        "",
        "| Check ID | Check | Status | Severity | NCA Controls | Coverage |",
        "|---|---|---|---|---|---|",
    ])

    for item in findings:
        lines.append(
            f"| {item['check_id']} | {item['title']} | "
            f"{item['status']} | {item['severity']} | "
            f"{', '.join(item.get('control_ids', [])) or '-'} | "
            f"{item.get('mapping_coverage', 'UNMAPPED')} |"
        )

    lines.extend([
        "",
        "## Limitations",
        "",
        "- NCA mappings are partial or supporting; reference versions require verification.",
        "- Restricted checks require further assessment.",
        "- Results do not establish regulatory compliance.",
    ])

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Generate a verified security assessment report."
    )

    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()

    try:
        report = validate_report(load_verified_report(args.evidence))
        print(render_report(report))
        return 0

    except (OSError, ValueError, KeyError, TypeError) as error:
        print("[ERROR]", type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
