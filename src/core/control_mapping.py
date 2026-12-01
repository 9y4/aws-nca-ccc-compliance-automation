"""Map technical security checks to NCA controls."""

import json
from pathlib import Path


MAPPING_PATH = (
    Path(__file__).resolve().parents[2]
    / "controls/nca_mapping.json"
)


def apply_control_mapping(report):
    mapping = json.loads(MAPPING_PATH.read_text())

    for finding in report["findings"]:
        entry = mapping["mappings"].get(finding["check_id"], {})

        finding["control_ids"] = entry.get("control_ids", [])
        finding["mapping_coverage"] = entry.get("coverage", "UNMAPPED")

    report["nca_reference"] = {
        "scope": mapping["scope"],
        "frameworks": mapping["frameworks"],
        "version_status": mapping["version_status"],
    }

    return report
