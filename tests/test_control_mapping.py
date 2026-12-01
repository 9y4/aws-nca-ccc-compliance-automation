"""Unit tests for NCA control mapping."""

from src.core.control_mapping import apply_control_mapping


def test_known_control():
    report = {"findings": [{"check_id": "IAM-001"}]}

    result = apply_control_mapping(report)
    finding = result["findings"][0]

    assert "CCC:2-2-T-1-4" in finding["control_ids"]
    assert finding["mapping_coverage"] == "PARTIAL"
    assert result["nca_reference"]["frameworks"]["CCC"] == "CCC-1:2020"


def test_unknown_control():
    report = {"findings": [{"check_id": "UNKNOWN"}]}

    finding = apply_control_mapping(report)["findings"][0]

    assert finding["control_ids"] == []
    assert finding["mapping_coverage"] == "UNMAPPED"
