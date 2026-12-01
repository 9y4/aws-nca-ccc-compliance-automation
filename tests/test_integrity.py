"""Unit tests for evidence integrity verification."""

from src.core.evidence import (
    save_evidence,
    generate_checksum,
    verify_evidence,
)


def test_valid_evidence(tmp_path):
    path = save_evidence({"status": "PASS"}, tmp_path)

    generate_checksum(path)

    assert verify_evidence(path) is True


def test_modified_evidence(tmp_path):
    path = save_evidence({"status": "PASS"}, tmp_path)

    generate_checksum(path)
    path.write_text('{"status": "FAIL"}')

    assert verify_evidence(path) is False


def test_missing_checksum(tmp_path):
    path = save_evidence({}, tmp_path)

    assert verify_evidence(path) is False


def test_missing_evidence(tmp_path):
    assert verify_evidence(
        tmp_path / "missing.json"
    ) is False


def test_sha3_512_checksum(tmp_path):
    from hashlib import sha3_512

    path = save_evidence({"status": "PASS"}, tmp_path)
    checksum = generate_checksum(path)

    assert checksum.suffix == ".sha3-512"
    assert len(checksum.read_text().strip()) == 128
    assert checksum.read_text().strip() == (
        sha3_512(path.read_bytes()).hexdigest()
    )
    assert verify_evidence(path) is True


def test_legacy_sha256_not_accepted(tmp_path):
    from hashlib import sha256

    path = save_evidence({}, tmp_path)
    legacy = path.with_suffix(".json.sha256")

    legacy.write_text(sha256(path.read_bytes()).hexdigest())

    assert verify_evidence(path) is False
