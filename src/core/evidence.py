"""Store assessment evidence locally."""

import json
import os
from pathlib import Path
from datetime import datetime, timezone
from tempfile import NamedTemporaryFile
from uuid import uuid4


def save_evidence(report, directory="evidence/raw"):
    """Save a report securely without overwriting previous evidence."""

    payload = json.dumps(report, indent=2, allow_nan=False)

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%SZ"
    )

    path = directory / f"assessment-{timestamp}-{uuid4().hex}.json"

    temp_path = None

    try:
        with NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=directory,
            delete=False,
        ) as handle:
            temp_path = Path(handle.name)
            handle.write(payload + "\n")

        os.replace(temp_path, path)

    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)

    return path


def generate_checksum(path):
    """Generate a SHA3-512 checksum for an evidence file."""

    from hashlib import sha3_512

    path = Path(path)
    digest = sha3_512(path.read_bytes()).hexdigest()

    checksum_path = path.with_suffix(path.suffix + ".sha3-512")
    checksum_path.write_text(digest + "\n")
    checksum_path.chmod(0o600)

    return checksum_path


def verify_evidence(path):
    """Verify evidence integrity against its stored checksum."""

    from hashlib import sha3_512
    from hmac import compare_digest

    path = Path(path)
    checksum_path = path.with_suffix(path.suffix + ".sha3-512")

    if not path.is_file() or not checksum_path.is_file():
        return False

    expected = checksum_path.read_text().strip()
    actual = sha3_512(path.read_bytes()).hexdigest()

    return compare_digest(expected, actual)
