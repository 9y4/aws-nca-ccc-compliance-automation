"""Common data model for compliance assessment findings."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any


class Status(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    ACCESS_DENIED = "ACCESS_DENIED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    NOT_ASSESSED = "NOT_ASSESSED"
    ERROR = "ERROR"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass
class Finding:
    """Represent the result of a security check."""

    check_id: str
    title: str
    service: str
    status: Status
    severity: Severity
    description: str

    resource_id: str | None = None
    region: str | None = None
    control_ids: tuple[str, ...] = ()
    remediation: str = ""

    evidence: dict[str, Any] = field(default_factory=dict)

    timestamp: str = field(
        default_factory=lambda: datetime.now(
            timezone.utc
        ).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        """Convert a finding into a serializable dictionary."""
        result = asdict(self)

        result["status"] = self.status.value
        result["severity"] = self.severity.value
        result["control_ids"] = list(self.control_ids)

        return result
