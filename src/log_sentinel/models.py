"""Core data models shared by parsers, the engine, and reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Alert severity, ordered from lowest to highest."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def parse(cls, value: str) -> Severity:
        normalized = value.strip().lower()
        aliases = {
            "info": cls.INFORMATIONAL,
            "informational": cls.INFORMATIONAL,
            "low": cls.LOW,
            "medium": cls.MEDIUM,
            "med": cls.MEDIUM,
            "high": cls.HIGH,
            "critical": cls.CRITICAL,
            "crit": cls.CRITICAL,
        }
        try:
            return aliases[normalized]
        except KeyError as exc:
            allowed = ", ".join(item.value for item in cls)
            raise ValueError(f"unknown severity {value!r}; expected one of: {allowed}") from exc


_SEVERITY_RANK = {
    Severity.INFORMATIONAL: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class MitreTechnique:
    """A MITRE ATT&CK technique reference attached to a rule or alert."""

    id: str
    name: str = ""

    def label(self) -> str:
        if self.name:
            return f"{self.id} ({self.name})"
        return self.id


@dataclass
class LogEvent:
    """A single parsed log line."""

    timestamp: datetime
    source: str
    event_type: str
    raw: str
    fields: dict[str, Any] = field(default_factory=dict)
    log_file: str = ""
    line_number: int = 0

    def get(self, key: str, default: Any = None) -> Any:
        if key == "timestamp":
            return self.timestamp
        if key == "source":
            return self.source
        if key == "event_type":
            return self.event_type
        if key == "raw":
            return self.raw
        if key == "log_file":
            return self.log_file
        return self.fields.get(key, default)

    @property
    def src_ip(self) -> str | None:
        value = self.fields.get("src_ip")
        return str(value) if value else None


@dataclass
class Alert:
    """A detection produced by evaluating a rule against parsed events."""

    rule_id: str
    title: str
    description: str
    severity: Severity
    mitre: list[MitreTechnique]
    first_seen: datetime
    last_seen: datetime
    count: int
    group_key: str | None = None
    group_value: str | None = None
    evidence: list[str] = field(default_factory=list)
    logsource: str = ""
    falsepositives: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "mitre_attack": [{"id": item.id, "name": item.name} for item in self.mitre],
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "count": self.count,
            "group_key": self.group_key,
            "group_value": self.group_value,
            "evidence": list(self.evidence),
            "logsource": self.logsource,
            "falsepositives": list(self.falsepositives),
            "tags": list(self.tags),
            "extra": dict(self.extra),
        }
