"""In-memory representation of a detection rule."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from log_sentinel.models import MitreTechnique, Severity


@dataclass
class FieldMatch:
    """A single field predicate, optionally with a Sigma-style modifier."""

    field: str
    modifier: str
    values: list[Any]
    negate: bool = False


@dataclass
class Selection:
    """A named group of field predicates (AND across fields, OR within a field)."""

    name: str
    matches: list[FieldMatch] = field(default_factory=list)


@dataclass
class Aggregation:
    """Threshold or distinct-count aggregation."""

    function: str
    argument: str | None
    group_by: str | None
    operator: str
    threshold: int


@dataclass
class Condition:
    """Parsed detection condition."""

    kind: str
    selection: str
    aggregation: Aggregation | None = None
    then_selection: str | None = None
    negated: list[str] = field(default_factory=list)


@dataclass
class Rule:
    """A loaded YAML detection rule."""

    id: str
    title: str
    description: str
    severity: Severity
    mitre: list[MitreTechnique]
    logsource: dict[str, str]
    selections: dict[str, Selection]
    condition: Condition
    timeframe: timedelta | None = None
    falsepositives: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    status: str = "stable"
    path: str = ""

    def logsource_label(self) -> str:
        parts = [self.logsource.get(key, "") for key in ("category", "product", "service")]
        return "/".join(part for part in parts if part)
