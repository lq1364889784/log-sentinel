"""CSV export of alerts."""

from __future__ import annotations

import csv
from pathlib import Path

from log_sentinel.engine import ScanResult

_FIELDS = [
    "rule_id",
    "title",
    "severity",
    "mitre_attack",
    "first_seen",
    "last_seen",
    "count",
    "group_key",
    "group_value",
    "logsource",
    "description",
    "evidence",
]


def write_csv(result: ScanResult, destination: str | Path) -> None:
    path = Path(destination)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=_FIELDS)
        writer.writeheader()
        for alert in result.alerts:
            writer.writerow(
                {
                    "rule_id": alert.rule_id,
                    "title": alert.title,
                    "severity": alert.severity.value,
                    "mitre_attack": " ".join(item.id for item in alert.mitre),
                    "first_seen": alert.first_seen.isoformat(),
                    "last_seen": alert.last_seen.isoformat(),
                    "count": alert.count,
                    "group_key": alert.group_key or "",
                    "group_value": alert.group_value or "",
                    "logsource": alert.logsource,
                    "description": alert.description,
                    "evidence": " || ".join(alert.evidence),
                }
            )
