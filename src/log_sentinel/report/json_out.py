"""JSON export for alerts and scan metadata."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TextIO

from log_sentinel import __version__
from log_sentinel.engine import ScanResult


def result_to_dict(result: ScanResult) -> dict:
    stats = result.stats
    return {
        "tool": "log-sentinel",
        "version": __version__,
        "rules_loaded": result.rules_loaded,
        "stats": {
            "files": stats.files,
            "lines": stats.lines,
            "parsed": stats.parsed,
            "unparsed": stats.unparsed,
            "alerts": stats.alerts,
            "by_severity": dict(stats.by_severity),
            "top_sources": [
                {"ip": ip, "events": events, "alerts": alerts}
                for ip, events, alerts in stats.top_sources
            ],
        },
        "alerts": [alert.to_dict() for alert in result.alerts],
    }


def write_json(
    result: ScanResult,
    destination: str | Path | TextIO,
    *,
    indent: int = 2,
) -> None:
    payload = result_to_dict(result)
    text = json.dumps(payload, indent=indent, sort_keys=False) + "\n"
    _write(destination, text)


def _write(destination: str | Path | TextIO, text: str) -> None:
    if hasattr(destination, "write"):
        destination.write(text)  # type: ignore[union-attr]
        return
    Path(destination).write_text(text, encoding="utf-8")


def dumps_json(result: ScanResult, indent: int | None = 2) -> str:
    return json.dumps(result_to_dict(result), indent=indent) + "\n"
