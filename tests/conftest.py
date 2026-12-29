from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest

from log_sentinel.models import LogEvent
from log_sentinel.rules.loader import load_rules

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"


@pytest.fixture
def samples_dir() -> Path:
    return SAMPLES


@pytest.fixture
def builtin_rules():
    return load_rules()


def make_event(
    *,
    ts: datetime,
    source: str,
    event_type: str,
    raw: str = "raw",
    **fields,
) -> LogEvent:
    return LogEvent(
        timestamp=ts,
        source=source,
        event_type=event_type,
        raw=raw,
        fields=fields,
    )
