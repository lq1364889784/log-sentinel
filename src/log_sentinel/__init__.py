"""log-sentinel: log-based threat detection for blue-team workflows."""

from __future__ import annotations

__version__ = "0.1.0"

from log_sentinel.engine import DetectionEngine, ScanResult
from log_sentinel.models import Alert, LogEvent, Severity

__all__ = [
    "Alert",
    "DetectionEngine",
    "LogEvent",
    "ScanResult",
    "Severity",
    "__version__",
]
