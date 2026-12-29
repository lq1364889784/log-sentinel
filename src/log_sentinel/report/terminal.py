"""Human-readable terminal summary."""

from __future__ import annotations

import os
import sys
from typing import TextIO

from log_sentinel import __version__
from log_sentinel.engine import ScanResult
from log_sentinel.models import Alert, Severity

_COLORS = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "magenta": "\033[35m",
    "cyan": "\033[36m",
    "white": "\033[37m",
    "bright_red": "\033[91m",
    "bright_yellow": "\033[93m",
}

_SEVERITY_COLOR = {
    Severity.CRITICAL: "bright_red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFORMATIONAL: "blue",
}


def color_enabled(stream: TextIO, force: bool | None = None) -> bool:
    if force is not None:
        return force
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("LOG_SENTINEL_FORCE_COLOR"):
        return True
    return hasattr(stream, "isatty") and stream.isatty()


def render_terminal(
    result: ScanResult,
    *,
    stream: TextIO | None = None,
    use_color: bool | None = None,
    verbose: bool = False,
) -> str:
    out = stream or sys.stdout
    paint = _Painter(color_enabled(out, use_color))
    lines: list[str] = []
    stats = result.stats
    header = (
        f"log-sentinel {__version__}  ·  {stats.files} file(s)  ·  "
        f"{stats.parsed} events  ·  {stats.alerts} alert(s)"
    )
    lines.append(paint(header, "bold"))
    if stats.unparsed:
        lines.append(paint(f"unparsed lines: {stats.unparsed}", "dim"))
    lines.append("")
    lines.append(paint("SEVERITY", "bold"))
    for severity in (
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFORMATIONAL,
    ):
        count = stats.by_severity.get(severity.value, 0)
        label = f"  {severity.value:<14} {count}"
        if count:
            lines.append(paint(label, _SEVERITY_COLOR[severity]))
        else:
            lines.append(paint(label, "dim"))
    lines.append("")
    lines.append(paint("TOP SOURCES", "bold"))
    if not stats.top_sources:
        lines.append(paint("  (no source IPs observed)", "dim"))
    else:
        lines.append(paint(f"  {'IP':<18} {'events':>8} {'alerts':>8}", "dim"))
        for ip, events, alerts in stats.top_sources[:8]:
            row = f"  {ip:<18} {events:>8} {alerts:>8}"
            lines.append(paint(row, "yellow") if alerts else row)
    lines.append("")
    lines.append(paint("ALERTS", "bold"))
    if not result.alerts:
        lines.append(paint("  No detections. The scanned logs did not match the loaded rules.", "green"))
    for alert in result.alerts:
        lines.extend(_format_alert(alert, paint, verbose=verbose))
    text = "\n".join(lines) + "\n"
    if stream is not None:
        stream.write(text)
    return text


def _format_alert(alert: Alert, paint: _Painter, verbose: bool) -> list[str]:
    color = _SEVERITY_COLOR[alert.severity]
    mitre = ", ".join(item.id for item in alert.mitre) or "-"
    group = ""
    if alert.group_value:
        group = f"  {alert.group_key}={alert.group_value}"
    span = _span(alert)
    lines = [
        paint(f"[{alert.severity.value.upper()}] {alert.title}", color),
        f"  rule={alert.rule_id}  mitre={mitre}  count={alert.count}{group}",
        f"  {alert.first_seen.isoformat(sep=' ')} → {alert.last_seen.isoformat(sep=' ')}  ({span})",
    ]
    if alert.description:
        lines.append(f"  {alert.description}")
    evidence = alert.evidence if verbose else alert.evidence[:3]
    for item in evidence:
        lines.append(paint(f"    | {item}", "dim"))
    lines.append("")
    return lines


def _span(alert: Alert) -> str:
    delta = alert.last_seen - alert.first_seen
    seconds = int(delta.total_seconds())
    if seconds < 60:
        return f"{seconds}s"
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m{sec:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h{minutes:02d}m"


class _Painter:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def __call__(self, text: str, color: str) -> str:
        if not self.enabled:
            return text
        prefix = _COLORS.get(color, "")
        if color == "bold":
            prefix = _COLORS["bold"]
        return f"{prefix}{text}{_COLORS['reset']}"
