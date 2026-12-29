"""Detection engine: apply YAML rules to parsed events and emit alerts."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from log_sentinel.matching import filter_events, selection_matches
from log_sentinel.models import Alert, LogEvent, Severity
from log_sentinel.rules.schema import Aggregation, Rule
from log_sentinel.timeutil import ensure_naive

_EVIDENCE_LIMIT = 8


@dataclass
class ScanStats:
    files: int = 0
    lines: int = 0
    parsed: int = 0
    unparsed: int = 0
    alerts: int = 0
    by_severity: dict[str, int] = field(default_factory=dict)
    top_sources: list[tuple[str, int, int]] = field(default_factory=list)


@dataclass
class ScanResult:
    alerts: list[Alert]
    events: list[LogEvent]
    stats: ScanStats
    rules_loaded: int = 0


class DetectionEngine:
    """Evaluate a set of rules against a batch of events."""

    def __init__(self, rules: Sequence[Rule]) -> None:
        self.rules = list(rules)

    def evaluate(self, events: Sequence[LogEvent]) -> list[Alert]:
        ordered = sorted((_normalize_event(event) for event in events), key=lambda e: e.timestamp)
        alerts: list[Alert] = []
        for rule in self.rules:
            kind = rule.condition.kind
            if kind == "match":
                alerts.extend(self._eval_match(rule, ordered))
            elif kind == "threshold":
                alerts.extend(self._eval_threshold(rule, ordered))
            elif kind == "sequence":
                alerts.extend(self._eval_sequence(rule, ordered))
        alerts.sort(key=lambda alert: (-alert.severity.rank, alert.first_seen, alert.rule_id))
        return alerts

    def _eval_match(self, rule: Rule, events: Sequence[LogEvent]) -> list[Alert]:
        matched = filter_events(events, rule, rule.condition.selection)
        grouped: dict[str, list[LogEvent]] = defaultdict(list)
        for event in matched:
            grouped[_group_value(event, "src_ip")].append(event)
        alerts: list[Alert] = []
        for key, group in grouped.items():
            alerts.append(_alert_from_events(rule, group, group_key="src_ip", group_value=key))
        return alerts

    def _eval_threshold(self, rule: Rule, events: Sequence[LogEvent]) -> list[Alert]:
        matched = filter_events(events, rule, rule.condition.selection)
        aggregation = rule.condition.aggregation
        assert aggregation is not None
        window = rule.timeframe or timedelta(minutes=5)
        grouped = _group_events(matched, aggregation.group_by)
        alerts: list[Alert] = []
        for key, group in grouped.items():
            bursts = _threshold_bursts(group, window, aggregation)
            for burst, peak in bursts:
                extra = {"peak": peak, "window": _format_window(window)}
                alerts.append(
                    _alert_from_events(
                        rule,
                        burst,
                        group_key=aggregation.group_by,
                        group_value=key,
                        extra=extra,
                    )
                )
        return alerts

    def _eval_sequence(self, rule: Rule, events: Sequence[LogEvent]) -> list[Alert]:
        aggregation = rule.condition.aggregation
        assert aggregation is not None
        assert rule.condition.then_selection is not None
        window = rule.timeframe or timedelta(minutes=15)
        first = filter_events(events, rule, rule.condition.selection)
        then_sel = rule.selections[rule.condition.then_selection]
        seconds = [
            event
            for event in events
            if selection_matches(event, then_sel)
        ]
        group_by = aggregation.group_by or "src_ip"
        first_groups = _group_events(first, group_by)
        then_groups = _group_events(seconds, group_by)
        alerts: list[Alert] = []
        for key, failures in first_groups.items():
            successes = then_groups.get(key, [])
            if not successes:
                continue
            bursts = _threshold_bursts(failures, window, aggregation)
            for burst, peak in bursts:
                window_end = burst[-1].timestamp + window
                follow = [
                    event
                    for event in successes
                    if burst[0].timestamp <= event.timestamp <= window_end
                    and event.timestamp >= burst[0].timestamp
                ]
                # Success must occur after at least `threshold` failures have started.
                follow = [event for event in follow if event.timestamp >= burst[aggregation.threshold - 1].timestamp]
                if not follow:
                    continue
                combined = sorted(burst + follow, key=lambda event: event.timestamp)
                extra = {
                    "peak": peak,
                    "window": _format_window(window),
                    "success_count": len(follow),
                }
                alerts.append(
                    _alert_from_events(
                        rule,
                        combined,
                        group_key=group_by,
                        group_value=key,
                        extra=extra,
                    )
                )
        return alerts


def scan_events(
    events: Sequence[LogEvent],
    rules: Sequence[Rule],
    *,
    files: int = 0,
    lines: int = 0,
    unparsed: int = 0,
    min_severity: Severity | None = None,
) -> ScanResult:
    engine = DetectionEngine(rules)
    alerts = engine.evaluate(events)
    if min_severity is not None:
        alerts = [alert for alert in alerts if alert.severity.rank >= min_severity.rank]
    stats = build_stats(events, alerts, files=files, lines=lines, unparsed=unparsed)
    return ScanResult(alerts=alerts, events=list(events), stats=stats, rules_loaded=len(rules))


def build_stats(
    events: Sequence[LogEvent],
    alerts: Sequence[Alert],
    *,
    files: int = 0,
    lines: int = 0,
    unparsed: int = 0,
) -> ScanStats:
    by_severity: dict[str, int] = {item.value: 0 for item in Severity}
    for alert in alerts:
        by_severity[alert.severity.value] += 1
    ip_events: dict[str, int] = defaultdict(int)
    ip_alerts: dict[str, int] = defaultdict(int)
    for event in events:
        if event.src_ip:
            ip_events[event.src_ip] += 1
    for alert in alerts:
        if (alert.group_value and alert.group_key == "src_ip") or alert.group_value:
            ip_alerts[alert.group_value] += 1
    ranked = sorted(
        ip_events.items(),
        key=lambda item: (ip_alerts.get(item[0], 0), item[1]),
        reverse=True,
    )
    top = [(ip, count, ip_alerts.get(ip, 0)) for ip, count in ranked[:10]]
    return ScanStats(
        files=files,
        lines=lines,
        parsed=len(events),
        unparsed=unparsed,
        alerts=len(alerts),
        by_severity=by_severity,
        top_sources=top,
    )


def _normalize_event(event: LogEvent) -> LogEvent:
    event.timestamp = ensure_naive(event.timestamp)
    return event


def _group_value(event: LogEvent, key: str | None) -> str:
    if not key:
        return "*"
    value = event.get(key)
    if value is None or value == "":
        return "-"
    return str(value)


def _group_events(events: Sequence[LogEvent], key: str | None) -> dict[str, list[LogEvent]]:
    grouped: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        grouped[_group_value(event, key)].append(event)
    for group in grouped.values():
        group.sort(key=lambda event: event.timestamp)
    return grouped


def _threshold_bursts(
    events: Sequence[LogEvent],
    window: timedelta,
    aggregation: Aggregation,
) -> list[tuple[list[LogEvent], int]]:
    if not events:
        return []
    bursts: list[tuple[list[LogEvent], int]] = []
    left = 0
    in_burst = False
    burst_start = 0
    burst_end = 0
    peak = 0
    for right in range(len(events)):
        while events[right].timestamp - events[left].timestamp > window:
            left += 1
        current = _window_metric(events[left : right + 1], aggregation)
        if _compare_threshold(current, aggregation):
            if not in_burst:
                in_burst = True
                burst_start = left
                peak = current
            else:
                peak = max(peak, current)
            burst_end = right
        elif in_burst:
            bursts.append((list(events[burst_start : burst_end + 1]), peak))
            in_burst = False
            peak = 0
    if in_burst:
        bursts.append((list(events[burst_start : burst_end + 1]), peak))
    return bursts


def _window_metric(window_events: Sequence[LogEvent], aggregation: Aggregation) -> int:
    if aggregation.function == "count_distinct":
        field = aggregation.argument or "user"
        values = {str(event.get(field)) for event in window_events if event.get(field) not in (None, "")}
        return len(values)
    return len(window_events)


def _compare_threshold(value: int, aggregation: Aggregation) -> bool:
    if aggregation.operator == ">=":
        return value >= aggregation.threshold
    if aggregation.operator == ">":
        return value > aggregation.threshold
    return value == aggregation.threshold


def _alert_from_events(
    rule: Rule,
    events: Sequence[LogEvent],
    *,
    group_key: str | None,
    group_value: str | None,
    extra: dict | None = None,
) -> Alert:
    evidence = [event.raw for event in events[:_EVIDENCE_LIMIT]]
    return Alert(
        rule_id=rule.id,
        title=rule.title,
        description=rule.description,
        severity=rule.severity,
        mitre=list(rule.mitre),
        first_seen=events[0].timestamp,
        last_seen=events[-1].timestamp,
        count=len(events),
        group_key=group_key,
        group_value=None if group_value in {None, "*", "-"} else group_value,
        evidence=evidence,
        logsource=rule.logsource_label(),
        falsepositives=list(rule.falsepositives),
        tags=list(rule.tags),
        extra=extra or {},
    )


def _format_window(window: timedelta) -> str:
    seconds = int(window.total_seconds())
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0:
        return f"{seconds // 60}m"
    return f"{seconds}s"


def events_in_range(
    events: Iterable[LogEvent],
    start: datetime | None = None,
    end: datetime | None = None,
) -> list[LogEvent]:
    selected = []
    for event in events:
        ts = ensure_naive(event.timestamp)
        if start and ts < start:
            continue
        if end and ts > end:
            continue
        selected.append(event)
    return selected
