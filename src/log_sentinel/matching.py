"""Evaluate rule selections against parsed events."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from log_sentinel.models import LogEvent
from log_sentinel.rules.schema import FieldMatch, Rule, Selection


def event_matches_rule_source(event: LogEvent, rule: Rule) -> bool:
    category = (rule.logsource.get("category") or "").lower()
    product = (rule.logsource.get("product") or "").lower()
    service = (rule.logsource.get("service") or "").lower()
    if category in {"web", "http", "proxy"} and event.source != "web":
        return False
    if category in {"auth", "authentication"} and event.source != "auth":
        return False
    if product in {"linux", "unix"} and event.source != "auth":
        return False
    if product in {"nginx", "apache", "httpd"} and event.source != "web":
        return False
    if service in {"sshd", "sudo"}:
        process = str(event.get("process") or "")
        if not process.startswith(service):
            return False
    return True


def selection_matches(event: LogEvent, selection: Selection) -> bool:
    return all(field_matches(event, item) for item in selection.matches)


def field_matches(event: LogEvent, match: FieldMatch) -> bool:
    actual = event.get(match.field)
    result = _match_values(actual, match)
    return (not result) if match.negate else result


def _match_values(actual: Any, match: FieldMatch) -> bool:
    modifier = match.modifier
    require_all = modifier.startswith("all")
    inner = modifier[4:] if modifier.startswith("all_") else ("eq" if modifier == "all" else modifier)
    checks = [_compare(actual, expected, inner) for expected in match.values]
    if require_all:
        return all(checks)
    return any(checks)


def _compare(actual: Any, expected: Any, modifier: str) -> bool:
    if actual is None:
        return False
    if modifier == "re":
        return re.search(str(expected), str(actual)) is not None
    left = _normalize(actual, modifier)
    right = _normalize(expected, modifier)
    if modifier == "contains":
        return str(right) in str(left)
    if modifier == "startswith":
        return str(left).startswith(str(right))
    if modifier == "endswith":
        return str(left).endswith(str(right))
    if isinstance(actual, (int, float)) and _is_number(expected):
        return actual == type(actual)(expected)
    return left == right


def _normalize(value: Any, modifier: str) -> Any:
    if modifier == "cased":
        return value
    if isinstance(value, str):
        return value.lower()
    return value


def _is_number(value: Any) -> bool:
    if isinstance(value, (int, float)):
        return True
    if isinstance(value, str):
        try:
            float(value)
            return True
        except ValueError:
            return False
    return False


def filter_events(events: Iterable[LogEvent], rule: Rule, selection_name: str) -> list[LogEvent]:
    selection = rule.selections[selection_name]
    matched: list[LogEvent] = []
    for event in events:
        if not event_matches_rule_source(event, rule):
            continue
        if not selection_matches(event, selection):
            continue
        if any(selection_matches(event, rule.selections[name]) for name in rule.condition.negated):
            continue
        matched.append(event)
    return matched
