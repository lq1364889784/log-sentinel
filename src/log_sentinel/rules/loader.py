"""Load and validate Sigma-inspired YAML detection rules."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

import yaml

from log_sentinel.models import MitreTechnique, Severity
from log_sentinel.rules.schema import Aggregation, Condition, FieldMatch, Rule, Selection
from log_sentinel.timeutil import parse_duration

_MODIFIERS = {"contains", "startswith", "endswith", "re", "cased", "all"}
_AGG_RE = re.compile(
    r"^(?P<sel>[A-Za-z_][\w]*)\s*\|\s*"
    r"(?P<func>count_distinct|count)"
    r"(?:\((?P<arg>[A-Za-z_][\w]*)?\))?"
    r"(?:\s+by\s+(?P<group>[A-Za-z_][\w]*))?"
    r"\s*(?P<op>>=|>|==)\s*(?P<n>\d+)"
    r"(?:\s+then\s+(?P<then>[A-Za-z_][\w]*))?$"
)
_SIMPLE_RE = re.compile(
    r"^(?P<sel>[A-Za-z_][\w]*)"
    r"(?P<nots>(?:\s+and\s+not\s+[A-Za-z_][\w]*)*)$"
)
_NOT_RE = re.compile(r"and\s+not\s+([A-Za-z_][\w]*)")


class RuleLoadError(ValueError):
    """Raised when a rule file is missing required fields or is malformed."""


def builtin_rules_dir() -> Path:
    return Path(__file__).resolve().parent / "builtin"


def load_rules(
    extra_paths: Sequence[str | Path] | None = None,
    *,
    include_builtin: bool = True,
) -> list[Rule]:
    rules: list[Rule] = []
    seen: dict[str, str] = {}
    paths: list[Path] = []
    if include_builtin:
        paths.extend(sorted(builtin_rules_dir().glob("*.yml")))
        paths.extend(sorted(builtin_rules_dir().glob("*.yaml")))
    for raw in extra_paths or []:
        path = Path(raw)
        if path.is_dir():
            paths.extend(sorted(path.glob("*.yml")))
            paths.extend(sorted(path.glob("*.yaml")))
        elif path.is_file():
            paths.append(path)
        else:
            raise RuleLoadError(f"rule path does not exist: {path}")
    for path in paths:
        for rule in load_rule_file(path):
            if rule.id in seen:
                raise RuleLoadError(
                    f"duplicate rule id {rule.id!r} in {path} (already loaded from {seen[rule.id]})"
                )
            seen[rule.id] = str(path)
            rules.append(rule)
    if not rules:
        raise RuleLoadError("no detection rules were loaded")
    return rules


def load_rule_file(path: str | Path) -> list[Rule]:
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuleLoadError(f"cannot read rule file {file_path}: {exc}") from exc
    try:
        documents = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        raise RuleLoadError(f"invalid YAML in {file_path}: {exc}") from exc
    rules: list[Rule] = []
    for index, document in enumerate(documents, start=1):
        if document is None:
            continue
        if not isinstance(document, dict):
            raise RuleLoadError(f"{file_path}: document {index} must be a mapping")
        rules.append(parse_rule(document, source=str(file_path)))
    if not rules:
        raise RuleLoadError(f"{file_path}: no rule documents found")
    return rules


def parse_rule(data: dict[str, Any], source: str = "") -> Rule:
    rule_id = _require_str(data, "id", source)
    title = _require_str(data, "title", source)
    detection = data.get("detection")
    if not isinstance(detection, dict):
        raise RuleLoadError(f"{source}: rule {rule_id} is missing a detection mapping")
    condition_raw = detection.get("condition")
    if not isinstance(condition_raw, str) or not condition_raw.strip():
        raise RuleLoadError(f"{source}: rule {rule_id} is missing detection.condition")

    selections: dict[str, Selection] = {}
    timeframe = None
    for key, value in detection.items():
        if key == "condition":
            continue
        if key == "timeframe":
            if not isinstance(value, str):
                raise RuleLoadError(f"{source}: rule {rule_id} timeframe must be a string")
            timeframe = parse_duration(value)
            continue
        if not isinstance(value, dict):
            raise RuleLoadError(
                f"{source}: rule {rule_id} selection {key!r} must be a mapping of fields"
            )
        selections[key] = _parse_selection(key, value, source, rule_id)

    condition = parse_condition(condition_raw, source=source, rule_id=rule_id)
    _validate_condition_refs(condition, selections, source, rule_id)
    if condition.kind in {"threshold", "sequence"} and timeframe is None:
        raise RuleLoadError(
            f"{source}: rule {rule_id} uses aggregation and requires detection.timeframe"
        )

    severity = Severity.parse(str(data.get("severity") or data.get("level") or "medium"))
    mitre = _parse_mitre(data.get("mitre_attack") or data.get("mitre") or [], source, rule_id)
    logsource = data.get("logsource") or {}
    if not isinstance(logsource, dict):
        raise RuleLoadError(f"{source}: rule {rule_id} logsource must be a mapping")
    logsource_str = {str(k): str(v) for k, v in logsource.items()}

    return Rule(
        id=rule_id,
        title=title,
        description=str(data.get("description") or ""),
        severity=severity,
        mitre=mitre,
        logsource=logsource_str,
        selections=selections,
        condition=condition,
        timeframe=timeframe,
        falsepositives=_string_list(data.get("falsepositives")),
        tags=_string_list(data.get("tags")),
        status=str(data.get("status") or "stable"),
        path=source,
    )


def parse_condition(raw: str, source: str = "", rule_id: str = "") -> Condition:
    text = " ".join(raw.strip().split())
    agg = _AGG_RE.match(text)
    if agg:
        function = agg.group("func")
        argument = agg.group("arg")
        if function == "count_distinct" and not argument:
            raise RuleLoadError(
                f"{source}: rule {rule_id} count_distinct() requires a field name"
            )
        then_sel = agg.group("then")
        kind = "sequence" if then_sel else "threshold"
        return Condition(
            kind=kind,
            selection=agg.group("sel"),
            aggregation=Aggregation(
                function=function,
                argument=argument,
                group_by=agg.group("group"),
                operator=agg.group("op"),
                threshold=int(agg.group("n")),
            ),
            then_selection=then_sel,
        )
    simple = _SIMPLE_RE.match(text)
    if simple:
        negated = _NOT_RE.findall(simple.group("nots") or "")
        return Condition(kind="match", selection=simple.group("sel"), negated=negated)
    raise RuleLoadError(f"{source}: rule {rule_id} has unsupported condition {raw!r}")


def _parse_selection(
    name: str,
    mapping: dict[str, Any],
    source: str,
    rule_id: str,
) -> Selection:
    matches: list[FieldMatch] = []
    for raw_field, raw_value in mapping.items():
        field_name, modifier, negate = _split_field(str(raw_field), source, rule_id)
        values = raw_value if isinstance(raw_value, list) else [raw_value]
        if not values:
            raise RuleLoadError(
                f"{source}: rule {rule_id} field {raw_field!r} has an empty value list"
            )
        if modifier == "re":
            for item in values:
                try:
                    re.compile(str(item))
                except re.error as exc:
                    raise RuleLoadError(
                        f"{source}: rule {rule_id} invalid regex {item!r}: {exc}"
                    ) from exc
        matches.append(FieldMatch(field=field_name, modifier=modifier, values=values, negate=negate))
    return Selection(name=name, matches=matches)


def _split_field(raw: str, source: str, rule_id: str) -> tuple:
    parts = raw.split("|")
    field_name = parts[0]
    modifier = "eq"
    negate = False
    for part in parts[1:]:
        token = part.strip()
        if token == "not":
            negate = True
            continue
        if token not in _MODIFIERS:
            raise RuleLoadError(
                f"{source}: rule {rule_id} unknown modifier {token!r} on field {field_name}"
            )
        if token == "all":
            modifier = "all"
        elif modifier == "eq":
            modifier = token
        elif modifier == "all":
            modifier = f"all_{token}"
        else:
            modifier = token
    return field_name, modifier, negate


def _validate_condition_refs(
    condition: Condition,
    selections: dict[str, Selection],
    source: str,
    rule_id: str,
) -> None:
    names = [condition.selection, *condition.negated]
    if condition.then_selection:
        names.append(condition.then_selection)
    for name in names:
        if name not in selections:
            raise RuleLoadError(
                f"{source}: rule {rule_id} condition references unknown selection {name!r}"
            )


def _parse_mitre(raw: Any, source: str, rule_id: str) -> list[MitreTechnique]:
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        raise RuleLoadError(f"{source}: rule {rule_id} mitre_attack must be a list")
    techniques: list[MitreTechnique] = []
    for item in raw:
        if isinstance(item, str):
            techniques.append(MitreTechnique(id=item))
        elif isinstance(item, dict) and item.get("id"):
            techniques.append(MitreTechnique(id=str(item["id"]), name=str(item.get("name") or "")))
        else:
            raise RuleLoadError(f"{source}: rule {rule_id} invalid mitre_attack entry {item!r}")
    return techniques


def _require_str(data: dict[str, Any], key: str, source: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise RuleLoadError(f"{source}: missing required string field {key!r}")
    return value.strip()


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, Iterable):
        return [str(item) for item in value]
    return [str(value)]
