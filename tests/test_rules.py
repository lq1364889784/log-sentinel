from __future__ import annotations

from pathlib import Path

import pytest

from log_sentinel.models import Severity
from log_sentinel.rules.loader import RuleLoadError, load_rule_file, load_rules, parse_condition, parse_rule


def test_builtin_rules_load(builtin_rules):
    ids = {rule.id for rule in builtin_rules}
    expected = {
        "ssh-bruteforce",
        "ssh-success-after-failures",
        "ssh-invalid-user-enum",
        "sudo-suspicious-command",
        "web-sql-injection",
        "web-xss",
        "web-path-traversal",
        "web-command-injection",
        "web-scanner-user-agent",
        "web-directory-bruteforce",
    }
    assert expected <= ids
    for rule in builtin_rules:
        assert rule.mitre, f"{rule.id} should carry a MITRE ATT&CK ID"
        assert rule.severity in set(Severity)


def test_parse_conditions():
    match = parse_condition("selection")
    assert match.kind == "match"
    negated = parse_condition("selection and not filter")
    assert negated.negated == ["filter"]
    threshold = parse_condition("selection | count() by src_ip >= 8")
    assert threshold.kind == "threshold"
    assert threshold.aggregation is not None
    assert threshold.aggregation.threshold == 8
    distinct = parse_condition("selection | count_distinct(user) by src_ip >= 5")
    assert distinct.aggregation is not None
    assert distinct.aggregation.function == "count_distinct"
    sequence = parse_condition("failures | count() by src_ip >= 5 then success")
    assert sequence.kind == "sequence"
    assert sequence.then_selection == "success"


def test_invalid_rule_rejected(tmp_path: Path):
    bad = tmp_path / "bad.yml"
    bad.write_text("title: missing id\ndetection:\n  selection:\n    a: b\n  condition: selection\n", encoding="utf-8")
    with pytest.raises(RuleLoadError):
        load_rule_file(bad)

    unknown = tmp_path / "mod.yml"
    unknown.write_text(
        "id: x\ntitle: x\ndetection:\n  selection:\n    path|nope: a\n  condition: selection\n",
        encoding="utf-8",
    )
    with pytest.raises(RuleLoadError):
        load_rule_file(unknown)

    with pytest.raises(ValueError):
        Severity.parse("severe")


def test_custom_rule_dir(tmp_path: Path):
    custom = tmp_path / "custom.yml"
    custom.write_text(
        "\n".join(
            [
                "id: custom-health",
                "title: Health check noise",
                "severity: informational",
                "mitre_attack:",
                "  - T1595",
                "logsource:",
                "  category: web",
                "detection:",
                "  selection:",
                "    path: /healthz",
                "  condition: selection",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    rules = load_rules([tmp_path], include_builtin=False)
    assert len(rules) == 1
    assert rules[0].id == "custom-health"


def test_parse_rule_requires_timeframe_for_aggregation():
    with pytest.raises(RuleLoadError):
        parse_rule(
            {
                "id": "no-window",
                "title": "No window",
                "detection": {
                    "selection": {"event_type": "ssh_failed"},
                    "condition": "selection | count() by src_ip >= 3",
                },
            }
        )
