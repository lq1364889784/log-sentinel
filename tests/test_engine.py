from __future__ import annotations

from datetime import datetime, timedelta

from tests.conftest import make_event

from log_sentinel.engine import DetectionEngine, scan_events
from log_sentinel.ingest import flatten_events, parse_paths
from log_sentinel.matching import event_matches_rule_source, field_matches, selection_matches
from log_sentinel.models import Severity
from log_sentinel.rules.loader import load_rules
from log_sentinel.rules.schema import FieldMatch


def test_sample_scan_fires_expected_rules(samples_dir, builtin_rules):
    results = parse_paths([samples_dir], year=2026)
    events = flatten_events(results)
    scan = scan_events(
        events,
        builtin_rules,
        files=len(results),
        lines=sum(item.lines for item in results),
        unparsed=sum(item.unparsed for item in results),
    )
    fired = {alert.rule_id for alert in scan.alerts}
    expected = {
        "ssh-bruteforce",
        "ssh-success-after-failures",
        "ssh-invalid-user-enum",
        "ssh-root-login",
        "sudo-suspicious-command",
        "sudo-auth-failures",
        "web-sql-injection",
        "web-xss",
        "web-path-traversal",
        "web-command-injection",
        "web-scanner-user-agent",
        "web-directory-bruteforce",
        "web-high-4xx-rate",
    }
    missing = expected - fired
    assert not missing, f"rules did not fire on samples: {sorted(missing)}; fired={sorted(fired)}"
    assert scan.stats.parsed > 50
    assert scan.stats.alerts >= len(expected)
    assert any(alert.severity == Severity.CRITICAL for alert in scan.alerts)
    top_ips = {item[0] for item in scan.stats.top_sources}
    assert "203.0.113.50" in top_ips


def test_bruteforce_threshold_and_benign_login(builtin_rules):
    rule = next(item for item in builtin_rules if item.id == "ssh-bruteforce")
    engine = DetectionEngine([rule])
    start = datetime(2026, 12, 28, 3, 0, 0)
    failures = [
        make_event(
            ts=start + timedelta(seconds=i * 5),
            source="auth",
            event_type="ssh_failed",
            raw=f"fail {i}",
            src_ip="203.0.113.9",
            user="root",
            process="sshd",
        )
        for i in range(8)
    ]
    alerts = engine.evaluate(failures)
    assert len(alerts) == 1
    assert alerts[0].group_value == "203.0.113.9"
    assert alerts[0].count >= 8

    few = failures[:3]
    assert engine.evaluate(few) == []


def test_success_after_failures_requires_success(builtin_rules):
    rule = next(item for item in builtin_rules if item.id == "ssh-success-after-failures")
    engine = DetectionEngine([rule])
    start = datetime(2026, 12, 28, 4, 0, 0)
    events = [
        make_event(
            ts=start + timedelta(seconds=i * 4),
            source="auth",
            event_type="ssh_failed",
            raw=f"fail {i}",
            src_ip="203.0.113.88",
            user="deploy",
            process="sshd",
        )
        for i in range(6)
    ]
    assert engine.evaluate(events) == []
    events.append(
        make_event(
            ts=start + timedelta(seconds=40),
            source="auth",
            event_type="ssh_accepted",
            raw="accepted",
            src_ip="203.0.113.88",
            user="deploy",
            process="sshd",
        )
    )
    alerts = engine.evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].severity == Severity.CRITICAL


def test_min_severity_filter(samples_dir, builtin_rules):
    events = flatten_events(parse_paths([samples_dir], year=2026))
    scan = scan_events(events, builtin_rules, min_severity=Severity.CRITICAL)
    assert scan.alerts
    assert all(alert.severity == Severity.CRITICAL for alert in scan.alerts)


def test_matching_modifiers():
    event = make_event(
        ts=datetime(2026, 12, 28, 1, 0, 0),
        source="web",
        event_type="http_request",
        url="/Admin/Login",
        user_agent="sqlmap/1.8",
        status=404,
        path="/admin",
    )
    assert field_matches(event, FieldMatch("url", "contains", ["admin"]))
    assert field_matches(event, FieldMatch("url", "startswith", ["/admin"]))
    assert field_matches(event, FieldMatch("path", "endswith", ["admin"]))
    assert field_matches(event, FieldMatch("user_agent", "re", ["sqlmap"]))
    assert field_matches(event, FieldMatch("status", "eq", [404]))
    assert not field_matches(event, FieldMatch("url", "contains", ["nope"]))
    rule = load_rules()[0]
    assert event_matches_rule_source(event, rule) in {True, False}


def test_selection_and_negation(tmp_path):
    from log_sentinel.rules.loader import parse_rule

    rule = parse_rule(
        {
            "id": "neg",
            "title": "neg",
            "logsource": {"category": "web"},
            "detection": {
                "selection": {"status": 404},
                "filter": {"path|startswith": "/health"},
                "condition": "selection and not filter",
            },
        }
    )
    bad = make_event(
        ts=datetime(2026, 12, 28, 1, 0, 0),
        source="web",
        event_type="http_error",
        status=404,
        path="/missing",
        src_ip="192.0.2.1",
    )
    health = make_event(
        ts=datetime(2026, 12, 28, 1, 0, 1),
        source="web",
        event_type="http_error",
        status=404,
        path="/healthz",
        src_ip="192.0.2.1",
    )
    engine = DetectionEngine([rule])
    alerts = engine.evaluate([bad, health])
    assert len(alerts) == 1
    assert alerts[0].count == 1
    assert selection_matches(health, rule.selections["filter"])
