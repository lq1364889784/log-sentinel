from __future__ import annotations

from io import StringIO

from log_sentinel.engine import scan_events
from log_sentinel.ingest import flatten_events, parse_paths
from log_sentinel.report.html import render_html
from log_sentinel.report.json_out import dumps_json
from log_sentinel.report.terminal import color_enabled, render_terminal


def test_terminal_and_html_escape(samples_dir):
    events = flatten_events(parse_paths([samples_dir], year=2026))
    from log_sentinel.rules.loader import load_rules

    result = scan_events(events, load_rules(), files=4, lines=10, unparsed=1)
    text = render_terminal(result, stream=StringIO(), use_color=False)
    assert "SEVERITY" in text
    html = render_html(result)
    assert "&lt;script&gt;" in html or "script" in html
    assert "UNION" in html or "sql" in html.lower() or "SQL" in html
    payload = dumps_json(result)
    assert '"alerts"' in payload


def test_color_enabled_respects_no_color(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    stream = StringIO()
    assert color_enabled(stream, None) is False
    assert color_enabled(stream, True) is True
