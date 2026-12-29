from __future__ import annotations

import json
from pathlib import Path

from log_sentinel.cli import main


def test_cli_scan_samples_json_csv_html(samples_dir: Path, tmp_path: Path, capsys):
    json_path = tmp_path / "alerts.json"
    csv_path = tmp_path / "alerts.csv"
    html_path = tmp_path / "report.html"
    code = main(
        [
            "scan",
            str(samples_dir),
            "--year",
            "2026",
            "--no-color",
            "--json",
            str(json_path),
            "--csv",
            str(csv_path),
            "--html",
            str(html_path),
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "ALERTS" in captured.out
    assert "ssh-bruteforce" in captured.out or "SSH brute force" in captured.out
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["stats"]["alerts"] >= 8
    assert payload["alerts"][0]["mitre_attack"]
    csv_text = csv_path.read_text(encoding="utf-8")
    assert "rule_id,title,severity" in csv_text
    html = html_path.read_text(encoding="utf-8")
    assert "log-sentinel report" in html
    assert "<script>" not in html.lower() or "alert(1)" not in html


def test_cli_demo_and_stdout_formats(capsys):
    code = main(["demo", "--no-color"])
    captured = capsys.readouterr()
    assert code == 1
    assert "TOP SOURCES" in captured.out

    code = main(["demo", "--format", "json"])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    assert payload["tool"] == "log-sentinel"

    code = main(["demo", "--format", "csv"])
    captured = capsys.readouterr()
    assert "rule_id,title,severity" in captured.out


def test_cli_rules_and_parsers(capsys):
    assert main(["rules", "list"]) == 0
    listed = capsys.readouterr().out
    assert "ssh-bruteforce" in listed
    assert main(["rules", "show", "ssh-bruteforce"]) == 0
    shown = capsys.readouterr().out
    assert "T1110.001" in shown
    assert main(["rules", "show", "does-not-exist"]) == 2
    capsys.readouterr()
    assert main(["parsers"]) == 0
    parsers = capsys.readouterr().out
    assert "auth" in parsers and "web" in parsers


def test_cli_errors(tmp_path: Path, capsys):
    assert main([]) == 2
    assert main(["scan", str(tmp_path / "missing.log")]) == 2
    err = capsys.readouterr().err
    assert "error:" in err


def test_cli_version(capsys):
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    out = capsys.readouterr().out
    assert "log-sentinel" in out


def test_cli_follow_invokes_loop(samples_dir: Path, monkeypatch, capsys):
    called = {}

    def fake_loop(*_args, **kwargs):
        called.update(kwargs)
        raise KeyboardInterrupt

    monkeypatch.setattr("log_sentinel.cli.follow_loop", fake_loop)
    code = main(["follow", str(samples_dir / "auth.log"), "--from-start", "--no-color", "--year", "2026"])
    captured = capsys.readouterr()
    assert code == 0
    assert called.get("from_start") is True
    assert "stopped" in captured.err
