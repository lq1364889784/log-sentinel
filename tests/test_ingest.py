from __future__ import annotations

import gzip
from pathlib import Path

from log_sentinel.ingest import iter_log_paths, parse_file, parse_paths


def test_parse_sample_files(samples_dir: Path):
    auth = parse_file(samples_dir / "auth.log", year=2026)
    assert auth.parser_name == "auth"
    assert auth.events
    assert auth.unparsed >= 1
    web = parse_file(samples_dir / "nginx-access.log", year=2026)
    assert web.parser_name == "web"
    assert any(event.get("status") == 404 for event in web.events)


def test_directory_scan_and_gzip(samples_dir: Path, tmp_path: Path):
    paths = iter_log_paths([samples_dir])
    names = {path.name for path in paths}
    assert {"auth.log", "secure", "nginx-access.log", "apache-access.log"} <= names
    gz_path = tmp_path / "auth.log.gz"
    with gzip.open(gz_path, "wt", encoding="utf-8") as handle:
        handle.write((samples_dir / "auth.log").read_text(encoding="utf-8"))
    parsed = parse_file(gz_path, year=2026, parser_name="auth")
    assert parsed.events
    results = parse_paths([samples_dir / "secure"], year=2026)
    assert results[0].events
