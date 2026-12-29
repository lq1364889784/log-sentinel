"""Read log files, detect parsers, and yield events."""

from __future__ import annotations

import gzip
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TextIO, Union

from log_sentinel.models import LogEvent
from log_sentinel.parsers.base import ParseContext, Parser
from log_sentinel.parsers.registry import detect_parser, get_parser

PathLike = Union[str, Path]


@dataclass
class FileParseResult:
    path: str
    parser_name: str
    events: list[LogEvent] = field(default_factory=list)
    lines: int = 0
    unparsed: int = 0


def iter_log_paths(paths: Sequence[PathLike]) -> list[Path]:
    collected: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and _looks_like_log(child):
                    collected.append(child)
        elif path.is_file():
            collected.append(path)
        else:
            raise FileNotFoundError(f"log path not found: {path}")
    if not collected:
        raise FileNotFoundError("no log files found in the given paths")
    return collected


def parse_file(
    path: PathLike,
    *,
    year: int | None = None,
    parser_name: str | None = None,
    now: datetime | None = None,
) -> FileParseResult:
    file_path = Path(path)
    sample = _read_sample(file_path)
    parser = detect_parser(sample, path=file_path, preferred=parser_name)
    ctx = ParseContext(
        year=year or datetime.now().year,
        source_path=str(file_path),
        now=now or datetime.now(),
    )
    result = FileParseResult(path=str(file_path), parser_name=parser.name)
    with open_log(file_path) as handle:
        for line_number, line in enumerate(handle, start=1):
            result.lines += 1
            event = parser.parse_line(line, ctx, line_number=line_number)
            if event is None:
                if line.strip():
                    result.unparsed += 1
                continue
            result.events.append(event)
    return result


def parse_paths(
    paths: Sequence[PathLike],
    *,
    year: int | None = None,
    parser_name: str | None = None,
) -> list[FileParseResult]:
    return [parse_file(path, year=year, parser_name=parser_name) for path in iter_log_paths(paths)]


def open_log(path: PathLike) -> TextIO:
    file_path = Path(path)
    if file_path.suffix == ".gz" or file_path.name.endswith(".gz"):
        return gzip.open(file_path, mode="rt", encoding="utf-8", errors="replace")
    return file_path.open("r", encoding="utf-8", errors="replace")


def _read_sample(path: Path, limit: int = 40) -> list[str]:
    lines: list[str] = []
    with open_log(path) as handle:
        for line in handle:
            if line.strip():
                lines.append(line.rstrip("\n"))
            if len(lines) >= limit:
                break
    return lines


def _looks_like_log(path: Path) -> bool:
    name = path.name.lower()
    if name.startswith("."):
        return False
    suffixes = {".log", ".txt", ""}
    if path.suffix.lower() in suffixes or name in {"secure", "auth.log", "messages"}:
        return True
    if name.endswith(".gz"):
        return True
    return "access" in name or "auth" in name or "secure" in name


def flatten_events(results: Iterable[FileParseResult]) -> list[LogEvent]:
    events: list[LogEvent] = []
    for result in results:
        events.extend(result.events)
    return events


def parser_for_name(name: str) -> Parser:
    return get_parser(name)
