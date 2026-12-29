"""Follow/tail log files and emit detections as new lines arrive."""

from __future__ import annotations

import os
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable

from log_sentinel.engine import DetectionEngine
from log_sentinel.models import Alert, LogEvent
from log_sentinel.parsers.base import ParseContext
from log_sentinel.parsers.registry import detect_parser
from log_sentinel.rules.schema import Rule


@dataclass
class FollowState:
    path: Path
    parser_name: str
    inode: int
    offset: int
    line_number: int = 0


@dataclass
class FollowBuffer:
    events: list[LogEvent] = field(default_factory=list)
    max_events: int = 20000

    def add(self, events: Sequence[LogEvent]) -> None:
        self.events.extend(events)
        if len(self.events) > self.max_events:
            self.events = self.events[-self.max_events :]


class LogFollower:
    """Poll one or more files for newly appended lines."""

    def __init__(
        self,
        paths: Sequence[Path],
        *,
        year: int | None = None,
        parser_name: str | None = None,
        from_start: bool = False,
    ) -> None:
        self.year = year or datetime.now().year
        self.parser_name = parser_name
        self.states: list[FollowState] = []
        for path in paths:
            parser = detect_parser(_sample(path), path=path, preferred=parser_name)
            stat = path.stat()
            offset = 0 if from_start else stat.st_size
            self.states.append(
                FollowState(
                    path=path,
                    parser_name=parser.name,
                    inode=stat.st_ino,
                    offset=offset,
                )
            )

    def poll(self) -> list[LogEvent]:
        collected: list[LogEvent] = []
        for state in self.states:
            collected.extend(self._poll_one(state))
        return collected

    def _poll_one(self, state: FollowState) -> list[LogEvent]:
        try:
            stat = state.path.stat()
        except FileNotFoundError:
            return []
        if stat.st_ino != state.inode or stat.st_size < state.offset:
            state.inode = stat.st_ino
            state.offset = 0
            state.line_number = 0
        if stat.st_size == state.offset:
            return []
        parser = detect_parser([], path=state.path, preferred=state.parser_name)
        ctx = ParseContext(year=self.year, source_path=str(state.path), now=datetime.now())
        events: list[LogEvent] = []
        with state.path.open("r", encoding="utf-8", errors="replace") as handle:
            handle.seek(state.offset)
            while True:
                line = handle.readline()
                if not line:
                    break
                if not line.endswith("\n") and handle.tell() == stat.st_size:
                    # Incomplete trailing line; wait for the writer to finish.
                    handle.seek(state.offset)
                    break
                state.line_number += 1
                event = parser.parse_line(line, ctx, line_number=state.line_number)
                if event is not None:
                    events.append(event)
            state.offset = handle.tell()
        return events


def follow_loop(
    paths: Sequence[Path],
    rules: Sequence[Rule],
    on_alerts: Callable[[list[Alert], list[LogEvent]], None],
    *,
    year: int | None = None,
    parser_name: str | None = None,
    from_start: bool = False,
    interval: float = 1.0,
    should_stop: Callable[[], bool] | None = None,
    max_cycles: int | None = None,
) -> None:
    follower = LogFollower(paths, year=year, parser_name=parser_name, from_start=from_start)
    engine = DetectionEngine(rules)
    buffer = FollowBuffer()
    seen: dict[str, str] = {}
    cycles = 0
    while True:
        if should_stop and should_stop():
            return
        new_events = follower.poll()
        if new_events:
            buffer.add(new_events)
            alerts = engine.evaluate(buffer.events)
            fresh = []
            for alert in alerts:
                key = _alert_key(alert)
                stamp = alert.last_seen.isoformat()
                if seen.get(key) == stamp:
                    continue
                seen[key] = stamp
                fresh.append(alert)
            if fresh:
                on_alerts(fresh, new_events)
        cycles += 1
        if max_cycles is not None and cycles >= max_cycles:
            return
        time.sleep(interval)


def _alert_key(alert: Alert) -> str:
    return f"{alert.rule_id}|{alert.group_key}|{alert.group_value}|{alert.first_seen.isoformat()}"


def _sample(path: Path, limit: int = 20) -> list[str]:
    lines: list[str] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.strip():
                    lines.append(line.rstrip("\n"))
                if len(lines) >= limit:
                    break
    except OSError:
        return []
    return lines


def file_inode(path: Path) -> int:
    return os.stat(path).st_ino
