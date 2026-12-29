"""Parser interface and shared parse context."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from log_sentinel.models import LogEvent


@dataclass
class ParseContext:
    """Per-file context passed to parsers."""

    year: int
    source_path: str = ""
    now: datetime | None = None


class Parser(ABC):
    """Base class for log format parsers.

    Implementations must be resilient: a malformed line should yield ``None``
    rather than raising, so a single corrupt record cannot abort a scan.
    """

    name: str = "base"
    description: str = ""
    categories: Sequence[str] = ()

    @abstractmethod
    def sniff(self, sample_lines: Sequence[str]) -> float:
        """Return a confidence score in ``[0.0, 1.0]`` for the sample."""

    @abstractmethod
    def parse_line(
        self,
        line: str,
        ctx: ParseContext,
        line_number: int = 0,
    ) -> LogEvent | None:
        """Parse one line. Return ``None`` if the line is not understood."""

    def parse_lines(
        self,
        lines: Sequence[str],
        ctx: ParseContext,
    ) -> list[LogEvent]:
        events: list[LogEvent] = []
        for index, line in enumerate(lines, start=1):
            event = self.parse_line(line, ctx, line_number=index)
            if event is not None:
                events.append(event)
        return events
