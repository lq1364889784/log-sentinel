"""Parser registry and automatic format detection."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from pathlib import Path

from log_sentinel.parsers.auth import AuthLogParser
from log_sentinel.parsers.base import Parser
from log_sentinel.parsers.web import WebAccessParser

_REGISTRY: dict[str, Parser] = {}


def register_parser(parser: Parser, *, overwrite: bool = False) -> None:
    """Register a parser instance under ``parser.name``."""

    if parser.name in _REGISTRY and not overwrite:
        raise ValueError(f"parser {parser.name!r} is already registered")
    _REGISTRY[parser.name] = parser


def unregister_parser(name: str) -> None:
    _REGISTRY.pop(name, None)


def get_parser(name: str) -> Parser:
    try:
        return _REGISTRY[name]
    except KeyError as exc:
        known = ", ".join(sorted(_REGISTRY)) or "(none)"
        raise KeyError(f"unknown parser {name!r}; registered: {known}") from exc


def list_parsers() -> list[Parser]:
    return [_REGISTRY[name] for name in sorted(_REGISTRY)]


def detect_parser(
    sample_lines: Sequence[str],
    path: Path | None = None,
    preferred: str | None = None,
) -> Parser:
    """Choose a parser by explicit name, filename hint, then sniff score."""

    if preferred:
        return get_parser(preferred)
    hinted = _hint_from_path(path) if path is not None else None
    if hinted is not None:
        score = hinted.sniff(sample_lines)
        if score >= 0.2 or not sample_lines:
            return hinted
    best: Parser | None = None
    best_score = 0.0
    for parser in _REGISTRY.values():
        score = parser.sniff(sample_lines)
        if score > best_score:
            best = parser
            best_score = score
    if best is None or best_score <= 0.0:
        raise ValueError("unable to detect log format; pass --parser auth|web")
    return best


def _hint_from_path(path: Path) -> Parser | None:
    name = path.name.lower()
    if name in {"auth.log", "secure", "auth.log.1"} or "auth.log" in name or name == "secure":
        return _REGISTRY.get("auth")
    if "access" in name or name.endswith("access.log") or "nginx" in name or "apache" in name:
        return _REGISTRY.get("web")
    return None


def _register_builtins() -> None:
    if "auth" not in _REGISTRY:
        register_parser(AuthLogParser())
    if "web" not in _REGISTRY:
        register_parser(WebAccessParser())


_register_builtins()


def registered_names() -> Iterable[str]:
    return tuple(sorted(_REGISTRY))
