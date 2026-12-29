"""Log parsers and the registration API for new formats."""

from __future__ import annotations

from log_sentinel.parsers.auth import AuthLogParser
from log_sentinel.parsers.base import ParseContext, Parser
from log_sentinel.parsers.registry import (
    detect_parser,
    get_parser,
    list_parsers,
    register_parser,
    unregister_parser,
)
from log_sentinel.parsers.web import WebAccessParser

__all__ = [
    "AuthLogParser",
    "ParseContext",
    "Parser",
    "WebAccessParser",
    "detect_parser",
    "get_parser",
    "list_parsers",
    "register_parser",
    "unregister_parser",
]
