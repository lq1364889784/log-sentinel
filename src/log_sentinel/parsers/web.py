"""Parser for Nginx/Apache combined and common access logs."""

from __future__ import annotations

import re
from collections.abc import Sequence
from urllib.parse import unquote, urlsplit

from log_sentinel.models import LogEvent
from log_sentinel.parsers.base import ParseContext, Parser
from log_sentinel.timeutil import parse_web_timestamp

_COMBINED = re.compile(
    r"^(?P<src_ip>\S+)\s+"
    r"(?P<ident>\S+)\s+"
    r"(?P<user>\S+)\s+"
    r"\[(?P<time>[^\]]+)\]\s+"
    r'"(?P<request>[^"]*)"\s+'
    r"(?P<status>\d{3}|-)\s+"
    r"(?P<bytes>\d+|-)"
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
    r"(?:\s+.*)?$"
)
_REQUEST = re.compile(
    r"^(?P<method>[A-Z]+)\s+(?P<url>\S+)(?:\s+(?P<protocol>HTTP/\d(?:\.\d)?))?$"
)


class WebAccessParser(Parser):
    """Parse combined/common web access log lines."""

    name = "web"
    description = "Nginx/Apache access logs (combined or common format)"
    categories = ("web", "http")

    def sniff(self, sample_lines: Sequence[str]) -> float:
        if not sample_lines:
            return 0.0
        hits = 0
        considered = 0
        for line in sample_lines:
            text = line.strip()
            if not text:
                continue
            considered += 1
            if _COMBINED.match(text):
                hits += 1
        if considered == 0:
            return 0.0
        return hits / considered

    def parse_line(
        self,
        line: str,
        ctx: ParseContext,
        line_number: int = 0,
    ) -> LogEvent | None:
        text = line.rstrip("\n")
        if not text.strip():
            return None
        match = _COMBINED.match(text)
        if not match:
            return None
        timestamp = parse_web_timestamp(match.group("time"))
        if timestamp is None:
            return None
        request = match.group("request") or ""
        method, url, protocol = _split_request(request)
        path, query, decoded_path, decoded_url = _split_url(url)
        status_raw = match.group("status")
        bytes_raw = match.group("bytes")
        status = int(status_raw) if status_raw.isdigit() else 0
        nbytes = int(bytes_raw) if bytes_raw.isdigit() else 0
        user = match.group("user")
        fields = {
            "src_ip": match.group("src_ip"),
            "ident": match.group("ident"),
            "user": None if user == "-" else user,
            "method": method,
            "url": decoded_url,
            "url_raw": url,
            "path": decoded_path,
            "path_raw": path,
            "query": query,
            "protocol": protocol,
            "status": status,
            "bytes": nbytes,
            "referer": match.group("referer") or "",
            "user_agent": match.group("user_agent") or "",
            "request": request,
        }
        event_type = "http_request"
        if status >= 400:
            event_type = "http_error"
        return LogEvent(
            timestamp=timestamp,
            source="web",
            event_type=event_type,
            raw=text,
            fields=fields,
            log_file=ctx.source_path,
            line_number=line_number,
        )


def _split_request(request: str) -> tuple:
    match = _REQUEST.match(request.strip())
    if not match:
        parts = request.split()
        method = parts[0] if parts else ""
        url = parts[1] if len(parts) > 1 else request
        protocol = parts[2] if len(parts) > 2 else ""
        return method, url, protocol
    return match.group("method"), match.group("url"), match.group("protocol") or ""


def _split_url(url: str) -> tuple:
    decoded = _safe_unquote(url)
    split = urlsplit(decoded if "://" in decoded else "http://placeholder" + decoded)
    path = urlsplit(url if "://" in url else "http://placeholder" + url).path or "/"
    decoded_path = split.path or "/"
    query = split.query
    decoded_url = decoded_path + (("?" + query) if query else "")
    if url.startswith("http://") or url.startswith("https://"):
        decoded_url = decoded
    return path, query, decoded_path, decoded_url


def _safe_unquote(value: str) -> str:
    try:
        once = unquote(value)
        twice = unquote(once)
        return twice
    except Exception:
        return value
