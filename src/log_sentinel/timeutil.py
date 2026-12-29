"""Timestamp parsing helpers for syslog, ISO-8601, and web access logs."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

SYSLOG_MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

_SYSLOG_TS = re.compile(
    r"^(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})$"
)
_WEB_TS = re.compile(
    r"^(?P<day>\d{2})/(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/"
    r"(?P<year>\d{4}):(?P<hms>\d{2}:\d{2}:\d{2})\s+(?P<tz>[+-]\d{4})$"
)
_ISO_TS = re.compile(
    r"^(?P<dt>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?)"
    r"(?P<tz>Z|[+-]\d{2}:?\d{2})?$"
)


def parse_timezone(value: str) -> timezone:
    if value in {"Z", "z"}:
        return timezone.utc
    compact = value.replace(":", "")
    sign = 1 if compact[0] == "+" else -1
    hours = int(compact[1:3])
    minutes = int(compact[3:5]) if len(compact) >= 5 else 0
    return timezone(sign * timedelta(hours=hours, minutes=minutes))


def parse_iso_timestamp(value: str) -> datetime | None:
    match = _ISO_TS.match(value.strip())
    if not match:
        return None
    raw = match.group("dt").replace(" ", "T")
    if "." in raw:
        head, frac = raw.split(".", 1)
        frac = (frac + "000000")[:6]
        raw = f"{head}.{frac}"
        parsed = datetime.strptime(raw, "%Y-%m-%dT%H:%M:%S.%f")
    else:
        parsed = datetime.strptime(raw, "%Y-%m-%dT%H:%M:%S")
    tz_raw = match.group("tz")
    if tz_raw:
        parsed = parsed.replace(tzinfo=parse_timezone(tz_raw))
    return parsed


def parse_syslog_timestamp(value: str, year: int, now: datetime | None = None) -> datetime | None:
    match = _SYSLOG_TS.match(value.strip())
    if not match:
        return None
    month = SYSLOG_MONTHS[match.group("mon")]
    day = int(match.group("day"))
    hour, minute, second = (int(part) for part in match.group("hms").split(":"))
    try:
        parsed = datetime(year, month, day, hour, minute, second)
    except ValueError:
        return None
    if now is not None and parsed - now > timedelta(days=1):
        try:
            parsed = parsed.replace(year=year - 1)
        except ValueError:
            return parsed
    return parsed


def parse_web_timestamp(value: str) -> datetime | None:
    match = _WEB_TS.match(value.strip())
    if not match:
        return None
    month = SYSLOG_MONTHS[match.group("mon")]
    hour, minute, second = (int(part) for part in match.group("hms").split(":"))
    try:
        parsed = datetime(
            int(match.group("year")),
            month,
            int(match.group("day")),
            hour,
            minute,
            second,
            tzinfo=parse_timezone(match.group("tz")),
        )
    except ValueError:
        return None
    return parsed


def parse_duration(value: str) -> timedelta:
    """Parse durations such as ``30s``, ``5m``, ``1h``, ``1d``."""

    text = value.strip().lower()
    match = re.fullmatch(r"(\d+)(s|m|h|d)", text)
    if not match:
        raise ValueError(f"invalid duration {value!r}; use forms like 30s, 5m, 1h, 1d")
    amount = int(match.group(1))
    unit = match.group(2)
    if unit == "s":
        return timedelta(seconds=amount)
    if unit == "m":
        return timedelta(minutes=amount)
    if unit == "h":
        return timedelta(hours=amount)
    return timedelta(days=amount)


def ensure_naive(value: datetime) -> datetime:
    """Drop tzinfo after converting aware timestamps to UTC.

    Mixed naive syslog stamps and aware web stamps are compared on a single
    timeline by normalizing aware values to UTC and stripping tzinfo.
    """

    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)
