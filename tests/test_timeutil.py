from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from log_sentinel.timeutil import (
    ensure_naive,
    parse_duration,
    parse_iso_timestamp,
    parse_syslog_timestamp,
    parse_web_timestamp,
)


def test_parse_iso_with_offset_and_zulu():
    parsed = parse_iso_timestamp("2026-12-28T04:02:01.123456+00:00")
    assert parsed is not None
    assert parsed.year == 2026
    zulu = parse_iso_timestamp("2026-12-28T04:02:01Z")
    assert zulu is not None
    assert zulu.tzinfo is not None


def test_parse_syslog_and_year_rollover():
    parsed = parse_syslog_timestamp("Dec 28 03:10:17", 2026)
    assert parsed == datetime(2026, 12, 28, 3, 10, 17)
    now = datetime(2026, 1, 1, 0, 0, 0)
    rolled = parse_syslog_timestamp("Dec 31 23:59:59", 2026, now=now)
    assert rolled is not None
    assert rolled.year == 2025


def test_parse_web_timestamp():
    parsed = parse_web_timestamp("28/Dec/2026:03:10:11 +0000")
    assert parsed is not None
    assert parsed.hour == 3
    assert parsed.tzinfo is not None


def test_parse_duration_and_invalid():
    assert parse_duration("5m") == timedelta(minutes=5)
    assert parse_duration("30s") == timedelta(seconds=30)
    assert parse_duration("1h") == timedelta(hours=1)
    assert parse_duration("1d") == timedelta(days=1)
    with pytest.raises(ValueError):
        parse_duration("5 minutes")


def test_ensure_naive_converts_aware_to_utc():
    aware = datetime(2026, 12, 28, 5, 0, 0, tzinfo=timezone(timedelta(hours=2)))
    naive = ensure_naive(aware)
    assert naive.tzinfo is None
    assert naive.hour == 3
    assert ensure_naive(naive) is naive
