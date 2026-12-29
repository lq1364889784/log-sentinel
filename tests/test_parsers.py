from __future__ import annotations

from datetime import datetime

from log_sentinel.parsers.auth import AuthLogParser
from log_sentinel.parsers.base import ParseContext
from log_sentinel.parsers.registry import detect_parser, get_parser, list_parsers, register_parser
from log_sentinel.parsers.web import WebAccessParser

CTX = ParseContext(year=2026, source_path="auth.log", now=datetime(2026, 12, 29))


def test_auth_failed_accepted_invalid_and_sudo():
    parser = AuthLogParser()
    failed = parser.parse_line(
        "Dec 28 03:18:08 web01 sshd[2201]: Failed password for root from 203.0.113.50 port 53000 ssh2",
        CTX,
        1,
    )
    assert failed is not None
    assert failed.event_type == "ssh_failed"
    assert failed.src_ip == "203.0.113.50"
    assert failed.get("user") == "root"

    invalid_fail = parser.parse_line(
        "Dec 28 03:14:04 web01 sshd[2210]: Failed password for invalid user oracle from 198.51.100.23 port 52000 ssh2",
        CTX,
        2,
    )
    assert invalid_fail is not None
    assert invalid_fail.get("invalid_user") is True

    accepted = parser.parse_line(
        "Dec 28 03:10:17 web01 sshd[2201]: Accepted publickey for alice from 198.51.100.10 port 51000 ssh2",
        CTX,
        3,
    )
    assert accepted is not None
    assert accepted.event_type == "ssh_accepted"
    assert accepted.get("auth_method") == "publickey"

    invalid = parser.parse_line(
        "Dec 28 03:14:01 web01 sshd[2209]: Invalid user oracle from 198.51.100.23",
        CTX,
        4,
    )
    assert invalid is not None
    assert invalid.event_type == "ssh_invalid_user"
    assert invalid.get("invalid_user") is True

    sudo = parser.parse_line(
        "Dec 28 03:27:00 web01 sudo[3102]: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/cat /etc/shadow",
        CTX,
        5,
    )
    assert sudo is not None
    assert sudo.event_type == "sudo_command"
    assert "/etc/shadow" in str(sudo.get("command"))

    sudo_fail = parser.parse_line(
        "Dec 28 03:28:00 web01 sudo[3104]: bob : 3 incorrect password attempts ; TTY=pts/2 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/bash",
        CTX,
        6,
    )
    assert sudo_fail is not None
    assert sudo_fail.event_type == "sudo_auth_failure"


def test_auth_iso_timestamp_and_malformed():
    parser = AuthLogParser()
    event = parser.parse_line(
        "2026-12-28T04:02:01.123456+00:00 db01 sshd[1801]: Accepted publickey for backup from 198.51.100.10 port 44100 ssh2",
        CTX,
        1,
    )
    assert event is not None
    assert event.get("user") == "backup"
    assert parser.parse_line("not a log line", CTX, 2) is None
    assert parser.parse_line("", CTX, 3) is None
    assert parser.parse_line("Dec 28 03:10:17 web01 cron[1]: hello", CTX, 4) is None


def test_web_combined_common_and_decoding():
    parser = WebAccessParser()
    combined = parser.parse_line(
        '203.0.113.50 - - [28/Dec/2026:03:20:04 +0000] "GET /products?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1" 500 512 "-" "sqlmap/1.8.2"',
        CTX,
        1,
    )
    assert combined is not None
    assert combined.src_ip == "203.0.113.50"
    assert combined.get("status") == 500
    assert "UNION SELECT" in str(combined.get("url")).upper()
    assert "sqlmap" in str(combined.get("user_agent"))

    traversal = parser.parse_line(
        '203.0.113.50 - - [28/Dec/2026:03:24:20 +0000] "GET /download?file=%2e%2e/%2e%2e/etc/passwd HTTP/1.1" 403 162 "-" "sqlmap"',
        CTX,
        2,
    )
    assert traversal is not None
    assert "../" in str(traversal.get("url")) or "/etc/passwd" in str(traversal.get("url"))

    common = parser.parse_line(
        '198.51.100.40 - - [28/Dec/2026:05:01:21 +0000] "GET /favicon.ico HTTP/1.1" 200 543',
        CTX,
        3,
    )
    assert common is not None
    assert common.get("path") == "/favicon.ico"
    assert parser.parse_line("garbage", CTX, 4) is None


def test_sniff_and_detect(samples_dir):
    auth_lines = (samples_dir / "auth.log").read_text(encoding="utf-8").splitlines()[:20]
    web_lines = (samples_dir / "nginx-access.log").read_text(encoding="utf-8").splitlines()[:20]
    assert AuthLogParser().sniff(auth_lines) > 0.5
    assert WebAccessParser().sniff(web_lines) > 0.5
    assert detect_parser(auth_lines, path=samples_dir / "auth.log").name == "auth"
    assert detect_parser(web_lines, path=samples_dir / "nginx-access.log").name == "web"
    names = {parser.name for parser in list_parsers()}
    assert names >= {"auth", "web"}
    assert get_parser("auth").name == "auth"


def test_register_parser_duplicate():
    class Dummy(AuthLogParser):
        name = "auth"

    try:
        register_parser(Dummy())
        raised = False
    except ValueError:
        raised = True
    assert raised
