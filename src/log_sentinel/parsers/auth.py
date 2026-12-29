"""Parser for Linux authentication logs (``auth.log`` and ``secure``)."""

from __future__ import annotations

import re
from collections.abc import Sequence

from log_sentinel.models import LogEvent
from log_sentinel.parsers.base import ParseContext, Parser
from log_sentinel.timeutil import parse_iso_timestamp, parse_syslog_timestamp

_SYSLOG_PREFIX = re.compile(
    r"^(?P<ts>"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r")\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<proc>[^\[:\s]+)"
    r"(?:\[(?P<pid>\d+)\])?"
    r":\s+"
    r"(?P<msg>.*)$"
)

_SSHD_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "ssh_failed",
        re.compile(
            r"Failed password for invalid user (?P<user>\S+) from (?P<src_ip>\S+) "
            r"port (?P<src_port>\d+)"
        ),
    ),
    (
        "ssh_failed",
        re.compile(
            r"Failed password for (?P<user>\S+) from (?P<src_ip>\S+) port (?P<src_port>\d+)"
        ),
    ),
    (
        "ssh_failed",
        re.compile(
            r"Failed publickey for invalid user (?P<user>\S+) from (?P<src_ip>\S+) "
            r"port (?P<src_port>\d+)"
        ),
    ),
    (
        "ssh_failed",
        re.compile(
            r"Failed publickey for (?P<user>\S+) from (?P<src_ip>\S+) port (?P<src_port>\d+)"
        ),
    ),
    (
        "ssh_accepted",
        re.compile(
            r"Accepted (?P<auth_method>\S+) for (?P<user>\S+) from (?P<src_ip>\S+) "
            r"port (?P<src_port>\d+)"
        ),
    ),
    (
        "ssh_invalid_user",
        re.compile(
            r"Invalid user (?P<user>\S+) from (?P<src_ip>\S+)(?: port (?P<src_port>\d+))?"
        ),
    ),
    (
        "ssh_invalid_user",
        re.compile(
            r"input_userauth_request: invalid user (?P<user>\S+)(?: \[preauth\])?"
        ),
    ),
    (
        "ssh_disconnect",
        re.compile(
            r"Disconnected from (?:invalid user |authenticating user )?(?P<user>\S+) "
            r"(?P<src_ip>\S+) port (?P<src_port>\d+)"
        ),
    ),
    (
        "ssh_preauth",
        re.compile(
            r"Connection closed by (?:invalid user |authenticating user )?(?P<user>\S+) "
            r"(?P<src_ip>\S+) port (?P<src_port>\d+)"
        ),
    ),
    (
        "ssh_failed",
        re.compile(
            r"authentication failure;.*rhost=(?P<src_ip>\S+)(?:\s+user=(?P<user>\S+))?"
        ),
    ),
]

_SUDO_COMMAND = re.compile(
    r"(?P<user>\S+)\s+:\s+"
    r"(?:(?P<failures>\d+) incorrect password attempts\s+;\s+)?"
    r"TTY=(?P<tty>\S+)\s+;\s+"
    r"PWD=(?P<pwd>\S+)\s+;\s+"
    r"USER=(?P<target_user>\S+)\s+;\s+"
    r"COMMAND=(?P<command>.*)$"
)
_SUDO_AUTH_FAIL = re.compile(
    r"(?P<user>\S+)\s+:\s+(?P<failures>\d+) incorrect password attempts"
)
_SUDO_PAM_FAIL = re.compile(
    r"authentication failure;.*(?:ruser=(?P<ruser>\S+))?.*\suser=(?P<user>\S+)"
)


class AuthLogParser(Parser):
    """Parse sshd and sudo records from Debian/Ubuntu and RHEL-style auth logs."""

    name = "auth"
    description = "Linux auth.log / secure (sshd, sudo, PAM)"
    categories = ("auth", "linux")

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
            if (_SYSLOG_PREFIX.match(text) and (
                "sshd" in text or "sudo" in text or "sshd[" in text or "sudo:" in text
            )) or "Failed password" in text or "Accepted password" in text or "Invalid user" in text:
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
        match = _SYSLOG_PREFIX.match(text)
        if not match:
            return None
        timestamp = _parse_prefix_timestamp(match.group("ts"), ctx)
        if timestamp is None:
            return None
        process = match.group("proc")
        message = match.group("msg")
        fields = {
            "hostname": match.group("host"),
            "process": process,
            "pid": match.group("pid"),
            "message": message,
        }
        event_type = "auth_other"
        if process.startswith("sshd") or process == "sshd":
            event_type, extracted = _parse_sshd(message)
            fields.update(extracted)
        elif process == "sudo" or process.startswith("sudo"):
            event_type, extracted = _parse_sudo(message)
            fields.update(extracted)
        else:
            return None
        return LogEvent(
            timestamp=timestamp,
            source="auth",
            event_type=event_type,
            raw=text,
            fields=fields,
            log_file=ctx.source_path,
            line_number=line_number,
        )


def _parse_prefix_timestamp(value: str, ctx: ParseContext):
    iso = parse_iso_timestamp(value)
    if iso is not None:
        return iso
    return parse_syslog_timestamp(value, ctx.year, now=ctx.now)


def _parse_sshd(message: str) -> tuple[str, dict]:
    for event_type, pattern in _SSHD_PATTERNS:
        match = pattern.search(message)
        if not match:
            continue
        data = {key: value for key, value in match.groupdict().items() if value}
        if event_type == "ssh_invalid_user" or (
            event_type == "ssh_failed" and "invalid user" in message.lower()
        ):
            data["invalid_user"] = True
        if "src_port" in data:
            data["src_port"] = int(data["src_port"])
        return event_type, data
    return "ssh_other", {}


def _parse_sudo(message: str) -> tuple[str, dict]:
    match = _SUDO_COMMAND.search(message)
    if match:
        data = {key: value for key, value in match.groupdict().items() if value}
        if data.get("failures"):
            data["failures"] = int(data["failures"])
            return "sudo_auth_failure", data
        return "sudo_command", data
    fail = _SUDO_AUTH_FAIL.search(message)
    if fail:
        return "sudo_auth_failure", {
            "user": fail.group("user"),
            "failures": int(fail.group("failures")),
        }
    pam = _SUDO_PAM_FAIL.search(message)
    if pam and "authentication failure" in message:
        user = pam.group("user") or pam.group("ruser")
        data = {}
        if user:
            data["user"] = user
        return "sudo_auth_failure", data
    return "sudo_other", {}
