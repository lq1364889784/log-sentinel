from __future__ import annotations

from pathlib import Path

from log_sentinel.follow import LogFollower, follow_loop
from log_sentinel.rules.loader import load_rules


def test_follower_reads_appended_lines(tmp_path: Path):
    path = tmp_path / "auth.log"
    path.write_text(
        "Dec 28 03:10:17 web01 sshd[2201]: Accepted publickey for alice from 198.51.100.10 port 51000 ssh2\n",
        encoding="utf-8",
    )
    follower = LogFollower([path], year=2026, from_start=True)
    first = follower.poll()
    assert len(first) == 1
    assert follower.poll() == []
    with path.open("a", encoding="utf-8") as handle:
        handle.write(
            "Dec 28 03:18:08 web01 sshd[2202]: Failed password for root from 203.0.113.50 port 53000 ssh2\n"
        )
    second = follower.poll()
    assert len(second) == 1
    assert second[0].event_type == "ssh_failed"


def test_follow_loop_emits_alerts(tmp_path: Path):
    path = tmp_path / "auth.log"
    lines = []
    for i in range(8):
        lines.append(
            f"Dec 28 03:18:{i:02d} web01 sshd[22{i:02d}]: Failed password for root from 203.0.113.50 port {53000+i} ssh2"
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    seen = []

    def on_alerts(alerts, _events):
        seen.extend(alerts)

    follow_loop(
        [path],
        load_rules(),
        on_alerts,
        year=2026,
        from_start=True,
        interval=0.0,
        max_cycles=1,
    )
    assert any(alert.rule_id == "ssh-bruteforce" for alert in seen)
