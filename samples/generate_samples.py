#!/usr/bin/env python3
"""Generate the synthetic sample logs shipped with log-sentinel.

Addresses are taken from RFC 5737 TEST-NET ranges. Nothing in these files
comes from a real environment.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parent
START = datetime(2026, 12, 28, 3, 10, 0)


def syslog(ts: datetime, host: str, proc: str, pid: int, msg: str) -> str:
    stamp = ts.strftime("%b %d %H:%M:%S").replace(" 0", "  ")
    # Keep a single space before a single-digit day, matching sshd.
    day = str(ts.day)
    stamp = f"{ts.strftime('%b')} {day:>2} {ts.strftime('%H:%M:%S')}"
    return f"{stamp} {host} {proc}[{pid}]: {msg}"


def web_line(
    ts: datetime,
    ip: str,
    method: str,
    url: str,
    status: int,
    size: int,
    ua: str,
    referer: str = "-",
) -> str:
    stamp = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "{method} {url} HTTP/1.1" {status} {size} "{referer}" "{ua}"'


def write_auth() -> None:
    lines = []
    t = START
    host = "web01"
    pid = 2200

    # Benign operator activity
    for i, user in enumerate(["alice", "bob", "alice"]):
        t += timedelta(seconds=17)
        pid += 1
        lines.append(
            syslog(
                t,
                host,
                "sshd",
                pid,
                f"Accepted publickey for {user} from 198.51.100.10 port {51000 + i} ssh2",
            )
        )

    # Invalid-user enumeration from 198.51.100.23
    users = [
        "oracle",
        "postgres",
        "mysql",
        "ftpuser",
        "test",
        "guest",
        "ubuntu",
        "admin",
        "git",
        "nagios",
    ]
    t = START + timedelta(minutes=4)
    for i, user in enumerate(users):
        t += timedelta(seconds=3)
        pid += 1
        lines.append(syslog(t, host, "sshd", pid, f"Invalid user {user} from 198.51.100.23"))
        t += timedelta(seconds=1)
        pid += 1
        lines.append(
            syslog(
                t,
                host,
                "sshd",
                pid,
                f"Failed password for invalid user {user} from 198.51.100.23 port {52000 + i} ssh2",
            )
        )

    # SSH brute force from 203.0.113.50 against root
    t = START + timedelta(minutes=8)
    for i in range(12):
        t += timedelta(seconds=8)
        pid += 1
        lines.append(
            syslog(
                t,
                host,
                "sshd",
                pid,
                f"Failed password for root from 203.0.113.50 port {53000 + i} ssh2",
            )
        )

    # Brute force then success from 203.0.113.88 as deploy
    t = START + timedelta(minutes=12)
    for i in range(7):
        t += timedelta(seconds=6)
        pid += 1
        lines.append(
            syslog(
                t,
                host,
                "sshd",
                pid,
                f"Failed password for deploy from 203.0.113.88 port {54000 + i} ssh2",
            )
        )
    t += timedelta(seconds=5)
    pid += 1
    lines.append(
        syslog(
            t,
            host,
            "sshd",
            pid,
            "Accepted password for deploy from 203.0.113.88 port 54020 ssh2",
        )
    )

    # Root login from a jump host (policy review)
    t += timedelta(minutes=2)
    pid += 1
    lines.append(
        syslog(
            t,
            host,
            "sshd",
            pid,
            "Accepted publickey for root from 198.51.100.2 port 40022 ssh2",
        )
    )

    # Suspicious sudo
    t += timedelta(minutes=3)
    lines.append(
        syslog(
            t,
            host,
            "sudo",
            3101,
            "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id",
        )
    )
    t += timedelta(seconds=20)
    lines.append(
        syslog(
            t,
            host,
            "sudo",
            3102,
            "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/cat /etc/shadow",
        )
    )
    t += timedelta(seconds=15)
    lines.append(
        syslog(
            t,
            host,
            "sudo",
            3103,
            "deploy : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash",
        )
    )

    # Repeated sudo failures
    t += timedelta(minutes=1)
    lines.append(
        syslog(
            t,
            host,
            "sudo",
            3104,
            "bob : 3 incorrect password attempts ; TTY=pts/2 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/bash",
        )
    )
    t += timedelta(seconds=25)
    lines.append(
        syslog(
            t,
            host,
            "sudo",
            3105,
            "bob : 3 incorrect password attempts ; TTY=pts/2 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/id",
        )
    )

    # Noise
    t += timedelta(minutes=2)
    pid += 1
    lines.append(
        syslog(
            t,
            host,
            "sshd",
            pid,
            "Connection closed by authenticating user root 203.0.113.50 port 53111 [preauth]",
        )
    )
    lines.append("this line is intentionally malformed and should be counted as unparsed")

    (OUT / "auth.log").write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_secure() -> None:
    lines = []
    t = datetime(2026, 12, 28, 4, 2, 0)
    host = "db01"
    pid = 1800
    # RHEL-style secure: ISO timestamp plus classic sshd messages
    lines.append(
        "2026-12-28T04:02:01.123456+00:00 db01 sshd[1801]: Accepted publickey for backup from 198.51.100.10 port 44100 ssh2"
    )
    t = datetime(2026, 12, 28, 4, 5, 0)
    for i in range(9):
        t += timedelta(seconds=7)
        pid += 1
        day = str(t.day)
        stamp = f"{t.strftime('%b')} {day:>2} {t.strftime('%H:%M:%S')}"
        lines.append(
            f"{stamp} {host} sshd[{pid}]: Failed password for root from 203.0.113.77 port {55000 + i} ssh2"
        )
    t += timedelta(seconds=10)
    lines.append(
        f"{t.strftime('%b')} {t.day:>2} {t.strftime('%H:%M:%S')} {host} sshd[1900]: "
        "Invalid user admin from 203.0.113.77 port 55020"
    )
    (OUT / "secure").write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_nginx() -> None:
    lines = []
    t = datetime(2026, 12, 28, 3, 10, 0)
    browser = (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    )
    # Benign traffic
    pages = ["/", "/index.html", "/about", "/static/app.css", "/api/health", "/docs"]
    for i in range(18):
        t += timedelta(seconds=11)
        page = pages[i % len(pages)]
        lines.append(web_line(t, "198.51.100.10", "GET", page, 200, 1200 + i, browser))

    # sqlmap + SQLi
    t = datetime(2026, 12, 28, 3, 20, 0)
    sqlmap = "sqlmap/1.8.2#stable (https://sqlmap.org)"
    sqli_urls = [
        "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users",
        "/products?id=1'%20OR%201=1--",
        "/search?q=1;SELECT%20SLEEP(5)",
        "/login?user=admin'%20OR%20'1'='1",
    ]
    for i, url in enumerate(sqli_urls):
        t += timedelta(seconds=4)
        lines.append(web_line(t, "203.0.113.50", "GET", url, 500 if i == 0 else 200, 512, sqlmap))

    # XSS and command injection
    t = datetime(2026, 12, 28, 3, 24, 0)
    lines.append(
        web_line(
            t,
            "198.51.100.99",
            "GET",
            "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
            200,
            800,
            browser,
        )
    )
    t += timedelta(seconds=3)
    lines.append(
        web_line(
            t,
            "198.51.100.99",
            "GET",
            "/comment?text=%3Cimg%20src=x%20onerror=alert(1)%3E",
            200,
            640,
            browser,
        )
    )
    t += timedelta(seconds=5)
    lines.append(
        web_line(
            t,
            "198.51.100.99",
            "GET",
            "/cgi-bin/status?host=127.0.0.1;cat%20/etc/passwd",
            200,
            900,
            browser,
        )
    )
    t += timedelta(seconds=2)
    lines.append(
        web_line(
            t,
            "198.51.100.99",
            "GET",
            "/cgi-bin/status?host=127.0.0.1|id",
            200,
            120,
            browser,
        )
    )

    # Path traversal
    t += timedelta(seconds=8)
    lines.append(
        web_line(
            t,
            "203.0.113.50",
            "GET",
            "/static/../../../../etc/passwd",
            404,
            162,
            sqlmap,
        )
    )
    t += timedelta(seconds=2)
    lines.append(
        web_line(
            t,
            "203.0.113.50",
            "GET",
            "/download?file=%2e%2e/%2e%2e/etc/passwd",
            403,
            162,
            sqlmap,
        )
    )

    # Directory brute force / 404 storm
    t = datetime(2026, 12, 28, 3, 30, 0)
    nikto = "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)"
    wordlist = [
        "admin",
        "administrator",
        "wp-login.php",
        "phpmyadmin",
        ".env",
        "backup",
        "old",
        "test",
        "manager",
        "console",
        "shell",
        "vendor",
        "actuator",
        "server-status",
        "config",
        "debug",
        "hidden",
        "private",
        "tmp",
        "upload",
        "uploads",
        "db",
        "sql",
        "dump",
        "api/v1/users",
        "owa",
        "remote",
        "vpn",
        "cgi-bin",
        "jenkins",
        "solr",
        "wp-admin",
        "xmlrpc.php",
        "login.bak",
        "passwd",
    ]
    for i, word in enumerate(wordlist):
        t += timedelta(seconds=2)
        status = 404 if i % 7 else 403
        lines.append(web_line(t, "192.0.2.77", "GET", f"/{word}", status, 162, nikto))

    (OUT / "nginx-access.log").write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_apache() -> None:
    lines = []
    t = datetime(2026, 12, 28, 5, 0, 0)
    browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
    for i in range(8):
        t += timedelta(seconds=9)
        lines.append(web_line(t, "198.51.100.40", "GET", "/blog", 200, 2400, browser, "https://example.test/"))
    t += timedelta(seconds=5)
    nmap = "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"
    lines.append(web_line(t, "192.0.2.10", "GET", "/", 200, 2400, nmap))
    t += timedelta(seconds=2)
    lines.append(
        web_line(
            t,
            "192.0.2.10",
            "GET",
            "/index.php?page=../../../../etc/passwd",
            404,
            209,
            nmap,
        )
    )
    # Common log format (no referer / UA) should still parse
    stamp = (t + timedelta(seconds=4)).strftime("%d/%b/%Y:%H:%M:%S +0000")
    lines.append(f'198.51.100.40 - - [{stamp}] "GET /favicon.ico HTTP/1.1" 200 543')
    (OUT / "apache-access.log").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    write_auth()
    write_secure()
    write_nginx()
    write_apache()
    print(f"wrote sample logs in {OUT}")


if __name__ == "__main__":
    main()
