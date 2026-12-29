# log-sentinel

**English** · [简体中文](README.zh-CN.md)

[![CI](https://github.com/lq1364889784/log-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/lq1364889784/log-sentinel/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Code style: Ruff](https://img.shields.io/badge/lint-ruff-261230.svg)](https://github.com/astral-sh/ruff)

`log-sentinel` is a Python command-line tool for **log-based threat detection**. It parses Linux authentication logs and Nginx/Apache access logs, evaluates Sigma-inspired YAML rules, and emits alerts with severity levels and MITRE ATT&CK technique IDs.

It is built for blue-team workflows: triage a host after a suspected intrusion, hunt for SSH password guessing, review web attack probes, and export findings as JSON, CSV, or a self-contained HTML report.

## Features

- **Auth log parsing** for `/var/log/auth.log` and `/var/log/secure`: failed and accepted SSH logins, invalid users, disconnects, and sudo command / failure records. Classic syslog timestamps and ISO-8601 stamps are both supported.
- **Web access log parsing** for Nginx and Apache combined (and common) formats, including URL decoding so encoded traversal and injection probes still match.
- **Pluggable parsers**: implement `Parser`, register it, and the engine can consume a new log format without changes to detection logic.
- **YAML detection rules**, Sigma-inspired and intentionally small: field modifiers (`contains`, `startswith`, `endswith`, `re`), sliding-window thresholds, distinct counts, and “failures then success” sequences.
- **Bundled rule set** covering SSH brute force, successful login after many failures, invalid-user enumeration, root SSH login, suspicious sudo, sudo password failures, SQL injection, XSS, path traversal, command injection, scanner user-agents, directory brute forcing, and high 4xx rates.
- **Alert metadata**: severity (`informational` … `critical`) and MITRE ATT&CK IDs on every rule and alert.
- **Operator output**: colored terminal summary, top attacking IPs, JSON export, CSV export, and an offline HTML report.
- **Follow mode** to tail live files and alert as new lines arrive.
- **Sample logs** under [`samples/`](samples/) so the demo runs offline with no production data.

## Install

Python 3.9 or newer is required.

```bash
git clone https://github.com/lq1364889784/log-sentinel.git
cd log-sentinel
python3 -m pip install -e .
```

For development (tests and lint):

```bash
python3 -m pip install -e ".[dev]"
```

The install provides the `log-sentinel` console script. You can also run `python -m log_sentinel`.

## Quick start

From the repository root:

```bash
log-sentinel demo --no-color
```

Or scan the sample files explicitly and write every export format:

```bash
log-sentinel scan samples/ --year 2026 --no-color \
  --json alerts.json \
  --csv alerts.csv \
  --html report.html
```

`scan` exits `0` when no alerts fire and `1` when at least one alert is produced, so it can sit in a cron job or CI check. Usage errors exit `2`.

### Example output

The sample logs contain RFC 5737 documentation addresses and synthetic attack traffic. A demo run currently produces:

```text
log-sentinel 0.1.0  ·  4 file(s)  ·  135 events  ·  19 alert(s)
unparsed lines: 1

SEVERITY
  critical       2
  high           10
  medium         6
  low            1
  informational  0

TOP SOURCES
  IP                   events   alerts
  203.0.113.50             19        4
  192.0.2.77               35        3
  198.51.100.99             4        3
  198.51.100.23            20        2
  192.0.2.10                2        2
  203.0.113.77             10        1
  203.0.113.88              8        1
  198.51.100.2              1        1

ALERTS
[CRITICAL] Successful SSH login after repeated failures
  rule=ssh-success-after-failures  mitre=T1110.001, T1078  count=8  src_ip=203.0.113.88
  2026-12-28 03:22:06 → 2026-12-28 03:22:47  (41s)
  A source address accumulated several failed SSH logins and then authenticated successfully. This pattern is consistent with a guessed or stuffed password.

    | Dec 28 03:22:06 web01 sshd[2236]: Failed password for deploy from 203.0.113.88 port 54000 ssh2
    | Dec 28 03:22:12 web01 sshd[2237]: Failed password for deploy from 203.0.113.88 port 54001 ssh2
    | Dec 28 03:22:18 web01 sshd[2238]: Failed password for deploy from 203.0.113.88 port 54002 ssh2

[CRITICAL] Command injection pattern in HTTP request
  rule=web-command-injection  mitre=T1059.004, T1190  count=2  src_ip=198.51.100.99
  ...
```

Inspect the bundled rules or parsers:

```bash
log-sentinel rules list
log-sentinel rules show ssh-bruteforce
log-sentinel parsers
```

Tail a live auth log (use `--from-start` to score existing lines first):

```bash
sudo log-sentinel follow /var/log/auth.log --from-start
```

## CLI overview

| Command | Purpose |
| --- | --- |
| `log-sentinel scan PATH...` | Parse files or directories and print a summary |
| `log-sentinel demo` | Scan `samples/` with year 2026 |
| `log-sentinel follow PATH...` | Poll files and alert on new events |
| `log-sentinel rules list` | List loaded rules |
| `log-sentinel rules show ID` | Show one rule |
| `log-sentinel parsers` | List registered parsers |

Useful `scan` flags: `--json`, `--csv`, `--html`, `--format {terminal,json,csv}`, `--rules PATH`, `--no-builtin`, `--parser {auth,web}`, `--year`, `--min-severity`, `--no-color`, `-v`.

Syslog lines such as `Dec 28 03:18:08` have no year. Pass `--year` when scanning historical files; otherwise the current year is assumed, with a December-to-January rollover heuristic.

## Rule format

Rules are YAML documents. The schema is inspired by Sigma and kept small enough to evaluate without a full Sigma backend.

```yaml
id: ssh-bruteforce
title: SSH brute force
description: Multiple failed SSH authentications from one source address.
severity: high
status: stable
mitre_attack:
  - id: T1110.001
    name: Password Guessing
logsource:
  category: auth
  product: linux
  service: sshd
detection:
  selection:
    event_type: ssh_failed
  timeframe: 5m
  condition: selection | count() by src_ip >= 8
falsepositives:
  - Users mistyping a password
tags:
  - attack.credential_access
  - attack.t1110.001
```

### Selections

Each selection is a mapping of field names to values. All fields must match (AND). A list of values is OR. Supported modifiers:

| Modifier | Meaning |
| --- | --- |
| *(none)* | Equality; strings are compared case-insensitively |
| `contains` | Substring match |
| `startswith` / `endswith` | Prefix / suffix match |
| `re` | Regular expression search |
| `cased` | Case-sensitive string compare |
| `all` | Every listed value must match (instead of any) |

Parsed event fields include `event_type`, `src_ip`, `user`, `process`, `command`, `path`, `url`, `status`, `user_agent`, and `invalid_user`.

### Conditions

| Condition | Kind |
| --- | --- |
| `selection` | Match; alerts are grouped by `src_ip` |
| `selection and not filter` | Match with a negative selection |
| `selection \| count() by src_ip >= 8` | Sliding-window threshold (`timeframe` required) |
| `selection \| count_distinct(user) by src_ip >= 5` | Distinct-count threshold |
| `failures \| count() by src_ip >= 5 then success` | Sequence: threshold, then a later selection on the same group key |

Load extra rules from a file or directory:

```bash
log-sentinel scan /var/log/auth.log --rules ./my-rules --rules ./local.yml
```

## Architecture

```text
 log files ──► ingest (detect parser, read .gz)
                  │
                  ▼
              parsers  ── auth (sshd/sudo) · web (combined/common)
                  │         registry: add a Parser without touching the engine
                  ▼
              LogEvent stream
                  │
                  ▼
         YAML rules ──► matching (selections) ──► engine
                  │         match · threshold · sequence
                  ▼
                Alert[]  ──► terminal · JSON · CSV · HTML
```

1. **Ingest** walks files or directories, sniffs the format (filename hint, then parser confidence), and skips blank lines.
2. **Parsers** turn each line into a `LogEvent` with a timestamp, `event_type`, and normalized fields. Malformed lines are counted, not fatal.
3. **Rule loader** validates YAML, compiles regular expressions, and rejects unknown modifiers or dangling condition names.
4. **Engine** sorts events, applies each rule, and collapses bursts so one brute-force campaign becomes one alert with evidence lines.
5. **Reporters** render the same `ScanResult` for a terminal, a ticket (JSON/CSV), or an HTML hand-off.

Follow mode keeps a bounded in-memory window of recent events and re-evaluates rules after each poll, which is enough for host-level watching without a database.

## Sample data

[`samples/`](samples/) contains:

| File | Contents |
| --- | --- |
| `auth.log` | Debian/Ubuntu style sshd and sudo records, including brute force, enumeration, and a login after failures |
| `secure` | RHEL-style file with an ISO-8601 line and a second SSH brute-force source |
| `nginx-access.log` | Combined log with sqlmap/Nikto traffic, injection, XSS, traversal, and a 404 storm |
| `apache-access.log` | Combined log plus one common-format line and an Nmap NSE user-agent |

Regenerate the fixtures with `python samples/generate_samples.py`. Addresses are from TEST-NET-1/2/3.

## Development

```bash
python3 -m pip install -e ".[dev]"
ruff check src tests
pytest
```

CI runs the same lint and test commands on Python 3.9 through 3.13. See [CONTRIBUTING.md](CONTRIBUTING.md) for parser and rule contribution notes.

## Roadmap

- Journald (`journalctl -o short-iso`) and Windows Event Log XML parsers
- Allow-lists for known scanner IPs and break-glass accounts
- Sigma rule import for a documented subset of modifiers
- Optional GeoIP / ASN enrichment for source addresses
- SARIF or ECS JSON output for SIEM ingest
- Packaging on PyPI

## License

MIT. See [LICENSE](LICENSE).
