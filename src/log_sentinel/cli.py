"""Command-line interface for log-sentinel."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from log_sentinel import __version__
from log_sentinel.engine import scan_events
from log_sentinel.follow import follow_loop
from log_sentinel.ingest import flatten_events, iter_log_paths, parse_paths
from log_sentinel.models import Severity
from log_sentinel.parsers.registry import list_parsers
from log_sentinel.report.csv_out import write_csv
from log_sentinel.report.html import write_html
from log_sentinel.report.json_out import dumps_json, write_json
from log_sentinel.report.terminal import render_terminal
from log_sentinel.rules.loader import RuleLoadError, load_rules


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not getattr(args, "command", None):
        parser.print_help()
        return 2
    try:
        return args.func(args)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except RuleLoadError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-sentinel",
        description="Detect suspicious activity in Linux auth logs and web access logs.",
    )
    parser.add_argument("--version", action="version", version=f"log-sentinel {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Scan log files and print a detection summary")
    _add_scan_flags(scan)
    scan.add_argument("paths", nargs="+", help="Log files or directories")
    scan.set_defaults(func=cmd_scan)

    demo = sub.add_parser("demo", help="Scan the bundled sample logs")
    _add_output_flags(demo)
    demo.set_defaults(func=cmd_demo)

    follow = sub.add_parser("follow", help="Tail log files and alert on new events")
    follow.add_argument("paths", nargs="+", help="Log files to follow")
    follow.add_argument("--rules", action="append", default=[], help="Extra rule file or directory")
    follow.add_argument("--no-builtin", action="store_true", help="Do not load bundled rules")
    follow.add_argument("--parser", choices=["auth", "web"], help="Force a parser")
    follow.add_argument("--year", type=int, help="Year for syslog timestamps without a year")
    follow.add_argument("--from-start", action="store_true", help="Process existing content first")
    follow.add_argument("--interval", type=float, default=1.0, help="Poll interval in seconds")
    follow.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    follow.set_defaults(func=cmd_follow)

    rules = sub.add_parser("rules", help="List or inspect detection rules")
    rules_sub = rules.add_subparsers(dest="rules_command")
    rules_list = rules_sub.add_parser("list", help="List loaded rules")
    rules_list.add_argument("--rules", action="append", default=[])
    rules_list.add_argument("--no-builtin", action="store_true")
    rules_list.set_defaults(func=cmd_rules_list)
    rules_show = rules_sub.add_parser("show", help="Show one rule")
    rules_show.add_argument("rule_id")
    rules_show.add_argument("--rules", action="append", default=[])
    rules_show.add_argument("--no-builtin", action="store_true")
    rules_show.set_defaults(func=cmd_rules_show)
    rules.set_defaults(func=cmd_rules_list, rules_command="list", rules=[], no_builtin=False)

    parsers = sub.add_parser("parsers", help="List registered log parsers")
    parsers.set_defaults(func=cmd_parsers)
    return parser


def _add_output_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", dest="json_path", help="Write JSON report to this path")
    parser.add_argument("--csv", dest="csv_path", help="Write CSV report to this path")
    parser.add_argument("--html", dest="html_path", help="Write HTML report to this path")
    parser.add_argument(
        "--format",
        choices=["terminal", "json", "csv"],
        default="terminal",
        help="Stdout format (default: terminal)",
    )
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show more evidence lines")
    parser.add_argument(
        "--min-severity",
        choices=[item.value for item in Severity],
        help="Only report alerts at this severity or higher",
    )


def _add_scan_flags(parser: argparse.ArgumentParser) -> None:
    _add_output_flags(parser)
    parser.add_argument("--rules", action="append", default=[], help="Extra rule file or directory")
    parser.add_argument("--no-builtin", action="store_true", help="Do not load bundled rules")
    parser.add_argument("--parser", choices=["auth", "web"], help="Force a parser for all files")
    parser.add_argument("--year", type=int, help="Year for syslog timestamps without a year")


def cmd_scan(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules, include_builtin=not args.no_builtin)
    results = parse_paths(args.paths, year=args.year, parser_name=args.parser)
    events = flatten_events(results)
    min_sev = Severity.parse(args.min_severity) if args.min_severity else None
    scan = scan_events(
        events,
        rules,
        files=len(results),
        lines=sum(item.lines for item in results),
        unparsed=sum(item.unparsed for item in results),
        min_severity=min_sev,
    )
    _emit(scan, args)
    return 1 if scan.alerts else 0


def cmd_demo(args: argparse.Namespace) -> int:
    samples = find_samples_dir()
    if samples is None:
        print("error: could not find the samples/ directory; run from the repository root", file=sys.stderr)
        return 2
    args.paths = [str(samples)]
    args.rules = []
    args.no_builtin = False
    args.parser = None
    args.year = 2026
    return cmd_scan(args)


def cmd_follow(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules, include_builtin=not args.no_builtin)
    paths = iter_log_paths(args.paths)
    use_color = False if args.no_color else None

    def on_alerts(alerts, _new_events) -> None:
        from log_sentinel.engine import ScanResult, build_stats

        stats = build_stats([], alerts)
        result = ScanResult(alerts=alerts, events=[], stats=stats, rules_loaded=len(rules))
        render_terminal(result, stream=sys.stdout, use_color=use_color, verbose=True)

    print(
        f"following {len(paths)} file(s); press Ctrl+C to stop",
        file=sys.stderr,
    )
    try:
        follow_loop(
            paths,
            rules,
            on_alerts,
            year=args.year,
            parser_name=args.parser,
            from_start=args.from_start,
            interval=args.interval,
        )
    except KeyboardInterrupt:
        print("\nstopped", file=sys.stderr)
        return 0
    return 0


def cmd_rules_list(args: argparse.Namespace) -> int:
    extra = getattr(args, "rules", []) or []
    include = not getattr(args, "no_builtin", False)
    rules = load_rules(extra, include_builtin=include)
    print(f"{'ID':<32} {'SEVERITY':<14} {'MITRE':<22} TITLE")
    for rule in rules:
        mitre = ",".join(item.id for item in rule.mitre) or "-"
        print(f"{rule.id:<32} {rule.severity.value:<14} {mitre:<22} {rule.title}")
    return 0


def cmd_rules_show(args: argparse.Namespace) -> int:
    extra = getattr(args, "rules", []) or []
    include = not getattr(args, "no_builtin", False)
    rules = load_rules(extra, include_builtin=include)
    for rule in rules:
        if rule.id == args.rule_id:
            print(f"id:          {rule.id}")
            print(f"title:       {rule.title}")
            print(f"severity:    {rule.severity.value}")
            print(f"status:      {rule.status}")
            print(f"logsource:   {rule.logsource_label() or '-'}")
            print(f"mitre:       {', '.join(item.label() for item in rule.mitre) or '-'}")
            print(f"condition:   {rule.condition.kind} / {rule.condition.selection}")
            if rule.timeframe:
                print(f"timeframe:   {rule.timeframe}")
            print(f"description: {rule.description}")
            if rule.falsepositives:
                print("falsepositives:")
                for item in rule.falsepositives:
                    print(f"  - {item}")
            return 0
    print(f"error: unknown rule {args.rule_id!r}", file=sys.stderr)
    return 2


def cmd_parsers(_args: argparse.Namespace) -> int:
    for parser in list_parsers():
        cats = ",".join(parser.categories)
        print(f"{parser.name:<8} {cats:<16} {parser.description}")
    return 0


def _emit(scan, args: argparse.Namespace) -> None:
    if args.json_path:
        write_json(scan, args.json_path)
    if args.csv_path:
        write_csv(scan, args.csv_path)
    if args.html_path:
        write_html(scan, args.html_path)
    if args.format == "json":
        sys.stdout.write(dumps_json(scan))
        return
    if args.format == "csv":
        _write_csv_stdout(scan)
        return
    use_color = False if args.no_color else None
    render_terminal(scan, stream=sys.stdout, use_color=use_color, verbose=args.verbose)


def _write_csv_stdout(scan) -> None:
    import csv

    writer = csv.writer(sys.stdout)
    writer.writerow(
        ["rule_id", "title", "severity", "mitre_attack", "first_seen", "last_seen", "count", "group_value"]
    )
    for alert in scan.alerts:
        writer.writerow(
            [
                alert.rule_id,
                alert.title,
                alert.severity.value,
                " ".join(item.id for item in alert.mitre),
                alert.first_seen.isoformat(),
                alert.last_seen.isoformat(),
                alert.count,
                alert.group_value or "",
            ]
        )


def find_samples_dir() -> Path | None:
    candidates: list[Path] = [
        Path.cwd() / "samples",
        Path(__file__).resolve().parents[2] / "samples",
        Path(__file__).resolve().parents[3] / "samples",
    ]
    for path in candidates:
        if path.is_dir() and any(path.iterdir()):
            return path
    return None
