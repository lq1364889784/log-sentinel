"""Self-contained HTML report."""

from __future__ import annotations

import html
from pathlib import Path

from log_sentinel import __version__
from log_sentinel.engine import ScanResult
from log_sentinel.models import Alert, Severity

_SEVERITY_CLASS = {
    Severity.CRITICAL: "sev-critical",
    Severity.HIGH: "sev-high",
    Severity.MEDIUM: "sev-medium",
    Severity.LOW: "sev-low",
    Severity.INFORMATIONAL: "sev-info",
}


def write_html(result: ScanResult, destination: str | Path) -> None:
    Path(destination).write_text(render_html(result), encoding="utf-8")


def render_html(result: ScanResult) -> str:
    stats = result.stats
    severity_cards = "".join(
        _severity_card(severity, stats.by_severity.get(severity.value, 0))
        for severity in (
            Severity.CRITICAL,
            Severity.HIGH,
            Severity.MEDIUM,
            Severity.LOW,
            Severity.INFORMATIONAL,
        )
    )
    source_rows = "".join(
        f"<tr><td>{html.escape(ip)}</td><td>{events}</td><td>{alerts}</td></tr>"
        for ip, events, alerts in stats.top_sources
    ) or "<tr><td colspan='3'>No source IPs observed</td></tr>"
    alert_blocks = "".join(_alert_html(alert) for alert in result.alerts) or (
        "<p class='empty'>No detections matched the loaded rules.</p>"
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>log-sentinel report</title>
  <style>
    :root {{
      --bg: #0f1419;
      --panel: #1a2332;
      --text: #e7ecf3;
      --muted: #93a0b5;
      --line: #2b3a4f;
      --critical: #ff5d6c;
      --high: #ff8a4c;
      --medium: #f0c14b;
      --low: #4cc9f0;
      --info: #8aa0c2;
      --ok: #3dd68c;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; font-family: "Segoe UI", system-ui, sans-serif;
      background: var(--bg); color: var(--text);
    }}
    header {{
      padding: 28px 32px 16px; border-bottom: 1px solid var(--line);
    }}
    h1 {{ margin: 0 0 8px; font-size: 1.6rem; }}
    .muted {{ color: var(--muted); }}
    main {{ padding: 24px 32px 48px; max-width: 1100px; }}
    .cards {{ display: flex; flex-wrap: wrap; gap: 12px; margin: 16px 0 28px; }}
    .card {{
      background: var(--panel); border: 1px solid var(--line);
      border-radius: 10px; padding: 12px 16px; min-width: 120px;
    }}
    .card .n {{ font-size: 1.4rem; font-weight: 700; }}
    table {{ width: 100%; border-collapse: collapse; background: var(--panel); }}
    th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line); }}
    th {{ color: var(--muted); font-weight: 600; }}
    .alert {{
      background: var(--panel); border: 1px solid var(--line);
      border-left: 4px solid var(--info); border-radius: 8px;
      padding: 14px 16px; margin: 12px 0;
    }}
    .sev-critical {{ border-left-color: var(--critical); }}
    .sev-high {{ border-left-color: var(--high); }}
    .sev-medium {{ border-left-color: var(--medium); }}
    .sev-low {{ border-left-color: var(--low); }}
    .sev-info {{ border-left-color: var(--info); }}
    .badge {{
      display: inline-block; font-size: 0.75rem; letter-spacing: 0.04em;
      padding: 2px 8px; border-radius: 999px; background: #243044; margin-right: 8px;
    }}
    pre {{
      background: #0c1117; padding: 10px; overflow: auto; border-radius: 6px;
      color: #c9d4e5; font-size: 0.82rem;
    }}
    .empty {{ color: var(--ok); }}
  </style>
</head>
<body>
  <header>
    <h1>log-sentinel report</h1>
    <div class="muted">version {html.escape(__version__)} · {stats.files} file(s) ·
      {stats.parsed} events · {stats.alerts} alert(s) · {result.rules_loaded} rule(s)</div>
  </header>
  <main>
    <h2>Severity</h2>
    <div class="cards">{severity_cards}</div>
    <h2>Top sources</h2>
    <table>
      <thead><tr><th>IP</th><th>Events</th><th>Alerts</th></tr></thead>
      <tbody>{source_rows}</tbody>
    </table>
    <h2>Alerts</h2>
    {alert_blocks}
  </main>
</body>
</html>
"""


def _severity_card(severity: Severity, count: int) -> str:
    return (
        f"<div class='card {_SEVERITY_CLASS[severity]}'>"
        f"<div class='muted'>{html.escape(severity.value)}</div>"
        f"<div class='n'>{count}</div></div>"
    )


def _alert_html(alert: Alert) -> str:
    mitre = ", ".join(html.escape(item.label()) for item in alert.mitre) or "—"
    group = ""
    if alert.group_value:
        group = (
            f"<div class='muted'>{html.escape(alert.group_key or '')}="
            f"{html.escape(alert.group_value)}</div>"
        )
    evidence = "\n".join(html.escape(line) for line in alert.evidence)
    klass = _SEVERITY_CLASS[alert.severity]
    return f"""
    <article class="alert {klass}">
      <div><span class="badge">{html.escape(alert.severity.value.upper())}</span>
        <strong>{html.escape(alert.title)}</strong></div>
      <div class="muted">rule {html.escape(alert.rule_id)} · MITRE {mitre} · count {alert.count}</div>
      <div class="muted">{html.escape(alert.first_seen.isoformat())} → {html.escape(alert.last_seen.isoformat())}</div>
      {group}
      <p>{html.escape(alert.description)}</p>
      <pre>{evidence}</pre>
    </article>
    """
