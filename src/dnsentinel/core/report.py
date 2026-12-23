"""Session reporting: every attack/defend run collects timestamped events
into a SessionReport and can dump it to JSON for `dnsentinel report`.

This is what turns "I ran a tool" into "here's the evidence" - the thing
an interviewer actually wants to see.
"""
from __future__ import annotations

import html
import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Event kinds that represent a confirmed detection vs. a softer warning,
# used to colour-code both the terminal and the HTML report consistently.
_ALERT_KINDS = {"arp_anomaly", "dns_mismatch", "arp_spoof_failed", "arp_pin_failed"}
_WARN_KINDS = {"dns_short_ttl"}


@dataclass
class SessionReport:
    mode: str  # e.g. "attack.dns-spoof", "defend.arp-monitor"
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    events: list[dict[str, Any]] = field(default_factory=list)
    params: dict[str, Any] = field(default_factory=dict)

    def add_event(self, kind: str, detail: str, **extra: Any) -> None:
        self.events.append(
            {
                "ts": datetime.now(timezone.utc).isoformat(),
                "kind": kind,
                "detail": detail,
                **extra,
            }
        )

    def summary(self) -> str:
        counts = Counter(e["kind"] for e in self.events)
        if not counts:
            return f"{self.mode}: no events recorded"
        parts = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
        return f"{self.mode}: {len(self.events)} events ({parts})"

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "started_at": self.started_at,
            "ended_at": datetime.now(timezone.utc).isoformat(),
            "params": self.params,
            "event_count": len(self.events),
            "events": self.events,
        }

    def save(self, path: str | Path) -> Path:
        path = Path(path)
        path.write_text(json.dumps(self.to_dict(), indent=2))
        return path


def load_report(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text())


def render_report(data: dict[str, Any]) -> str:
    """Human-readable rendering of a saved report, used by `dnsentinel report`."""
    lines = [
        f"Mode:       {data.get('mode')}",
        f"Started:    {data.get('started_at')}",
        f"Ended:      {data.get('ended_at')}",
        f"Events:     {data.get('event_count')}",
    ]
    params = data.get("params") or {}
    if params:
        lines.append("Params:")
        for k, v in params.items():
            lines.append(f"  {k}: {v}")
    counts = Counter(e["kind"] for e in data.get("events", []))
    if counts:
        lines.append("By kind:")
        for k, v in sorted(counts.items()):
            lines.append(f"  {k}: {v}")
    lines.append("Timeline:")
    for e in data.get("events", []):
        lines.append(f"  [{e['ts']}] {e['kind']}: {e['detail']}")
    return "\n".join(lines)


def _severity(kind: str) -> str:
    if kind in _ALERT_KINDS:
        return "alert"
    if kind in _WARN_KINDS:
        return "warn"
    return "ok"


def render_report_html(data: dict[str, Any]) -> str:
    """Render a saved report as a standalone, self-contained HTML page -
    a shareable evidence artifact for an engagement write-up. Alert rows are
    red, warnings amber, everything else neutral. No external assets, so it
    opens anywhere and survives being emailed as a single file."""
    esc = html.escape
    counts = Counter(e["kind"] for e in data.get("events", []))
    alert_total = sum(v for k, v in counts.items() if _severity(k) == "alert")

    rows = []
    for e in data.get("events", []):
        sev = _severity(e["kind"])
        extras = {k: v for k, v in e.items() if k not in ("ts", "kind", "detail")}
        extra_str = " ".join(f"{k}={v}" for k, v in extras.items())
        rows.append(
            f'<tr class="{sev}"><td class="ts">{esc(str(e.get("ts", "")))}</td>'
            f'<td><span class="tag {sev}">{esc(e["kind"])}</span></td>'
            f'<td>{esc(e["detail"])}</td>'
            f'<td class="extra">{esc(extra_str)}</td></tr>'
        )

    count_rows = "".join(
        f'<tr class="{_severity(k)}"><td><span class="tag {_severity(k)}">{esc(k)}</span></td>'
        f"<td>{v}</td></tr>"
        for k, v in sorted(counts.items())
    )

    params = data.get("params") or {}
    param_rows = "".join(
        f"<tr><td>{esc(str(k))}</td><td>{esc(str(v))}</td></tr>" for k, v in params.items()
    )

    verdict = (
        f'<p class="verdict alert">\u26a0 {alert_total} detection'
        f'{"s" if alert_total != 1 else ""} fired during this session.</p>'
        if alert_total
        else '<p class="verdict ok">\u2713 No detections fired during this session.</p>'
    )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DNSentinel report - {esc(str(data.get("mode", "")))}</title>
<style>
  :root {{
    --bg:#0f172a; --card:#1e293b; --ink:#e2e8f0; --muted:#94a3b8;
    --line:#334155; --ok:#16a34a; --warn:#d97706; --alert:#dc2626;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:24px; background:var(--bg); color:var(--ink);
    font:14px/1.5 ui-monospace,"SF Mono",Menlo,Consolas,monospace; }}
  .wrap {{ max-width:960px; margin:0 auto; }}
  h1 {{ font-size:20px; margin:0 0 4px; }}
  .sub {{ color:var(--muted); margin:0 0 20px; }}
  .grid {{ display:grid; grid-template-columns:1fr 1fr; gap:16px; margin-bottom:20px; }}
  @media (max-width:680px) {{ .grid {{ grid-template-columns:1fr; }} }}
  .panel {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:16px; }}
  .panel h2 {{ font-size:13px; text-transform:uppercase; letter-spacing:.05em;
    color:var(--muted); margin:0 0 10px; }}
  table {{ width:100%; border-collapse:collapse; }}
  td, th {{ text-align:left; padding:6px 8px; border-bottom:1px solid var(--line);
    vertical-align:top; word-break:break-word; }}
  tr:last-child td {{ border-bottom:none; }}
  .ts {{ color:var(--muted); white-space:nowrap; }}
  .extra {{ color:var(--muted); }}
  .tag {{ display:inline-block; padding:1px 8px; border-radius:999px; font-size:12px;
    border:1px solid currentColor; }}
  .ok {{ color:var(--ok); }} .warn {{ color:var(--warn); }} .alert {{ color:var(--alert); }}
  tr.alert td {{ background:rgba(220,38,38,.08); }}
  tr.warn td {{ background:rgba(217,119,6,.08); }}
  .verdict {{ font-size:15px; font-weight:600; margin:0 0 20px; }}
  footer {{ color:var(--muted); margin-top:24px; font-size:12px; }}
</style></head>
<body><div class="wrap">
  <h1>DNSentinel session report</h1>
  <p class="sub">{esc(str(data.get("mode", "")))} &middot; {esc(str(data.get("started_at", "")))}
    &rarr; {esc(str(data.get("ended_at", "")))} &middot; {data.get("event_count", 0)} events</p>
  {verdict}
  <div class="grid">
    <div class="panel"><h2>Parameters</h2><table>{param_rows or '<tr><td>(none)</td></tr>'}</table></div>
    <div class="panel"><h2>Events by kind</h2><table>{count_rows or '<tr><td>(none)</td></tr>'}</table></div>
  </div>
  <div class="panel"><h2>Timeline</h2>
    <table><thead><tr><th>Time</th><th>Kind</th><th>Detail</th><th>Fields</th></tr></thead>
    <tbody>{''.join(rows) or '<tr><td colspan=4>(no events)</td></tr>'}</tbody></table>
  </div>
  <footer>Generated by DNSentinel &middot; for authorized testing only.</footer>
</div></body></html>
"""
