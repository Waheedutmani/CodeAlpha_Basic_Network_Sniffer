"""
html_report.py
Generates a single, self-contained HTML report for a capture session:
summary metrics, a protocol-distribution chart, a security alerts table,
and the full packet log. Charts are hand-built as inline SVG (no
JS/CDN charting library) so the report opens correctly with zero
internet access — important for a security tool that may be used on
air-gapped or restricted networks.
"""

import html
import os
from datetime import datetime

from src.config import EXPORT_DIR, PROTOCOL_COLORS, ALERT_COLORS


def _esc(value):
    """HTML-escape any value that gets interpolated into the report."""
    return html.escape(str(value))


def _protocol_bar_chart_svg(protocol_counts, width=640, bar_height=28, gap=10):
    """Build a horizontal bar chart (as raw SVG) of packet counts per protocol."""
    if not protocol_counts:
        return "<p class='muted'>No packets captured — nothing to chart.</p>"

    max_count = max(protocol_counts.values())
    rows = sorted(protocol_counts.items(), key=lambda kv: kv[1], reverse=True)
    chart_height = len(rows) * (bar_height + gap) + gap
    label_width = 90
    bar_area_width = width - label_width - 60

    bars = []
    y = gap
    for proto, count in rows:
        color = PROTOCOL_COLORS.get(proto, "#94a3b8")
        bar_width = max(4, int((count / max_count) * bar_area_width))
        bars.append(f"""
        <text x="{label_width - 10}" y="{y + bar_height / 2 + 4}" text-anchor="end"
              class="chart-label">{_esc(proto)}</text>
        <rect x="{label_width}" y="{y}" width="{bar_width}" height="{bar_height}"
              rx="4" fill="{color}" opacity="0.9"/>
        <text x="{label_width + bar_width + 8}" y="{y + bar_height / 2 + 4}"
              class="chart-value">{count}</text>
        """)
        y += bar_height + gap

    bars_svg = "".join(bars)
    return f"""
    <svg viewBox="0 0 {width} {chart_height}" width="100%" height="{chart_height}"
         xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Protocol distribution chart">
        {bars_svg}
    </svg>
    """


def _throughput_sparkline_svg(packet_infos, width=640, height=120):
    """Build a simple area sparkline of packets captured per second over the session."""
    if len(packet_infos) < 2:
        return "<p class='muted'>Not enough packets to chart throughput.</p>"

    # Bucket packets by their HH:MM:SS timestamp string
    buckets = {}
    order = []
    for info in packet_infos:
        if info.timestamp not in buckets:
            buckets[info.timestamp] = 0
            order.append(info.timestamp)
        buckets[info.timestamp] += 1

    counts = [buckets[t] for t in order]
    max_count = max(counts) or 1
    n = len(counts)
    step = width / max(n - 1, 1)

    points = []
    for i, c in enumerate(counts):
        x = i * step
        y = height - (c / max_count) * (height - 20) - 10
        points.append(f"{x:.1f},{y:.1f}")

    line_points = " ".join(points)
    area_points = f"0,{height} " + line_points + f" {width},{height}"

    return f"""
    <svg viewBox="0 0 {width} {height}" width="100%" height="{height}"
         xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Packets per second">
        <polygon points="{area_points}" fill="#4fd1e8" opacity="0.15"/>
        <polyline points="{line_points}" fill="none" stroke="#4fd1e8" stroke-width="2"/>
    </svg>
    """


def _alerts_table_html(alerts):
    if not alerts:
        return "<p class='muted'>No security alerts triggered during this capture.</p>"

    rows = []
    for a in alerts:
        color = ALERT_COLORS.get(a.alert_type, "#f87171")
        rows.append(f"""
        <tr>
            <td class="mono">{_esc(a.timestamp)}</td>
            <td><span class="badge" style="background:{color}">{_esc(a.alert_type)}</span></td>
            <td class="mono">{_esc(a.src_ip)}</td>
            <td>{_esc(a.details)}</td>
        </tr>""")
    return f"""
    <table>
        <thead><tr><th>Time</th><th>Type</th><th>Source</th><th>Details</th></tr></thead>
        <tbody>{''.join(rows)}</tbody>
    </table>
    """


def _packet_table_html(packet_infos, max_rows=500):
    if not packet_infos:
        return "<p class='muted'>No packets captured.</p>"

    truncated = len(packet_infos) > max_rows
    rows = []
    for info in packet_infos[:max_rows]:
        color = PROTOCOL_COLORS.get(info.protocol, "#94a3b8")
        rows.append(f"""
        <tr>
            <td class="mono">{_esc(info.timestamp)}</td>
            <td><span class="badge" style="background:{color}">{_esc(info.protocol)}</span></td>
            <td class="mono">{_esc(info.src_ip)}:{_esc(info.src_port)}</td>
            <td class="mono">{_esc(info.dst_ip)}:{_esc(info.dst_port)}</td>
            <td class="mono">{_esc(info.ttl)}</td>
            <td class="mono">{_esc(info.size)}</td>
        </tr>""")

    note = (f"<p class='muted'>Showing first {max_rows} of {len(packet_infos)} packets.</p>"
            if truncated else "")

    return f"""
    {note}
    <table>
        <thead><tr><th>Time</th><th>Protocol</th><th>Source</th><th>Destination</th>
                    <th>TTL</th><th>Size (B)</th></tr></thead>
        <tbody>{''.join(rows)}</tbody>
    </table>
    """


REPORT_CSS = """
:root {
  --bg: #0a0e16; --card: #131a26; --border: #202a3a;
  --text: #e4e9f2; --dim: #8b96a8; --cyan: #4fd1e8;
}
* { box-sizing: border-box; }
body {
  background: var(--bg); color: var(--text);
  font-family: 'Segoe UI', system-ui, sans-serif;
  margin: 0; padding: 40px 24px;
}
.wrap { max-width: 900px; margin: 0 auto; }
h1 { font-size: 26px; margin-bottom: 4px; }
.subtitle { color: var(--dim); font-size: 14px; margin-bottom: 32px; }
.mono { font-family: 'Consolas', 'JetBrains Mono', monospace; font-size: 13px; }
.muted { color: var(--dim); font-size: 14px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
         gap: 14px; margin-bottom: 36px; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 10px;
        padding: 16px 18px; }
.card .label { font-size: 12px; color: var(--dim); text-transform: uppercase;
               letter-spacing: 0.04em; margin-bottom: 6px; }
.card .value { font-size: 22px; font-weight: 700; }
section { margin-bottom: 40px; }
section h2 { font-size: 17px; margin-bottom: 14px; border-bottom: 1px solid var(--border);
             padding-bottom: 10px; }
.chart-box { background: var(--card); border: 1px solid var(--border); border-radius: 10px;
             padding: 20px; }
.chart-label { fill: var(--dim); font-size: 12px; font-family: inherit; }
.chart-value { fill: var(--text); font-size: 12px; font-family: inherit; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th { text-align: left; color: var(--dim); font-weight: 600; padding: 8px 10px;
     border-bottom: 1px solid var(--border); font-size: 12px; text-transform: uppercase; }
td { padding: 7px 10px; border-bottom: 1px solid var(--border); }
tr:hover td { background: rgba(255,255,255,0.02); }
.badge { color: #0a0e16; font-weight: 700; font-size: 11px; padding: 3px 8px;
         border-radius: 5px; display: inline-block; }
footer { color: var(--dim); font-size: 12px; text-align: center; margin-top: 40px; }
"""


def generate_html_report(packet_infos, stats_summary, alerts, filepath=None,
                          protocol_filter=None, host_filter=None, port_filter=None):
    """
    Build a self-contained HTML report for one capture session and write
    it to disk. Returns the path written to.
    """
    os.makedirs(EXPORT_DIR, exist_ok=True)
    if filepath is None:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filepath = os.path.join(EXPORT_DIR, f"report_{stamp}.html")

    filters_applied = []
    if protocol_filter:
        filters_applied.append(f"protocol = {protocol_filter}")
    if host_filter:
        filters_applied.append(f"host = {host_filter}")
    if port_filter:
        filters_applied.append(f"port = {port_filter}")
    filters_text = ", ".join(filters_applied) if filters_applied else "None"

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Network Sniffer — Capture Report</title>
<style>{REPORT_CSS}</style>
</head>
<body>
<div class="wrap">
    <h1>Network Sniffer — Capture Report</h1>
    <p class="subtitle">Generated {_esc(generated_at)} &nbsp;·&nbsp; Filters: {_esc(filters_text)}</p>

    <div class="cards">
        <div class="card"><div class="label">Total Packets</div>
            <div class="value">{stats_summary['total_packets']}</div></div>
        <div class="card"><div class="label">Total Size</div>
            <div class="value">{stats_summary['total_bytes']} B</div></div>
        <div class="card"><div class="label">Duration</div>
            <div class="value">{stats_summary['duration_seconds']}s</div></div>
        <div class="card"><div class="label">Packets / sec</div>
            <div class="value">{stats_summary['packets_per_second']}</div></div>
        <div class="card"><div class="label">Alerts</div>
            <div class="value">{len(alerts)}</div></div>
    </div>

    <section>
        <h2>Protocol Distribution</h2>
        <div class="chart-box">
            {_protocol_bar_chart_svg(stats_summary['protocol_counts'])}
        </div>
    </section>

    <section>
        <h2>Packets Over Time</h2>
        <div class="chart-box">
            {_throughput_sparkline_svg(packet_infos)}
        </div>
    </section>

    <section>
        <h2>Security Alerts</h2>
        {_alerts_table_html(alerts)}
    </section>

    <section>
        <h2>Packet Log</h2>
        {_packet_table_html(packet_infos)}
    </section>

    <footer>CodeAlpha Cyber Security Internship — Task 1: Basic Network Sniffer</footer>
</div>
</body>
</html>"""

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(html_content)

    return filepath
