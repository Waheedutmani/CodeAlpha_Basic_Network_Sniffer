"""
dashboard.py
Terminal UI built with `rich`: a live-updating packet table, a colored
banner, security alert notices, and an end-of-capture statistics panel.
"""

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich import box

from src.config import PROTOCOL_COLORS, ALERT_COLORS

console = Console()


def show_banner():
    console.print(Panel.fit(
        "[bold cyan]CodeAlpha Cyber Security Internship[/bold cyan]\n"
        "[white]Task 1 — Basic Network Sniffer[/white]",
        border_style="blue",
        box=box.DOUBLE,
    ))


def show_alert(alert):
    """Print a live security alert as soon as it's detected."""
    color = ALERT_COLORS.get(alert.alert_type, "red")
    console.print(
        f"[bold {color}]⚠ ALERT[/bold {color}] "
        f"[{color}]{alert.alert_type}[/{color}] "
        f"from [bold]{alert.src_ip}[/bold] — {alert.details}"
    )


def show_alerts_summary(alerts):
    """Print an end-of-capture panel listing every alert that fired."""
    if not alerts:
        return
    lines = []
    for alert in alerts:
        color = ALERT_COLORS.get(alert.alert_type, "red")
        lines.append(f"[{color}]{alert.alert_type}[/{color}] "
                      f"{alert.timestamp} — {alert.src_ip} — {alert.details}")
    console.print(Panel("\n".join(lines), title=f"⚠ Security Alerts ({len(alerts)})",
                         border_style="red", box=box.ROUNDED))


def build_table(packet_infos, max_rows=15):
    """Build a rich Table showing the most recent captured packets."""
    table = Table(box=box.SIMPLE_HEAVY, expand=True, header_style="bold white on blue")
    table.add_column("Time", style="dim", width=10)
    table.add_column("Proto", width=8)
    table.add_column("Source", overflow="fold")
    table.add_column("Destination", overflow="fold")
    table.add_column("TTL", width=5, justify="right")
    table.add_column("Size", width=8, justify="right")
    table.add_column("Payload Preview", overflow="fold")

    for info in packet_infos[-max_rows:]:
        color = PROTOCOL_COLORS.get(info.protocol, "white")
        src = f"{info.src_ip}:{info.src_port}" if info.src_port else info.src_ip
        dst = f"{info.dst_ip}:{info.dst_port}" if info.dst_port else info.dst_ip
        table.add_row(
            info.timestamp,
            Text(info.protocol, style=color),
            src,
            dst,
            str(info.ttl),
            str(info.size),
            info.payload_preview,
        )
    return table


def show_summary(stats_summary):
    """Print a colored summary panel using a StatsTracker.summary() dict."""
    lines = [f"[bold]Total packets:[/bold] {stats_summary['total_packets']}"]
    lines.append(f"[bold]Total size:[/bold] {stats_summary['total_bytes']} bytes")
    lines.append(f"[bold]Duration:[/bold] {stats_summary['duration_seconds']}s "
                 f"({stats_summary['packets_per_second']} pkt/s)")
    lines.append("")

    for proto, count in stats_summary["protocol_counts"].items():
        color = PROTOCOL_COLORS.get(proto, "white")
        lines.append(f"[{color}]{proto}[/{color}]: {count}")

    console.print(Panel("\n".join(lines), title="Capture Summary",
                         border_style="green", box=box.ROUNDED))


def show_menu():
    console.print("\n[bold]1.[/bold] Live capture (print only)")
    console.print("[bold]2.[/bold] Live capture + export (CSV / JSON / PCAP / HTML)")
    console.print("[bold]3.[/bold] Exit")


def show_error(message):
    console.print(f"[bold red]Error:[/bold red] {message}")


def show_info(message):
    console.print(f"[cyan]{message}[/cyan]")
