"""
capture.py
Core capture engine. Wires together scapy's sniff(), the parser,
filters, live statistics, security alert detection, the rich
dashboard, and logging into a single live-capture session.
"""

from rich.live import Live

from scapy.all import sniff, IP

from src.parser import parse_packet
from src.filters import passes_filters
from src.statistics import StatsTracker
from src.alerts import AlertDetector
from src.dashboard import console, build_table, show_alert


def run_capture(packet_count, protocol_filter=None, host_filter=None, port_filter=None,
                 interface=None, logger=None):
    """
    Run a live capture session.

    Returns:
        (packet_infos, raw_packets, stats, alerts) where:
          - packet_infos: list[PacketInfo] that passed the active filters
          - raw_packets:  list of the original scapy packets (for PCAP export)
          - stats:        StatsTracker with running totals
          - alerts:       list[Alert] triggered during this session
    """
    packet_infos = []
    raw_packets = []
    triggered_alerts = []
    stats = StatsTracker()
    detector = AlertDetector()

    if logger:
        logger.info(
            f"Capture started | count={packet_count} "
            f"protocol_filter={protocol_filter} host_filter={host_filter} port_filter={port_filter}"
        )

    def handler(packet):
        if not packet.haslayer(IP):
            return
        info = parse_packet(packet)
        if info is None:
            return
        if not passes_filters(info, protocol_filter, host_filter, port_filter):
            return

        packet_infos.append(info)
        raw_packets.append(packet)
        stats.record(info)

        for alert in detector.inspect(info):
            triggered_alerts.append(alert)
            show_alert(alert)
            if logger:
                logger.warning(f"ALERT [{alert.alert_type}] {alert.src_ip} — {alert.details}")

        if live_display:
            live_display.update(build_table(packet_infos))

    console.print(f"\n[bold yellow]Starting capture of {packet_count} packets...[/bold yellow]")
    console.print("[dim]Press Ctrl+C to stop early.[/dim]\n")

    try:
        with Live(build_table(packet_infos), console=console, refresh_per_second=8) as live:
            live_display = live
            sniff(prn=handler, count=packet_count, iface=interface, store=False)
    except KeyboardInterrupt:
        console.print("\n[red]Capture stopped by user.[/red]")
    except PermissionError:
        console.print("[bold red]Permission denied.[/bold red] "
                       "Run this script as Administrator (Windows) or with sudo (Linux/macOS).")
        if logger:
            logger.error("Capture failed: insufficient permissions")
        return [], [], stats, []

    if logger:
        logger.info(f"Capture finished | {stats.summary()}")

    return packet_infos, raw_packets, stats, triggered_alerts
