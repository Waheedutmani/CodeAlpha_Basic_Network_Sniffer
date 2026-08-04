#!/usr/bin/env python3
"""
main.py
CodeAlpha Cyber Security Internship — Task 1: Basic Network Sniffer

Entry point for the sniffer. Supports both:
  - Interactive menu mode (just run `python main.py`)
  - Direct CLI mode with arguments (e.g. `python main.py -c 50 -p TCP --export csv`)

Run as Administrator (Windows) or with sudo (Linux/macOS) — raw packet
capture requires elevated privileges.
"""

import argparse
import sys

from src.config import DEFAULT_PACKET_COUNT
from src.capture import run_capture
from src.exporter import export_to_csv, export_to_json, export_to_pcap, export_to_html
from src.logger import setup_logger
from src.dashboard import show_banner, show_menu, show_summary, show_info, show_error, show_alerts_summary, console


def parse_args():
    parser = argparse.ArgumentParser(
        description="CodeAlpha Task 1 — Basic Network Sniffer"
    )
    parser.add_argument("-c", "--count", type=int, default=None,
                         help=f"Number of packets to capture (default: {DEFAULT_PACKET_COUNT})")
    parser.add_argument("-p", "--protocol", type=str, default=None,
                         help="Filter by protocol (TCP, UDP, ICMP, DNS, HTTP, HTTPS)")
    parser.add_argument("--host", type=str, default=None,
                         help="Filter by source or destination IP")
    parser.add_argument("--port", type=int, default=None,
                         help="Filter by source or destination port")
    parser.add_argument("-i", "--interface", type=str, default=None,
                         help="Network interface to sniff on (default: scapy auto-selects)")
    parser.add_argument("--export", choices=["csv", "json", "pcap", "html"], default=None,
                         help="Export captured packets to this format")
    parser.add_argument("--no-menu", action="store_true",
                         help="Skip the interactive menu and capture immediately using CLI args")
    return parser.parse_args()


def do_export(export_format, packet_infos, raw_packets, logger, stats=None, alerts=None,
              protocol_filter=None, host_filter=None, port_filter=None):
    if not packet_infos:
        show_info("No packets captured — nothing to export.")
        return

    if export_format == "csv":
        path = export_to_csv(packet_infos)
    elif export_format == "json":
        path = export_to_json(packet_infos)
    elif export_format == "pcap":
        path = export_to_pcap(raw_packets)
    elif export_format == "html":
        path = export_to_html(
            packet_infos, stats.summary() if stats else {}, alerts or [],
            protocol_filter=protocol_filter, host_filter=host_filter, port_filter=port_filter,
        )
    else:
        return

    show_info(f"Exported {len(packet_infos)} packets to: {path}")
    if logger:
        logger.info(f"Exported {len(packet_infos)} packets to {path} (format={export_format})")


def run_once(args, logger):
    count = args.count or DEFAULT_PACKET_COUNT
    packet_infos, raw_packets, stats, alerts = run_capture(
        packet_count=count,
        protocol_filter=args.protocol,
        host_filter=args.host,
        port_filter=args.port,
        interface=args.interface,
        logger=logger,
    )
    if packet_infos:
        show_summary(stats.summary())
    show_alerts_summary(alerts)
    if args.export:
        do_export(args.export, packet_infos, raw_packets, logger, stats=stats, alerts=alerts,
                  protocol_filter=args.protocol, host_filter=args.host, port_filter=args.port)


def interactive_menu(logger):
    show_banner()
    while True:
        show_menu()
        choice = console.input("\n[bold cyan]Select an option (1-3): [/bold cyan]").strip()

        if choice in ("1", "2"):
            try:
                count = int(console.input(
                    f"How many packets to capture? (default {DEFAULT_PACKET_COUNT}): ").strip()
                    or DEFAULT_PACKET_COUNT)
            except ValueError:
                count = DEFAULT_PACKET_COUNT
                show_info(f"Invalid number, defaulting to {DEFAULT_PACKET_COUNT}.")

            protocol_filter = console.input(
                "Filter by protocol? (TCP/UDP/ICMP/DNS/HTTP/HTTPS, or leave blank): ").strip() or None
            host_filter = console.input(
                "Filter by host IP? (or leave blank): ").strip() or None
            port_input = console.input(
                "Filter by port? (or leave blank): ").strip()
            try:
                port_filter = int(port_input) if port_input else None
            except ValueError:
                port_filter = None
                show_info("Invalid port, ignoring port filter.")

            packet_infos, raw_packets, stats, alerts = run_capture(
                packet_count=count,
                protocol_filter=protocol_filter,
                host_filter=host_filter,
                port_filter=port_filter,
                logger=logger,
            )
            if packet_infos:
                show_summary(stats.summary())
            show_alerts_summary(alerts)

            if choice == "2" and packet_infos:
                fmt = console.input(
                    "Export format? (csv/json/pcap/html, or leave blank to skip): ").strip().lower()
                if fmt in ("csv", "json", "pcap", "html"):
                    do_export(fmt, packet_infos, raw_packets, logger, stats=stats, alerts=alerts,
                              protocol_filter=protocol_filter, host_filter=host_filter, port_filter=port_filter)

        elif choice == "3":
            show_info("Exiting sniffer. Goodbye!")
            break
        else:
            show_error("Invalid choice, please select 1, 2, or 3.")

        console.input("\n[dim]Press Enter to return to menu...[/dim]")


def main():
    args = parse_args()
    logger = setup_logger()

    try:
        if args.no_menu:
            run_once(args, logger)
        else:
            interactive_menu(logger)
    except KeyboardInterrupt:
        show_info("\nInterrupted. Goodbye!")
        sys.exit(0)


if __name__ == "__main__":
    main()
