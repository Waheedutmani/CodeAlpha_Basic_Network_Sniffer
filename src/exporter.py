"""
exporter.py
Handles writing captured packet data to disk in CSV, JSON, PCAP, or
HTML report format. PCAP export requires the original raw scapy
packets (for full fidelity); CSV/JSON/HTML use the parsed PacketInfo
records.
"""

import csv
import json
import os
from datetime import datetime

from scapy.all import wrpcap

from src.config import EXPORT_DIR, CSV_FIELDNAMES
from src.html_report import generate_html_report


def _timestamped_filename(prefix, extension):
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"{prefix}_{stamp}.{extension}"


def export_to_csv(packet_infos, filepath=None):
    """Write a list of PacketInfo records to a CSV file. Returns the path."""
    os.makedirs(EXPORT_DIR, exist_ok=True)
    filepath = filepath or os.path.join(EXPORT_DIR, _timestamped_filename("capture", "csv"))

    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDNAMES)
        writer.writeheader()
        for info in packet_infos:
            writer.writerow(info.as_dict())

    return filepath


def export_to_json(packet_infos, filepath=None):
    """Write a list of PacketInfo records to a JSON file. Returns the path."""
    os.makedirs(EXPORT_DIR, exist_ok=True)
    filepath = filepath or os.path.join(EXPORT_DIR, _timestamped_filename("capture", "json"))

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump([info.as_dict() for info in packet_infos], f, indent=2)

    return filepath


def export_to_pcap(raw_packets, filepath=None):
    """Write raw scapy packets to a .pcap file. Returns the path."""
    os.makedirs(EXPORT_DIR, exist_ok=True)
    filepath = filepath or os.path.join(EXPORT_DIR, _timestamped_filename("capture", "pcap"))

    wrpcap(filepath, raw_packets)
    return filepath


def export_to_html(packet_infos, stats_summary, alerts, filepath=None,
                    protocol_filter=None, host_filter=None, port_filter=None):
    """Write a self-contained HTML report (metrics, charts, alerts, packet log).
    Returns the path written to."""
    return generate_html_report(
        packet_infos, stats_summary, alerts, filepath=filepath,
        protocol_filter=protocol_filter, host_filter=host_filter, port_filter=port_filter,
    )
