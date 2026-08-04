"""Unit tests for src/statistics.py"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.parser import PacketInfo
from src.statistics import StatsTracker


def make_packet_info(protocol="TCP", size=100):
    return PacketInfo(
        timestamp="12:00:00", protocol=protocol, transport_protocol=protocol,
        src_ip="192.168.1.10", src_port=51000, dst_ip="8.8.8.8", dst_port=443,
        src_mac="AA:BB:CC:DD:EE:FF", dst_mac="11:22:33:44:55:66", ttl=64,
        tcp_flags="", size=size, payload_preview="-",
    )


def test_stats_tracker_records_packets():
    tracker = StatsTracker()
    tracker.record(make_packet_info(protocol="TCP", size=100))
    tracker.record(make_packet_info(protocol="UDP", size=50))

    summary = tracker.summary()
    assert summary["total_packets"] == 2
    assert summary["total_bytes"] == 150
    assert summary["protocol_counts"]["TCP"] == 1
    assert summary["protocol_counts"]["UDP"] == 1


def test_stats_tracker_empty():
    tracker = StatsTracker()
    summary = tracker.summary()
    assert summary["total_packets"] == 0
    assert summary["total_bytes"] == 0
