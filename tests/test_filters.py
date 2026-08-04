"""Unit tests for src/filters.py"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.parser import PacketInfo
from src.filters import matches_protocol, matches_host, matches_port, passes_filters


def make_packet_info(protocol="TCP", transport_protocol=None, src_ip="192.168.1.10",
                      dst_ip="8.8.8.8", src_port=51000, dst_port=443, tcp_flags=""):
    return PacketInfo(
        timestamp="12:00:00",
        protocol=protocol,
        transport_protocol=transport_protocol or protocol,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        src_mac="AA:BB:CC:DD:EE:FF",
        dst_mac="11:22:33:44:55:66",
        ttl=64,
        tcp_flags=tcp_flags,
        size=128,
        payload_preview="-",
    )


def test_matches_protocol_no_filter():
    info = make_packet_info()
    assert matches_protocol(info, None) is True


def test_matches_protocol_case_insensitive():
    info = make_packet_info(protocol="TCP")
    assert matches_protocol(info, "tcp") is True


def test_matches_protocol_mismatch():
    info = make_packet_info(protocol="UDP")
    assert matches_protocol(info, "TCP") is False


def test_matches_host_no_filter():
    info = make_packet_info()
    assert matches_host(info, None) is True


def test_matches_host_matches_src():
    info = make_packet_info(src_ip="10.0.0.5")
    assert matches_host(info, "10.0.0.5") is True


def test_matches_host_matches_dst():
    info = make_packet_info(dst_ip="10.0.0.5")
    assert matches_host(info, "10.0.0.5") is True


def test_matches_host_no_match():
    info = make_packet_info(src_ip="10.0.0.5", dst_ip="10.0.0.6")
    assert matches_host(info, "192.168.1.1") is False


def test_passes_filters_combined():
    info = make_packet_info(protocol="TCP", src_ip="10.0.0.5")
    assert passes_filters(info, protocol_filter="TCP", host_filter="10.0.0.5") is True
    assert passes_filters(info, protocol_filter="UDP", host_filter="10.0.0.5") is False


def test_matches_protocol_transport_fallback():
    """A packet identified as HTTPS (app-layer) should still match a 'TCP' filter,
    since HTTPS runs on top of TCP."""
    info = make_packet_info(protocol="HTTPS", transport_protocol="TCP")
    assert matches_protocol(info, "TCP") is True
    assert matches_protocol(info, "HTTPS") is True
    assert matches_protocol(info, "UDP") is False


def test_matches_port_no_filter():
    info = make_packet_info()
    assert matches_port(info, None) is True


def test_matches_port_matches_src():
    info = make_packet_info(src_port=51000, dst_port=443)
    assert matches_port(info, 51000) is True


def test_matches_port_matches_dst():
    info = make_packet_info(src_port=51000, dst_port=443)
    assert matches_port(info, 443) is True


def test_matches_port_no_match():
    info = make_packet_info(src_port=51000, dst_port=443)
    assert matches_port(info, 8080) is False


def test_passes_filters_with_port():
    info = make_packet_info(protocol="TCP", src_ip="10.0.0.5", dst_port=443)
    assert passes_filters(info, protocol_filter="TCP", port_filter=443) is True
    assert passes_filters(info, protocol_filter="TCP", port_filter=8080) is False
