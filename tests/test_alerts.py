"""Unit tests for src/alerts.py"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.parser import PacketInfo
from src.alerts import AlertDetector, is_syn_packet
from src.config import (
    PORT_SCAN_THRESHOLD, SYN_FLOOD_THRESHOLD, ICMP_FLOOD_THRESHOLD,
)


def make_packet_info(src_ip="10.0.0.5", dst_port=443, transport_protocol="TCP",
                      tcp_flags="", timestamp="12:00:00"):
    return PacketInfo(
        timestamp=timestamp, protocol=transport_protocol, transport_protocol=transport_protocol,
        src_ip=src_ip, src_port=51000, dst_ip="192.168.1.1", dst_port=dst_port,
        src_mac="AA:BB:CC:DD:EE:FF", dst_mac="11:22:33:44:55:66", ttl=64,
        tcp_flags=tcp_flags, size=64, payload_preview="-",
    )


def test_is_syn_packet_true_for_bare_syn():
    info = make_packet_info(tcp_flags="S")
    assert is_syn_packet(info) is True


def test_is_syn_packet_false_for_syn_ack():
    info = make_packet_info(tcp_flags="SA")
    assert is_syn_packet(info) is False


def test_is_syn_packet_false_for_no_flags():
    info = make_packet_info(tcp_flags="")
    assert is_syn_packet(info) is False


def test_port_scan_triggers_at_threshold():
    detector = AlertDetector()
    fired = []
    now = 1000.0
    for port in range(PORT_SCAN_THRESHOLD):
        info = make_packet_info(dst_port=8000 + port)
        fired.extend(detector.inspect(info, now=now))
        now += 0.1  # all within the 5s window
    assert any(a.alert_type == "PORT_SCAN" for a in fired)


def test_port_scan_does_not_trigger_below_threshold():
    detector = AlertDetector()
    fired = []
    now = 1000.0
    for port in range(PORT_SCAN_THRESHOLD - 5):
        info = make_packet_info(dst_port=8000 + port)
        fired.extend(detector.inspect(info, now=now))
        now += 0.1
    assert not any(a.alert_type == "PORT_SCAN" for a in fired)


def test_port_scan_window_expires_old_entries():
    detector = AlertDetector()
    fired = []
    now = 1000.0
    # Half the packets far in the past (outside the 5s window)
    for port in range(PORT_SCAN_THRESHOLD // 2):
        info = make_packet_info(dst_port=8000 + port)
        fired.extend(detector.inspect(info, now=now))
    now += 10  # jump past the window
    for port in range(PORT_SCAN_THRESHOLD // 2):
        info = make_packet_info(dst_port=9000 + port)
        fired.extend(detector.inspect(info, now=now))
        now += 0.1
    assert not any(a.alert_type == "PORT_SCAN" for a in fired)


def test_syn_flood_triggers_at_threshold():
    detector = AlertDetector()
    fired = []
    now = 2000.0
    for _ in range(SYN_FLOOD_THRESHOLD):
        info = make_packet_info(tcp_flags="S")
        fired.extend(detector.inspect(info, now=now))
        now += 0.05
    assert any(a.alert_type == "SYN_FLOOD" for a in fired)


def test_syn_flood_ignores_syn_ack():
    detector = AlertDetector()
    fired = []
    now = 2000.0
    for _ in range(SYN_FLOOD_THRESHOLD + 10):
        info = make_packet_info(tcp_flags="SA")  # SYN-ACK, not a bare SYN
        fired.extend(detector.inspect(info, now=now))
        now += 0.05
    assert not any(a.alert_type == "SYN_FLOOD" for a in fired)


def test_icmp_flood_triggers_at_threshold():
    detector = AlertDetector()
    fired = []
    now = 3000.0
    for _ in range(ICMP_FLOOD_THRESHOLD):
        info = make_packet_info(transport_protocol="ICMP")
        fired.extend(detector.inspect(info, now=now))
        now += 0.05
    assert any(a.alert_type == "ICMP_FLOOD" for a in fired)


def test_alert_cooldown_prevents_repeat_firing():
    detector = AlertDetector()
    fired = []
    now = 4000.0
    # Cross the SYN flood threshold twice in a row without advancing time
    # past the cooldown — second batch should not re-fire immediately.
    for _ in range(SYN_FLOOD_THRESHOLD + 5):
        info = make_packet_info(tcp_flags="S")
        fired.extend(detector.inspect(info, now=now))
        now += 0.01
    syn_alerts = [a for a in fired if a.alert_type == "SYN_FLOOD"]
    assert len(syn_alerts) == 1


def test_different_sources_tracked_independently():
    detector = AlertDetector()
    fired = []
    now = 5000.0
    for port in range(PORT_SCAN_THRESHOLD - 1):
        info = make_packet_info(src_ip="10.0.0.1", dst_port=8000 + port)
        fired.extend(detector.inspect(info, now=now))
        now += 0.1
    # A different source shouldn't inherit the first source's port count
    info = make_packet_info(src_ip="10.0.0.2", dst_port=9999)
    fired.extend(detector.inspect(info, now=now))
    assert not any(a.alert_type == "PORT_SCAN" and a.src_ip == "10.0.0.2" for a in fired)
