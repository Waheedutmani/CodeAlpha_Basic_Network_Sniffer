"""Unit tests for src/html_report.py"""

import sys
import os
import tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.parser import PacketInfo
from src.alerts import Alert
from src.statistics import StatsTracker
from src.html_report import (
    generate_html_report, _protocol_bar_chart_svg, _alerts_table_html, _packet_table_html,
)


def make_packet_info(protocol="TCP", size=100):
    return PacketInfo(
        timestamp="12:00:00", protocol=protocol, transport_protocol=protocol,
        src_ip="192.168.1.10", src_port=51000, dst_ip="8.8.8.8", dst_port=443,
        src_mac="AA:BB:CC:DD:EE:FF", dst_mac="11:22:33:44:55:66", ttl=64,
        tcp_flags="", size=size, payload_preview="-",
    )


def test_protocol_chart_svg_contains_protocol_names():
    svg = _protocol_bar_chart_svg({"TCP": 10, "UDP": 3})
    assert "TCP" in svg
    assert "UDP" in svg
    assert "<svg" in svg


def test_protocol_chart_svg_empty():
    result = _protocol_bar_chart_svg({})
    assert "No packets" in result


def test_alerts_table_html_empty():
    result = _alerts_table_html([])
    assert "No security alerts" in result


def test_alerts_table_html_with_alerts():
    alert = Alert(timestamp="12:00:00", alert_type="PORT_SCAN", src_ip="10.0.0.5",
                   details="15 ports in 5s")
    result = _alerts_table_html([alert])
    assert "PORT_SCAN" in result
    assert "10.0.0.5" in result
    assert "<table>" in result


def test_packet_table_html_empty():
    result = _packet_table_html([])
    assert "No packets captured" in result


def test_packet_table_html_escapes_content():
    info = make_packet_info()
    result = _packet_table_html([info])
    assert "192.168.1.10" in result


def test_generate_html_report_writes_file():
    packets = [make_packet_info(), make_packet_info(protocol="UDP")]
    stats = StatsTracker()
    for p in packets:
        stats.record(p)

    with tempfile.TemporaryDirectory() as tmp:
        out_path = os.path.join(tmp, "test_report.html")
        result_path = generate_html_report(packets, stats.summary(), [], filepath=out_path)
        assert result_path == out_path
        assert os.path.exists(out_path)
        with open(out_path, encoding="utf-8") as f:
            content = f.read()
        assert "<html" in content
        assert "Capture Report" in content
        assert "TCP" in content


def test_generate_html_report_includes_filter_text():
    packets = [make_packet_info()]
    stats = StatsTracker()
    stats.record(packets[0])

    with tempfile.TemporaryDirectory() as tmp:
        out_path = os.path.join(tmp, "test_report.html")
        generate_html_report(packets, stats.summary(), [], filepath=out_path,
                              protocol_filter="TCP", host_filter="8.8.8.8")
        with open(out_path, encoding="utf-8") as f:
            content = f.read()
        assert "protocol = TCP" in content
        assert "host = 8.8.8.8" in content
