"""Unit tests for src/utils.py"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.utils import decode_payload, format_bytes, identify_app_protocol


def test_decode_payload_text():
    assert decode_payload(b"hello world") == "hello world"


def test_decode_payload_binary_falls_back_to_hex():
    raw = bytes([0xff, 0xd8, 0xff, 0xe0])
    result = decode_payload(raw)
    assert result == "ffd8ffe0"


def test_decode_payload_empty():
    assert decode_payload(b"") == "-"


def test_decode_payload_truncates_to_max_bytes():
    raw = b"a" * 100
    result = decode_payload(raw, max_bytes=10)
    assert len(result) == 10


def test_format_bytes_small():
    assert format_bytes(500) == "500 B"


def test_format_bytes_kb():
    assert format_bytes(2048) == "2.0 KB"


def test_identify_app_protocol_by_dst_port():
    port_map = {80: "HTTP", 443: "HTTPS"}
    result = identify_app_protocol(port_map, src_port=51000, dst_port=80, fallback="TCP")
    assert result == "HTTP"


def test_identify_app_protocol_fallback():
    port_map = {80: "HTTP"}
    result = identify_app_protocol(port_map, src_port=51000, dst_port=51001, fallback="TCP")
    assert result == "TCP"
