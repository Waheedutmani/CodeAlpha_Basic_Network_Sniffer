"""
utils.py
Small, dependency-light helper functions shared across modules.
Kept pure (no side effects) so they're easy to unit test.
"""

from datetime import datetime

try:
    from src.config import PAYLOAD_PREVIEW_BYTES
except ImportError:  # allows running tests without package context
    PAYLOAD_PREVIEW_BYTES = 32


def current_timestamp():
    """Return the current time formatted as HH:MM:SS."""
    return datetime.now().strftime("%H:%M:%S")


def decode_payload(raw_bytes, max_bytes=PAYLOAD_PREVIEW_BYTES):
    """
    Return a short, safe, human-readable preview of raw payload bytes.
    Tries UTF-8 text first; falls back to a hex string for binary data.
    """
    if not raw_bytes:
        return "-"

    preview = raw_bytes[:max_bytes]
    try:
        text = preview.decode("utf-8")
        return "".join(char if char.isprintable() else "." for char in text)
    except UnicodeDecodeError:
        return preview.hex()


def format_bytes(size):
    """Format a byte count into a human-readable string (e.g. 1.4 KB)."""
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def identify_app_protocol(port_protocol_map, src_port, dst_port, fallback):
    """
    Given a port->protocol map and a packet's src/dst ports, return the
    best-guess application protocol name, or the fallback (e.g. TCP/UDP)
    if neither port is recognized.
    """
    if src_port in port_protocol_map:
        return port_protocol_map[src_port]
    if dst_port in port_protocol_map:
        return port_protocol_map[dst_port]
    return fallback
