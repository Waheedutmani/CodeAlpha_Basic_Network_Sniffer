"""
parser.py
Turns a raw scapy packet into a clean, structured PacketInfo record.
Keeping this separate from capture.py means the parsing logic can be
unit tested without needing a live network interface.
"""

from dataclasses import dataclass, asdict

from scapy.all import IP, TCP, UDP, ICMP, Raw, Ether

from src.config import PORT_PROTOCOL_MAP
from src.utils import current_timestamp, decode_payload, identify_app_protocol


@dataclass
class PacketInfo:
    timestamp: str
    protocol: str            # Best-guess application-layer protocol (e.g. HTTPS, DNS) or transport if unknown
    transport_protocol: str  # Always TCP/UDP/ICMP/OTHER - never overridden by app-layer guess
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    src_mac: str
    dst_mac: str
    ttl: int
    tcp_flags: str
    size: int
    payload_preview: str

    def as_dict(self):
        return asdict(self)


def get_transport_protocol(packet):
    """Return the transport-layer protocol name (TCP/UDP/ICMP/OTHER)."""
    if packet.haslayer(TCP):
        return "TCP"
    if packet.haslayer(UDP):
        return "UDP"
    if packet.haslayer(ICMP):
        return "ICMP"
    return "OTHER"


def parse_packet(packet):
    """
    Convert a raw scapy packet into a PacketInfo instance.
    Returns None if the packet has no IP layer (nothing useful to show).
    """
    if not packet.haslayer(IP):
        return None

    transport_proto = get_transport_protocol(packet)
    src_ip = packet[IP].src
    dst_ip = packet[IP].dst

    src_port = dst_port = None
    if packet.haslayer(TCP):
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
    elif packet.haslayer(UDP):
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    # Refine to an application-layer protocol (DNS/HTTP/HTTPS) if
    # recognized, otherwise keep the transport-layer name.
    protocol = transport_proto
    if src_port is not None:
        protocol = identify_app_protocol(PORT_PROTOCOL_MAP, src_port, dst_port, transport_proto)

    payload_bytes = bytes(packet[Raw].load) if packet.haslayer(Raw) else b""

    src_mac = packet[Ether].src if packet.haslayer(Ether) else "-"
    dst_mac = packet[Ether].dst if packet.haslayer(Ether) else "-"
    ttl = packet[IP].ttl if packet.haslayer(IP) else 0
    tcp_flags = str(packet[TCP].flags) if packet.haslayer(TCP) else ""

    return PacketInfo(
        timestamp=current_timestamp(),
        protocol=protocol,
        transport_protocol=transport_proto,
        src_ip=src_ip,
        src_port=src_port or 0,
        dst_ip=dst_ip,
        dst_port=dst_port or 0,
        src_mac=src_mac,
        dst_mac=dst_mac,
        ttl=ttl,
        tcp_flags=tcp_flags,
        size=len(packet),
        payload_preview=decode_payload(payload_bytes),
    )
