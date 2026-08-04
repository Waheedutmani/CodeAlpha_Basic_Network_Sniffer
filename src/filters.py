"""
filters.py
Filtering logic for captured packets, driven by CLI arguments
(--protocol, --host, --port). Kept separate from capture.py so filter
rules can be unit tested in isolation.
"""


def matches_protocol(packet_info, protocol_filter):
    """
    Return True if packet_info matches the given protocol filter
    (case-insensitive), or if no filter was supplied.

    Matches against BOTH the application-layer guess (protocol, e.g.
    "HTTPS") and the transport-layer protocol (transport_protocol, e.g.
    "TCP"). This means filtering by "TCP" includes HTTP/HTTPS/DNS-over-TCP
    traffic too, while filtering by "HTTPS" still isolates just that.
    """
    if not protocol_filter:
        return True
    protocol_filter = protocol_filter.upper()
    return (
        packet_info.protocol.upper() == protocol_filter
        or packet_info.transport_protocol.upper() == protocol_filter
    )


def matches_host(packet_info, host_filter):
    """Return True if packet_info's source or destination IP matches
    the given host filter, or if no filter was supplied."""
    if not host_filter:
        return True
    return host_filter in (packet_info.src_ip, packet_info.dst_ip)


def matches_port(packet_info, port_filter):
    """Return True if packet_info's source or destination port matches
    the given port filter, or if no filter was supplied."""
    if not port_filter:
        return True
    return port_filter in (packet_info.src_port, packet_info.dst_port)


def passes_filters(packet_info, protocol_filter=None, host_filter=None, port_filter=None):
    """Return True only if packet_info satisfies every active filter."""
    return (
        matches_protocol(packet_info, protocol_filter)
        and matches_host(packet_info, host_filter)
        and matches_port(packet_info, port_filter)
    )
