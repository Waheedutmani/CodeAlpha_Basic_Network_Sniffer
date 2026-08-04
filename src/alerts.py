"""
alerts.py
Lightweight, sliding-window security alerting on top of the live capture
stream. Detects three common attack patterns:

  - Port scan:  one source contacting many distinct destination ports
                 in a short time window.
  - SYN flood:   one source sending an unusually high rate of bare TCP
                 SYN packets (no ACK) in a short window.
  - ICMP flood:  one source sending an unusually high rate of ICMP
                 packets in a short window.

Detection state is kept per source IP using small deques as sliding
windows, so the detector is O(1)-ish per packet and doesn't grow
unbounded. A cooldown prevents the same alert from firing on every
single subsequent packet once a threshold is crossed.
"""

import time
from collections import defaultdict, deque
from dataclasses import dataclass

from src.config import (
    PORT_SCAN_THRESHOLD, PORT_SCAN_WINDOW_SECONDS,
    SYN_FLOOD_THRESHOLD, SYN_FLOOD_WINDOW_SECONDS,
    ICMP_FLOOD_THRESHOLD, ICMP_FLOOD_WINDOW_SECONDS,
    ALERT_COOLDOWN_SECONDS,
)


@dataclass
class Alert:
    timestamp: str
    alert_type: str   # "PORT_SCAN", "SYN_FLOOD", "ICMP_FLOOD"
    src_ip: str
    details: str
    severity: str = "HIGH"


def is_syn_packet(packet_info):
    """A bare SYN has the S flag but not the A (ACK) flag."""
    flags = packet_info.tcp_flags or ""
    return "S" in flags and "A" not in flags


class AlertDetector:
    def __init__(self):
        self._port_scan_windows = defaultdict(deque)   # src_ip -> deque[(time, port)]
        self._syn_windows = defaultdict(deque)           # src_ip -> deque[time]
        self._icmp_windows = defaultdict(deque)           # src_ip -> deque[time]
        self._last_alert_time = {}                          # (src_ip, alert_type) -> time

    def _cooldown_ok(self, src_ip, alert_type, now):
        key = (src_ip, alert_type)
        last = self._last_alert_time.get(key, 0)
        if now - last >= ALERT_COOLDOWN_SECONDS:
            self._last_alert_time[key] = now
            return True
        return False

    def inspect(self, packet_info, now=None):
        """
        Feed one parsed PacketInfo into the detector.
        Returns a list of Alert objects (empty if nothing triggered).
        `now` can be injected for deterministic unit testing.
        """
        now = time.time() if now is None else now
        alerts = []
        src = packet_info.src_ip

        # --- Port scan: distinct destination ports from one source ---
        port_window = self._port_scan_windows[src]
        port_window.append((now, packet_info.dst_port))
        while port_window and now - port_window[0][0] > PORT_SCAN_WINDOW_SECONDS:
            port_window.popleft()
        distinct_ports = {p for _, p in port_window}
        if len(distinct_ports) >= PORT_SCAN_THRESHOLD and self._cooldown_ok(src, "PORT_SCAN", now):
            alerts.append(Alert(
                timestamp=packet_info.timestamp,
                alert_type="PORT_SCAN",
                src_ip=src,
                details=f"{len(distinct_ports)} distinct ports contacted within {PORT_SCAN_WINDOW_SECONDS}s",
            ))

        # --- SYN flood: high rate of bare SYN packets from one source ---
        if is_syn_packet(packet_info):
            syn_window = self._syn_windows[src]
            syn_window.append(now)
            while syn_window and now - syn_window[0] > SYN_FLOOD_WINDOW_SECONDS:
                syn_window.popleft()
            if len(syn_window) >= SYN_FLOOD_THRESHOLD and self._cooldown_ok(src, "SYN_FLOOD", now):
                alerts.append(Alert(
                    timestamp=packet_info.timestamp,
                    alert_type="SYN_FLOOD",
                    src_ip=src,
                    details=f"{len(syn_window)} SYN packets within {SYN_FLOOD_WINDOW_SECONDS}s",
                ))

        # --- ICMP flood: high rate of ICMP packets from one source ---
        if packet_info.transport_protocol == "ICMP":
            icmp_window = self._icmp_windows[src]
            icmp_window.append(now)
            while icmp_window and now - icmp_window[0] > ICMP_FLOOD_WINDOW_SECONDS:
                icmp_window.popleft()
            if len(icmp_window) >= ICMP_FLOOD_THRESHOLD and self._cooldown_ok(src, "ICMP_FLOOD", now):
                alerts.append(Alert(
                    timestamp=packet_info.timestamp,
                    alert_type="ICMP_FLOOD",
                    src_ip=src,
                    details=f"{len(icmp_window)} ICMP packets within {ICMP_FLOOD_WINDOW_SECONDS}s",
                ))

        return alerts
